import shutil
import subprocess
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .adaptive_scanner import adaptive_scan
from .advanced_checks import run_advanced_checks
from .crawler import crawl_target
from .deep_scanner import deep_scan_target
from .fingerprint import fingerprint_target
from .impact_verifier import verify_impact
from .progress_bus import publish
from .formatting import n_hallazgos
from .soft404 import is_url_soft404

SENSITIVE_KEYS = (
    "admin", "administrator", ".env", ".git", "backup", "config",
    "login", "signin", "debug", "internal", "actuator", "console",
    "manager", "phpinfo", "server-status", "swagger", "graphql", "api-docs",
)


def _emit(job_id, agent, status, detail=""):
    if not job_id:
        return
    try:
        publish(job_id, {"type": "tentacle", "agent": agent, "status": status, "detail": detail})
    except Exception:
        pass


def _quick_reachable(target, timeout=3):
    import requests
    t = (target or "").strip()
    base = t if t.startswith(("http://", "https://")) else f"http://{t}"
    try:
        r = requests.get(base, timeout=timeout, verify=False, allow_redirects=False)
        return True, f"HTTP {r.status_code}"
    except Exception as e:
        return False, str(e)[:200]


def _run_cmd(cmd, timeout=90):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + "\n" + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return "[error]: command timed out"
    except Exception as e:
        return f"[error]: {e}"


def _sqlmap_positive(out):
    low = (out or "").lower()
    if "do not appear to be injectable" in low:
        return False
    if "sqlmap identified the following injection point" in low:
        return True
    if "is vulnerable" in low and "not vulnerable" not in low:
        return True
    return False


def _safe_fingerprint(target):
    try:
        return fingerprint_target(target)
    except Exception as e:
        return {"tech": [], "waf": False, "error": str(e)[:200]}


def _safe_crawl(target):
    try:
        return crawl_target(target, max_urls=60)
    except Exception as e:
        return {"urls": [], "params": {}, "forms": [], "errors": [str(e)[:200]]}


def _safe_adaptive(target, all_urls, params_by_url, fp):
    try:
        return adaptive_scan(
            target=target,
            urls=all_urls,
            params_by_url=params_by_url,
            tech=fp.get("tech", []),
            max_combos=600,
        )
    except Exception:
        return {"findings": [], "sqlmap_candidates": []}


def _nuclei_scan(target, cookie_header=""):
    nuclei = shutil.which("nuclei")
    if not nuclei:
        return []
    base = target if target.startswith(("http://", "https://")) else f"http://{target}"
    cmd = [
        "nuclei", "-u", base, "-silent", "-nc", "-no-interactsh",
        "-disable-update-check", "-stats=false",
        "-severity", "medium,high,critical",
        "-timeout", "5", "-retries", "1", "-rate-limit", "30",
    ]
    if cookie_header:
        cmd += ["-H", f"Cookie: {cookie_header}"]
    out = _run_cmd(cmd, timeout=90)
    findings = []
    if out.startswith("[error]"):
        return findings
    for line in out.splitlines():
        low = line.lower()
        if any(x in low for x in ("[inf]", "[wrn]", "[err]", "[error]", "timed out")):
            continue
        if "[" in line and "]" in line:
            sev = "critical" if "critical" in low else ("high" if "high" in low else "medium")
            findings.append({
                "tipo": "nuclei_template", "valor": line.strip()[:220],
                "severidad": sev, "fuente": "nuclei",
                "evidencia": line.strip()[:500],
                "remediacion": "Aplicar mitigación del template."
            })
    return findings


def validate_findings(target, findings, max_urls=8, job_id=None):
    target = (target or "").strip()
    new_findings = []

    # ── Reconocimiento: conectividad rápida ────────────────────────────
    _emit(job_id, "Reconocimiento", "running")
    ok, reason = _quick_reachable(target, timeout=3)
    if not ok:
        try:
            import socket
            host = target.split("://")[-1].split("/")[0].split(":")[0]
            ip = socket.gethostbyname(host)
            new_findings.append({
                "tipo": "ip", "valor": ip, "severidad": "info", "fuente": "recon",
                "evidencia": f"Target {target} resuelve a {ip}", "remediacion": ""
            })
        except Exception:
            pass
        new_findings.append({
            "tipo": "connectivity_error", "valor": target, "severidad": "info",
            "fuente": "poc_validator",
            "evidencia": f"Objetivo inaccesible (chequeo rápido 3s): {reason}",
            "remediacion": "Verifica que el target sea correcto (ej: 127.0.0.1:8088) y que el servicio esté encendido."
        })
        _emit(job_id, "Reconocimiento", "completed", "Sin conexión")
        return new_findings

    _emit(job_id, "Reconocimiento", "completed", "Conectado")

    # ── Exploración: fingerprint + crawler en paralelo ────────────────
    _emit(job_id, "Exploracion", "running")
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_fp = pool.submit(_safe_fingerprint, target)
        fut_crawl = pool.submit(_safe_crawl, target)
        fp = fut_fp.result()
        crawl = fut_crawl.result()

    if fp.get("error"):
        new_findings.append({
            "tipo": "connectivity_error", "valor": target, "severidad": "info",
            "fuente": "fingerprint", "evidencia": str(fp.get("error"))[:300],
            "remediacion": "Verificar DNS/conectividad y target."
        })
    if crawl.get("errors"):
        new_findings.append({
            "tipo": "crawl_errors", "valor": target, "severidad": "info",
            "fuente": "crawler", "evidencia": "; ".join(crawl["errors"][:3])[:400],
            "remediacion": ""
        })

    for u in crawl.get("urls", []):
        path = urllib.parse.urlsplit(u).path.lower()
        if any(k in path for k in SENSITIVE_KEYS):
            if is_url_soft404(u, target):
                continue
            sev = "high" if any(k in path for k in (".env", ".git", "backup", "config", "phpinfo")) else "medium"
            new_findings.append({
                "tipo": "ruta_expuesta", "valor": u, "severidad": sev,
                "fuente": "crawler",
                "evidencia": f"Ruta sensible accesible: {u}",
                "remediacion": "Restringir acceso, requerir autenticación o eliminar el recurso."
            })

    _emit(job_id, "Exploracion", "completed", f"{len(crawl.get('urls', []))} URLs")

    all_urls = list(dict.fromkeys((crawl.get("urls") or [])))
    merged_params = {}
    for u, ps in (crawl.get("params") or {}).items():
        base_u = u.split("?")[0]
        merged_params.setdefault(base_u, set()).update(ps)
    for form in crawl.get("forms", []):
        for inp in form["inputs"]:
            merged_params.setdefault(form["action"], set()).add(inp["name"])
    for f in findings:
        v = str(f.get("valor", ""))
        if v.startswith(("http://", "https://")):
            all_urls.append(v)
            if "?" in v:
                base_u, q = v.split("?", 1)
                for pair in q.split("&"):
                    if "=" in pair:
                        merged_params.setdefault(base_u, set()).add(pair.split("=", 1)[0])

    params_lists = {k: list(v) for k, v in merged_params.items()}

    # ── Fase paralela: Autenticación + Configuración/APIs + Vulnerabilidades ──
    def _run_auth():
        _emit(job_id, "Autenticacion", "running")
        try:
            res = deep_scan_target(target, crawl, fp)
        except Exception as e:
            res = {"findings": [], "sqlmap_post_candidates": [], "auth_cookies": {}, "error": str(e)[:200]}
        n = len(res.get("findings", []) or [])
        _emit(job_id, "Autenticacion", "completed", n_hallazgos(n) if n else "OK")
        return res

    def _run_adv():
        _emit(job_id, "Configuracion", "running")
        _emit(job_id, "APIs", "running")
        try:
            res = run_advanced_checks(target, crawl, fp)
        except Exception as e:
            res = [{
                "tipo": "advanced_checks_error", "valor": target, "severidad": "info",
                "fuente": "advanced_checks", "evidencia": str(e)[:300], "remediacion": ""
            }]
        n = len(res or [])
        _emit(job_id, "Configuracion", "completed", n_hallazgos(n) if n else "OK")
        _emit(job_id, "APIs", "completed", "OK")
        return res

    def _run_vulns():
        _emit(job_id, "Vulnerabilidades", "running")
        with ThreadPoolExecutor(max_workers=2) as inner:
            f_ad = inner.submit(_safe_adaptive, target, all_urls, params_lists, fp)
            f_nu = inner.submit(_nuclei_scan, target, "")
            scan_res = f_ad.result()
            nuc_res = f_nu.result()
        n = len(scan_res.get("findings", []) or []) + len(nuc_res or [])
        _emit(job_id, "Vulnerabilidades", "completed", n_hallazgos(n) if n else "OK")
        return scan_res, nuc_res

    with ThreadPoolExecutor(max_workers=3) as pool:
        fut_auth = pool.submit(_run_auth)
        fut_adv = pool.submit(_run_adv)
        fut_vulns = pool.submit(_run_vulns)

        deep_result = fut_auth.result()
        adv_findings = fut_adv.result()
        scan_result, nuclei_findings = fut_vulns.result()

    if deep_result.get("error"):
        new_findings.append({
            "tipo": "deep_scanner_error", "valor": target, "severidad": "info",
            "fuente": "deep_scanner", "evidencia": str(deep_result["error"])[:300], "remediacion": ""
        })
    new_findings.extend(deep_result.get("findings", []))
    new_findings.extend(adv_findings or [])
    new_findings.extend(scan_result.get("findings", []))
    new_findings.extend(nuclei_findings or [])

    auth_cookies = deep_result.get("auth_cookies") or {}
    cookie_header = "; ".join(f"{k}={v}" for k, v in auth_cookies.items())

    # ── SQLMap (si hay candidatos) ────────────────────────────────────
    sqlmap = shutil.which("sqlmap")
    sqlmap_confirmed = 0
    if sqlmap and (scan_result.get("sqlmap_candidates") or deep_result.get("sqlmap_post_candidates")):
        _emit(job_id, "Vulnerabilidades", "running")
        seen_candidates = set()
        for url, param in (scan_result.get("sqlmap_candidates") or [])[:3]:
            key = (url, param)
            if key in seen_candidates:
                continue
            seen_candidates.add(key)
            cmd = [
                "sqlmap", "-u", url, "-p", param, "--batch",
                "--level=1", "--risk=1", "--threads=1",
                "--banner", "--current-user", "--is-dba", "--privileges",
                "--timeout=10", "--retries=1",
                "--disable-coloring", "--output-dir=/tmp/sqlmap",
            ]
            if cookie_header:
                cmd += ["--cookie", cookie_header]
            out = _run_cmd(cmd, timeout=120)
            if _sqlmap_positive(out):
                sqlmap_confirmed += 1
                new_findings.append({
                    "tipo": "sqlmap_confirmed", "valor": f"{url} [{param}]",
                    "severidad": "critical", "fuente": "sqlmap",
                    "evidencia": out[-500:],
                    "remediacion": "Parametrizar queries; WAF; mínimo privilegio."
                })

        for cand in (deep_result.get("sqlmap_post_candidates") or [])[:2]:
            url = cand.get("url")
            data = cand.get("data")
            if not url or not data:
                continue
            data_str = urllib.parse.urlencode(data) if isinstance(data, dict) else str(data)
            cmd = [
                "sqlmap", "-u", url, "--data", data_str, "--batch",
                "--level=1", "--risk=1", "--threads=1",
                "--banner", "--current-user", "--is-dba", "--privileges",
                "--timeout=10", "--retries=1",
                "--disable-coloring", "--output-dir=/tmp/sqlmap",
            ]
            if cand.get("json"):
                cmd += ["--headers", "Content-Type: application/json"]
            if cookie_header:
                cmd += ["--cookie", cookie_header]
            out = _run_cmd(cmd, timeout=120)
            if _sqlmap_positive(out):
                sqlmap_confirmed += 1
                new_findings.append({
                    "tipo": "sqlmap_post_confirmed", "valor": url,
                    "severidad": "critical", "fuente": "sqlmap",
                    "evidencia": out[-500:],
                    "remediacion": "Parametrizar queries en el endpoint POST/JSON."
                })

        _emit(job_id, "Vulnerabilidades", "completed", f"{sqlmap_confirmed} confirmados" if sqlmap_confirmed else "OK")

    # ── Validación de impacto segura ──────────────────────────────────
    _emit(job_id, "Validacion", "running")
    try:
        impact_findings = verify_impact(target, crawl, deep_result, new_findings)
        new_findings.extend(impact_findings)
        _emit(job_id, "Validacion", "completed", f"{len(impact_findings)} validados" if impact_findings else "OK")
    except Exception as e:
        new_findings.append({
            "tipo": "impact_verifier_error", "valor": target, "severidad": "info",
            "fuente": "impact_verifier", "evidencia": str(e)[:300], "remediacion": ""
        })
        _emit(job_id, "Validacion", "completed", "OK")

    if fp.get("tech"):
        new_findings.append({
            "tipo": "fingerprint", "valor": ", ".join(fp["tech"]),
            "severidad": "info", "fuente": "fingerprint",
            "evidencia": "Tecnologías detectadas", "remediacion": ""
        })
    if fp.get("waf"):
        new_findings.append({
            "tipo": "waf_detected", "valor": "Sí",
            "severidad": "info", "fuente": "fingerprint",
            "evidencia": "WAF/Cloudflare detectado", "remediacion": ""
        })
    for ep in (crawl.get("js_endpoints") or [])[:10]:
        new_findings.append({
            "tipo": "js_endpoint", "valor": ep, "severidad": "info",
            "fuente": "crawler", "evidencia": f"Endpoint extraído de JS: {ep}",
            "remediacion": ""
        })

    return new_findings
