import urllib.parse
import requests

requests.packages.urllib3.disable_warnings()

def _base(target):
    target = (target or "").strip()
    if target.startswith(("http://", "https://")):
        return target.rstrip("/")
    return f"http://{target.rstrip('/')}"

def verify_impact(target, crawl, deep_result, confirmed_findings):
    base = _base(target)
    findings = []
    auth_cookies = (deep_result or {}).get("auth_cookies") or {}

    existing_auth = {str(f.get("valor")) for f in (confirmed_findings or []) if (f.get("tipo") or "").lower() == "authenticated_access"}
    if auth_cookies:
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (Octopus-ImpactCheck)"})
        session.cookies.update(auth_cookies)
        session.verify = False
        for path in ("/admin", "/dashboard", "/panel", "/api/v1/users"):
            u = urllib.parse.urljoin(base + "/", path.lstrip("/"))
            try:
                r = session.get(u, timeout=7, verify=False, allow_redirects=False)
                if r and r.status_code == 200 and len(r.text or "") > 20 and u not in existing_auth:
                    findings.append({
                        "tipo": "authenticated_access",
                        "valor": u,
                        "severidad": "high",
                        "fuente": "impact_verifier",
                        "evidencia": "Acceso autenticado confirmado (HTTP 200) con sesión obtenida por credenciales por defecto",
                        "remediacion": "Aplicar control de acceso por roles, MFA y eliminar credenciales por defecto."
                    })
            except Exception:
                pass

    crit_types = {
        "sqli_error", "sqli_time", "sqli_post", "sqli_json",
        "sqlmap_confirmed", "sqlmap_post_confirmed",
        "lfi", "command_injection", "ssti", "ssti_post", "ssti_json"
    }
    hits = [f for f in (confirmed_findings or []) if (f.get("tipo") or "").lower() in crit_types]
    if hits:
        tipos = sorted({f.get("tipo") for f in hits})
        seen_v = set(); uniq_vals = []
        for f in hits:
            v = f.get("valor")
            if v and v not in seen_v:
                seen_v.add(v); uniq_vals.append(v)
        valores = uniq_vals[:5]
        findings.append({
            "tipo": "impact_confirmed",
            "valor": ", ".join(tipos),
            "severidad": "high",
            "fuente": "impact_verifier",
            "evidencia": f"Impacto demostrado de forma controlada (PoC no destructiva) en: {valores}",
            "remediacion": "Corregir las vulnerabilidades críticas listadas y validar con re-test."
        })
    return findings
