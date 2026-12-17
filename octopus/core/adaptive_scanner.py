import time
import urllib.parse

import requests

from .payloads import (
    CMDI_PAYLOADS, LFI_PAYLOADS, SQLI_ERROR, SQLI_TIME,
    XSS_PAYLOADS,
)

requests.packages.urllib3.disable_warnings()

SQL_ERRORS = (
    "sql syntax", "mysql_fetch", "mysqli_fetch", "ora-0", "oracle error",
    "postgresql", "sqlite error", "unclosed quotation", "syntax error in query",
    "quoted string not properly terminated", "microsoft ole db", "warning: mysql",
)
LFI_MARKERS = ("root:x:0:0:", "daemon:x:1:1:", "[extensions]", "<?php", "DOCUMENT_ROOT")
CMDI_MARKERS = ("uid=", "gid=", "groups=")


def _replace_param(url, param, payload):
    parts = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    q[param] = payload
    new_q = urllib.parse.urlencode(q, doseq=True)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_q, parts.fragment))


def _sqli_hit(body):
    if not body:
        return False
    low = body.lower()
    return any(e in low for e in SQL_ERRORS)


def _reflect(body, payload):
    if not body or not payload:
        return False
    return payload in body or payload.replace("<", "&lt;") in body


def adaptive_scan(target, urls, params_by_url, tech=None, timeout=8, max_combos=600,
                  start_pause=0.2, min_pause=0.05, fast_after=40):
    target = (target or "").strip()
    base = target if target.startswith(("http://", "https://")) else f"http://{target}"
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 Octopus-Adaptive"})

    findings = []
    sqlmap_candidates = []
    combos = 0

    pause = start_pause
    miss_streak = 0

    def req(full_url):
        time.sleep(pause)
        try:
            return session.get(full_url, timeout=timeout, verify=False, allow_redirects=False)
        except Exception:
            return None

    pairs = []
    for url, params in (params_by_url or {}).items():
        for p in params:
            pairs.append((url, p))
    if not pairs:
        for common in ("id", "q", "search", "query", "page", "file", "path", "cmd", "url", "next"):
            pairs.append((base, common))

    for url, param in pairs:
        if combos >= max_combos:
            break

        before_count = len(findings)

        sqli_here = False
        for payload in SQLI_ERROR:
            if combos >= max_combos:
                break
            combos += 1
            full = _replace_param(url, param, payload)
            r = req(full)
            if r and _sqli_hit(r.text):
                findings.append({
                    "tipo": "sqli_error", "valor": f"{url.split('?')[0]} [{param}]",
                    "severidad": "critical", "fuente": "adaptive_scanner",
                    "evidencia": f"Error SQL con payload {payload!r}",
                    "remediacion": "Consultas parametrizadas."
                })
                sqlmap_candidates.append((url.split("?")[0], param))
                sqli_here = True
                break

        if not sqli_here:
            for payload in SQLI_TIME[:2]:
                if combos >= max_combos:
                    break
                combos += 1
                full = _replace_param(url, param, payload)
                t0 = time.time()
                r = req(full)
                dt = time.time() - t0
                if dt >= 2.5 and r and r.status_code < 500:
                    findings.append({
                        "tipo": "sqli_time", "valor": f"{url.split('?')[0]} [{param}]",
                        "severidad": "critical", "fuente": "adaptive_scanner",
                        "evidencia": f"Retraso {dt:.1f}s con {payload!r}",
                        "remediacion": "Consultas parametrizadas."
                    })
                    sqlmap_candidates.append((url.split("?")[0], param))
                    break

        for payload in XSS_PAYLOADS[:2]:
            if combos >= max_combos:
                break
            combos += 1
            full = _replace_param(url, param, payload)
            r = req(full)
            if r and _reflect(r.text, payload):
                findings.append({
                    "tipo": "xss_reflected", "valor": f"{url.split('?')[0]} [{param}]",
                    "severidad": "high", "fuente": "adaptive_scanner",
                    "evidencia": f"Reflejo sin escapar de {payload!r}",
                    "remediacion": "Escape contextual + CSP."
                })
                break

        for payload in LFI_PAYLOADS[:2]:
            if combos >= max_combos:
                break
            combos += 1
            full = _replace_param(url, param, payload)
            r = req(full)
            if r and any(m in (r.text or "") for m in LFI_MARKERS):
                findings.append({
                    "tipo": "lfi", "valor": f"{url.split('?')[0]} [{param}]",
                    "severidad": "critical", "fuente": "adaptive_scanner",
                    "evidencia": f"Lectura de archivo con payload {payload!r}",
                    "remediacion": "Allowlist de rutas; no concatenar rutas controladas por usuario."
                })
                break

        for payload in CMDI_PAYLOADS[:2]:
            if combos >= max_combos:
                break
            combos += 1
            full = _replace_param(url, param, payload)
            r = req(full)
            if r and any(m in (r.text or "") for m in CMDI_MARKERS):
                findings.append({
                    "tipo": "command_injection", "valor": f"{url.split('?')[0]} [{param}]",
                    "severidad": "critical", "fuente": "adaptive_scanner",
                    "evidencia": f"Ejecución de comando con payload {payload!r}",
                    "remediacion": "Evitar invocar shell; usar APIs seguras y validación estricta."
                })
                break

        if len(findings) > before_count:
            miss_streak = 0
            pause = start_pause
        else:
            miss_streak += 1
            if miss_streak >= fast_after and pause > min_pause:
                pause = min_pause
                miss_streak = 0

    return {
        "findings": findings,
        "sqlmap_candidates": sqlmap_candidates,
        "combos": combos,
        "final_pause": pause,
    }
