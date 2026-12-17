import base64
import hashlib
import hmac
import json
import re
import socket
import ssl
import urllib.parse
from datetime import datetime, timezone
import requests

requests.packages.urllib3.disable_warnings()

JWT_WEAK_SECRETS = ["secret", "password", "123456", "admin", "jwt_secret", "changeme", "supersecret"]
SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]
SENSITIVE_FILES = [
    "/.git/HEAD",
    "/.svn/entries",
    "/package.json",
    "/composer.json",
    "/.htaccess",
    "/Dockerfile",
]

def _base(target):
    target = (target or "").strip()
    if target.startswith(("http://", "https://")):
        return target.rstrip("/")
    return f"http://{target.rstrip('/')}"

def _jwt_decode(part):
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)

def _check_jwt_weak(jwt_str):
    findings = []
    try:
        parts = jwt_str.split(".")
        if len(parts) != 3:
            return findings
        header = json.loads(_jwt_decode(parts[0]).decode("utf-8", errors="ignore"))
        alg = str(header.get("alg", "")).upper()
        if alg == "NONE":
            findings.append({
                "tipo": "jwt_alg_none", "valor": jwt_str[:40] + "...",
                "severidad": "critical", "fuente": "advanced_checks",
                "evidencia": "JWT con alg=none detectado",
                "remediacion": "Rechazar alg=none y fijar algoritmo en validación."
            })
        elif alg == "HS256":
            signing_input = f"{parts[0]}.{parts[1]}".encode()
            sig = _jwt_decode(parts[2])
            for sec in JWT_WEAK_SECRETS:
                if hmac.compare_digest(hmac.new(sec.encode(), signing_input, hashlib.sha256).digest(), sig):
                    findings.append({
                        "tipo": "jwt_weak_secret", "valor": f"secreto débil: {sec}",
                        "severidad": "critical", "fuente": "advanced_checks",
                        "evidencia": f"Firma HS256 válida con secreto '{sec}'",
                        "remediacion": "Usar secreto aleatorio largo (>=32 bytes) y rotarlo."
                    })
                    break
    except Exception:
        pass
    return findings

def _tls_check(target):
    findings = []
    try:
        host = target.strip()
        if "://" in host:
            u = urllib.parse.urlsplit(host)
            host = u.hostname or host
            port = u.port or (443 if u.scheme == "https" else 80)
        else:
            host = host.split("/")[0]
            if ":" in host:
                host, p = host.split(":", 1)
                port = int(p) if p.isdigit() else 443
            else:
                port = 443
        if port not in (443, 8443):
            return findings
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ver = ssock.version() or ""
                cipher = ssock.cipher()
                cert = ssock.getpeercert() or {}
        if ver in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
            findings.append({
                "tipo": "tls_weak", "valor": f"{host}:{port} usa {ver}",
                "severidad": "medium", "fuente": "advanced_checks",
                "evidencia": f"Versión TLS débil: {ver}, cipher: {cipher}",
                "remediacion": "Forzar TLS 1.2/1.3 y ciphers modernos."
            })
        not_after = cert.get("notAfter")
        if not_after:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (dt - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append({
                    "tipo": "cert_problem", "valor": f"Certificado expirado hace {-days} días",
                    "severidad": "high", "fuente": "advanced_checks",
                    "evidencia": f"notAfter={not_after}",
                    "remediacion": "Renovar el certificado TLS."
                })
            elif days < 14:
                findings.append({
                    "tipo": "cert_problem", "valor": f"Certificado expira en {days} días",
                    "severidad": "low", "fuente": "advanced_checks",
                    "evidencia": f"notAfter={not_after}",
                    "remediacion": "Renovar el certificado TLS pronto."
                })
    except Exception:
        pass
    return findings

def run_advanced_checks(target, crawl, fp=None):
    base = _base(target)
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Octopus-Advanced)"})
    session.verify = False
    timeout = 7
    findings = []

    def get(url, **kw):
        try:
            return session.get(url, timeout=timeout, verify=False, allow_redirects=False, **kw)
        except Exception:
            return None

    combined = ""
    r = get(base)
    if r:
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        missing = [h for h in SECURITY_HEADERS if h not in hdrs and not (h == "strict-transport-security" and base.startswith("http://"))]
        for h in missing:
            findings.append({
                "tipo": "header_faltante", "valor": h,
                "severidad": "low", "fuente": "advanced_checks",
                "evidencia": f"Falta cabecera de seguridad: {h}",
                "remediacion": f"Añadir cabecera HTTP {h}."
            })
        body = r.text or ""
        if "index of /" in body.lower():
            findings.append({
                "tipo": "directory_listing_enabled", "valor": base,
                "severidad": "medium", "fuente": "advanced_checks",
                "evidencia": "Listado de directorios detectado en la respuesta",
                "remediacion": "Deshabilitar autoindex/listado de directorios."
            })
        cookie_str = "; ".join(f"{k}={v}" for k, v in r.cookies.get_dict().items()) if r.cookies else ""
        combined = body + "\n" + cookie_str

    seen_tokens = set()
    jwt_re = re.compile(r"(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)")
    candidate_urls = []
    if crawl:
        candidate_urls.extend(crawl.get("urls") or [])
        candidate_urls.extend([urllib.parse.urljoin(base + "/", e.lstrip("/")) for e in (crawl.get("js_endpoints") or []) if e.startswith("/")])
    for extra in ("/jwt-none", "/jwt-weak", "/api/token", "/token"):
        candidate_urls.append(urllib.parse.urljoin(base + "/", extra.lstrip("/")))
    # Priorizar URLs con pinta de JWT
    ordered_candidates = sorted(
        list(dict.fromkeys(candidate_urls)),
        key=lambda u: (0 if any(k in u.lower() for k in ("jwt", "token", "auth")) else 1)
    )
    for u in ordered_candidates[:15]:
        if any(t in seen_tokens for t in ()):  # no-op
            pass
        ru = get(u)
        if not ru:
            continue
        ck_u = "; ".join(f"{k}={v}" for k, v in ru.cookies.get_dict().items()) if ru.cookies else ""
        comb_u = (ru.text or "") + "\n" + ck_u
        for mm in jwt_re.finditer(comb_u):
            tok = mm.group(1)
            if tok in seen_tokens:
                continue
            seen_tokens.add(tok)
            findings.extend(_check_jwt_weak(tok))
            if len(seen_tokens) >= 8:
                break
        if len(seen_tokens) >= 8:
            break

    # Revisar también tokens vistos en la raíz
    for mm in jwt_re.finditer(combined):
        tok = mm.group(1)
        if tok in seen_tokens:
            continue
        seen_tokens.add(tok)
        findings.extend(_check_jwt_weak(tok))
        if len(seen_tokens) >= 8:
            break

    try:
        ro = session.options(base, timeout=timeout, verify=False)
        allow = (ro.headers.get("Allow") or "").upper()
        trace_added = False
        if "TRACE" in allow:
            findings.append({
                "tipo": "http_trace_enabled", "valor": "TRACE permitido",
                "severidad": "medium", "fuente": "advanced_checks",
                "evidencia": f"Allow: {allow}",
                "remediacion": "Deshabilitar método TRACE en el servidor."
            })
            trace_added = True
        if not trace_added:
            rt = session.request("TRACE", base, timeout=timeout, verify=False)
            if rt and rt.status_code == 200 and "TRACE" in (rt.text or ""):
                findings.append({
                    "tipo": "http_trace_enabled", "valor": "TRACE responde 200",
                    "severidad": "medium", "fuente": "advanced_checks",
                    "evidencia": "El servidor devuelve la petición TRACE",
                    "remediacion": "Deshabilitar TRACE."
                })
    except Exception:
        pass

    findings.extend(_tls_check(target))

    for path in SENSITIVE_FILES + ["/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs"]:
        u = urllib.parse.urljoin(base + "/", path.lstrip("/"))
        rr = get(u)
        if rr and rr.status_code == 200:
            text = rr.text or ""
            low = text.lower()
            if path in ("/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs"):
                if '"swagger"' in low or '"openapi"' in low:
                    findings.append({
                        "tipo": "api_schema_exposed", "valor": u,
                        "severidad": "low", "fuente": "advanced_checks",
                        "evidencia": f"Esquema API expuesto ({rr.status_code})",
                        "remediacion": "Restringir documentación API en producción."
                    })
            elif "ref:" in low or "[core]" in low or ("\"name\"" in low and path == "/package.json") or "dockerfile" in low or path == "/.htaccess":
                findings.append({
                    "tipo": "sensitive_file_exposed", "valor": u,
                    "severidad": "high", "fuente": "advanced_checks",
                    "evidencia": f"Archivo sensible accesible ({rr.status_code})",
                    "remediacion": "Eliminar o restringir acceso al archivo."
                })

    for gpath in ("/graphql", "/graphiql", "/api/graphql"):
        gu = urllib.parse.urljoin(base + "/", gpath.lstrip("/"))
        try:
            gr = session.post(gu, json={"query": "{__schema{types{name}}}"}, timeout=timeout, verify=False)
            if gr and gr.status_code == 200 and "__schema" in (gr.text or ""):
                findings.append({
                    "tipo": "graphql_introspection_enabled", "valor": gu,
                    "severidad": "medium", "fuente": "advanced_checks",
                    "evidencia": "GraphQL introspection habilitada",
                    "remediacion": "Deshabilitar introspection en producción o limitar acceso."
                })
                break
        except Exception:
            pass

    return findings
