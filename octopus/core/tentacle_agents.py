import re, shutil, socket, subprocess, urllib.parse
import requests
from .adaptive_scanner import adaptive_scan
from .advanced_checks import run_advanced_checks, _check_jwt_weak
from .crawler import crawl_target
from .deep_scanner import deep_scan_target
from .fingerprint import fingerprint_target
from .impact_verifier import verify_impact
from .progress_bus import publish
from .skill_runner import run_skills_for_kind, list_skills
from .ai_reasoner import llm_tentacle_hint
from .formatting import n_hallazgos
from .soft404 import is_url_soft404

requests.packages.urllib3.disable_warnings()

SENSITIVE_KEYS = ("admin","administrator",".env",".git","backup","config","login","signin","debug","internal","actuator","console","manager","phpinfo","server-status","swagger","graphql","api-docs")
CONFIG_TYPES = {"header_faltante","tls_weak","cert_problem","http_trace_enabled","cookie_flags","cors_misconfig","directory_listing_enabled","sensitive_file_exposed"}
AUTH_TYPES = {"default_credentials","authenticated_access","jwt_alg_none","jwt_weak_secret","jwt_exposed"}

def _short_ia(txt, limit=42):
    import re
    s = str(txt or "").strip().replace("\n", " ")
    s = re.sub(r"\s+", " ", s)
    return s if len(s) <= limit else s[:limit].rstrip() + "..."

_DEFER_COMPLETE = False

def _dedup_local(findings):
    seen = set()
    out = []
    for f in (findings or []):
        k = ((f.get("tipo") or "").lower(), str(f.get("valor") or ""))
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def emit(job_id, agent, status, detail=""):
    if _DEFER_COMPLETE and status == "completed":
        return
    if not job_id: return
    try: publish(job_id, {"type":"tentacle","agent":agent,"status":status,"detail":detail})
    except Exception: pass

def base_of(target):
    t=(target or "").strip()
    return t if t.startswith(("http://","https://")) else f"http://{t}"

def add(lst, tipo, valor, sev, fuente, evidencia, remed=""):
    lst.append({"tipo":tipo,"valor":str(valor),"severidad":sev,"fuente":fuente,"evidencia":str(evidencia)[:500],"remediacion":remed})

def crawl_stub(bb):
    return {"urls": list(bb.get("urls", [])), "params": {k: list(v) for k, v in bb.get("params", {}).items()}, "forms": bb.get("forms", []), "js_endpoints": bb.get("js_endpoints", [])}

def run_recon(target, bb, job_id):
    emit(job_id,"Reconocimiento","running","Resolviendo DNS...")
    findings=[]; t=(target or "").strip(); host=t.split("://")[-1].split("/")[0].split(":")[0]
    try:
        ip=socket.gethostbyname(host); bb["ip"]=ip
        add(findings,"ip",ip,"info","recon",f"Target {target} resuelve a {ip}")
    except Exception as e:
        add(findings,"connectivity_error",target,"info","recon",f"DNS falló: {str(e)[:150]}","Verifica el target.")
        emit(job_id,"Reconocimiento","completed","DNS falló"); return _dedup_local(findings)
    base=base_of(target); ok=False; status=""
    for url in (base, base.replace("http://","https://",1) if base.startswith("http://") else base):
        try:
            r=requests.get(url, timeout=4, verify=False, allow_redirects=False)
            ok=True; status=f"HTTP {r.status_code}"; bb["base"]=url; break
        except Exception as e:
            status=str(e)[:120]
    if not ok:
        add(findings,"connectivity_error",target,"info","recon",f"Sin respuesta HTTP: {status}","Verifica que el servicio esté encendido y el target correcto.")
        bb["reachable"]=False
    else: bb["reachable"]=True
    if shutil.which("nmap"):
        emit(job_id,"Reconocimiento","running","Nmap top-ports...")
        try:
            out=subprocess.run(["nmap","-Pn","-T4","--top-ports","20","--open","-oG","-",host],capture_output=True,text=True,timeout=20)
            for line in (out.stdout or "").splitlines():
                if "Ports:" in line:
                    for m in re.finditer(r"(\d+)/open/tcp//([^/]+)/", line):
                        p=m.group(1); svc=m.group(2); sev="medium" if p in {"21","23","445","3389","6379","27017"} else "info"
                        add(findings,"puerto_abierto",f"{p}/tcp ({svc})",sev,"nmap",f"Puerto {p} abierto ({svc}) en {target}","Cerrar puertos no necesarios o restringir acceso.")
        except Exception: pass
    emit(job_id,"Reconocimiento","completed",f"IP {bb.get('ip','?')}" if ok else "Sin conexión")
    return findings

def run_exploration(target, bb, job_id):
    emit(job_id,"Exploracion","running","Fingerprint...")
    findings=[]; base=base_of(target); bb.setdefault("urls",set()).add(base)
    try: fp=fingerprint_target(target)
    except Exception as e: fp={"tech":[],"waf":False,"error":str(e)[:150]}
    bb["fp"]=fp; tech=", ".join(fp.get("tech",[])[:3]) or "desconocida"
    emit(job_id,"Exploracion","running",f"Tech: {tech[:20]}")
    try: crawl=crawl_target(target, max_urls=60)
    except Exception as e: crawl={"urls":[],"params":{},"forms":[],"js_endpoints":[],"errors":[str(e)[:150]]}
    bb["crawl"]=crawl; bb["forms"]=crawl.get("forms",[]) or []; bb["js_endpoints"]=crawl.get("js_endpoints",[]) or []
    for u in crawl.get("urls",[]) or []: bb["urls"].add(u)
    for u,ps in (crawl.get("params") or {}).items(): bb["params"].setdefault(u,set()).update(ps)
    for form in bb["forms"]:
        act=form.get("action") or base; bb["urls"].add(act)
        for inp in form.get("inputs",[]):
            if inp.get("name"): bb["params"].setdefault(act,set()).add(inp["name"])
    def _exists(u):
        try:
            r = requests.get(u, timeout=4, verify=False, allow_redirects=False)
            return r.status_code in (200, 201, 204, 301, 302, 401, 403)
        except Exception:
            return False

    if bb.get("round",1)>1:
        emit(job_id,"Exploracion","running","Ronda 2: rutas extra")
        for p in ("/admin","/dashboard","/backup","/.env","/login","/manager/html","/console","/graphql","/swagger.json","/openapi.json","/api-docs","/api/v1/users","/internal/debug","/server-status","/.git/HEAD","/package.json"):
            u = urllib.parse.urljoin(base+"/", p.lstrip("/"))
            if _exists(u):
                bb["urls"].add(u)

    # Mini-cerebro IA de Exploración: rutas sugeridas
    try:
        hint = llm_tentacle_hint("exploration", target, bb) or {}
        extra_paths = hint.get("extra_paths") or []
        if extra_paths:
            emit(job_id,"Exploracion","running","IA: " + (_short_ia(hint.get("notes")) or f"probando {len(extra_paths)} rutas"))
            for pth in extra_paths:
                u = urllib.parse.urljoin(base+"/", pth.lstrip("/"))
                if _exists(u):
                    bb["urls"].add(u)
    except Exception:
        pass
    if fp.get("tech"): add(findings,"fingerprint",", ".join(fp["tech"]),"info","fingerprint","Tecnologías detectadas")
    if fp.get("waf"): add(findings,"waf_detected","Sí","info","fingerprint","WAF/Cloudflare detectado")
    if fp.get("error"): add(findings,"connectivity_error",target,"info","fingerprint",fp["error"][:200],"Verificar DNS/conectividad.")
    for ep in (crawl.get("js_endpoints") or [])[:10]: add(findings,"js_endpoint",ep,"info","crawler",f"Endpoint extraído de JS: {ep}")
    if crawl.get("errors"): add(findings,"crawl_errors",target,"info","crawler","; ".join(crawl["errors"][:2])[:250])
    emit(job_id,"Exploracion","completed",f"{len(bb['urls'])} URLs")
    return _dedup_local(findings)

def run_apis(target, bb, job_id):
    emit(job_id,"APIs","running","Buscando Swagger/GraphQL...")
    findings=[]; base=base_of(target); s=requests.Session(); s.headers.update({"User-Agent":"Octopus-APIs"}); s.verify=False
    def get(u, **kw):
        try: return s.get(u, timeout=6, verify=False, allow_redirects=False, **kw)
        except Exception: return None
    for path in ("/swagger.json","/openapi.json","/api-docs","/v3/api-docs"):
        u=urllib.parse.urljoin(base+"/", path.lstrip("/")); r=get(u)
        if r and r.status_code==200 and ('"swagger"' in (r.text or "").lower() or '"openapi"' in (r.text or "").lower()):
            add(findings,"api_schema_exposed",u,"low","apis","Esquema API expuesto (200)","Restringir documentación API en producción.")
    # Mini-cerebro IA de APIs: rutas API sugeridas
    try:
        hint = llm_tentacle_hint("apis", target, bb) or {}
        for pth in (hint.get("extra_paths") or [])[:6]:
            u = urllib.parse.urljoin(base+"/", pth.lstrip("/"))
            r = get(u)
            if r and r.status_code == 200 and len(r.text or "") > 30:
                bb["urls"].add(u)
                add(findings, "endpoint", u, "info", "apis", f"Endpoint API: {u}")
    except Exception:
        pass

    for path in ("/graphql","/graphiql","/api/graphql"):
        u=urllib.parse.urljoin(base+"/", path.lstrip("/"))
        try:
            r=s.post(u, json={"query":"{__schema{types{name}}}"}, timeout=6, verify=False)
            if r and r.status_code==200 and "__schema" in (r.text or ""):
                add(findings,"graphql_introspection_enabled",u,"medium","apis","GraphQL introspection habilitada","Deshabilitar introspection en producción o limitar acceso.")
                break
        except Exception: pass
    for u in list(bb.get("urls", [])):
        if "/api/" in u.lower(): add(findings,"endpoint",u,"info","apis",f"Endpoint API: {u}")
    try:
        skill_f = run_skills_for_kind("apis", target, bb, job_id)
        if skill_f:
            findings.extend(skill_f)
    except Exception:
        pass
    
    emit(job_id,"APIs","completed",n_hallazgos(len(findings)) if findings else "OK")
    return _dedup_local(findings)

def run_auth(target, bb, job_id):
    emit(job_id,"Autenticacion","running","Buscando login...")
    findings=[]; crawl=crawl_stub(bb); fp=bb.get("fp",{})
    try: deep=deep_scan_target(target, crawl, fp)
    except Exception as e:
        deep={"findings":[],"auth_cookies":{},"sqlmap_post_candidates":[]}
        add(findings,"deep_scanner_error",target,"info","deep_scanner",str(e)[:200])
    bb["cookies"]=deep.get("auth_cookies") or {}; bb["deep_result"]=deep; bb["pending_sqlmap_post"]=deep.get("sqlmap_post_candidates",[]) or []
    for f in deep.get("findings", []) or []:
        t=(f.get("tipo") or "").lower()
        if t in AUTH_TYPES: findings.append(f)
        elif t in CONFIG_TYPES: bb.setdefault("extra_config_findings",[]).append(f)
        else: bb.setdefault("pending_deep_findings",[]).append(f)
    seen=set(); jwt_re=re.compile(r"(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)")
    urls=list(dict.fromkeys(list(bb.get("urls", []))[:8] + [urllib.parse.urljoin(base_of(target)+"/", p) for p in ("jwt-none","jwt-weak","api/token","token")]))
    for u in urls:
        try:
            r=requests.get(u, timeout=5, verify=False); comb=(r.text or "") + "\n" + "; ".join(f"{k}={v}" for k,v in r.cookies.get_dict().items())
            for m in jwt_re.finditer(comb):
                tok=m.group(1)
                if tok in seen: continue
                seen.add(tok); findings.extend(_check_jwt_weak(tok))
        except Exception: pass
    if any((f.get("tipo") or "") in ("default_credentials","authenticated_access") for f in findings):
        bb["access_confirmed"]=True
        auth_f=[f for f in findings if f.get("tipo")=="authenticated_access"]
        if auth_f: bb["access_detail"]=auth_f[0].get("valor","")
        else:
            dc=[f for f in findings if f.get("tipo")=="default_credentials"]
            bb["access_detail"]=dc[0].get("valor","admin/admin") if dc else "credenciales"
    try:
        skill_f = run_skills_for_kind("auth", target, bb, job_id)
        if skill_f:
            findings.extend(skill_f)
    except Exception:
        pass
    
    emit(job_id,"Autenticacion","completed",n_hallazgos(len(findings)) if findings else "Sin login")
    return _dedup_local(findings)

def run_config(target, bb, job_id):
    emit(job_id,"Configuracion","running","Cabeceras/TLS...")
    findings=[]; crawl=crawl_stub(bb); fp=bb.get("fp",{})
    try: adv=run_advanced_checks(target, crawl, fp) or []
    except Exception as e: adv=[{"tipo":"advanced_checks_error","valor":target,"severidad":"info","fuente":"advanced_checks","evidencia":str(e)[:200],"remediacion":""}]
    for f in adv:
        if (f.get("tipo") or "").lower() in CONFIG_TYPES: findings.append(f)
    for f in bb.get("extra_config_findings", []) or []: findings.append(f)
    for u in list(bb.get("urls", [])):
        path=urllib.parse.urlsplit(u).path.lower()
        if any(k in path for k in SENSITIVE_KEYS):
            if is_url_soft404(u, target):
                continue
            sev="high" if any(k in path for k in (".env",".git","backup","config","phpinfo")) else "medium"
            add(findings,"ruta_expuesta",u,sev,"crawler",f"Ruta sensible accesible: {u}","Restringir acceso, requerir autenticación o eliminar el recurso.")
    try:
        skill_f = run_skills_for_kind("config", target, bb, job_id)
        if skill_f:
            findings.extend(skill_f)
    except Exception:
        pass
    
    emit(job_id,"Configuracion","completed",n_hallazgos(len(findings)) if findings else "OK")
    return _dedup_local(findings)

def _sqlmap_positive(out):
    low=(out or "").lower()
    if "do not appear to be injectable" in low: return False
    return "sqlmap identified the following injection point" in low or ("is vulnerable" in low and "not vulnerable" not in low)

def _run_cmd(cmd, timeout=90):
    try:
        p=subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + "\n" + (p.stderr or "")
    except Exception as e: return f"[error]: {e}"

def run_vulns(target, bb, job_id):
    emit(job_id,"Vulnerabilidades","running","Escaneando parámetros...")
    findings=[]; urls=list(bb.get("urls", [])); params={k:list(v) for k,v in bb.get("params",{}).items()}

    # Mini-cerebro IA de Vulnerabilidades: parámetros sugeridos
    try:
        hint = llm_tentacle_hint("vulns", target, bb) or {}
        extra_params = hint.get("extra_params") or []
        if extra_params:
            emit(job_id,"Vulnerabilidades","running","IA: " + (_short_ia(hint.get("notes")) or f"probando {len(extra_params)} params"))
            base_u = base_of(target)
            if not params.get(base_u):
                params[base_u] = []
            for pp in extra_params:
                if pp not in params[base_u]:
                    params[base_u].append(pp)
            if base_u not in urls:
                urls.append(base_u)
    except Exception:
        pass
    try:
        scan=adaptive_scan(target, urls, params, bb.get("fp",{}).get("tech",[]), max_combos=600)
        findings.extend(scan.get("findings", []) or [])
    except Exception: scan={"findings":[],"sqlmap_candidates":[]}
    findings.extend(bb.get("pending_deep_findings", []) or [])
    cookie_header="; ".join(f"{k}={v}" for k,v in (bb.get("cookies",{}) or {}).items())
    nuclei=shutil.which("nuclei")
    if nuclei:
        emit(job_id,"Vulnerabilidades","running","Nuclei...")
        base=base_of(target); cmd=["nuclei","-u",base,"-silent","-nc","-no-interactsh","-disable-update-check","-stats=false","-severity","medium,high,critical","-timeout","5","-retries","1","-rate-limit","30"]
        if cookie_header: cmd += ["-H", f"Cookie: {cookie_header}"]
        out=_run_cmd(cmd, timeout=75)
        if not out.startswith("[error]"):
            for line in out.splitlines():
                low=line.lower()
                if any(x in low for x in ("[inf]","[wrn]","[err]","[error]","timed out")): continue
                if "[" in line and "]" in line:
                    sev="critical" if "critical" in low else ("high" if "high" in low else "medium")
                    add(findings,"nuclei_template",line.strip()[:220],sev,"nuclei",line.strip()[:400],"Aplicar mitigación del template.")
    sqlmap=shutil.which("sqlmap"); get_cands=scan.get("sqlmap_candidates", []) or []; post_cands=bb.get("pending_sqlmap_post", []) or []
    if sqlmap and (get_cands or post_cands):
        emit(job_id,"Vulnerabilidades","running","SQLMap...")
        for url,param in get_cands[:3]:
            cmd=["sqlmap","-u",url,"-p",param,"--batch","--level=1","--risk=1","--threads=1","--banner","--current-user","--is-dba","--privileges","--timeout=10","--retries=1","--disable-coloring","--output-dir=/tmp/sqlmap"]
            if cookie_header: cmd += ["--cookie",cookie_header]
            out=_run_cmd(cmd, timeout=90)
            if _sqlmap_positive(out): add(findings,"sqlmap_confirmed",f"{url} [{param}]","critical","sqlmap",out[-400:],"Parametrizar queries; WAF; mínimo privilegio.")
        for cand in post_cands[:2]:
            url=cand.get("url"); data=cand.get("data")
            if not url or not data: continue
            data_str=urllib.parse.urlencode(data) if isinstance(data,dict) else str(data)
            cmd=["sqlmap","-u",url,"--data",data_str,"--batch","--level=1","--risk=1","--threads=1","--banner","--current-user","--is-dba","--privileges","--timeout=10","--retries=1","--disable-coloring","--output-dir=/tmp/sqlmap"]
            if cand.get("json"): cmd += ["--headers","Content-Type: application/json"]
            if cookie_header: cmd += ["--cookie",cookie_header]
            out=_run_cmd(cmd, timeout=90)
            if _sqlmap_positive(out): add(findings,"sqlmap_post_confirmed",url,"critical","sqlmap",out[-400:],"Parametrizar queries en el endpoint POST/JSON.")
    if not bb.get("access_confirmed"):
        for f in findings:
            if (f.get("tipo") or "").lower() in ("command_injection","lfi"):
                bb["access_confirmed"]=True; bb["access_detail"]=f"{f.get('tipo')} en {f.get('valor')}"; break
    try:
        all_sk = [s for s in list_skills() if s.get("enabled", True)]
        if all_sk:
            emit(job_id,"Vulnerabilidades","running", f"Probando {len(all_sk)} skills...")
        skill_f = run_skills_for_kind("vulns", target, bb, job_id)
        if skill_f:
            findings.extend(skill_f)
    except Exception:
        pass
    
    emit(job_id,"Vulnerabilidades","completed",n_hallazgos(len(findings)) if findings else "OK")
    return _dedup_local(findings)

def run_validation(target, bb, job_id):
    emit(job_id,"Validacion","running","Verificando impacto...")
    crawl=crawl_stub(bb); deep_stub={"auth_cookies": bb.get("cookies", {})}
    try: impact=verify_impact(target, crawl, deep_stub, bb.get("findings", [])) or []
    except Exception as e:
        impact=[{"tipo":"impact_verifier_error","valor":target,"severidad":"info","fuente":"impact_verifier","evidencia":str(e)[:200],"remediacion":""}]
    if any((f.get("tipo") or "")=="authenticated_access" for f in impact):
        bb["access_confirmed"]=True
        if not bb.get("access_detail"): bb["access_detail"]="Sesión autenticada"
    emit(job_id,"Validacion","completed",f"{len(impact)} validados" if impact else "OK")
    return impact
