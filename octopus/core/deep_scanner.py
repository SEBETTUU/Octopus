import base64
import json
import re
import time
import urllib.parse
import requests
from .playbooks import paths_for_tech, authenticated_probes

requests.packages.urllib3.disable_warnings()

SQL_ERRORS = ("sql syntax","mysql_fetch","mysqli_fetch","ora-0","oracle error","postgresql","sqlite error","unclosed quotation","syntax error in query","quoted string not properly terminated","warning: mysql")
AUTH_ERRORS = ("invalid","incorrect","failed","error","denied","wrong")
DEFAULT_CREDS = [("admin","admin"),("admin","password"),("admin","admin123"),("user","user"),("test","test")]
REDIRECT_PARAMS = ("next","url","redirect","return","goto","dest","continue","r")
SSRF_PARAMS = ("url","uri","dest","redirect","proxy","fetch","image","img","site","domain","host","callback","next")

def _base(t):
    t=(t or "").strip()
    return t.rstrip("/") if t.startswith(("http://","https://")) else f"http://{t.rstrip('/')}"

def _replace(url,param,payload):
    p=urllib.parse.urlsplit(url)
    q=dict(urllib.parse.parse_qsl(p.query,keep_blank_values=True))
    q[param]=payload
    return urllib.parse.urlunsplit((p.scheme,p.netloc,p.path,urllib.parse.urlencode(q,doseq=True),p.fragment))

def _sqli(txt):
    return txt and any(e in txt.lower() for e in SQL_ERRORS)

def _inputs(form):
    u=p=None
    for i in form.get("inputs") or []:
        n=(i.get("name") or "").strip()
        if not n: continue
        tp=(i.get("type") or "text").lower(); lo=n.lower()
        if tp=="password" or "pass" in lo or "pwd" in lo: p=n
        elif tp=="email" or any(x in lo for x in ("user","login","email","account")): u=n
    if not u:
        for i in form.get("inputs") or []:
            n=(i.get("name") or "").strip()
            if n and n!=p: u=n; break
    return u,p

def _logged_in(r):
    if not r or r.status_code>=500: return False
    b=(r.text or "").lower()
    if any(e in b for e in AUTH_ERRORS): return False
    if r.cookies and len(r.cookies.keys())>0: return True
    if any(k in b for k in ("logout","dashboard","panel","bienvenido","welcome")): return True
    if r.status_code in (301,302,303,307,308) and "login" not in (r.headers.get("Location") or "").lower(): return True
    return False

def _jwt_hdr(tok):
    try:
        parts=tok.split(".")
        if len(parts)<2: return None
        pad="="*(-len(parts[0])%4)
        return json.loads(base64.urlsafe_b64decode(parts[0]+pad).decode("utf-8","ignore"))
    except Exception:
        return None

def deep_scan_target(target, crawl, fp=None):
    base=_base(target)
    s=requests.Session(); s.headers.update({"User-Agent":"Mozilla/5.0 (Octopus-Deep)"}); s.verify=False
    to=7
    findings=[]; sqlmap_post=[]; auth_cookies={}
    def req(m,u,**kw):
        time.sleep(0.15)
        try: return s.request(m,u,timeout=to,verify=False,allow_redirects=False,**kw)
        except Exception: return None

    forms=crawl.get("forms") or []
    urls=crawl.get("urls") or []
    params=crawl.get("params") or {}
    js=crawl.get("js_endpoints") or []

    for f in forms[:6]:
        if (f.get("method") or "GET").upper()!="POST": continue
        act=f.get("action") or base
        if not act.startswith(("http://","https://")): act=urllib.parse.urljoin(base+"/",act.lstrip("/"))
        ui,pi=_inputs(f)
        if not ui or not pi: continue
        for u,p in DEFAULT_CREDS[:4]:
            r=req("POST",act,data={ui:u,pi:p})
            if _logged_in(r):
                findings.append({"tipo":"default_credentials","valor":f"{act} ({u}/{p})","severidad":"critical","fuente":"deep_scanner","evidencia":f"Login exitoso con credenciales por defecto en {act}","remediacion":"Eliminar credenciales por defecto, forzar cambio inicial, añadir MFA y rate-limiting."})
                if r and r.cookies: auth_cookies=dict(r.cookies.get_dict())
                for probe in ("/admin","/dashboard","/api/v1/users"):
                    pu=urllib.parse.urljoin(base+"/",probe.lstrip("/"))
                    pr=req("GET",pu,cookies=auth_cookies)
                    if pr and pr.status_code==200 and len(pr.text or "")>20:
                        findings.append({"tipo":"authenticated_access","valor":pu,"severidad":"high","fuente":"deep_scanner","evidencia":f"Acceso con sesión obtenida por credenciales débiles (HTTP {pr.status_code})","remediacion":"Proteger rutas administrativas con control de acceso robusto y MFA."})
                break
        if auth_cookies: break

    for f in forms[:6]:
        if (f.get("method") or "GET").upper()!="POST": continue
        act=f.get("action") or base
        if not act.startswith(("http://","https://")): act=urllib.parse.urljoin(base+"/",act.lstrip("/"))
        names=[i.get("name") for i in (f.get("inputs") or []) if i.get("name")]
        if not names: continue
        for fld in names[:3]:
            b={n:"test" for n in names}
            d=dict(b); d[fld]="'"
            r=req("POST",act,data=d)
            if r and _sqli(r.text):
                findings.append({"tipo":"sqli_post","valor":f"{act} [{fld}]","severidad":"critical","fuente":"deep_scanner","evidencia":"Error SQL detectado en campo POST con payload '","remediacion":"Consultas parametrizadas y validación de entrada."})
                sqlmap_post.append({"url":act,"data":d})
            d2=dict(b); d2[fld]="{{7*7}}"
            r2=req("POST",act,data=d2)
            if r2 and "49" in (r2.text or "") and "{{7*7}}" not in (r2.text or ""):
                findings.append({"tipo":"ssti_post","valor":f"{act} [{fld}]","severidad":"critical","fuente":"deep_scanner","evidencia":"Evaluación de plantilla {{7*7}} -> 49","remediacion":"No renderizar entrada de usuario en motores de plantillas; usar escape/sandbox."})
            px="<script>alert(1)</script>"
            d3=dict(b); d3[fld]=px
            r3=req("POST",act,data=d3)
            if r3 and px in (r3.text or ""):
                findings.append({"tipo":"xss_post","valor":f"{act} [{fld}]","severidad":"high","fuente":"deep_scanner","evidencia":f"Reflejo sin escapar de {px!r}","remediacion":"Escape contextual en salida + CSP."})

    apis=[u for u in urls if "/api/" in u.lower() or u.lower().endswith(".json")]
    apis += [urllib.parse.urljoin(base+"/",ep.lstrip("/")) for ep in js if ep.startswith("/")]
    for au in list(dict.fromkeys(apis))[:8]:
        for body in ({"id":"'","q":"'"},{"id":"1","name":"{{7*7}}"}):
            r=req("POST",au,json=body)
            if not r: continue
            if _sqli(r.text):
                findings.append({"tipo":"sqli_json","valor":au,"severidad":"critical","fuente":"deep_scanner","evidencia":f"Error SQL en body JSON {body}","remediacion":"Validar y parametrizar consultas en la capa API."})
                sqlmap_post.append({"url":au,"data":json.dumps(body),"json":True})
            if "49" in (r.text or "") and "{{7*7}}" not in (r.text or ""):
                findings.append({"tipo":"ssti_json","valor":au,"severidad":"critical","fuente":"deep_scanner","evidencia":"Evaluación de plantilla en JSON","remediacion":"Evitar renderizado de plantillas con datos de usuario."})

    pairs=[]
    for u,ps in params.items():
        for p in ps: pairs.append((u,p))
    for ep in js[:10]:
        if "?" in ep:
            full=urllib.parse.urljoin(base+"/",ep.lstrip("/"))
            for k,_ in urllib.parse.parse_qsl(urllib.parse.urlsplit(full).query):
                pairs.append((full.split("?")[0],k))
    seen=set()
    for u,p in pairs[:60]:
        if (u,p) in seen: continue
        seen.add((u,p))
        r=req("GET",_replace(u,p,"{{7*7}}"))
        if r and "49" in (r.text or "") and "{{7*7}}" not in (r.text or ""):
            findings.append({"tipo":"ssti","valor":f"{u.split('?')[0]} [{p}]","severidad":"critical","fuente":"deep_scanner","evidencia":"Evaluación de plantilla {{7*7}} -> 49","remediacion":"No interpolar entrada de usuario en plantillas; usar sandbox/escape."})
        if p.lower() in REDIRECT_PARAMS:
            r2=req("GET",_replace(u,p,"https://example.com"))
            if r2 and r2.status_code in (301,302,303,307,308) and "example.com" in (r2.headers.get("Location") or ""):
                findings.append({"tipo":"open_redirect","valor":f"{u.split('?')[0]} [{p}]","severidad":"medium","fuente":"deep_scanner","evidencia":f"Redirección externa a {r2.headers.get('Location')}","remediacion":"Allowlist de destinos permitidos."})
        if p.lower() in SSRF_PARAMS:
            r3=req("GET",_replace(u,p,"http://127.0.0.1:8088/robots.txt"))
            if r3 and ("disallow:" in (r3.text or "").lower() or "octopus" in (r3.text or "").lower()):
                findings.append({"tipo":"ssrf_basic","valor":f"{u.split('?')[0]} [{p}]","severidad":"high","fuente":"deep_scanner","evidencia":"El servidor parece haber solicitado un recurso interno","remediacion":"Validar y restringir URLs salientes; bloquear rangos internos."})
        q=dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query))
        if p in q and q[p].isdigit():
            r1=req("GET",_replace(u,p,"1")); r2=req("GET",_replace(u,p,"2"))
            if r1 and r2 and r1.status_code==200 and r2.status_code==200:
                t1,t2=(r1.text or ""),(r2.text or "")
                if t1!=t2 and abs(len(t1)-len(t2))<2000:
                    findings.append({"tipo":"idor_potential","valor":f"{u.split('?')[0]} [{p}]","severidad":"medium","fuente":"deep_scanner","evidencia":"Respuestas distintas al cambiar id 1 -> 2 (posible acceso a objeto ajeno)","remediacion":"Autorización a nivel de objeto (BOLA/IDOR) y comprobación de propiedad."})

    r=req("GET",base,headers={"Origin":"https://evil.example"})
    if r:
        acao=(r.headers.get("Access-Control-Allow-Origin") or "").lower()
        acac=(r.headers.get("Access-Control-Allow-Credentials") or "").lower()
        if acao in ("https://evil.example","*"):
            sev="high" if (acao=="https://evil.example" and acac=="true") else "medium"
            findings.append({"tipo":"cors_misconfig","valor":base,"severidad":sev,"fuente":"deep_scanner","evidencia":f"ACAO={acao} ACAC={acac}","remediacion":"Restringir orígenes permitidos y no reflejar Origin arbitrario con credenciales."})
        sc=r.headers.get("Set-Cookie","")
        if sc:
            low=sc.lower(); miss=[]
            if "httponly" not in low: miss.append("HttpOnly")
            if "secure" not in low: miss.append("Secure")
            if "samesite" not in low: miss.append("SameSite")
            if miss:
                findings.append({"tipo":"cookie_flags","valor":base,"severidad":"low","fuente":"deep_scanner","evidencia":f"Cookies sin: {', '.join(miss)}","remediacion":"Añadir HttpOnly, Secure y SameSite apropiado."})
        body=r.text or ""
        ck="; ".join(f"{k}={v}" for k,v in r.cookies.get_dict().items()) if r.cookies else ""
        for m in re.finditer(r"(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)", body+"\n"+ck):
            hdr=_jwt_hdr(m.group(1))
            if hdr and str(hdr.get("alg","")).lower()=="none":
                findings.append({"tipo":"jwt_alg_none","valor":base,"severidad":"critical","fuente":"deep_scanner","evidencia":f"JWT con alg=none: {m.group(1)[:60]}...","remediacion":"Rechazar alg=none y verificar firma con algoritmo fijo."})
            else:
                findings.append({"tipo":"jwt_exposed","valor":base,"severidad":"info","fuente":"deep_scanner","evidencia":f"JWT detectado (alg={hdr.get('alg') if hdr else '?'})","remediacion":"Almacenar tokens de forma segura y validar expiración/audiencia."})
            break

    # Cadena autenticada real usando cookies obtenidas
    if auth_cookies:
        cookie_header = "; ".join(f"{k}={v}" for k, v in auth_cookies.items())
        auth_paths = list(dict.fromkeys(
            authenticated_probes() + paths_for_tech((fp or {}).get("tech", []))
        ))
        for path in auth_paths[:12]:
            u = urllib.parse.urljoin(base + "/", path.lstrip("/"))
            r = req("GET", u, cookies=auth_cookies)
            if r and r.status_code == 200 and len(r.text or "") > 20:
                findings.append({
                    "tipo": "authenticated_access",
                    "valor": u,
                    "severidad": "high",
                    "fuente": "deep_scanner_chain",
                    "evidencia": f"Acceso autenticado real (cookie: {cookie_header[:40]}...) en {u} (HTTP 200)",
                    "remediacion": "Aplicar control de acceso por roles, MFA y eliminar credenciales por defecto."
                })

    return {"findings":findings,"sqlmap_post_candidates":sqlmap_post,"auth_cookies":auth_cookies}
