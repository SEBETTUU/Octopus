import json, os, re, time, requests
requests.packages.urllib3.disable_warnings()
SKILLS_DIR = os.path.join(os.path.dirname(__file__), "..", "skills")
ALLOWED_METHODS = {"GET","POST","PUT","HEAD","OPTIONS"}
ALLOWED_SEVERITY = {"critical","high","medium","low","info"}
ALLOWED_KINDS = {"vulns","apis","config","auth"}

def _skills_dir():
    d = os.path.abspath(SKILLS_DIR); os.makedirs(d, exist_ok=True); return d

def _sanitize_name(name):
    n = re.sub(r"[^a-z0-9_]+", "_", str(name or "").lower()).strip("_")
    return (n[:40] or "skill")

def _is_safe_path(p):
    if not isinstance(p, str) or not p.startswith("/"): return False
    if any(x in p for x in ("..","\\","\n","\r","://")) or p.startswith("//"): return False
    low = p.lower()
    for bad in ("file:","gopher:","dict:","ftp:","smb:","data:","javascript:"):
        if bad in low: return False
    return True

def _to_list(v):
    if v is None: return []
    if isinstance(v, str): return [v]
    if isinstance(v, (list, tuple)): return list(v)
    return []

def list_skills():
    d = _skills_dir(); out = []
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json"): continue
        try:
            sk = json.load(open(os.path.join(d, fn), encoding="utf-8"))
            if isinstance(sk, dict):
                sk["_file"] = fn; out.append(sk)
        except Exception: continue
    return out

def save_skill(skill):
    if not isinstance(skill, dict): raise ValueError("Skill inválido")
    name = _sanitize_name(skill.get("name")) or f"skill_{int(time.time())}"
    path = skill.get("path")
    if not _is_safe_path(path): raise ValueError(f"Path no seguro: {path!r}")
    method = str(skill.get("method","GET")).upper()
    if method not in ALLOWED_METHODS: raise ValueError(f"Método no permitido: {method}")
    sev = str(skill.get("severity","medium")).lower()
    if sev not in ALLOWED_SEVERITY: sev = "medium"
    kind = str(skill.get("kind","vulns")).lower()
    if kind not in ALLOWED_KINDS: kind = "vulns"
    data = skill.get("data")
    if data is not None and len(json.dumps(data)) > 2000: raise ValueError("data muy grande")
    headers = skill.get("headers") if isinstance(skill.get("headers"), dict) else {}
    match = skill.get("match") if isinstance(skill.get("match"), dict) else {"status_code":200}
    clean = {
        "name": name, "kind": kind, "method": method, "path": path,
        "headers": headers, "data": data if data is not None else None,
        "match": match, "severity": sev,
        "evidence": str(skill.get("evidence") or "")[:280],
        "remediation": str(skill.get("remediation") or "")[:280],
        "enabled": bool(skill.get("enabled", True)),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "source_instruction": str(skill.get("source_instruction") or "")[:280],
    }
    out_path = os.path.join(_skills_dir(), f"{name}.json")
    json.dump(clean, open(out_path,"w",encoding="utf-8"), ensure_ascii=False, indent=2)
    return clean, out_path

def delete_skill(name):
    p = os.path.join(_skills_dir(), f"{_sanitize_name(name)}.json")
    if os.path.exists(p): os.remove(p); return True
    return False

def _check_match(match, resp):
    if not isinstance(match, dict) or not resp: return False
    if "status_code" in match:
        try:
            if resp.status_code != int(match["status_code"]): return False
        except Exception: pass
    body = resp.text or ""
    for c in _to_list(match.get("body_contains")):
        if c and str(c) not in body: return False
    for c in _to_list(match.get("body_not_contains")):
        if c and str(c) in body: return False
    hc = match.get("header_contains")
    if isinstance(hc, dict):
        for hk, hv in hc.items():
            if hv and str(hv) not in (resp.headers.get(hk) or ""): return False
    return True

def run_skill(skill, base_url, session, timeout=8):
    method = str(skill.get("method","GET")).upper()
    path = str(skill.get("path","")).strip()
    if not _is_safe_path(path): return None
    url = base_url.rstrip("/") + path
    headers = skill.get("headers") or {}
    data = skill.get("data")
    try:
        if method in ("POST","PUT") and data is not None:
            if isinstance(data, (dict, list)):
                return session.request(method, url, json=data, headers=headers, timeout=timeout, verify=False, allow_redirects=False)
            return session.request(method, url, data=str(data), headers=headers, timeout=timeout, verify=False, allow_redirects=False)
        return session.request(method, url, headers=headers, timeout=timeout, verify=False, allow_redirects=False)
    except Exception: return None

def run_skills_for_kind(kind, target, bb=None, job_id=None, timeout=7):
    findings = []
    skills = [s for s in list_skills() if s.get("enabled", True) and str(s.get("kind","vulns")).lower() == kind]
    if not skills: return findings
    base = target if target.startswith(("http://","https://")) else f"http://{target}"
    session = requests.Session()
    session.headers.update({"User-Agent":"Mozilla/5.0 (Octopus-SkillRunner)"})
    session.verify = False
    for sk in skills:
        name = sk.get("name","skill")
        try:
            r = run_skill(sk, base, session, timeout=timeout)
            if r and _check_match(sk.get("match") or {}, r):
                url = base.rstrip("/") + str(sk.get("path",""))
                ev = str(sk.get("evidence") or "Coincide")[:240] + f" [HTTP {r.status_code}, len {len(r.text or '')}]"
                findings.append({
                    "tipo": f"skill_{name}", "valor": url,
                    "severidad": sk.get("severity","medium"),
                    "fuente": f"skill:{name}", "evidencia": ev[:500],
                    "remediacion": str(sk.get("remediation") or "Aplicar corrección.")[:280],
                })
        except Exception: continue
    return findings
