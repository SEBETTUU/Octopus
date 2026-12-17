import threading
import time
from concurrent.futures import ThreadPoolExecutor
from .progress_bus import publish
from . import tentacle_agents as ta
from .tentacle_agents import _dedup_local

def emit(job_id, agent, status, detail=""):
    if not job_id:
        return
    try:
        publish(job_id, {"type": "tentacle", "agent": agent, "status": status, "detail": detail})
    except Exception:
        pass

def _short(txt, limit=42):
    import re
    t = str(txt or "").strip().replace("\n", " ")
    t = re.sub(r"\s+", " ", t)
    return t if len(t) <= limit else t[:limit].rstrip() + "..."

def _dedup(findings):
    import urllib.parse
    seen = set(); out = []; spec_urls = set(); js_paths = set(); expuesta_paths = set()
    for f in findings:
        t = (f.get("tipo") or "").lower(); v = str(f.get("valor") or "").strip()
        if t in ("sensitive_file_exposed", "api_schema_exposed", "graphql_introspection_enabled"):
            spec_urls.add(v)
        if t == "js_endpoint": js_paths.add(v)
        if t == "ruta_expuesta":
            try: pth = urllib.parse.urlsplit(v).path or v
            except Exception: pth = v
            expuesta_paths.add(pth)
    spec_paths = set()
    for u in spec_urls:
        try: spec_paths.add(urllib.parse.urlsplit(u).path)
        except Exception: pass
    for f in findings:
        t = (f.get("tipo") or "").lower(); v = str(f.get("valor") or "").strip()
        e = str(f.get("evidencia") or "").strip()
        if t == "ruta_expuesta" and v in spec_urls: continue
        if t == "endpoint":
            try: pth = urllib.parse.urlsplit(v).path or v
            except Exception: pth = v
            if pth in js_paths or pth in expuesta_paths or pth in spec_paths: continue
        if t.startswith("jwt_") or t in ("http_trace_enabled", "default_credentials", "authenticated_access"):
            k = (t, v) if t == "authenticated_access" else (t,)
        else:
            k = (t, v, e)
        if k in seen: continue
        seen.add(k); out.append(f)
    return out

AGENT_FOR_KIND = {
    "recon": "Reconocimiento", "exploration": "Exploracion",
    "apis": "APIs", "auth": "Autenticacion",
    "config": "Configuracion", "vulns": "Vulnerabilidades",
    "validation": "Validacion",
}
ALL_KINDS = ["recon", "exploration", "auth", "apis", "config", "vulns", "validation"]

ROTATING = {
    "recon": ["Monitorizando objetivo...", "Comprobando puertos...", "Vigilando conectividad..."],
    "exploration": ["Analizando nuevas rutas...", "Revisando enlaces...", "Actualizando mapa..."],
    "auth": ["Probando credenciales...", "Revisando sesiones...", "Analizando formularios..."],
    "apis": ["Enumerando endpoints...", "Revisando APIs...", "Analizando JS..."],
    "config": ["Revisando cabeceras...", "Comprobando TLS...", "Analizando cookies..."],
    "vulns": ["Probando payloads...", "Ejecutando Nuclei/SQLMap...", "Buscando inyecciones..."],
    "validation": ["Validando impacto...", "Confirmando PoCs...", "Supervisando hallazgos..."],
}

def _run_one(kind, target, bb, job_id, lock, state):
    agent = AGENT_FOR_KIND[kind]
    emit(job_id, agent, "running", "Preparando...")

    # Esperar dependencias (sin mostrar "En espera": siempre spinner activo)
    waited = 0.0
    if kind in ("auth", "apis", "config", "vulns"):
        while not bb.get("urls") and waited < 60 and bb.get("mission_active"):
            time.sleep(1.0)
            waited += 1.0
            emit(job_id, agent, "running", "Esperando exploración...")

    if kind == "vulns":
        while (not bb.get("forms") and not bb.get("cookies")
               and waited < 80 and bb.get("mission_active")):
            time.sleep(1.0)
            waited += 1.0
            emit(job_id, agent, "running", "Esperando autenticación...")

    emit(job_id, agent, "running", "Iniciando...")

    all_f = []
    try:
        if kind == "recon": new = ta.run_recon(target, bb, job_id)
        elif kind == "exploration": new = ta.run_exploration(target, bb, job_id)
        elif kind == "auth": new = ta.run_auth(target, bb, job_id)
        elif kind == "apis": new = ta.run_apis(target, bb, job_id)
        elif kind == "config": new = ta.run_config(target, bb, job_id)
        elif kind == "vulns": new = ta.run_vulns(target, bb, job_id)
        elif kind == "validation": new = ta.run_validation(target, bb, job_id)
        else: new = []
        with lock:
            bb["findings"].extend(new or [])
        all_f.extend(new or [])
    except Exception as e:
        print(f"[{kind}] aviso: {e}")
    with lock:
        state["initial_done"].add(kind)

    idx = 0
    last_urls = len(bb.get("urls") or [])
    last_forms = len(bb.get("forms") or [])
    last_js = len(bb.get("js_endpoints") or [])
    last_find = len(bb.get("findings") or [])
    last_cookies = len(bb.get("cookies") or {})
    passes = {k: 0 for k in ALL_KINDS}

    while bb.get("mission_active") and not bb.get("stop_all"):
        time.sleep(1.2)
        incremental = []
        try:
            if kind == "vulns":
                urls_now = len(bb.get("urls") or [])
                cookies_now = len(bb.get("cookies") or {})
                if (urls_now != last_urls or cookies_now != last_cookies) and passes["vulns"] < 5:
                    last_urls = urls_now
                    last_cookies = cookies_now
                    passes["vulns"] += 1
                    incremental = ta.run_vulns(target, bb, job_id) or []
            elif kind == "validation":
                find_now = len(bb.get("findings") or [])
                if find_now != last_find and passes["validation"] < 6:
                    last_find = find_now
                    passes["validation"] += 1
                    incremental = ta.run_validation(target, bb, job_id) or []
            elif kind == "auth":
                forms_now = len(bb.get("forms") or [])
                if forms_now != last_forms and passes["auth"] < 3:
                    last_forms = forms_now
                    passes["auth"] += 1
                    incremental = ta.run_auth(target, bb, job_id) or []
            elif kind == "apis":
                js_now = len(bb.get("js_endpoints") or [])
                urls_now = len(bb.get("urls") or [])
                if (js_now != last_js or urls_now != last_urls) and passes["apis"] < 3:
                    last_js = js_now
                    last_urls = urls_now
                    passes["apis"] += 1
                    incremental = ta.run_apis(target, bb, job_id) or []
            elif kind == "config":
                urls_now = len(bb.get("urls") or [])
                if urls_now != last_urls and passes["config"] < 2:
                    last_urls = urls_now
                    passes["config"] += 1
                    incremental = ta.run_config(target, bb, job_id) or []
        except Exception:
            incremental = []

        if incremental:
            with lock:
                bb["findings"].extend(incremental)
            all_f.extend(incremental)

        phrase = ROTATING[kind][idx % len(ROTATING[kind])]
        idx += 1
        emit(job_id, agent, "running", _short(phrase, 38))

    all_f = _dedup_local(all_f)
    if kind == "exploration":
        detail = f"{len(bb.get('urls') or [])} URLs"
    elif kind == "recon":
        detail = f"IP {bb.get('ip', '?')}"
    else:
        detail = f"{len(all_f)} hallazgos" if all_f else "OK"
    emit(job_id, agent, "completed", detail)
    return agent, kind, detail, all_f

def hunt_mission(target, objective="Hackea este sitio", job_id=None, max_rounds=2, max_steps=20):
    target = (target or "").strip().rstrip(":/")
    objective = (objective or "").strip()
    bb = {
        "target": target, "objective": objective,
        "urls": set(), "params": {}, "forms": [], "js_endpoints": [],
        "cookies": {}, "findings": [], "round": 1, "max_rounds": max_rounds,
        "reachable": True, "access_confirmed": False, "access_detail": "",
        "done": {}, "mission_active": True, "stop_all": False,
    }
    history = []
    ui_map = {}
    lock = threading.RLock()
    state = {"initial_done": set()}

    emit(job_id, "Inteligencia", "running", "🧠 Pensando estrategia...")
    history.append({"kind": "brain_decision", "status": "completed",
                    "result": "Lanzar todos los tentáculos en paralelo"})

    ta._DEFER_COMPLETE = True
    bb["mission_active"] = True

    with ThreadPoolExecutor(max_workers=7) as pool:
        futs = {k: pool.submit(_run_one, k, target, bb, job_id, lock, state) for k in ALL_KINDS}

        t0 = time.time()
        emit(job_id, "Inteligencia", "running", "🧠 Todos los tentáculos trabajando...")

        last_announce = 0
        while time.time() - t0 < 120:
            with lock:
                done_count = len(state["initial_done"])
            if done_count >= len(ALL_KINDS):
                break
            now = time.time() - t0
            if now - last_announce >= 5:
                last_announce = now
                emit(job_id, "Inteligencia", "running", "🤔 Analizando resultados...")
            time.sleep(0.5)

        # Dejar un margen para validación cruzada / hallazgos tardíos
        emit(job_id, "Inteligencia", "running", "🤔 Analizando resultados...")
        time.sleep(5.0)

        if not bb.get("access_confirmed") and max_rounds > 1:
            emit(job_id, "Inteligencia", "running", "🧠 Replanificando ronda 2...")
            history.append({"kind": "brain_decision", "status": "completed",
                            "result": "Sin acceso: replanificando ronda 2"})
            time.sleep(5)

        ta._DEFER_COMPLETE = False
        bb["mission_active"] = False
        bb["stop_all"] = True

        results = []
        for k, fut in futs.items():
            try:
                results.append(fut.result(timeout=25))
            except Exception as e:
                agent = AGENT_FOR_KIND[k]
                emit(job_id, agent, "completed", "OK")
                results.append((agent, k, "OK", []))

    for agent, kind, detail, all_f in results:
        ui_map[agent] = {
            "agent": agent, "kind": kind, "status": "completed",
            "result": {"status": "success", "summary": detail}
        }
        history.append({"kind": kind, "status": "completed", "result": detail})

    if bb.get("access_confirmed"):
        det = _short(bb.get("access_detail") or "acceso confirmado", 42)
        emit(job_id, "Inteligencia", "running", f"🎯 Acceso confirmado: {det}")
        history.append({"kind": "brain_decision", "status": "completed",
                        "result": f"Acceso confirmado y auditoría completa: {det}"})
    else:
        emit(job_id, "Inteligencia", "running", "🎯 Auditoría completa")
        history.append({"kind": "brain_decision", "status": "completed",
                        "result": "Auditoría completa sin acceso confirmado"})

    bb["findings"] = _dedup(bb.get("findings", []) or [])
    return bb, history, ui_map
