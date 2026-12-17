import json, os, re, requests

def _env():
    return (
        os.getenv("OCTOPUS_AI_API_KEY") or os.getenv("GROQ_API_KEY"),
        os.getenv("OCTOPUS_AI_MODEL", "openai/gpt-oss-120b"),
        os.getenv("OCTOPUS_AI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/"),
    )

def _parse_json(txt):
    if not txt: return None
    txt = txt.strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z]*\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    try: return json.loads(txt)
    except Exception:
        a, b = txt.find("{"), txt.rfind("}")
        if a != -1 and b > a:
            try: return json.loads(txt[a:b+1])
            except Exception: pass
    return None

def _call_llm(system, user, timeout=30):
    key, model, base = _env()
    if not key:
        print("[architect] Falta OCTOPUS_AI_API_KEY")
        return None
    url = f"{base}/chat/completions"
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    last_err = ""
    for rf in (True, False):
        payload = {"model": model, "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ], "temperature": 0.1}
        if rf: payload["response_format"] = {"type": "json_object"}
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            if r.status_code >= 400:
                last_err = f"HTTP {r.status_code}: {r.text[:300]}"
                continue
            content = r.json()["choices"][0]["message"]["content"]
            parsed = _parse_json(content)
            if isinstance(parsed, dict): return parsed
            last_err = f"Respuesta no JSON: {str(content)[:200]}"
        except Exception as e:
            last_err = str(e)[:200]
    print("[architect] LLM falló:", last_err)
    return None

_SYSTEM = (
    "Eres el arquitecto de habilidades de Octopus (pentesting autorizado y NO destructivo). "
    "Devuelve SOLO un objeto JSON válido con esta forma exacta:\n"
    '{"name":"snake_case","kind":"vulns|apis|config|auth","method":"GET|POST|PUT|HEAD|OPTIONS",'
    '"path":"/ruta","headers":{},"data":null,'
    '"match":{"status_code":200,"body_contains":[],"body_not_contains":[],"header_contains":{}},'
    '"severity":"critical|high|medium|low|info","evidence":"...","remediation":"..."}\n'
    "Reglas: path empieza por '/' sin '..' ni '://'; nada destructivo; match comprobable con HTTP normal. "
    "Responde en español en evidence/remediation. Solo JSON."
)

def _local_fallback(ins):
    raw = (ins or "").strip()
    s = raw.lower()
    name = "skill_" + re.sub(r"[^a-z0-9]+", "_", s)[:24].strip("_")
    path = "/"
    body_contains = []
    if ".git/head" in s:
        path = "/.git/HEAD"; body_contains = ["ref:"]
    elif "phpinfo" in s:
        path = "/phpinfo.php"; body_contains = ["PHP Version"]
    elif ".env" in s:
        path = "/.env"; body_contains = ["APP_"]
    elif "backup.zip" in s:
        path = "/backup.zip"
    elif "package.json" in s:
        path = "/package.json"; body_contains = ['"name"']
    else:
        m = re.search(r"(/[a-zA-Z0-9_\-./]+)", raw)
        if m:
            path = m.group(1)
        else:
            m2 = re.search(r"([a-zA-Z0-9_\-]+\.php)", s)
            path = "/" + (m2.group(1) if m2 else "test")
    return {
        "name": name or "skill_local",
        "kind": "vulns",
        "method": "GET",
        "path": path,
        "headers": {},
        "data": None,
        "match": {"status_code": 200, "body_contains": body_contains, "body_not_contains": [], "header_contains": {}},
        "severity": "high",
        "evidence": f"Habilidad local para: {raw[:80]}",
        "remediation": "Restringir o eliminar el recurso expuesto y revisar configuración.",
        "enabled": True,
        "source_instruction": raw[:280],
    }

def plan_evolution(instruction):
    ins = (instruction or "").strip()
    if not ins:
        return {"status": "error", "ok": False, "error": "Falta instrucción", "message": "Falta instrucción"}
    data = _call_llm(_SYSTEM, ins)
    if not isinstance(data, dict):
        data = _local_fallback(ins)
        print("[architect] Usando plan local de respaldo")
    preview = json.dumps(data, ensure_ascii=False, indent=2)
    return {"status": "planned", "ok": True, "skill": data, "preview": preview, "result": preview,
            "message": "Plan generado. Revisa y confirma para guardar la habilidad."}

def execute_evolution(instruction, target_file=None):
    ins = (instruction or "").strip()
    if not ins:
        return {"status": "error", "ok": False, "error": "Falta instrucción", "message": "Falta instrucción"}
    try:
        from .skill_runner import save_skill
    except Exception as e:
        return {"status": "error", "ok": False, "error": f"skill_runner: {e}", "message": "Error interno"}
    try:
        data = _call_llm(_SYSTEM, ins)
        if not isinstance(data, dict):
            data = _local_fallback(ins)
            print("[architect] Usando plan local de respaldo")
        data["source_instruction"] = ins[:280]
        clean, path = save_skill(data)
        return {
            "status": "success", "ok": True, "skill": clean, "path": path, "file": path, "saved": True,
            "result": f"Habilidad guardada en {os.path.basename(path)}",
            "message": f"Habilidad '{clean.get('name')}' guardada en {os.path.basename(path)}",
        }
    except ValueError as ve:
        return {"status": "error", "ok": False, "error": f"Skill rechazado: {ve}", "message": f"Skill rechazado: {ve}"}
    except Exception as e:
        return {"status": "error", "ok": False, "error": f"Error guardando skill: {e}", "message": "Error guardando skill"}
