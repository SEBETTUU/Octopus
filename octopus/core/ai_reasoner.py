import json
import os
import re
import requests

ALLOWED_KINDS = ("recon", "exploration", "auth", "apis", "config", "vulns", "validation")

def _env():
    key = os.getenv("OCTOPUS_AI_API_KEY") or os.getenv("GROQ_API_KEY")
    model = os.getenv("OCTOPUS_AI_MODEL", "openai/gpt-oss-120b")
    base = os.getenv("OCTOPUS_AI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    return key, model, base

def _parse_json(txt):
    if not txt:
        return None
    txt = txt.strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z]*\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    try:
        return json.loads(txt)
    except Exception:
        a = txt.find("{")
        b = txt.rfind("}")
        if a != -1 and b > a:
            try:
                return json.loads(txt[a:b + 1])
            except Exception:
                pass
    return None

def _call_llm(system, user, timeout=25):
    key, model, base = _env()
    if not key:
        return None
    url = f"{base}/chat/completions"
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    for rf in (True, False):
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
        }
        if rf:
            payload["response_format"] = {"type": "json_object"}
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            if r.status_code >= 400:
                continue
            data = r.json()
            content = data["choices"][0]["message"]["content"]
            parsed = _parse_json(content)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue
    return None

def summarize_state(bb, history=None):
    findings = bb.get("findings") or []
    top = []
    for f in findings[-18:]:
        top.append(f"- {f.get('tipo')} [{f.get('severidad')}] {str(f.get('valor'))[:90]}")
    forms = bb.get("forms") or []
    fsum = []
    for fm in forms[:5]:
        fields = [i.get("name") for i in (fm.get("inputs") or []) if i.get("name")][:5]
        fsum.append(f"{fm.get('method', 'GET')} {str(fm.get('action', ''))[:80]} campos={fields}")
    tech = ", ".join((bb.get("fp") or {}).get("tech", [])[:8]) or "desconocida"
    urls = list(bb.get("urls") or [])
    lines = [
        f"TARGET: {bb.get('target')}",
        f"OBJETIVO: {bb.get('objective')}",
        f"RONDA: {bb.get('round', 1)}/{bb.get('max_rounds', 2)} | reachable={bb.get('reachable', True)} | access_confirmed={bb.get('access_confirmed', False)} ({str(bb.get('access_detail', ''))[:80]})",
        f"TECH: {tech} | forms={len(forms)} | urls={len(urls)} | js_endpoints={len(bb.get('js_endpoints') or [])} | cookies={list((bb.get('cookies') or {}).keys())[:6]}",
        "DONE: " + json.dumps(bb.get("done", {})),
        "URLs muestra: " + ", ".join(urls[:12]),
        "Forms: " + " | ".join(fsum),
        f"Hallazgos ({len(findings)}):",
        "\n".join(top) or "(ninguno)",
        "Últimas decisiones:",
        "\n".join(f"- {h.get('kind')}: {str(h.get('result'))[:100]}" for h in (history or [])[-6:]),
    ]
    return "\n".join(lines)

def llm_decide_batch(bb, history=None):
    """
    Cerebro central IA: devuelve {'action':'finish','reason':...} o {'batch':[...]}
    Devuelve None si la IA falla (para que el caller use reglas locales como fallback).
    """
    system = (
        "Eres el cerebro central de Octopus, un agente de pentesting autorizado y NO destructivo. "
        "Debes decidir qué tentáculo(s) lanzar según los resultados actuales. "
        "Tipos permitidos: recon, exploration, auth, apis, config, vulns, validation. "
        "Respetan dependencias: recon -> exploration -> (auth + apis) -> (config + vulns) -> validation. "
        "Puedes lanzar en paralelo auth+apis o config+vulns si ya se hizo exploration. "
        "IMPORTANTE: Aunque access_confirmed=true, NO debes responder finish hasta que TODAS estas fases estén hechas: recon, exploration, auth, apis, config, vulns, validation. "
        "Si falta alguna de esas fases, propón la siguiente (por ejemplo config + vulns en paralelo, luego validation). "
        "Solo responde finish cuando TODAS estén hechas. Si ya se hizo todo y no hay acceso, puedes proponer una ronda extra de exploration o finish. "
        "Solo PoC seguras y no destructivas; nunca propongas borrar, modificar datos ni DoS. "
        "Responde SIEMPRE en español y con frases de máximo 6 palabras en el campo reason. "
        "Responde SOLO JSON válido con uno de estos formatos:\n"
        '{"action":"finish","reason":"..."}\n'
        '{"batch":[{"kind":"auth","reason":"..."},{"kind":"apis","reason":"..."}]}'
    )
    user = summarize_state(bb, history)
    data = _call_llm(system, user)
    if not isinstance(data, dict):
        return None

    if str(data.get("action", "")).lower() == "finish":
        return {"action": "finish", "reason": str(data.get("reason", "Fin decidido por IA"))[:160]}

    raw_batch = data.get("batch")
    if not isinstance(raw_batch, list):
        if data.get("kind"):
            raw_batch = [{"kind": data.get("kind"), "reason": data.get("reason", "")}]
        else:
            return None

    done = bb.get("done") or {}
    valid = []
    for item in raw_batch[:3]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind", "")).strip().lower()
        if kind not in ALLOWED_KINDS:
            continue
        if done.get(kind):
            continue
        if kind != "recon" and not done.get("recon"):
            continue
        if kind not in ("recon", "exploration") and not done.get("exploration"):
            continue
        if kind == "validation" and not done.get("vulns"):
            continue
        valid.append({"kind": kind, "reason": str(item.get("reason", ""))[:140]})

    if not valid:
        return None
    return {"batch": valid}

def llm_tentacle_hint(kind, target, bb):
    """
    Mini-cerebro IA de un tentáculo.
    Devuelve {'extra_paths': [...], 'extra_params': [...], 'notes': '...'}
    Todo saneado y no destructivo.
    """
    empty = {"extra_paths": [], "extra_params": [], "notes": ""}
    if kind not in ALLOWED_KINDS:
        return empty

    tech = ", ".join((bb.get("fp") or {}).get("tech", [])[:8]) or "desconocida"
    urls = list(bb.get("urls") or [])[:10]
    forms = bb.get("forms") or []
    system = (
        f"Eres el mini-cerebro del tentáculo '{kind}' de Octopus (auditoría autorizada, no destructiva). "
        "Propón pistas seguras SOLO en JSON: "
        '{"extra_paths":["/ruta1"],"extra_params":["param1"],"notes":"..."}. '
        "extra_paths: rutas relativas que empiezan por / (máx 8, sin espacios). "
        "extra_params: nombres de parámetros comunes a probar (máx 8, solo letras/números/_-). "
        "Nada de acciones destructivas, nada de borrar/modificar/DoS. Responde en español y notes de máximo 6 palabras."
    )
    user = f"TARGET: {target}\nTECH: {tech}\nFORM_COUNT: {len(forms)}\nURLS: {', '.join(urls)}"
    data = _call_llm(system, user, timeout=20)
    if not isinstance(data, dict):
        return empty

    paths = []
    for p in (data.get("extra_paths") or [])[:8]:
        p = str(p).strip()
        if re.match(r"^/[A-Za-z0-9_\-./?=&%]{1,80}$", p):
            paths.append(p)

    params = []
    for p in (data.get("extra_params") or [])[:8]:
        p = str(p).strip()
        if re.match(r"^[A-Za-z0-9_\-]{1,30}$", p):
            params.append(p)

    return {
        "extra_paths": list(dict.fromkeys(paths)),
        "extra_params": list(dict.fromkeys(params)),
        "notes": str(data.get("notes", ""))[:200],
    }
