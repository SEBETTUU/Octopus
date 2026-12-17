from .ai_reasoner import llm_decide_batch

def _default_reason(kind):
    return {
        "recon": "Resolver DNS/IP",
        "exploration": "Fingerprint + crawler",
        "auth": "Login, JWT y sesión",
        "apis": "Enumerar APIs",
        "config": "Cabeceras, TLS, cookies",
        "vulns": "Escanear vulnerabilidades",
        "validation": "Validar impacto",
    }.get(kind, "Trabajando")

def decide_next_actions(bb, history=None):
    done = bb.setdefault("done", {})
    if not bb.get("reachable", True):
        return {"action": "finish", "reason": "Sin conexión"}

    all_kinds = ("recon", "exploration", "auth", "apis", "config", "vulns", "validation")
    pending = [k for k in all_kinds if not done.get(k)]
    others_pending = [k for k in pending if k != "validation"]
    has_validation = "validation" in pending

    if others_pending:
        # Avisar a la IA y recoger motivos, pero LANSAR TODOS los pendientes a la vez
        reasons_from_ia = {}
        try:
            ia = llm_decide_batch(bb, history)
            if ia and ia.get("batch"):
                for item in ia["batch"]:
                    k = str(item.get("kind", "")).lower()
                    r = str(item.get("reason", "")).strip()
                    if r.startswith("IA: "): r = r[4:]
                    reasons_from_ia[k] = r
        except Exception:
            pass
        batch = []
        for k in others_pending:
            reason = reasons_from_ia.get(k) or _default_reason(k)
            batch.append({"kind": k, "reason": reason[:42]})
        return {"batch": batch}

    if has_validation:
        return {"batch": [{"kind": "validation", "reason": "Validar impacto seguro"}]}

    if bb.get("access_confirmed"):
        return {"action": "finish", "reason": "Acceso confirmado y auditoría completa"}

    if bb.get("round", 1) >= bb.get("max_rounds", 2):
        return {"action": "finish", "reason": "Estrategias agotadas"}

    # Ronda 2: solo repetimos auth (necesita datos de exploración)
    bb["round"] = bb.get("round", 1) + 1
    done["auth"] = False
    done["validation"] = False
    return {"batch": [{"kind": "auth", "reason": "Ronda 2: login con datos completos"}]}
