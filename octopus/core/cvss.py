CVSS_MAP = {
    "sqli_error": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "sqli_time": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "sqli_post": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "sqli_json": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "sqlmap_confirmed": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "sqlmap_post_confirmed": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "command_injection": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "ssti": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "ssti_post": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "ssti_json": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "jwt_alg_none": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "jwt_weak_secret": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Crítico"),
    "default_credentials": (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "Crítico"),
    "authenticated_access": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "Alto"),
    "impact_confirmed": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "Alto"),
    "lfi": (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Alto"),
    "ssrf_basic": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Alto"),
    "ruta_expuesta": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Alto"),
    "sensitive_file_exposed": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Alto"),
    "cors_misconfig": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "Medio"),
    "xss_reflected": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Medio-Alto"),
    "xss_post": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Medio-Alto"),
    "idor_potential": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Medio"),
    "graphql_introspection_enabled": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Medio"),
    "directory_listing_enabled": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Medio"),
    "tls_weak": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "Medio"),
    "cert_problem": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", "Medio"),
    "open_redirect": (4.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "Medio-Bajo"),
    "http_trace_enabled": (4.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", "Medio-Bajo"),
    "cookie_flags": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "Bajo"),
    "header_faltante": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "Bajo"),
    "api_schema_exposed": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "Bajo"),
    "nuclei_template": (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "Medio-Alto"),
}

SEVERITY_LABELS_ES = {
    "critical": "Crítico",
    "high": "Alto",
    "medium": "Medio",
    "low": "Bajo",
    "info": "Informativo",
}

_FALLBACK = {
    "critical": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "high": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "low": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
    "info": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}

def _canon_sev(v):
    v = str(v or "").strip().lower()
    return {
        "critical": "critical", "crítico": "critical", "critico": "critical", "crit": "critical",
        "high": "high", "alto": "high",
        "medium": "medium", "medio": "medium", "med": "medium",
        "medio-alto": "medium", "medio_alto": "medium",
        "low": "low", "bajo": "low",
        "medio-bajo": "low", "medio_bajo": "low",
        "info": "info", "informational": "info", "informativo": "info",
    }.get(v, "info")

def severity_from_cvss(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "info"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0.0:
        return "low"
    return "info"

def _ruta_expuesta_cvss(f):
    orig = _canon_sev(f.get("severidad") or f.get("severity") or "info")
    text = (str(f.get("valor") or "") + " " + str(f.get("evidencia") or "")).lower()
    high_markers = (".env", ".git", "backup", "config", "dump", ".sql", ".zip", ".bak", "passwd", "id_rsa", "secret")
    med_markers = ("admin", "login", "dashboard", "internal", "private")
    if any(m in text for m in high_markers):
        return 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    if any(m in text for m in med_markers) or orig == "medium":
        return 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    if orig == "critical":
        return 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if orig == "high":
        return 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    if orig == "low":
        return 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
    return 0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

def _set_cvss(f, score, vector):
    sev = severity_from_cvss(score)
    f["cvss_score"] = round(float(score), 1)
    f["cvss_vector"] = vector
    if not f.get("severidad_original"):
        f["severidad_original"] = f.get("severidad") or f.get("severity")
    f["severidad"] = sev
    f["severity"] = sev
    f["cvss_label"] = SEVERITY_LABELS_ES[sev]
    return f

def enrich_finding(f):
    t = (f.get("tipo") or "").lower()

    if t.startswith("skill_"):
        orig = _canon_sev(f.get("severidad") or f.get("severity") or "medium")
        score, vector = _FALLBACK[orig]
        return _set_cvss(f, score, vector)

    if t == "ruta_expuesta":
        score, vector = _ruta_expuesta_cvss(f)
        return _set_cvss(f, score, vector)

    if t == "nuclei_template":
        orig = _canon_sev(f.get("severidad") or f.get("severity") or "medium")
        score, vector = _FALLBACK[orig]
        return _set_cvss(f, score, vector)

    if t in CVSS_MAP:
        score, vector, _label = CVSS_MAP[t]
        return _set_cvss(f, score, vector)

    orig = _canon_sev(f.get("severidad") or f.get("severity") or "info")
    score, vector = _FALLBACK[orig]
    return _set_cvss(f, score, vector)
