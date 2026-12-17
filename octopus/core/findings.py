from .cvss import enrich_finding
import json
import re
import sqlite3
import time
from collections import defaultdict

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _truncate(val, limit=500):
    if val is None:
        return ""
    s = str(val)
    return s if len(s) <= limit else s[:limit] + "...[truncado]"


def _safe_evidence(val, limit=500):
    s = _truncate(val, limit)
    return (
        s.replace("<", "‹")
         .replace(">", "›")
         .replace("alert(", "alert‹")
    )


def _extract_ports(nmap_text):
    ports = []
    if not nmap_text:
        return ports
    for line in str(nmap_text).splitlines():
        m = re.search(r"(\d+)/tcp\s+open\s+([^\s]+)?", line)
        if m:
            ports.append((m.group(1), m.group(2) or "unknown"))
    return ports


def normalize_result(kind, result_data):
    findings = []
    if not isinstance(result_data, dict):
        if result_data:
            findings.append({
                "tipo": kind, "valor": _truncate(result_data, 300),
                "severidad": "info", "fuente": kind,
                "evidencia": _truncate(result_data, 500), "remediacion": ""
            })
        return findings

    target = result_data.get("target", "")

    if kind == "recon":
        ip = result_data.get("ip")
        if ip:
            findings.append({
                "tipo": "ip", "valor": ip, "severidad": "info", "fuente": "recon",
                "evidencia": f"Target {target} resuelve a {ip}", "remediacion": ""
            })
        for h in result_data.get("missing_headers", []) or []:
            findings.append({
                "tipo": "header_faltante", "valor": str(h), "severidad": "low",
                "fuente": "recon", "evidencia": f"Falta cabecera de seguridad: {h}",
                "remediacion": f"Añadir cabecera HTTP {h}."
            })
        for sub in result_data.get("subdomains", []) or []:
            findings.append({
                "tipo": "subdominio", "valor": str(sub), "severidad": "info",
                "fuente": "recon", "evidencia": f"Subdominio detectado: {sub}", "remediacion": ""
            })

    elif kind == "nmap" or "nmap_output" in result_data:
        nmap_out = result_data.get("nmap_output") or result_data.get("output") or result_data.get("raw")
        for port, svc in _extract_ports(nmap_out):
            sev = "medium" if port in {"21", "23", "445", "3389", "6379", "27017"} else "info"
            findings.append({
                "tipo": "puerto_abierto", "valor": f"{port}/tcp ({svc})", "severidad": sev,
                "fuente": "nmap", "evidencia": f"Puerto {port} abierto ({svc}) en {target}",
                "remediacion": "Cerrar puertos no necesarios o restringir acceso por firewall."
            })

    elif kind == "security":
        for h in result_data.get("missing_headers", []) or []:
            findings.append({
                "tipo": "header_faltante", "valor": str(h), "severidad": "low",
                "fuente": "security", "evidencia": f"Falta cabecera {h}",
                "remediacion": f"Configurar cabecera {h}."
            })

    elif kind == "vulnerability_scan":
        for v in result_data.get("vulnerabilities", []) or []:
            if isinstance(v, dict):
                t = v.get("type") or v.get("name") or "vuln"
                url = v.get("url") or v.get("endpoint") or target
                payload = v.get("payload") or ""
                sev = str(v.get("severity", "high")).lower()
                if sev not in SEVERITY_ORDER:
                    sev = "high"
                findings.append({
                    "tipo": f"vuln_{t}", "valor": f"{t} en {url}", "severidad": sev,
                    "fuente": "vulnerability_scan",
                    "evidencia": _truncate(f"URL: {url} | Payload: {payload} | {v.get('evidence','')}", 500),
                    "remediacion": str(v.get("remediation") or "Sanear y validar entradas; usar consultas parametrizadas y escape contextual.")
                })
            else:
                findings.append({
                    "tipo": "vuln", "valor": _truncate(v, 200), "severidad": "high",
                    "fuente": "vulnerability_scan", "evidencia": _truncate(v, 500),
                    "remediacion": "Revisar y corregir el hallazgo."
                })

    elif kind in ("fuzzing", "discovery"):
        dirs = (result_data.get("directories_found")
                or result_data.get("directories")
                or result_data.get("paths")
                or [])
        for d in dirs:
            val = d.get("path") if isinstance(d, dict) else str(d)
            code = (d.get("status") or d.get("code")) if isinstance(d, dict) else ""
            sev = "medium" if any(x in str(val).lower() for x in ("admin", ".env", ".git", "backup", "config", "login")) else "info"
            findings.append({
                "tipo": "ruta_expuesta", "valor": f"{val} {code}".strip(), "severidad": sev,
                "fuente": kind,
                "evidencia": f"Ruta accesible: {val} (HTTP {code})" if code else f"Ruta accesible: {val}",
                "remediacion": "Restringir acceso, autenticación o eliminar recurso expuesto."
            })
        for ep in result_data.get("entry_points_found", []) or result_data.get("endpoints", []) or []:
            findings.append({
                "tipo": "endpoint", "valor": str(ep), "severidad": "info",
                "fuente": kind, "evidencia": f"Endpoint/punto de entrada: {ep}", "remediacion": ""
            })

    elif kind == "intrusion":
        if result_data.get("vulnerability_found") or result_data.get("credentials_found"):
            findings.append({
                "tipo": "credenciales_debiles", "valor": target, "severidad": "critical",
                "fuente": "intrusion", "evidencia": _truncate(result_data, 500),
                "remediacion": "Política de contraseñas fuertes, MFA y bloqueo por intentos fallidos."
            })

    elif kind == "auth":
        for p in result_data.get("login_panels", []) or []:
            findings.append({
                "tipo": "panel_login", "valor": str(p), "severidad": "info",
                "fuente": "auth", "evidencia": f"Panel de autenticación detectado: {p}", "remediacion": ""
            })

    elif kind == "subdomain_takeover":
        if result_data.get("vulnerable") or result_data.get("vulnerability_found"):
            findings.append({
                "tipo": "subdomain_takeover", "valor": target, "severidad": "critical",
                "fuente": "subdomain_takeover", "evidencia": _truncate(result_data, 500),
                "remediacion": "Eliminar registros DNS huérfanos y reclamar el recurso."
            })

    else:
        for k in ("findings", "results", "issues", "vulnerabilities"):
            for item in result_data.get(k, []) or []:
                findings.append({
                    "tipo": f"{kind}_hallazgo", "valor": _truncate(item, 200),
                    "severidad": "medium", "fuente": kind,
                    "evidencia": _truncate(item, 500), "remediacion": ""
                })

    return findings


class StateStore:
    def __init__(self, db_path="octopus_state.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS missions (
                    audit_id TEXT PRIMARY KEY,
                    target TEXT,
                    objective TEXT,
                    created_at REAL,
                    state_json TEXT
                )
            """)
            conn.commit()

    def load(self, audit_id):
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT state_json FROM missions WHERE audit_id=?", (audit_id,)).fetchone()
            if row and row[0]:
                try:
                    return json.loads(row[0])
                except Exception:
                    pass
        return {"findings": [], "executed": [], "history": []}

    def save(self, audit_id, target, objective, state):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO missions(audit_id, target, objective, created_at, state_json)
                VALUES(?,?,?,?,?)
                ON CONFLICT(audit_id) DO UPDATE SET state_json=excluded.state_json
            """, (audit_id, target, objective, time.time(), json.dumps(state, ensure_ascii=False)))
            conn.commit()


def summarize_history(history, max_chars=4500):
    lines = []
    for h in history[-15:]:
        lines.append(f"- {h.get('kind', '?')} [{h.get('status', '?')}]: {_truncate(h.get('result', ''), 350)}")
    out = "\n".join(lines)
    return out if len(out) <= max_chars else out[:max_chars] + "\n...[resumen truncado]"


def build_rich_report(target, objective, findings, history, ai_report=""):
    seen_keys = set()
    unique_findings = []
    for f in findings:
        t = (f.get("tipo") or "").lower()
        v = f.get("valor") or ""
        e = f.get("evidencia") or ""
        if t == "authenticated_access":
            k = (t, v)
        else:
            k = (t, v, e)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        unique_findings.append(enrich_finding(f))
    findings = unique_findings

    specialized_urls = set()
    for x in findings:
        tt = str(x.get("tipo") or "").lower()
        vv = str(x.get("valor") or "").strip()
        if tt in ("sensitive_file_exposed", "api_schema_exposed", "graphql_introspection_enabled"):
            specialized_urls.add(vv)

    filtered = []
    for x in findings:
        tt = str(x.get("tipo") or "").lower()
        vv = str(x.get("valor") or "").strip()
        if tt == "ruta_expuesta" and vv in specialized_urls:
            continue
        filtered.append(x)
    findings = filtered
    findings = [enrich_finding(f) for f in findings]

    ai_report = (ai_report or "").strip()
    if ai_report and "no hay hallazgos" not in ai_report.lower() and len(ai_report) > 120:
        return ai_report

    by_sev = defaultdict(list)
    for f in findings:
        by_sev[f.get("severidad", "info")].append(f)

    lines = [
        "# 🐙 Informe de Inteligencia Ofensiva",
        "",
        f"**Target:** `{target}`",
        f"**Objetivo:** {objective}",
        f"**Total hallazgos:** {len(findings)}",
        "",
        "## Resumen Ejecutivo",
        f"- Críticos: {len(by_sev['critical'])}",
        f"- Altos: {len(by_sev['high'])}",
        f"- Medios: {len(by_sev['medium'])}",
        f"- Bajos: {len(by_sev['low'])}",
        f"- Informativos: {len(by_sev['info'])}",
        "",
    ]

    endpoints = {}
    for f in findings:
        val = str(f.get("valor", "")).strip()
        m = re.search(r"https?://[^\s\[\]]+", val)
        if m:
            ep = m.group(0).split("?")[0].rstrip(".,;)")
        elif val.startswith("/") and " " not in val and len(val) <= 80:
            ep = val.split("?")[0]
        else:
            ep = "(global)"
        if ep not in endpoints:
            endpoints[ep] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        sev = str(f.get("severidad", "info")).lower()
        if sev in endpoints[ep]:
            endpoints[ep][sev] += 1

    if endpoints:
        lines.append("## Resumen por Endpoint")
        lines.append("")
        lines.append("| Endpoint | Crit | Alto | Med | Bajo | Info |")
        lines.append("|----------|------|------|-----|------|------|")
        ordered = sorted(
            endpoints.items(),
            key=lambda x: (
                1 if x[0] == "(global)" else 0,
                -(x[1]["critical"] * 10 + x[1]["high"] * 5 + x[1]["medium"] * 2)
            )
        )
        for ep, cnt in ordered[:25]:
            lines.append(
                f"| `{_safe_evidence(ep, 80)}` | {cnt['critical']} | {cnt['high']} | {cnt['medium']} | {cnt['low']} | {cnt['info']} |"
            )
        lines.append("")

    conn_errors = [f for f in findings if f.get("tipo") == "connectivity_error"]
    if conn_errors:
        lines.append("> ⚠️ **Aviso:** Hubo problemas de conexión con el objetivo. Revisa la evidencia de conectividad antes de sacar conclusiones.\n")

    if not findings:
        lines.append("No se obtuvieron hallazgos técnicos en esta ejecución.")
    else:
        lines.append("## Hallazgos por Severidad")
        for sev in ("critical", "high", "medium", "low", "info"):
            items = by_sev.get(sev, [])
            if not items:
                continue
            lines.append(f"\n### {sev.upper()} ({len(items)})")
            for i, f in enumerate(items, 1):
                lines.append(f"{i}. **[{f.get('tipo')}]** {_safe_evidence(f.get('valor'))} — **CVSS {f.get('cvss_score', 0)}** (`{f.get('cvss_vector', '')}`)")
                if f.get("evidencia"):
                    lines.append(f"   - Evidencia: `{_safe_evidence(f.get('evidencia'))}`")
                if f.get("remediacion"):
                    lines.append(f"   - Remediación: {_safe_evidence(f.get('remediacion'))}")

    lines.append("\n## Cadena de Ejecución")
    for h in history:
        kind = h.get("kind", "tarea")
        status = h.get("status", "desconocido")
        resumen = str(h.get("result", "") or "").strip()
        if resumen.startswith("[{") or "task_id" in resumen:
            resumen = ""
        if not resumen:
            if status == "completed":
                resumen = "completado sin hallazgos nuevos"
            elif status in ("failed", "error"):
                resumen = "falló o no pudo conectar"
            elif status == "skipped_duplicate":
                resumen = "omitido (repetido)"
            else:
                resumen = status
        lines.append(f"- **{kind}**: {status} — {_truncate(resumen, 140)}")

    lines.append("\n## Plan de Remediación Priorizado")
    for f in sorted(findings, key=lambda x: -SEVERITY_ORDER.get(x.get("severidad", "info"), 0)):
        if f.get("remediacion") and f.get("severidad") in ("critical", "high", "medium"):
            lines.append(f"- [{f.get('severidad').upper()}] {_safe_evidence(f.get('valor'))}: {_safe_evidence(f.get('remediacion'))}")

    lines.append("\n---")
    lines.append("*Informe generado por Octopus Engine.*")
    return "\n".join(lines)


def build_html_report(target, objective, findings, history, md_report):
    try:
        findings = [enrich_finding(dict(f)) for f in (findings or [])]
    except Exception:
        pass
    import html
    esc = html.escape
    rows = []
    for sev in ("critical", "high", "medium", "low", "info"):
        for f in [x for x in findings if x.get("severidad") == sev]:
            color = {
                "critical": "#b91c1c", "high": "#c2410c",
                "medium": "#a16207", "low": "#0369a1", "info": "#4b5563"
            }.get(sev, "#4b5563")
            rows.append(f"""
            <tr>
              <td><span style="background:{color};color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;">{esc(sev.upper())}</span></td>
              <td><b>{esc(str(f.get('tipo','')))}</b><br><small>{esc(str(f.get('valor','')))}</small></td>
              <td><b>{f.get('cvss_score',0)}</b><br><small>{esc(str(f.get('cvss_vector','')))}</small></td>
              <td><code>{esc(str(f.get('evidencia','')))}</code></td>
              <td>{esc(str(f.get('remediacion','')))}</td>
            </tr>""")
    hist_items = "".join(
        f"<li><b>{esc(str(h.get('kind','')))}</b> [{esc(str(h.get('status','')))}]: {esc(str(h.get('result',''))[:180])}</li>"
        for h in history
    )
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Informe Octopus - {esc(str(target))}</title>
<style>
 body {{ font-family: system-ui, sans-serif; background:#0b0f19; color:#e5e7eb; margin:0; padding:24px; }}
 h1,h2 {{ color:#a78bfa; }}
 .box {{ background:#111827; border:1px solid #374151; border-radius:10px; padding:16px; margin-bottom:16px; }}
 table {{ width:100%; border-collapse:collapse; font-size:13px; }}
 th,td {{ border-bottom:1px solid #374151; padding:8px; vertical-align:top; text-align:left; }}
 th {{ color:#93c5fd; }}
 code {{ color:#fca5a5; word-break:break-all; }}
</style>
</head>
<body>
<h1>🐙 Informe de Auditoría Ofensiva (Modo VM/Lab)</h1>
<div class="box">
 <p><b>Target:</b> <code>{esc(str(target))}</code></p>
 <p><b>Objetivo:</b> {esc(str(objective))}</p>
 <p><b>Total hallazgos:</b> {len(findings)}</p>
</div>
<h2>Hallazgos</h2>
<div class="box">
<table>
<thead><tr><th>Severidad</th><th>Hallazgo</th><th>CVSS</th><th>Evidencia</th><th>Remediación</th></tr></thead>
<tbody>
{''.join(rows) or '<tr><td colspan="5">Sin hallazgos</td></tr>'}
</tbody>
</table>
</div>
<h2>Cadena de Ejecución</h2>
<div class="box"><ul>{hist_items}</ul></div>
<h2>Informe Markdown</h2>
<div class="box"><pre style="white-space:pre-wrap;color:#d1d5db;">{esc(md_report)}</pre></div>
</body>
</html>"""
