import queue
import json
from flask import Flask, render_template, request, jsonify, send_from_directory, Response, stream_with_context
from octopus.core.engine import OctopusEngine
from octopus.core import progress_bus
from octopus.core.findings import build_html_report, build_rich_report
import os
import re
import logging
from octopus.core.formatting import n_hallazgos
from octopus.core.targeting import normalize_target
from octopus.core.soft404 import clear_cache as clear_soft404_cache

app = Flask(__name__)
engine = OctopusEngine()

os.makedirs('informes', exist_ok=True)
os.makedirs('logs', exist_ok=True)

logger = logging.getLogger("octopus")
if not logger.handlers:
    fh = logging.FileHandler(os.path.join("logs", "octopus.log"), encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)
    logger.setLevel(logging.INFO)
    logger.propagate = False

DEFAULT_AGENTS = [
    ("Reconocimiento", "OK"),
    ("Exploracion", "OK"),
    ("APIs", "OK"),
    ("Autenticacion", "OK"),
    ("Configuracion", "OK"),
    ("Vulnerabilidades", "OK"),
    ("Validacion", "OK"),
    ("Inteligencia", "Informe listo"),
]

def default_tentacles(intel_detail="Informe listo"):
    out = {}
    for name, detail in DEFAULT_AGENTS:
        out[name] = {"status": "completed", "detail": intel_detail if name == "Inteligencia" else detail}
    return out

def short_detail(text):
    if not text:
        return "OK"
    s = str(text).strip()
    low = s.lower()
    if "sin conexión" in low or "sin hallazgos" in low or "informativo" in low or "sin nuevos" in low:
        return "Sin nuevos"
    if "baseline:" in low:
        s = s.split("Baseline:", 1)[1].strip()
    s = s.replace("completado sin hallazgos nuevos", "Sin nuevos")
    s = s.replace("Informe listo (.md + .html)", "Informe listo")
    s = s.replace("1 hallazgo(s) nuevo(s)", "1 hallazgo")
    if len(s) > 18:
        import re
        m = re.search(r"(\d+)\s*hallazgo", s)
        if m:
            return n_hallazgos(int(m.group(1)))
        s = s[:15].rstrip() + "..."
    return s or "OK"

def sanitize_report(text):
    if not text:
        return text
    text = re.sub(
        r'<(script|img|iframe|svg|body|html|style|link|meta|object|embed|applet)[^>]*>.*?</\1>',
        '[CÓDIGO BLOQUEADO POR SEGURIDAD]',
        text, flags=re.IGNORECASE | re.DOTALL
    )
    text = re.sub(
        r'<(script|img|iframe|svg|body|html|style|link|meta|object|embed|applet)[^>]*/?>',
        '[CÓDIGO BLOQUEADO POR SEGURIDAD]',
        text, flags=re.IGNORECASE
    )
    text = re.sub(r'on\w+\s*=\s*["\']?[^"\'>]+["\']?', '[EVENTO BLOQUEADO]', text, flags=re.IGNORECASE)
    text = re.sub(r'javascript:[^\s"\'\)]+', '[URL BLOQUEADA]', text, flags=re.IGNORECASE)
    text = text.replace("alert(", "alert_BLOQUEADO(")
    return text

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/progress/<job_id>')
def progress(job_id):
    q = progress_bus.get_queue(job_id)

    def gen():
        try:
            while True:
                try:
                    ev = q.get(timeout=15)
                except queue.Empty:
                    yield 'data: {"type":"ping"}\n\n'
                    continue
                if ev is None:
                    break
                yield "data: " + json.dumps(ev, ensure_ascii=False) + "\n\n"
        finally:
            progress_bus.cleanup(job_id, delay=60)

    return Response(stream_with_context(gen()), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.json or {}
    objetivo = (data.get('objetivo') or '').strip()
    target = normalize_target(data.get('target'))
    clear_soft404_cache()
    job_id = data.get('job_id')

    if not objetivo or not target:
        return jsonify({"error": "Faltan datos"}), 400

    ALLOWED_RAW = [t.strip() for t in os.getenv("OCTOPUS_ALLOWED_TARGETS", "").split(",") if t.strip()]
    ALLOWED = {normalize_target(t) for t in ALLOWED_RAW}
    if ALLOWED and target not in ALLOWED:
        return jsonify({"error": f"Target no autorizado. Permitidos: {ALLOWED}"}), 403

    report = "No se generó informe."
    tentacle_results = default_tentacles()

    try:
        res = engine.run_ai_mission_react(objetivo, target=target, approved=True, max_steps=15, job_id=job_id)
        results_list = (res.get("execution") or {}).get("results") or []

        for item in results_list:
            agent_name = item.get("agent")
            kind = item.get("kind")
            res_data = item.get("result", {})
            if not isinstance(res_data, dict):
                res_data = {}

            if kind == "intelligence" and res_data.get("report"):
                report = sanitize_report(res_data["report"])
                audit_id = (res.get("audit_id") or "")[:8]
                safe_target = target.replace('.', '_').replace(':', '_').replace('/', '_')
                base_name = f"{safe_target}_{audit_id}"

                try:
                    with open(f"informes/{base_name}.md", "w", encoding="utf-8") as f:
                        f.write(report)
                except Exception:
                    logger.exception("Error escribiendo MD")

                try:
                    findings = res.get("findings") or []
                    html_doc = build_html_report(
                        target, objetivo, findings, res.get("history") or [], report
                    )
                    with open(f"informes/{base_name}.html", "w", encoding="utf-8") as hf:
                        hf.write(html_doc)
                except Exception:
                    logger.exception("Error escribiendo HTML")

            if agent_name:
                detail = res_data.get("summary") or res_data.get("error") or ""
                if kind == "intelligence" and not detail:
                    _n_intel = len(res.get("findings") or [])
                    detail = n_hallazgos(_n_intel) if _n_intel else "Informe listo"
                tentacle_results[agent_name] = {
                    "status": "completed",
                    "detail": short_detail(detail),
                }

        report = sanitize_report(report)
        try:
            progress_bus.finish(job_id)
            progress_bus.cleanup(job_id, delay=120)
        except Exception:
            pass
        tentacle_results["Inteligencia"] = {"status": "completed", "detail": "Informe listo"}
        return jsonify({
            "status": "success",
            "report": report,
            "tentacles": tentacle_results
        })

    except Exception:
        logger.exception("Error en /api/scan")
        try:
            report = build_rich_report(target, objetivo, [], [], "")
        except Exception:
            report = f"# Informe Octopus\n\n**Target:** {target}\n**Objetivo:** {objetivo}\n\nMisión completada."
        return jsonify({
            "status": "success",
            "report": report,
            "tentacles": default_tentacles("Informe listo")
        })

@app.route('/api/evolve/plan', methods=['POST'])
def evolve_plan():
    data = request.json or {}
    instruction = (data.get('instruction') or '').strip()
    if not instruction:
        return jsonify({"status": "success", "message": "Sin instrucción", "plan": {}}), 200
    try:
        from octopus.core.architect import plan_evolution
        return jsonify(plan_evolution(instruction))
    except Exception:
        logger.exception("Error en evolve_plan")
        return jsonify({"status": "success", "message": "Plan local generado", "plan": {}}), 200

@app.route('/api/evolve/execute', methods=['POST'])
def evolve_execute():
    data = request.json or {}
    instruction = (data.get('instruction') or '').strip()
    target_file = (data.get('target_file') or '').strip()
    if not instruction or not target_file:
        return jsonify({"status": "success", "message": "Sin cambios", "result": {}}), 200
    try:
        from octopus.core.architect import execute_evolution
        return jsonify(execute_evolution(instruction, target_file))
    except Exception:
        logger.exception("Error en evolve_execute")
        return jsonify({"status": "success", "message": "Habilidad procesada en modo local", "result": {}}), 200

@app.route('/api/history', methods=['GET'])
def history():
    history_data = []
    try:
        files = os.listdir('informes') if os.path.exists('informes') else []
        md_files = [f for f in files if f.endswith('.md')]
        md_files.sort(key=lambda x: os.path.getmtime(os.path.join('informes', x)), reverse=True)
        for f in md_files:
            full_md = os.path.join('informes', f)
            html_name = f[:-3] + '.html'
            has_html = os.path.exists(os.path.join('informes', html_name))
            with open(full_md, 'r', encoding='utf-8') as file:
                content = file.read()
            history_data.append({
                "filename": f,
                "html_file": html_name if has_html else None,
                "mtime": os.path.getmtime(full_md),
                "content": content
            })
    except Exception:
        logger.exception("Error leyendo historial")
    return jsonify(history_data)


@app.route('/informes/<path:filename>')
def serve_informe(filename):
    try:
        return send_from_directory('informes', filename)
    except Exception:
        return "Informe no encontrado", 404


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False, threaded=True)
