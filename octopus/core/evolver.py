import os
import ast
import re
import requests

def evolve_new_skill(instruction):
    """Pide a la IA que escriba una nueva herramienta y la inyecta en el sistema."""
    base = os.environ.get("OCTOPUS_AI_BASE_URL", "").strip().rstrip("/")
    model = os.environ.get("OCTOPUS_AI_MODEL", "").strip()
    key = os.environ.get("OCTOPUS_AI_API_KEY", "").strip()

    system = """
Eres el módulo de auto-evolución de OCTOPUS. 
Tu tarea es escribir UNA sola función en Python que realice la acción solicitada.
La función DEBE llamarse exactamente 'real_evolved_tool' y recibir dos parámetros: (task, context).
Debe devolver un diccionario con la clave "status": "success" y los datos recolectados.
Usa la librería 'requests' o 'session' (ya está definida globalmente en el archivo) para hacer peticiones HTTP.
NO uses 'print'. NO uses 'os.system'. NO uses 'subprocess' (a menos que sea estrictamente necesario).
Devuelve ÚNICAMENTE el código Python de la función, sin explicaciones ni bloques de markdown.
"""
    user = f"Instrucción para la nueva habilidad: {instruction}"

    try:
        payload = {
            "model": model,
            "temperature": 0.2,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]
        }
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
        
        req = requests.post(base + "/chat/completions", json=payload, headers=headers, timeout=45)
        req.raise_for_status()
        new_code = req.json()["choices"][0]["message"]["content"]

        # Limpiar el código de posibles bloques markdown
        new_code = re.sub(r"```python", "", new_code)
        new_code = re.sub(r"```", "", new_code).strip()

        # 1. Validar que el código es sintácticamente correcto (AST)
        try:
            ast.parse(new_code)
        except SyntaxError as e:
            return {"status": "error", "message": f"La IA generó código inválido: {e}"}

        # 2. Validar que no haya código malicioso obvio
        if "os.system" in new_code or "eval(" in new_code:
            return {"status": "error", "message": "Código bloqueado por seguridad (contiene os.system o eval)."}

        # 3. Inyectar en real_handlers.py
        handlers_path = os.path.join(os.path.dirname(__file__), "real_handlers.py")
        with open(handlers_path, "r") as f:
            current_code = f.read()

        if "def real_evolved_tool" in current_code:
            return {"status": "error", "message": "La herramienta ya existe. Pide una nueva."}

        # Añadir la función al final del archivo
        with open(handlers_path, "a") as f:
            f.write("\n\n" + new_code + "\n")

        # 4. Registrar en engine.py
        engine_path = os.path.join(os.path.dirname(__file__), "engine.py")
        with open(engine_path, "r") as f:
            engine_code = f.read()

        if "real_evolved_tool" not in engine_code:
            # Añadir al import
            engine_code = engine_code.replace(
                "from .real_handlers import",
                "from .real_handlers import real_evolved_tool,"
            )
            # Añadir al diccionario
            engine_code = engine_code.replace(
                '"vulnerability_scan": real_vulnerability_scan,',
                '"vulnerability_scan": real_vulnerability_scan,\n            "evolved_tool": real_evolved_tool,'
            )

        with open(engine_path, "w") as f:
            f.write(engine_code)

        return {
            "status": "success",
            "message": "¡Habilidad aprendida e inyectada con éxito! Reinicia el servidor para usarla.",
            "code": new_code
        }

    except Exception as e:
        return {"status": "error", "message": str(e)}
