
"""Ciclo de iniciativa y decisiones en un laboratorio simulado."""

from collections import deque
from uuid import uuid4

from .models import Task


ORDER = [
    "Reconocimiento",
    "Exploracion",
    "APIs",
    "Vulnerabilidades",
    "Autenticacion",
    "Configuracion",
    "Validacion",
    "Inteligencia",
]

CAPABILITIES = {
    "Reconocimiento": "recon",
    "Exploracion": "exploration",
    "APIs": "api",
    "Vulnerabilidades": "security",
    "Autenticacion": "auth",
    "Configuracion": "config",
    "Validacion": "validation",
    "Inteligencia": "intelligence",
}


def _handler(role):
    def execute(task, context):
        findings = context.setdefault("findings", {})
        decisions = context.setdefault("decisions", [])

        if role == "Reconocimiento":
            result = {
                "assets": ["entrada", "pasillo", "archivo", "salida"],
                "connections_found": True,
                "observation": "Entorno identificado",
            }

        elif role == "Exploracion":
            # Simulación: una ruta está bloqueada y se busca otra.
            result = {
                "blocked_route": "entrada -> tunel_cerrado",
                "alternative_route": [
                    "entrada", "archivo", "deposito", "salida"
                ],
                "goal_reachable": True,
                "observation": "Ruta alternativa encontrada",
            }

        elif role == "APIs":
            result = {
                "endpoints": [
                    "GET /api/status",
                    "GET /api/items",
                ],
                "observation": "Interfaces simuladas identificadas",
            }

        elif role == "Vulnerabilidades":
            result = {
                "checks": ["configuración", "transporte", "exposición"],
                "exploitation_performed": False,
                "observation": "Evaluación simulada sin explotación",
            }

        elif role == "Autenticacion":
            result = {
                "login_required": True,
                "mfa_enabled": False,
                "observation": "Modelo de acceso simulado analizado",
            }

        elif role == "Configuracion":
            result = {
                "debug_enabled": False,
                "secure_transport": True,
                "observation": "Parámetros simulados revisados",
            }

        elif role == "Validacion":
            required = [
                "Reconocimiento", "Exploracion", "APIs",
                "Vulnerabilidades", "Autenticacion", "Configuracion",
            ]
            missing = [name for name in required if name not in findings]
            result = {
                "missing_analyses": missing,
                "route_verified": (
                    findings.get("Exploracion", {}).get("goal_reachable")
                    is True
                ),
                "valid": not missing and (
                    findings.get("Exploracion", {}).get("goal_reachable")
                    is True
                ),
                "observation": "Resultados contrastados",
            }

        elif role == "Inteligencia":
            validation = findings.get("Validacion", {})
            result = {
                "analyses_received": len(findings),
                "objective_achieved": validation.get("valid") is True,
                "conclusion": (
                    "Objetivo alcanzado en el laboratorio"
                    if validation.get("valid") is True
                    else "Objetivo todavía no verificado"
                ),
            }

        else:
            raise ValueError("Tentáculo desconocido: " + role)

        findings[role] = result
        decisions.append({
            "agent": role,
            "observation": result.get("observation", result.get("conclusion")),
            "decision": "resultado compartido con el cerebro",
        })

        return result

    return execute


def _task(role, audit_id):
    return Task(
        kind=CAPABILITIES[role],
        target="laboratorio-autonomo",
        payload={
            "objective": "Investigar el entorno y verificar el objetivo",
            "role": role,
        },
        audit_id=audit_id,
    )


def run_autonomous_lab(engine, max_steps=12):
    """El cerebro decide dinámicamente qué tentáculo actúa después."""

    audit_id = str(uuid4())
    agents = engine.brain.agents
    original_handlers = {
        name: agent.handler for name, agent in agents.items()
    }

    for name in ORDER:
        if name not in agents:
            raise RuntimeError("Falta el tentáculo: " + name)

    context = {
        "audit_id": audit_id,
        "mode": "autonomous_simulation",
        "scope": "laboratorio-autonomo",
        "findings": {},
        "decisions": [],
    }

    queue = deque(["Reconocimiento"])
    scheduled = {"Reconocimiento"}
    completed = []
    trace = []
    errors = []

    for name in ORDER:
        agents[name].handler = _handler(name)

    try:
        while queue and len(completed) < max_steps:
            role = queue.popleft()
            task = _task(role, audit_id)
            agent = engine.brain.choose(task)

            if agent is None:
                errors.append("No hay agente compatible: " + role)
                continue

            response = agent.execute(task, context)

            if response.get("status") != "completed":
                errors.append("Falló el tentáculo: " + role)
                continue

            completed.append(role)
            trace.append({
                "step": len(completed),
                "agent": role,
                "status": response["status"],
            })

            # El cerebro decide el siguiente trabajo según lo descubierto.
            discovered = set(context["findings"])

            if role == "Reconocimiento":
                candidates = ["Exploracion", "APIs"]

            elif role in ("Exploracion", "APIs"):
                candidates = (
                    ["Vulnerabilidades", "Autenticacion", "Configuracion"]
                    if {"Exploracion", "APIs"}.issubset(discovered)
                    else []
                )

            elif role in (
                "Vulnerabilidades", "Autenticacion", "Configuracion"
            ):
                candidates = (
                    ["Validacion"]
                    if {
                        "Vulnerabilidades",
                        "Autenticacion",
                        "Configuracion",
                    }.issubset(discovered)
                    else []
                )

            elif role == "Validacion":
                candidates = ["Inteligencia"]

            else:
                candidates = []

            for candidate in candidates:
                if candidate not in scheduled:
                    queue.append(candidate)
                    scheduled.add(candidate)
                    context["decisions"].append({
                        "after": role,
                        "next": candidate,
                        "reason": "Necesidad detectada en los resultados",
                    })

        validation = context["findings"].get("Validacion", {})
        intelligence = context["findings"].get("Inteligencia", {})

        success = (
            not errors
            and len(completed) == 8
            and validation.get("valid") is True
            and intelligence.get("objective_achieved") is True
        )

        return {
            "status": "completed" if success else "partial",
            "audit_id": audit_id,
            "environment": "laboratorio_simulado",
            "steps": len(completed),
            "agents_participated": completed,
            "trace": trace,
            "decisions": context["decisions"],
            "findings": context["findings"],
            "errors": errors,
            "objective_achieved": success,
            "pending": list(queue),
        }

    finally:
        for name, handler in original_handlers.items():
            agents[name].handler = handler
