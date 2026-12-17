
from uuid import uuid4


ROLES = {
    "Reconocimiento": {
        "finding": "Entorno simulado identificado",
        "evidence": "Inventario ficticio de componentes",
    },
    "Exploracion": {
        "finding": "Conexiones del entorno identificadas",
        "evidence": "Grafo ficticio de rutas",
    },
    "APIs": {
        "finding": "Interfaces simuladas identificadas",
        "evidence": "Catálogo ficticio de endpoints",
    },
    "Vulnerabilidades": {
        "finding": "Evaluación simulada completada",
        "evidence": "Comprobaciones ficticias sin explotación",
    },
    "Autenticacion": {
        "finding": "Flujo de acceso simulado analizado",
        "evidence": "Modelo ficticio de autenticación",
    },
    "Configuracion": {
        "finding": "Parámetros simulados revisados",
        "evidence": "Configuración ficticia del laboratorio",
    },
    "Validacion": {
        "finding": "Resultados simulados contrastados",
        "evidence": "Verificación ficticia de observaciones",
    },
    "Inteligencia": {
        "finding": "Hallazgos relacionados",
        "evidence": "Síntesis de los resultados compartidos",
    },
}


def make_lab_handler(role):
    if role not in ROLES:
        raise ValueError("Tentáculo desconocido: " + role)

    def handler(task, context):
        shared = context.setdefault("shared_findings", [])
        previous_count = len(shared)

        previous_findings = [
            item["finding"] for item in shared
        ]

        profile = ROLES[role]

        finding = {
            "agent": role,
            "kind": task.kind,
            "finding": profile["finding"],
            "evidence": profile["evidence"],
            "based_on": previous_findings,
        }

        # Compartir el hallazgo con los siguientes tentáculos.
        shared.append(finding)

        return {
            "environment": "laboratorio_colaborativo_simulado",
            "agent": role,
            "finding": finding,
            "previous_findings_received": previous_count,
            "shared_findings_total": len(shared),
            "collaboration": True,
        }

    return handler


def new_collaboration_id():
    return str(uuid4())
