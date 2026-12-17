import uuid
from .models import Task


class MissionPlanner:
    def __init__(self, brain):
        self.brain = brain

    def plan(self, objective, target=""):
        audit_id = str(uuid.uuid4())
        text = objective.lower()

        mapping = {
            "recon": ["recon", "descubrir", "investigar"],
            "exploration": ["explorar", "rutas", "enlaces"],
            "api": ["api", "interfaz"],
            "security": ["seguridad", "vulnerabilidad"],
            "auth": ["autenticación", "sesión"],
            "config": ["configuración"],
            "validation": ["verificar", "validar"],
            "intelligence": ["analizar", "relacionar"]
        }

        selected = [
            kind for kind, words in mapping.items()
            if any(word in text for word in words)
        ]

        if not selected:
            selected = ["intelligence"]

        tasks = [
            Task(
                kind=kind,
                target=target,
                payload={"objective": objective},
                audit_id=audit_id
            )
            for kind in selected
        ]

        return {
            "objective": objective,
            "target": target,
            "audit_id": audit_id,
            "tasks": tasks
        }
