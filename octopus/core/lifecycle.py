from datetime import datetime, timezone


STATES = (
    "ADHERIR",
    "SONDEAR",
    "EVALUAR",
    "CONSOLIDAR",
    "REINVESTIGAR",
    "SALIR",
)

TRANSITIONS = {
    "ADHERIR": {"SONDEAR", "SALIR"},
    "SONDEAR": {"EVALUAR", "CONSOLIDAR", "REINVESTIGAR", "SALIR"},
    "EVALUAR": {"SONDEAR", "CONSOLIDAR", "REINVESTIGAR", "SALIR"},
    "CONSOLIDAR": {"SONDEAR", "EVALUAR", "REINVESTIGAR", "SALIR"},
    "REINVESTIGAR": {"SONDEAR", "EVALUAR", "CONSOLIDAR", "SALIR"},
    "SALIR": {"REINVESTIGAR"},
}


class MissionLifecycle:
    """Gestiona estados, transiciones y reapertura de investigaciones."""

    def __init__(self):
        self.missions = {}

    def start(self, mission_id):
        if not mission_id:
            raise ValueError("Se necesita un identificador de mision.")

        if mission_id in self.missions:
            return self.get(mission_id)

        record = {
            "mission_id": mission_id,
            "state": "ADHERIR",
            "history": [{
                "state": "ADHERIR",
                "reason": "inicio de mision",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }],
        }

        self.missions[mission_id] = record
        return self.get(mission_id)

    def transition(self, mission_id, next_state, reason, evidence_ref=None):
        if next_state not in STATES:
            raise ValueError("Estado desconocido: " + str(next_state))

        if mission_id not in self.missions:
            self.start(mission_id)

        record = self.missions[mission_id]
        current = record["state"]

        if next_state == current:
            return self.get(mission_id)

        if next_state not in TRANSITIONS[current]:
            raise ValueError(
                "Transicion no permitida: "
                + current + " -> " + next_state
            )

        event = {
            "state": next_state,
            "previous_state": current,
            "reason": str(reason),
            "evidence_ref": evidence_ref,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        record["state"] = next_state
        record["history"].append(event)

        return self.get(mission_id)

    def get(self, mission_id):
        record = self.missions.get(mission_id)
        if record is None:
            return None

        return {
            "mission_id": record["mission_id"],
            "state": record["state"],
            "history": list(record["history"]),
            "reentrant": any(
                event.get("previous_state") == "SALIR"
                or event.get("state") == "REINVESTIGAR"
                for event in record["history"]
            ),
        }
