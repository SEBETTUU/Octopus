from dataclasses import dataclass, field
from typing import Any


TENTACLE_FAMILIES = {
    "Reconocimiento": ["recon"],
    "Exploracion": ["exploration"],
    "APIs": ["api"],
    "Autenticacion": ["auth"],
    "Configuracion": ["config"],
    "Vulnerabilidades": ["security"],
    "Validacion": ["validation"],
    "Inteligencia": ["intelligence"],
}


CAPABILITY_CATALOG = {
    "recon": {
        "id": "recon.surface_discovery",
        "family": "Reconocimiento",
        "states": ["ADHERIR", "SONDEAR", "REINVESTIGAR"],
        "inputs": ["target", "scope"],
        "outputs": ["assets", "services", "evidence"],
        "cost": "medium",
        "risk": "low",
        "success_condition": "superficie autorizada inventariada",
        "can_trigger": ["exploration", "api", "config"],
    },
    "exploration": {
        "id": "exploration.web_mapping",
        "family": "Exploracion",
        "states": ["SONDEAR", "REINVESTIGAR"],
        "inputs": ["url", "scope", "known_assets"],
        "outputs": ["pages", "links", "forms", "endpoints"],
        "cost": "medium",
        "risk": "low",
        "success_condition": "mapa web reproducible",
        "can_trigger": ["api", "auth", "security"],
    },
    "api": {
        "id": "api.surface_analysis",
        "family": "APIs",
        "states": ["SONDEAR", "EVALUAR", "REINVESTIGAR"],
        "inputs": ["url", "documentation", "endpoints"],
        "outputs": ["endpoints", "methods", "parameters", "evidence"],
        "cost": "medium",
        "risk": "low",
        "success_condition": "inventario de API documentado",
        "can_trigger": ["auth", "security", "validation"],
    },
    "auth": {
        "id": "auth.session_analysis",
        "family": "Autenticacion",
        "states": ["SONDEAR", "EVALUAR", "REINVESTIGAR"],
        "inputs": ["url", "session", "http_response"],
        "outputs": ["session_observations", "findings", "evidence"],
        "cost": "medium",
        "risk": "medium",
        "success_condition": "comportamiento de autenticacion documentado",
        "can_trigger": ["exploration", "api", "validation"],
    },
    "config": {
        "id": "config.security_review",
        "family": "Configuracion",
        "states": ["SONDEAR", "EVALUAR"],
        "inputs": ["url", "http_response", "tls"],
        "outputs": ["configuration_findings", "evidence"],
        "cost": "low",
        "risk": "low",
        "success_condition": "configuracion evaluada",
        "can_trigger": ["security", "validation"],
    },
    "security": {
        "id": "security.candidate_detection",
        "family": "Vulnerabilidades",
        "states": ["EVALUAR", "CONSOLIDAR", "REINVESTIGAR"],
        "inputs": ["surface_map", "observations"],
        "outputs": ["hypotheses", "raw_evidence"],
        "cost": "high",
        "risk": "medium",
        "success_condition": "hipotesis respaldada por evidencia inicial",
        "can_trigger": ["validation", "intelligence"],
    },
    "validation": {
        "id": "validation.finding_verification",
        "family": "Validacion",
        "states": ["EVALUAR", "CONSOLIDAR"],
        "inputs": ["hypothesis", "raw_evidence"],
        "outputs": ["verdict", "confidence", "severity", "evidence"],
        "cost": "medium",
        "risk": "medium",
        "success_condition": "hipotesis confirmada, descartada o inconclusa",
        "can_trigger": ["security", "intelligence"],
    },
    "intelligence": {
        "id": "intelligence.correlation",
        "family": "Inteligencia",
        "states": ["CONSOLIDAR", "REINVESTIGAR", "SALIR"],
        "inputs": ["findings", "evidence", "history"],
        "outputs": ["relationships", "priorities", "next_hypotheses"],
        "cost": "medium",
        "risk": "low",
        "success_condition": "hallazgos correlacionados y prioridades justificadas",
        "can_trigger": ["recon", "exploration", "api", "security"],
    },
}


@dataclass
class CapabilityResult:
    status: str
    findings: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    confidence: float = 0.0
    requests_used: int = 0
    duration_ms: int = 0
    next_hypotheses: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "status": self.status,
            "findings": self.findings,
            "evidence": self.evidence,
            "confidence": max(0.0, min(1.0, float(self.confidence))),
            "requests_used": self.requests_used,
            "duration_ms": self.duration_ms,
            "next_hypotheses": self.next_hypotheses,
            "limitations": self.limitations,
            "details": self.details,
        }


class CapabilityRegistry:
    """Contratos y ejecutores registrados para los ocho tentaculos."""

    def __init__(self):
        self.handlers = {}

    def register(self, kind, handler):
        if kind not in CAPABILITY_CATALOG:
            raise ValueError("Capacidad desconocida: " + str(kind))

        if not callable(handler):
            raise TypeError("El ejecutor debe ser invocable.")

        self.handlers[kind] = handler

        return {
            "status": "registered",
            "kind": kind,
            "capability_id": CAPABILITY_CATALOG[kind]["id"],
        }

    def get_contract(self, kind):
        definition = CAPABILITY_CATALOG.get(kind)
        if definition is None:
            return None

        return {
            **definition,
            "kind": kind,
            "requires_authorization": True,
            "implementation_status": (
                "implemented" if kind in self.handlers else "planned"
            ),
        }

    def describe(self):
        result = []

        for name, kinds in TENTACLE_FAMILIES.items():
            capabilities = [self.get_contract(kind) for kind in kinds]
            result.append({
                "tentacle": name,
                "capabilities": capabilities,
                "implemented": sum(
                    item["implementation_status"] == "implemented"
                    for item in capabilities
                ),
                "declared": len(capabilities),
            })

        return {
            "tentacles": result,
            "total_tentacles": len(TENTACLE_FAMILIES),
            "total_capabilities": len(CAPABILITY_CATALOG),
            "registered_executors": len(self.handlers),
        }
