from uuid import uuid4

from .brain import Brain
from .react_mixin import ReactMixin
from .agent import Agent
from .nervous_system import NervousSystem
from .mission_planner import MissionPlanner
from .experience_memory import ExperienceMemory
from .models import Task
from .exploration_lab import (
    explore_node,
    plan_next_explorations,
)
# Importación limpia de todas las herramientas
from .real_handlers import (
    real_recon, real_api, real_security, real_exploration,
    real_validation, real_intelligence, real_config, real_auth,
    real_network, real_subdomain, real_discovery, real_probe,
    real_intrusion, real_fuzzing, real_waf_bypass,
    real_vulnerability_scan, real_nmap, real_subdomain_takeover,
    real_origin_ip_discovery, real_api_discovery
)
from .evolved_tools import real_evolved_tool

TENTACLES = {
    "Reconocimiento": ["recon", "origin_ip_discovery"],
    "Exploracion": ["exploration", "probe", "discovery", "api_discovery"],
    "APIs": ["api", "network", "subdomain", "nmap", "subdomain_takeover", "evolved_tool"],
    "Vulnerabilidades": ["security", "vulnerability_scan", "fuzzing", "waf_bypass"],
    "Autenticacion": ["auth", "intrusion"],
    "Configuracion": ["config"],
    "Validacion": ["validation"],
    "Inteligencia": ["intelligence"],
}


class OctopusEngine(ReactMixin):
    def __init__(self, db_path="octopus.db"):
        self.nervous_system = NervousSystem(
            db_path.replace(".db", "_nervous.db")
        )

        self.memory = ExperienceMemory(
            db_path.replace(".db", "_memory.db")
        )

        self.brain = Brain(self.nervous_system)
        self.brain.connect_memory(self.memory)

        for name, capabilities in TENTACLES.items():
            handler = explore_node if name == "Exploracion" else None
            agent = Agent(name, capabilities, handler=handler)
            agent.connect_memory(self.memory)
            self.brain.register(agent, max_steps=10)

        self.planner = MissionPlanner(self.brain)
        
        # Diccionario de herramientas reales
        self.real_handlers = {
            "recon": real_recon,
            "api": real_api,
            "security": real_security,
            "exploration": real_exploration,
            "validation": real_validation,
            "intelligence": real_intelligence,
            "config": real_config,
            "auth": real_auth,
            "network": real_network,
            "subdomain": real_subdomain,
            "discovery": real_discovery,
            "probe": real_probe,
            "intrusion": real_intrusion,
            "vulnerability_scan": real_vulnerability_scan,
            "fuzzing": real_fuzzing,
            "waf_bypass": real_waf_bypass,
            "nmap": real_nmap,
            "subdomain_takeover": real_subdomain_takeover,
            "evolved_tool": real_evolved_tool,
            "origin_ip_discovery": real_origin_ip_discovery,
            "api_discovery": real_api_discovery,
        }
        
        self.brain.agents["Reconocimiento"].handler = real_recon

        exploration_controller = self.brain.controllers["Exploracion"]
        exploration_controller.planner = plan_next_explorations

    def plan(self, objective, target=""):
        plan = self.planner.plan(objective, target)
        return self.brain.apply_learning_to_plan(plan)

    def run_ai_mission(self, objective, target="laboratorio-autorizado", approved=False):
        plan = self.plan_with_ai(objective, target)
        if not isinstance(plan, dict):
            raise TypeError("El plan de IA no tiene el formato esperado.")

        tasks = plan.get("tasks", [])
        audit_id = plan.get("audit_id")

        # Política conservadora de ejecución.
        # Solo se admiten capacidades de análisis no intrusivo.
        safe_kinds = set(self.real_handlers.keys())

        tasks = [task for task in tasks if isinstance(task, Task) and task.kind in safe_kinds]

        # FORZAR TAREA DE INTELIGENCIA AL FINAL
        has_intel = any(getattr(t, "kind", "") == "intelligence" for t in tasks if isinstance(t, Task))
        if not has_intel:
            tasks.append(Task(
                kind="intelligence",
                target=target,
                payload={"objective": "Generar informe de síntesis con los hallazgos"},
                audit_id=audit_id
            ))

        if not approved:
            return {
                "status": "awaiting_review",
                "audit_id": audit_id,
                "requires_user_review": True,
                "task_count": len(tasks),
                "plan": plan,
                "execution": None,
            }

        if not audit_id:
            raise ValueError("El plan no contiene un identificador de auditoría.")

        for task in tasks:
            if not isinstance(task, Task):
                raise TypeError("El plan contiene una tarea no válida.")
            if task.audit_id and task.audit_id != audit_id:
                raise ValueError("Una tarea pertenece a otra auditoría.")
            task.audit_id = audit_id

        mission = self.brain.coordinator.run_ai_plan(
            tasks,
            context={
                "audit_id": audit_id,
                "objective": objective,
                "target": target,
                "approved": True,
            },
            handlers=self.real_handlers,
        )

        return {
            "status": mission["status"],
            "audit_id": audit_id,
            "requires_user_review": True,
            "plan": {
                "reasoning_summary": plan.get("reasoning_summary"),
                "success_criteria": plan.get("success_criteria"),
                "task_count": len(tasks),
            },
            "execution": mission,
        }

    def plan_with_ai(self, objective, target="laboratorio-autorizado"):
        from .ai_bridge import plan_with_ai
        
        learning_context = ""
        if self.memory is not None:
            try:
                past_experiences = self.memory.recall(limit=10)
                if past_experiences:
                    learning_context = "\n\n[CONOCIMIENTO PREVIO]: Basándote en tus misiones pasadas, ten en cuenta esto:\n"
                    for exp in past_experiences:
                        if exp.get('outcome') == 'completed':
                            learning_context += f"- El ataque {exp.get('kind')} contra {exp.get('target')} funcionó.\n"
            except Exception:
                pass
                
        augmented_objective = objective + learning_context
        return plan_with_ai(augmented_objective, target)

    def run_autonomous_lab(self, max_steps=12):
        """Ejecuta exclusivamente el laboratorio autónomo simulado."""
        from .autonomous_cycle import run_autonomous_lab

        return run_autonomous_lab(self, max_steps=max_steps)


    # [FUNCIÓN REACT INSERTADA POR SCRIPT]

    def stats(self):
        return self.brain.stats()
