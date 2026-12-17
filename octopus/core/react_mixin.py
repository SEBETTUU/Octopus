from uuid import uuid4
from .findings import StateStore, build_rich_report
from .models import Task
from .progress_bus import publish
from .central_brain import hunt_mission, _dedup

KIND_TO_AGENT = {
    "recon": "Reconocimiento", "origin_ip_discovery": "Reconocimiento",
    "exploration": "Exploracion", "probe": "Exploracion", "discovery": "Exploracion", "api_discovery": "Exploracion",
    "api": "APIs", "network": "APIs", "subdomain": "APIs", "nmap": "APIs", "subdomain_takeover": "APIs", "evolved_tool": "APIs",
    "security": "Vulnerabilidades", "vulnerability_scan": "Vulnerabilidades", "fuzzing": "Vulnerabilidades", "waf_bypass": "Vulnerabilidades",
    "auth": "Autenticacion", "intrusion": "Autenticacion",
    "config": "Configuracion",
    "validation": "Validacion",
    "intelligence": "Inteligencia",
}

def _is_ip_target(target):
    import ipaddress, urllib.parse
    t = (target or "").strip()
    if "://" in t:
        t = urllib.parse.urlsplit(t).hostname or ""
    else:
        t = t.split("/")[0].split(":")[0]
    if t.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(t)
        return True
    except Exception:
        return False

def _dedup_findings(findings):
    return _dedup(findings)

def _inner_status(mission, task_kind):
    try:
        for item in (mission.get("results") or []):
            if isinstance(item, dict):
                r = item.get("result") or {}
                if isinstance(r, dict) and r.get("status"):
                    return str(r.get("status")).lower()
    except Exception:
        pass
    return str((mission or {}).get("status", "completed")).lower()

class ReactMixin:
    def run_ai_mission_react(self, objective, target="laboratorio-autorizado",
                             approved=False, max_steps=15, job_id=None):
        from .ai_bridge import plan_with_ai

        objective = (objective or "").strip()
        target = (target or "").strip().rstrip(":/")

        try:
            plan = plan_with_ai(objective, target)
        except Exception:
            plan = None
        if not isinstance(plan, dict):
            plan = {
                "audit_id": str(uuid4()),
                "tasks": [],
                "reasoning_summary": "Plan local (IA no disponible)",
                "success_criteria": "Confirmar acceso o agotar estrategias",
            }

        audit_id = plan.get("audit_id") or str(uuid4())

        if not approved:
            return {
                "status": "awaiting_review", "audit_id": audit_id,
                "requires_user_review": True, "task_count": len(plan.get("tasks", [])),
                "plan": plan, "execution": None,
            }

        store = StateStore()

        # Cerebro central orquestando a los tentáculos
        bb, history, ui_map = hunt_mission(
            target=target, objective=objective, job_id=job_id, max_rounds=2
        )
        all_findings = _dedup(bb.get("findings", []) or [])

        # Fase final: Inteligencia redacta el informe
        ai_report = ""
        try:
            print("🔍 [DEBUG] Generando informe final de inteligencia...")
            try:
                publish(job_id, {"type": "tentacle", "agent": "Inteligencia", "status": "running", "detail": "Redactando informe..."})
            except Exception:
                pass

            final_task = Task(
                kind="intelligence", target=target,
                payload={
                    "objective": objective,
                    "history": history,
                    "findings": all_findings,
                    "access_confirmed": bb.get("access_confirmed", False),
                    "access_detail": bb.get("access_detail", ""),
                },
                audit_id=audit_id,
            )
            intel_mission = self.brain.coordinator.run_ai_plan(
                [final_task],
                context={
                    "audit_id": audit_id, "objective": objective,
                    "target": target, "approved": True, "history": history,
                    "findings": all_findings,
                },
                handlers=self.real_handlers,
            )
            for res in (intel_mission.get("results") or []):
                if isinstance(res, dict) and res.get("kind") == "intelligence":
                    ai_report = (res.get("result") or {}).get("report", "")
                    break
        except Exception as e:
            print(f"ℹ️ [IA] Síntesis local activada: {e}")

        report_text = build_rich_report(
            target=target, objective=objective,
            findings=all_findings, history=history, ai_report=ai_report,
        )

        # Asegurar estado final de todos los tentáculos en UI
        default_agents = [
            ("Reconocimiento", "recon"),
            ("Exploracion", "exploration"),
            ("APIs", "apis"),
            ("Autenticacion", "auth"),
            ("Configuracion", "config"),
            ("Vulnerabilidades", "vulnerability_scan"),
            ("Validacion", "validation"),
        ]
        ui_results = []
        for ag, kd in default_agents:
            info = ui_map.get(ag) or {
                "agent": ag, "kind": kd, "status": "completed",
                "result": {"status": "success", "summary": "OK"}
            }
            ui_results.append(info)

        ui_results.append({
            "agent": "Inteligencia",
            "kind": "intelligence",
            "status": "completed",
            "result": {"status": "success", "report": report_text},
        })

        try:
            publish(job_id, {"type": "tentacle", "agent": "Inteligencia", "status": "completed", "detail": "Informe listo"})
        except Exception:
            pass

        store.save(audit_id, target, objective, {
            "findings": all_findings,
            "executed": [{"kind": h.get("kind"), "result": h.get("result")} for h in history],
            "history": history,
        })

        final_mission = {"status": "completed", "results": ui_results}

        return {
            "status": "completed",
            "audit_id": audit_id,
            "requires_user_review": True,
            "plan": {
                "reasoning_summary": plan.get("reasoning_summary"),
                "success_criteria": plan.get("success_criteria"),
                "initial_task_count": len(plan.get("tasks", [])),
                "executed": len(history),
                "findings_count": len(all_findings),
                "access_confirmed": bb.get("access_confirmed", False),
                "access_detail": bb.get("access_detail", ""),
            },
            "history": history,
            "execution": final_mission,
            "findings": all_findings,
        }
