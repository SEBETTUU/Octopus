from .models import Task


class AutonomyController:
    def __init__(self, agent, planner=None,
                 max_steps=10, scope_check=None):

        self.agent = agent
        self.planner = planner
        self.max_steps = max(1, int(max_steps))
        self.scope_check = scope_check
        self.decisions = 0

    def run(self, initial_task, context=None):
        context = dict(context or {})
        pending = [initial_task]
        results = []
        blocked = []
        errors = []
        seen = set()
        steps = 0

        while pending and steps < self.max_steps:
            task = pending.pop(0)

            if task.key() in seen:
                continue

            seen.add(task.key())

            if task.kind not in self.agent.capabilities:
                blocked.append({
                    "task": task.to_dict(),
                    "reason": "Capacidad no autorizada"
                })
                continue

            if self.scope_check and not self.scope_check(task.target):
                blocked.append({
                    "task": task.to_dict(),
                    "reason": "Fuera del alcance permitido"
                })
                continue

            result = self.agent.execute(task, context)
            results.append(result)
            steps += 1
            self.decisions += 1

            if result["status"] == "failed":
                errors.append(result)

            if self.planner:
                try:
                    proposals = self.planner(task, result, context) or []

                    for proposal in proposals:
                        if isinstance(proposal, Task):
                            child = proposal
                        else:
                            child = Task(
                                kind=proposal["kind"],
                                target=proposal.get("target", task.target),
                                payload=proposal.get("payload", {}),
                                priority=proposal.get("priority", 5),
                                audit_id=task.audit_id,
                                depth=task.depth + 1,
                                parent_id=task.id
                            )

                        if child.audit_id != task.audit_id:
                            blocked.append({
                                "task": child.to_dict(),
                                "reason": "Mision incompatible"
                            })
                            continue

                        pending.append(child)

                except Exception as exc:
                    errors.append({"error": str(exc)})

        if pending:
            status = "limit_reached"
        elif errors and not results:
            status = "failed"
        elif errors or blocked:
            status = "partial"
        elif results:
            status = "completed"
        else:
            status = "empty"

        return {
            "status": status,
            "steps": steps,
            "results": results,
            "pending": [t.to_dict() for t in pending],
            "blocked": blocked,
            "errors": errors
        }
