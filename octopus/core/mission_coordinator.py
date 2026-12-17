class MissionCoordinator:
    def __init__(self, brain):
        self.brain = brain
        self.history = []

    def run(self, tasks, context=None):
        context = dict(context or {})
        results = []

        for task in tasks:
            agent = self.brain.choose(task)

            if agent is None:
                results.append({
                    "status": "unassigned",
                    "task": task.to_dict()
                })
                continue

            controller = self.brain.controllers.get(agent.name)

            if controller:
                result = controller.run(task, context)
            else:
                result = agent.execute(task, context)

            results.append({
                "task_id": task.id,
                "agent": agent.name,
                **result
            })

        statuses = [r.get("status") for r in results]

        if statuses and all(s == "completed" for s in statuses):
            status = "completed"
        elif any(s in ("completed", "partial") for s in statuses):
            status = "partial"
        else:
            status = "incomplete"

        mission = {
            "status": status,
            "audit_id": context.get("audit_id"),
            "results": results
        }

        self.history.append(mission)
        return mission


    def run_ai_plan(self, tasks, context=None, handlers=None):
        """
        Despacha tareas de IA únicamente a ejecutores reales registrados.
        No utiliza los handlers de laboratorio ni AutonomyController.
        """
        context = dict(context or {})
        handlers = dict(handlers or {})
        results = []

        for task in tasks:
            agent = self.brain.choose(task)

            if agent is None:
                results.append({
                    "task_id": getattr(task, "id", None),
                    "status": "unassigned",
                    "kind": getattr(task, "kind", None),
                })
                continue

            handler = handlers.get(task.kind)

            if handler is None:
                results.append({
                    "task_id": task.id,
                    "kind": task.kind,
                    "agent": agent.name,
                    "status": "unsupported",
                    "reason": "No hay ejecutor real registrado para esta capacidad."
                })
                continue

            try:
                result = handler(task, context)

                memory_id = agent._remember(
                    task,
                    context,
                    "completed",
                    {"result": result, "execution": "registered_real_handler"}
                )
                                                                
                item = {
                    "task_id": task.id,
                    "kind": task.kind,
                    "agent": agent.name,
                    "status": "completed",
                    "result": result,
                    "evidence": result,
                }

                if memory_id is not None:                              
                    item["memory_id"] = memory_id

                # Compartir hallazgos con el resto de la misión
                if "previous_findings" not in context:
                    context["previous_findings"] = []
                context["previous_findings"].append({
                    "agent": agent.name,
                    "kind": task.kind,
                    "data": result
                })

                results.append(item)

            except Exception as exc:
                memory_id = agent._remember(
                    task,                                              
                    context,
                    "failed",
                    {"error": str(exc)}                            
                )

                item = {
                    "task_id": task.id,
                    "kind": task.kind,
                    "agent": agent.name,
                    "status": "failed",
                    "error": str(exc),
                }

                if memory_id is not None:
                    item["memory_id"] = memory_id
                
                # Compartir errores con el resto de la misión
                if "previous_findings" not in context:
                    context["previous_findings"] = []
                context["previous_findings"].append({
                    "agent": agent.name,
                    "kind": task.kind,
                    "data": {"status": "failed", "error": str(exc)}
                })

                results.append(item)

        statuses = [item["status"] for item in results]

        if statuses and all(status == "completed" for status in statuses):
            mission_status = "completed"
        elif any(status == "completed" for status in statuses):
            mission_status = "partial"
        else:                                                  
            mission_status = "incomplete"

        mission = {
            "status": mission_status,
            "audit_id": context.get("audit_id"),
            "execution_mode": "registered_real_handlers_only",
            "total_tasks": len(results),
            "completed": statuses.count("completed"),
            "unsupported": statuses.count("unsupported"),
            "failed": statuses.count("failed"),
            "unassigned": statuses.count("unassigned"),
            "results": results,
        }

        self.history.append(mission)
        return mission
