from .models import Task


class Agent:
    def __init__(self, name, capabilities, handler=None):
        self.name = name
        self.capabilities = set(capabilities)
        self.handler = handler
        self.nervous_system = None
        self.memory = None
        self.completed = 0
        self.observations = []

    def connect_nervous_system(self, nervous_system):
        self.nervous_system = nervous_system

    def connect_memory(self, memory):
        self.memory = memory

    def send_message(self, recipient, body, context=None):
        if self.nervous_system is None:
            raise RuntimeError("Sistema nervioso no conectado")

        context = context or {}

        return self.nervous_system.send(
            self.name,
            recipient,
            body,
            mission_id=context.get("audit_id")
        )

    def receive_messages(self, limit=20):
        if self.nervous_system is None:
            return []

        return self.nervous_system.receive(self.name, limit)

    def _remember(self, task, context, outcome, details):
        if self.memory is None:
            return None

        context = context or {}
        payload = getattr(task, "payload", {}) or {}

        try:
            return self.memory.record(
                outcome=outcome,
                audit_id=(
                    getattr(task, "audit_id", None)
                    or context.get("audit_id")
                ),
                agent=self.name,
                kind=task.kind,
                target=task.target,
                strategy=(
                    context.get("strategy")
                    or payload.get("strategy", "")
                ),
                details={
                    "task": task.to_dict(),
                    **details
                }
            )
        except Exception as exc:
            return {"memory_error": str(exc)}

    def execute(self, task, context=None):
        context = context or {}

        if task.kind not in self.capabilities:
            return {
                "status": "unsupported",
                "agent": self.name
            }

        if self.handler is None:
            return {
                "status": "planned",
                "agent": self.name,
                "task": task.to_dict()
            }

        try:
            result = self.handler(task, context)
            self.completed += 1

            memory_id = self._remember(
                task,
                context,
                "completed",
                {"result": result}
            )

            response = {
                "status": "completed",
                "agent": self.name,
                "result": result
            }

            if memory_id is not None:
                response["memory_id"] = memory_id

            return response

        except Exception as exc:
            memory_id = self._remember(
                task,
                context,
                "failed",
                {"error": str(exc)}
            )

            response = {
                "status": "failed",
                "agent": self.name,
                "error": str(exc)
            }

            if memory_id is not None:
                response["memory_id"] = memory_id

            return response

    def stats(self):
        return {
            "name": self.name,
            "capabilities": sorted(self.capabilities),
            "completed": self.completed,
            "memory_connected": self.memory is not None
        }
