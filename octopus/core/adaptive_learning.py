from collections import defaultdict


class AdaptiveLearner:
    """
    Analiza experiencias registradas y compara la fiabilidad
    operativa de agentes y estrategias.
    """

    def __init__(self, memory):
        self.memory = memory

    def analyze(self, kind=None, limit=500):
        experiences = self.memory.recall(
            kind=kind,
            limit=limit
        )

        agents = defaultdict(
            lambda: {"completed": 0, "failed": 0, "other": 0}
        )
        strategies = defaultdict(
            lambda: {"completed": 0, "failed": 0, "other": 0}
        )

        for item in experiences:
            outcome = item.get("outcome", "other")
            agent = item.get("agent", "unknown")
            task_kind = item.get("kind", "general")
            strategy = item.get("strategy", "")

            if outcome not in ("completed", "failed"):
                category = "other"
            else:
                category = outcome

            agents[(agent, task_kind)][category] += 1

            if strategy:
                strategies[(task_kind, strategy)][category] += 1

        agent_report = []
        for (agent, task_kind), counts in agents.items():
            total = counts["completed"] + counts["failed"]

            agent_report.append({
                "agent": agent,
                "kind": task_kind,
                "completed": counts["completed"],
                "failed": counts["failed"],
                "other": counts["other"],
                "attempts": total,
                "reliability": (
                    round(counts["completed"] / total, 3)
                    if total else None
                )
            })

        strategy_report = []
        for (task_kind, strategy), counts in strategies.items():
            total = counts["completed"] + counts["failed"]

            strategy_report.append({
                "kind": task_kind,
                "strategy": strategy,
                "completed": counts["completed"],
                "failed": counts["failed"],
                "attempts": total,
                "reliability": (
                    round(counts["completed"] / total, 3)
                    if total else None
                )
            })

        agent_report.sort(
            key=lambda x: (
                x["reliability"] is not None,
                x["reliability"] or 0,
                x["attempts"]
            ),
            reverse=True
        )

        strategy_report.sort(
            key=lambda x: (
                x["reliability"] is not None,
                x["reliability"] or 0,
                x["attempts"]
            ),
            reverse=True
        )

        return {
            "total_experiences": len(experiences),
            "agents": agent_report,
            "strategies": strategy_report
        }

    def recommend_strategy(self, kind, agent=None, min_attempts=2):
        report = self.analyze(kind=kind)

        candidates = [
            item for item in report["strategies"]
            if item["attempts"] >= min_attempts
            and item["reliability"] is not None
        ]

        if not candidates:
            return {
                "status": "insufficient_data",
                "kind": kind,
                "recommendation": None
            }

        best = candidates[0]

        return {
            "status": "recommendation",
            "kind": kind,
            "recommendation": best["strategy"],
            "success_rate": best["reliability"],
            "attempts": best["attempts"]
        }
