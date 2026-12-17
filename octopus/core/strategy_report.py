"""Informes de aprendizaje estratégico de OCTOPUS."""


def build_strategy_report(brain):
    if brain.memory is None:
        return {"status": "memory_not_connected"}

    return {
        "status": "ok",
        "analysis": brain.learn_from_experiences(kind="exploration"),
        "recommendation": brain.recommend_strategy(
            "exploration",
            min_attempts=2,
        ),
        "memory": brain.memory.stats(),
    }
