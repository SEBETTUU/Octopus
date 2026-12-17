"""Exploración adaptativa con estrategias registrables."""

from .models import Task

ADAPTIVE_GRAPH = {
    "entrada": ["pasillo", "archivo", "tunel_cerrado"],
    "pasillo": ["sala_control", "tunel_cerrado"],
    "archivo": ["deposito"],
    "sala_control": ["salida"],
    "deposito": ["salida"],
    "salida": [],
    "tunel_cerrado": [],
}


def adaptive_explore(task, context):
    node = task.payload.get("node", "entrada")
    strategy = task.payload.get("strategy", "best_first")
    blocked = set(context.get("blocked_nodes", ["tunel_cerrado"]))

    if node not in ADAPTIVE_GRAPH:
        raise ValueError("Nodo desconocido: " + node)

    if node in blocked:
        return {
            "node": node,
            "observation": "Ruta bloqueada",
            "blocked": True,
            "neighbors": [],
            "strategy": strategy,
        }

    visited = context.setdefault("adaptive_visited", [])

    if node not in visited:
        visited.append(node)

    available = [
        item for item in ADAPTIVE_GRAPH[node]
        if item not in blocked and item not in visited
    ]

    blocked_neighbors = [
        item for item in ADAPTIVE_GRAPH[node]
        if item in blocked
    ]

    ranked = []

    for destination in available:
        onward = [
            item for item in ADAPTIVE_GRAPH[destination]
            if item not in blocked
            and item not in visited
            and item != node
        ]

        ranked.append({
            "node": destination,
            "score": len(onward),
            "future_connections": onward,
        })

    if strategy == "breadth_first":
        ranked.sort(key=lambda item: item["score"])
    else:
        ranked.sort(key=lambda item: item["score"], reverse=True)

    return {
        "environment": "laboratorio_adaptativo",
        "node": node,
        "observation": "Nodo analizado",
        "neighbors": ADAPTIVE_GRAPH[node],
        "blocked_neighbors": blocked_neighbors,
        "ranked_routes": ranked,
        "visited": list(visited),
        "strategy": strategy,
    }


def plan_adaptive_routes(task, result, context):
    if result.get("status") != "completed":
        return []

    observation = result.get("result", {})

    if observation.get("blocked"):
        return []

    strategy = task.payload.get("strategy", "best_first")
    proposals = []

    for route in observation.get("ranked_routes", []):
        proposals.append(Task(
            kind="exploration",
            target=task.target,
            payload={
                "node": route["node"],
                "route_score": route["score"],
                "strategy": strategy,
            },
            priority=task.priority,
            audit_id=task.audit_id,
            depth=task.depth + 1,
            parent_id=task.id,
        ))

    return proposals
