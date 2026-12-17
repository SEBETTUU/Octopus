"""Exploración autónoma en un entorno de laboratorio simulado."""

from .models import Task


LAB_GRAPH = {
    "entrada": ["pasillo", "archivo"],
    "pasillo": ["sala_control"],
    "archivo": ["deposito"],
    "sala_control": ["salida"],
    "deposito": ["salida"],
    "salida": [],
}


def explore_node(task, context):
    node = task.payload.get("node", "entrada")

    if node not in LAB_GRAPH:
        raise ValueError("Nodo desconocido en el laboratorio: " + node)

    visited = context.setdefault("lab_visited", [])

    if node not in visited:
        visited.append(node)

    neighbors = list(LAB_GRAPH[node])

    return {
        "environment": "laboratorio_simulado",
        "node": node,
        "observation": "Nodo explorado correctamente",
        "neighbors": neighbors,
        "visited": list(visited),
        "connections_found": len(neighbors),
    }


def plan_next_explorations(task, result, context):
    if result.get("status") != "completed":
        return []

    observation = result.get("result", {})
    neighbors = observation.get("neighbors", [])
    visited = context.setdefault("lab_visited", [])

    proposals = []

    for node in neighbors:
        if node in visited:
            continue

        proposals.append(
            Task(
                kind="exploration",
                target=task.target,
                payload={"node": node},
                priority=task.priority,
                audit_id=task.audit_id,
                depth=task.depth + 1,
                parent_id=task.id,
            )
        )

    return proposals
