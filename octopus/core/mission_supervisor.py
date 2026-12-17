
"""Supervisor de misiones, recuperación, historial y verificación."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


REQUIRED_AGENTS = {
    "Reconocimiento",
    "Exploracion",
    "APIs",
    "Vulnerabilidades",
    "Autenticacion",
    "Configuracion",
    "Validacion",
    "Inteligencia",
}


def _connect(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path))
    connection.execute("""
        CREATE TABLE IF NOT EXISTS missions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            status TEXT NOT NULL,
            objective_achieved INTEGER NOT NULL,
            steps INTEGER NOT NULL,
            verification TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    connection.commit()
    return connection


def _verify(result):
    agents = set(result.get("agents_participated", []))
    findings = result.get("findings", {})
    validation = findings.get("Validacion", {})
    intelligence = findings.get("Inteligencia", {})

    missing_agents = sorted(REQUIRED_AGENTS - agents)
    missing_findings = sorted(REQUIRED_AGENTS - set(findings))

    checks = {
        "mission_completed": result.get("status") == "completed",
        "all_agents_participated": not missing_agents,
        "all_findings_present": not missing_findings,
        "validation_passed": validation.get("valid") is True,
        "intelligence_confirmed": (
            intelligence.get("objective_achieved") is True
        ),
        "objective_confirmed": (
            result.get("objective_achieved") is True
        ),
    }

    return {
        "valid": all(checks.values()),
        "checks": checks,
        "missing_agents": missing_agents,
        "missing_findings": missing_findings,
    }


def _save_attempt(connection, result, attempt, verification):
    now = datetime.now(timezone.utc).isoformat()

    connection.execute("""
        INSERT INTO missions (
            audit_id, attempt, status, objective_achieved,
            steps, verification, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result.get("audit_id", "unknown"),
        attempt,
        result.get("status", "unknown"),
        int(verification["valid"]),
        int(result.get("steps", 0)),
        json.dumps(verification, ensure_ascii=False),
        json.dumps(result, ensure_ascii=False),
        now,
    ))
    connection.commit()


def run_integrated_lab(engine, history_db=None, max_attempts=2,
                       max_steps=12):
    """Supervisa una misión y conserva su historial."""

    if history_db is None:
        history_db = "octopus_supervisor.db"

    max_attempts = max(1, min(int(max_attempts), 5))
    max_steps = max(8, min(int(max_steps), 30))

    connection = _connect(history_db)

    try:
        previous = connection.execute("""
            SELECT COUNT(*),
                   COALESCE(SUM(objective_achieved), 0)
            FROM missions
        """).fetchone()

        previous_total = int(previous[0])
        previous_successes = int(previous[1])

        # Política supervisora basada en el historial anterior.
        if previous_total and previous_successes < previous_total:
            policy = "presupuesto_ampliado_tras_fallos"
        elif previous_total:
            policy = "continuar_estrategia_validada"
        else:
            policy = "primera_mision_sin_historial"

        attempts = []
        final_result = None
        final_verification = None

        for attempt in range(1, max_attempts + 1):
            # Si una misión anterior falló, se concede más margen.
            current_limit = min(
                30,
                max_steps + (attempt - 1) * 4
            )

            result = engine.run_autonomous_lab(
                max_steps=current_limit
            )
            verification = _verify(result)

            _save_attempt(
                connection,
                result,
                attempt,
                verification,
            )

            attempts.append({
                "attempt": attempt,
                "max_steps": current_limit,
                "valid": verification["valid"],
                "checks": verification["checks"],
            })

            final_result = result
            final_verification = verification

            if verification["valid"]:
                break

        total, successes = connection.execute("""
            SELECT COUNT(*),
                   COALESCE(SUM(objective_achieved), 0)
            FROM missions
        """).fetchone()

        return {
            "status": (
                "completed"
                if final_verification["valid"]
                else "incomplete"
            ),
            "supervisor": "active",
            "policy": policy,
            "historical_missions": previous_total,
            "historical_successes": previous_successes,
            "attempts": attempts,
            "attempts_used": len(attempts),
            "verification": final_verification,
            "mission": final_result,
            "history": {
                "database": str(history_db),
                "total_missions": int(total),
                "successful_missions": int(successes),
                "success_rate": (
                    round(successes / total, 3) if total else 0
                ),
            },
        }

    finally:
        connection.close()


def read_mission_history(history_db="octopus_supervisor.db", limit=10):
    """Consulta las últimas misiones almacenadas."""

    path = Path(history_db)
    if not path.exists():
        return {
            "total": 0,
            "missions": [],
        }

    connection = sqlite3.connect(str(path))
    try:
        rows = connection.execute("""
            SELECT id, audit_id, attempt, status,
                   objective_achieved, steps, created_at
            FROM missions
            ORDER BY id DESC
            LIMIT ?
        """, (max(1, min(int(limit), 100)),)).fetchall()

        total = connection.execute(
            "SELECT COUNT(*) FROM missions"
        ).fetchone()[0]

        return {
            "total": total,
            "missions": [
                {
                    "id": row[0],
                    "audit_id": row[1],
                    "attempt": row[2],
                    "status": row[3],
                    "objective_achieved": bool(row[4]),
                    "steps": row[5],
                    "created_at": row[6],
                }
                for row in rows
            ],
        }
    finally:
        connection.close()
