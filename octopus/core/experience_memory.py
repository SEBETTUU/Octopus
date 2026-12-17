import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path


class ExperienceMemory:
    """Memoria persistente de experiencias de OCTOPUS."""

    def __init__(self, db_path="octopus_memory.db"):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def _initialize(self):
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS experiences (
                    id TEXT PRIMARY KEY,
                    audit_id TEXT,
                    agent TEXT,
                    kind TEXT,
                    target TEXT,
                    strategy TEXT,
                    outcome TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_experience_audit
                ON experiences(audit_id, created_at)
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_experience_kind
                ON experiences(kind, outcome)
            """)

    def record(
        self,
        outcome,
        audit_id=None,
        agent="brain",
        kind="general",
        target="",
        strategy="",
        details=None
    ):
        if not isinstance(outcome, str) or not outcome.strip():
            raise ValueError("La experiencia necesita un resultado.")

        experience_id = str(uuid.uuid4())

        with self._connect() as db:
            db.execute("""
                INSERT INTO experiences
                (id, audit_id, agent, kind, target, strategy,
                 outcome, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                experience_id,
                audit_id,
                agent,
                kind,
                target,
                strategy,
                outcome,
                json.dumps(details or {}, ensure_ascii=False, default=str),
                datetime.now(timezone.utc).isoformat()
            ))

        return experience_id

    def recall(self, audit_id=None, kind=None, limit=20):
        query = "SELECT * FROM experiences WHERE 1=1"
        params = []

        if audit_id is not None:
            query += " AND audit_id=?"
            params.append(audit_id)

        if kind is not None:
            query += " AND kind=?"
            params.append(kind)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))

        with self._connect() as db:
            rows = db.execute(query, params).fetchall()

        results = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item["details"] or "{}")
            except (TypeError, json.JSONDecodeError):
                item["details"] = {}
            results.append(item)

        return results

    def stats(self):
        with self._connect() as db:
            total = db.execute(
                "SELECT COUNT(*) FROM experiences"
            ).fetchone()[0]

            outcomes = db.execute("""
                SELECT outcome, COUNT(*) AS total
                FROM experiences
                GROUP BY outcome
            """).fetchall()

        return {
            "experiences": total,
            "outcomes": {
                row["outcome"]: row["total"] for row in outcomes
            }
        }
