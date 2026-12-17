import sqlite3
import json
import uuid
from datetime import datetime, timezone


class NervousSystem:
    def __init__(self, db_path="octopus_nervous.db"):
        self.db_path = db_path
        self._initialize()

    def _connect(self):
        return sqlite3.connect(self.db_path)

    def _initialize(self):
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    mission_id TEXT,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    message_type TEXT,
                    subject TEXT,
                    body TEXT NOT NULL,
                    metadata TEXT,
                    created_at TEXT,
                    read_at TEXT
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_inbox
                ON messages(recipient, read_at)
            """)

    def send(self, sender, recipient, body,
             mission_id=None, message_type="message",
             subject="", metadata=None):

        if not sender or not recipient or sender == recipient:
            raise ValueError("Emisor o destinatario no valido")

        if not isinstance(body, str) or not body.strip():
            raise ValueError("Mensaje vacio")

        if len(body) > 20000:
            raise ValueError("Mensaje demasiado largo")

        message_id = str(uuid.uuid4())

        with self._connect() as db:
            db.execute("""
                INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """, (
                message_id, mission_id, sender, recipient,
                message_type, subject, body,
                json.dumps(metadata or {}),
                datetime.now(timezone.utc).isoformat()
            ))

        return message_id

    def broadcast(self, sender, recipients, body, **kwargs):
        return [
            self.send(sender, recipient, body, **kwargs)
            for recipient in set(recipients)
            if recipient != sender
        ]

    def receive(self, recipient, limit=20, unread_only=True):
        query = """
            SELECT id, mission_id, sender, recipient,
                   message_type, subject, body, metadata, created_at
            FROM messages WHERE recipient=?
        """
        params = [recipient]

        if unread_only:
            query += " AND read_at IS NULL"

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))

        with self._connect() as db:
            rows = db.execute(query, params).fetchall()

        return [{
            "id": r[0],
            "mission_id": r[1],
            "sender": r[2],
            "recipient": r[3],
            "type": r[4],
            "subject": r[5],
            "body": r[6],
            "metadata": json.loads(r[7] or "{}"),
            "created_at": r[8],
        } for r in rows]

    def mark_read(self, message_id, recipient):
        with self._connect() as db:
            cursor = db.execute("""
                UPDATE messages SET read_at=?
                WHERE id=? AND recipient=?
            """, (
                datetime.now(timezone.utc).isoformat(),
                message_id,
                recipient
            ))
        return cursor.rowcount == 1

    def stats(self):
        with self._connect() as db:
            total = db.execute(
                "SELECT COUNT(*) FROM messages"
            ).fetchone()[0]

        return {"messages": total}
