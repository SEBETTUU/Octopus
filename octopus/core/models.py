from dataclasses import dataclass, field
from uuid import uuid4


@dataclass
class Task:
    kind: str
    target: str = ""
    payload: dict = field(default_factory=dict)
    priority: int = 5
    audit_id: str = ""
    id: str = field(default_factory=lambda: str(uuid4()))
    depth: int = 0
    parent_id: str = ""

    def key(self):
        return (
            self.audit_id,
            self.kind,
            self.target,
            repr(sorted(self.payload.items()))
        )

    def to_dict(self):
        return {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "payload": self.payload,
            "priority": self.priority,
            "audit_id": self.audit_id,
            "depth": self.depth,
            "parent_id": self.parent_id,
        }
