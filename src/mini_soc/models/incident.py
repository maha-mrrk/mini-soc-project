
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


@dataclass
class IncidentStep:

    step_id: str
    phase: str
    action: str
    description: str

    status: str = "pending"
    result: str | None = None


@dataclass
class Incident:

    incident_id: str
    alert_id: str
    title: str
    incident_type: str
    severity: str

    status: str = "open"
    playbook_id: str | None = None

    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    steps: list[IncidentStep] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_alert(
        cls,
        alert: dict[str, Any],
        incident_type: str,
        playbook_id: str | None = None,
    ) -> "Incident":

        return cls(
            incident_id=str(uuid.uuid4()),
            alert_id=alert["alert_id"],
            title=alert["title"],
            incident_type=incident_type,
            severity=alert["severity"],
            playbook_id=playbook_id,
        )

    def add_step(self, step: IncidentStep) -> None:
        self.steps.append(step)

    def add_timeline_entry(self, message: str) -> None:
        self.timeline.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "message": message,
        })

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "alert_id": self.alert_id,
            "title": self.title,
            "incident_type": self.incident_type,
            "severity": self.severity,
            "status": self.status,
            "playbook_id": self.playbook_id,
            "created_at": self.created_at,
            "steps": [
                {
                    "step_id": step.step_id,
                    "phase": step.phase,
                    "action": step.action,
                    "description": step.description,
                    "status": step.status,
                    "result": step.result,
                }
                for step in self.steps
            ],
            "timeline": self.timeline,
        }
