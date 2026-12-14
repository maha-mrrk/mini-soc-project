
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


@dataclass
class SecurityAlert:
    alert_id: str
    timestamp: str
    rule_id: str
    title: str
    severity: str
    description: str

    host: str | None = None
    mitre_attack: str | None = None

    evidence: dict[str, Any] = field(default_factory=dict)

    # CTI enrichment results
    cti_matches: list[dict] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityAlert":
        standard_fields = {
            "rule_id",
            "title",
            "severity",
            "description",
            "host",
            "mitre_attack",
        }

        evidence = {
            key: value
            for key, value in data.items()
            if key not in standard_fields
        }

        return cls(
            alert_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            rule_id=data["rule_id"],
            title=data["title"],
            severity=data["severity"],
            description=data["description"],
            host=data.get("host"),
            mitre_attack=data.get("mitre_attack"),
            evidence=evidence,
        )

    # Add CTI matches to the alert
    def enrich_with_cti(self, matches: list[dict]) -> None:
        self.cti_matches.extend(matches)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "host": self.host,
            "mitre_attack": self.mitre_attack,
            "evidence": self.evidence,
            "cti_matches": self.cti_matches,
        }
