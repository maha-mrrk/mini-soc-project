
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


@dataclass
class SecurityEvent:
    timestamp: str
    event_type: str
    source: str
    host: str
    severity: str = "info"

    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    process_name: str | None = None
    event_id: str | None = None

    logon_type: str | None = None
    logon_id: str | None = None
    process_id: str | None = None
    command_line: str | None = None

    raw_data: dict[str, Any] = field(default_factory=dict)
    event_uid: str = field(default_factory=lambda: str(uuid.uuid4()))

    @classmethod
    def create(cls, event_type: str, source: str, host: str, **kwargs):
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            source=source,
            host=host,
            **kwargs
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": {
                "id": self.event_uid,
                "kind": "event",
                "category": self.event_type,
                "severity": self.severity,
                "created": self.timestamp,
            },
            "host": {"name": self.host},
            "event_source": self.source,
            "source": {"ip": self.source_ip},
            "destination": {"ip": self.destination_ip},
            "user": {"name": self.username},
            "process": {
                "name": self.process_name,
                "pid": self.process_id,
            },
            "winlog": {
                "event_id": self.event_id,
                "logon_type": self.logon_type,
                "logon_id": self.logon_id,
            },
            "raw": self.raw_data,
	    "process": {
    	    "name": self.process_name,
            "pid": self.process_id,
            "command_line": self.command_line,
		},
        }
