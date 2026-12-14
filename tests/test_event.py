
import json
from mini_soc.models.event import SecurityEvent

event = SecurityEvent.create(
    event_type="authentication",
    source="windows",
    host="WORKSTATION-01",
    severity="medium",
    source_ip="192.168.1.15",
    username="admin",
    event_id="4625",
    raw_data={"message": "Failed login attempt"}
)

print(json.dumps(event.to_dict(), indent=4))
