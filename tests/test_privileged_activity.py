
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.privileged_activity import (
    PrivilegedActivityDetector
)


def create_event(event_id, logon_id, username, logon_type=None):
    return SecurityEvent(
        timestamp="2026-12-14T10:00:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        username=username,
        event_id=event_id,
        logon_id=logon_id,
        logon_type=logon_type
    )


scenarios = [
    (
        "Successful privileged login",
        [
            create_event("4624", "0x123", "admin", "2"),
            create_event("4672", "0x123", "admin")
        ],
        1
    ),
    (
        "Different logon sessions",
        [
            create_event("4624", "0x123", "admin", "2"),
            create_event("4672", "0x456", "admin")
        ],
        0
    ),
    (
        "Service logon ignored",
        [
            create_event("4624", "0x123", "admin", "5"),
            create_event("4672", "0x123", "admin")
        ],
        0
    )
]

detector = PrivilegedActivityDetector()

for name, events, expected in scenarios:
    alerts = detector.detect(events)

    result = "PASS" if len(alerts) == expected else "FAIL"

    print(
        f"{result} | {name} | "
        f"Expected: {expected} | Actual: {len(alerts)}"
    )

    for alert in alerts:
        print(alert)
