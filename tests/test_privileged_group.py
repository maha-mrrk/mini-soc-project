
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.privileged_group_detector import (
    PrivilegedGroupDetector
)


def create_event(event_id, group, member):
    return SecurityEvent(
        timestamp="2026-12-14T10:00:00+00:00",
        event_type="group_membership",
        source="windows_security",
        host="LAB-PC",
        username="admin",
        event_id=event_id,
        raw_data={
            "TargetUserName": group,
            "MemberName": member,
            "SubjectUserName": "admin"
        }
    )


scenarios = [
    (
        "User added to Administrators",
        create_event("4732", "Administrators", "user1"),
        1
    ),
    (
        "User added to Domain Admins",
        create_event("4728", "Domain Admins", "user2"),
        1
    ),
    (
        "User added to normal group",
        create_event("4732", "Users", "user3"),
        0
    ),
    (
        "Unrelated event",
        create_event("4624", "Administrators", "user4"),
        0
    ),
    (
        "Universal privileged group",
        create_event("4756", "Enterprise Admins", "user5"),
        1
    )
]

detector = PrivilegedGroupDetector()

for name, event, expected in scenarios:
    alerts = detector.detect([event])

    result = "PASS" if len(alerts) == expected else "FAIL"

    print(
        f"{result} | {name} | "
        f"Expected: {expected} | Actual: {len(alerts)}"
    )

    for alert in alerts:
        print(alert)
