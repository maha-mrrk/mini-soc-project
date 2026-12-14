
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.password_spraying import PasswordSprayingDetector


def create_events(accounts, minutes, source_ip="192.168.1.100"):
    events = []

    for username, minute in zip(accounts, minutes):
        events.append(
            SecurityEvent(
                timestamp=f"2026-12-14T10:{minute:02d}:00+00:00",
                event_type="authentication",
                source="windows_security",
                host="LAB-PC",
                severity="medium",
                username=username,
                source_ip=source_ip,
                event_id="4625"
            )
        )

    return events


scenarios = [
    (
        "Five different accounts",
        create_events(
            ["user1", "user2", "user3", "user4", "user5"],
            [0, 1, 2, 3, 4]
        ),
        1
    ),
    (
        "Repeated failures on one account",
        create_events(
            ["admin", "admin", "admin", "admin", "admin"],
            [0, 1, 2, 3, 4]
        ),
        0
    ),
    (
        "Accounts targeted outside time window",
        create_events(
            ["user1", "user2", "user3", "user4", "user5"],
            [0, 2, 4, 6, 8]
        ),
        0
    ),
    
    (
        "Different source IPs below threshold",
        create_events(
            ["user1", "user2", "user3"],
            [0, 1, 2],
            source_ip="192.168.1.200"
        ) + create_events(
            ["user4", "user5"],
            [0, 1],
            source_ip="192.168.1.100"
        ),
        0
    )

]

detector = PasswordSprayingDetector()

for name, events, expected in scenarios:
    alerts = detector.detect(events)

    result = "PASS" if len(alerts) == expected else "FAIL"

    print(
        f"{result} | {name} | "
        f"Expected: {expected} | Actual: {len(alerts)}"
    )

    for alert in alerts:
        print(alert)
