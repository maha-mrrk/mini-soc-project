
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.brute_force import BruteForceDetector


def create_events(minutes):
    events = []

    for minute in minutes:
        events.append(
            SecurityEvent(
                timestamp=f"2026-12-14T10:{minute:02d}:00+00:00",
                event_type="authentication",
                source="windows_security",
                host="LAB-PC",
                severity="medium",
                username="admin",
                source_ip="192.168.1.100",
                event_id="4625"
            )
        )

    return events


detector = BruteForceDetector()

scenarios = [
    ("Brute force detected", [0, 1, 2, 3, 4], 1),
    ("Only four failures", [0, 1, 2, 3], 0),
    ("Failures outside time window", [0, 2, 4, 6, 8], 0),
]

for name, minutes, expected in scenarios:
    events = create_events(minutes)
    alerts = detector.detect(events)

    result = "PASS" if len(alerts) == expected else "FAIL"

    print(
        f"{result} | {name} | "
        f"Expected: {expected} | Actual: {len(alerts)}"
    )
