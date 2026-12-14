
from datetime import datetime, timedelta, timezone

from mini_soc.models.event import SecurityEvent
from mini_soc.detection.ransomware_detector import RansomwareDetector


def create_file_event(index, seconds=0):
    timestamp = (
        datetime.now(timezone.utc)
        - timedelta(seconds=seconds)
    ).isoformat()

    return SecurityEvent(
        timestamp=timestamp,
        event_type="file_activity",
        source="sysmon",
        host="LAB-PC",
        severity="info",
        event_id="11",
        raw_data={
            "TargetFilename": f"C:\\Users\\test\\file_{index}.dat"
        },
    )


def test_mass_file_activity():
    detector = RansomwareDetector()

    events = [
        create_file_event(i, seconds=30)
        for i in range(20)
    ]

    alerts = detector.detect(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SOC-006"
    assert alerts[0]["distinct_files"] == 20

    print("PASS | Mass file activity detected")


def test_normal_file_activity():
    detector = RansomwareDetector()

    events = [
        create_file_event(i, seconds=30)
        for i in range(5)
    ]

    alerts = detector.detect(events)

    assert len(alerts) == 0

    print("PASS | Normal file activity ignored")


def test_activity_outside_window():
    detector = RansomwareDetector()

    events = [
        create_file_event(i, seconds=300 if i < 10 else 0)
        for i in range(20)
    ]

    alerts = detector.detect(events)

    assert len(alerts) == 0

    print("PASS | Activity outside time window ignored")


if __name__ == "__main__":
    test_mass_file_activity()
    test_normal_file_activity()
    test_activity_outside_window()
