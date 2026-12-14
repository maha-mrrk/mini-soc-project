
from mini_soc.models.event import SecurityEvent
from mini_soc.threat_intel.ioc_store import IOCStore
from mini_soc.threat_intel.ioc_matcher import IOCMatcher


def test_ioc_matcher():

    store = IOCStore()
    store.load_from_file("data/ioc/sample_iocs.json")

    matcher = IOCMatcher(store)

    # Test 1: Suspicious source IP
    event = SecurityEvent(
        timestamp="2026-12-14T10:00:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        source_ip="185.220.101.1"
    )

    matches = matcher.match_event(event)

    assert len(matches) == 1
    assert matches[0]["ioc_id"] == "IOC-001"
    assert matches[0]["matched_field"] == "source_ip"

    print("PASS | Suspicious source IP detected")

    # Test 2: Suspicious destination IP
    event = SecurityEvent(
        timestamp="2026-12-14T10:01:00+00:00",
        event_type="network",
        source="network_log",
        host="LAB-PC",
        destination_ip="185.220.101.1"
    )

    matches = matcher.match_event(event)

    assert len(matches) == 1
    assert matches[0]["matched_field"] == "destination_ip"

    print("PASS | Suspicious destination IP detected")

    # Test 3: Normal IP
    event = SecurityEvent(
        timestamp="2026-12-14T10:02:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        source_ip="8.8.8.8"
    )

    matches = matcher.match_event(event)

    assert len(matches) == 0

    print("PASS | Unknown IP correctly ignored")


if __name__ == "__main__":
    test_ioc_matcher()
