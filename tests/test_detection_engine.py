
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.engine import DetectionEngine
from mini_soc.threat_intel.ioc_store import IOCStore
from mini_soc.threat_intel.ioc_matcher import IOCMatcher


events = []


# SOC-001: Brute force - one account, five failures
for minute in range(5):
    events.append(SecurityEvent(
        timestamp=f"2026-12-14T10:0{minute}:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        username="admin",
        source_ip="185.220.101.1",
        event_id="4625"
    ))


# SOC-004: Password spraying - five different accounts
for minute in range(5):
    events.append(SecurityEvent(
        timestamp=f"2026-12-14T10:0{minute}:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        username=f"user{minute + 1}",
        source_ip="192.168.1.20",
        event_id="4625"
    ))


# SOC-002: Successful login followed by special privileges
events.extend([
    SecurityEvent(
        timestamp="2026-12-14T10:05:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        username="operator",
        event_id="4624",
        logon_type="2",
        logon_id="0x123"
    ),
    SecurityEvent(
        timestamp="2026-12-14T10:05:01+00:00",
        event_type="privilege_assignment",
        source="windows_security",
        host="LAB-PC",
        username="operator",
        event_id="4672",
        logon_id="0x123"
    )
])


# SOC-003: Suspicious PowerShell
events.append(SecurityEvent(
    timestamp="2026-12-14T10:06:00+00:00",
    event_type="process_creation",
    source="windows_security",
    host="LAB-PC",
    username="operator",
    process_name="powershell.exe",
    command_line="powershell.exe -EncodedCommand QUJD",
    event_id="4688"
))


# SOC-005: Privileged group modification
events.append(SecurityEvent(
    timestamp="2026-12-14T10:07:00+00:00",
    event_type="group_membership",
    source="windows_security",
    host="LAB-PC",
    username="operator",
    event_id="4732",
    raw_data={
        "TargetUserName": "Administrators",
        "MemberName": "user5",
        "SubjectUserName": "operator"
    }
))


# SOC-006: Ransomware-like mass file activity
for index in range(20):
    events.append(SecurityEvent(
        timestamp=f"2026-12-14T10:08:{index:02d}+00:00",
        event_type="file_activity",
        source="sysmon",
        host="LAB-PC",
        event_id="11",
        raw_data={
            "TargetFilename": (
                f"C:\\Users\\test\\file_{index}.dat"
            )
        }
    ))


# Load CTI indicators
ioc_store = IOCStore()
loaded_count = ioc_store.load_from_file("data/ioc/sample_iocs.json")

ioc_matcher = IOCMatcher(ioc_store)

engine = DetectionEngine(ioc_matcher=ioc_matcher)
alerts = engine.analyze(events)

print(f"IOCs loaded: {loaded_count}")
print(f"Events analyzed: {len(events)}")
print(f"Alerts generated: {len(alerts)}")

for alert in alerts:
    print(
        f"{alert['rule_id']} | "
        f"{alert['severity'].upper()} | "
        f"{alert['title']}"
    )


# Validate all six detection rules
expected_rules = {
    "SOC-001",
    "SOC-002",
    "SOC-003",
    "SOC-004",
    "SOC-005",
    "SOC-006"
}

actual_rules = {alert["rule_id"] for alert in alerts}

assert actual_rules == expected_rules, (
    f"Expected {expected_rules}, got {actual_rules}"
)

print("PASS | All six detection rules integrated")


# Validate ransomware alert details
ransomware_alerts = [
    alert for alert in alerts
    if alert["rule_id"] == "SOC-006"
]

assert len(ransomware_alerts) == 1
assert ransomware_alerts[0]["host"] == "LAB-PC"
assert ransomware_alerts[0]["evidence"]["distinct_files"] == 20

print("PASS | Ransomware alert generated with correct evidence")


# Validate standardized alert structure
required_fields = {
    "alert_id",
    "timestamp",
    "rule_id",
    "title",
    "severity",
    "description",
    "host",
    "mitre_attack",
    "evidence"
}

for alert in alerts:
    assert required_fields.issubset(alert.keys()), (
        f"Missing fields in {alert.get('rule_id')}"
    )

print("PASS | All alerts use standardized structure")


# Validate unique alert IDs
alert_ids = [alert["alert_id"] for alert in alerts]

assert len(alert_ids) == len(set(alert_ids)), (
    "Duplicate alert IDs found"
)

print("PASS | Every alert has a unique ID")


# Validate CTI enrichment for SOC-001
brute_force_alerts = [
    alert for alert in alerts
    if alert["rule_id"] == "SOC-001"
]

assert brute_force_alerts, "SOC-001 alert not found"

brute_force_alert = brute_force_alerts[0]

assert brute_force_alert["evidence"]["source_ip"] == "185.220.101.1"

cti_matches = brute_force_alert["cti_matches"]

assert len(cti_matches) == 1, "Expected exactly one CTI match"

assert cti_matches[0]["ioc_id"] == "IOC-001"
assert cti_matches[0]["ioc_value"] == "185.220.101.1"
assert cti_matches[0]["matched_field"] == "source_ip"

print("PASS | SOC-001 alert enriched with CTI")
print("PASS | Correct IOC identified")
print("PASS | Original source IP evidence preserved")


# Validate alerts without matching indicators
other_alerts = [
    alert for alert in alerts
    if alert["rule_id"] != "SOC-001"
]

assert all(not alert["cti_matches"] for alert in other_alerts)

print("PASS | Unmatched alerts remain without CTI matches")
