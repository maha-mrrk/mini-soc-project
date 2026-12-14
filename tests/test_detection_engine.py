
from mini_soc.models.event import SecurityEvent
from mini_soc.detection.engine import DetectionEngine


events = []


# SOC-001: Brute force - one account, five failures
for minute in range(5):
    events.append(SecurityEvent(
        timestamp=f"2026-12-14T10:0{minute}:00+00:00",
        event_type="authentication",
        source="windows_security",
        host="LAB-PC",
        username="admin",
        source_ip="192.168.1.10",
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


engine = DetectionEngine()
alerts = engine.analyze(events)

print(f"Events analyzed: {len(events)}")
print(f"Alerts generated: {len(alerts)}")

for alert in alerts:
    print(
        f"{alert['rule_id']} | "
        f"{alert['severity'].upper()} | "
        f"{alert['title']}"
    )

expected_rules = {
    "SOC-001",
    "SOC-002",
    "SOC-003",
    "SOC-004",
    "SOC-005"
}

actual_rules = {alert["rule_id"] for alert in alerts}

if actual_rules == expected_rules:
    print("PASS | All five detection rules integrated")
else:
    print("FAIL | Missing or unexpected detection rules")
    print(f"Expected: {expected_rules}")
    print(f"Actual: {actual_rules}")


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

assert len(alert_ids) == len(set(alert_ids)), "Duplicate alert IDs found"

print("PASS | Every alert has a unique ID")
