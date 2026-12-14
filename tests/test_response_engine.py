
from mini_soc.response.engine import IncidentResponseEngine


def test_phishing_incident():

    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "ALERT-001",
        "rule_id": "SOC-003",
        "title": "Suspicious PowerShell execution",
        "severity": "high",
    }

    incident = engine.create_incident(alert)

    assert incident is not None
    assert incident.incident_type == "phishing_payload"
    assert incident.playbook_id == "PB-002"
    assert len(incident.steps) == 6

    print("PASS | Phishing response playbook selected")


def test_admin_incident():

    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "ALERT-002",
        "rule_id": "SOC-005",
        "title": "Privileged group membership modification",
        "severity": "high",
    }

    incident = engine.create_incident(alert)

    assert incident is not None
    assert incident.incident_type == "admin_compromise"
    assert incident.playbook_id == "PB-003"
    assert len(incident.steps) == 6

    print("PASS | Admin compromise playbook selected")


def test_brute_force_not_automatically_escalated():

    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "ALERT-003",
        "rule_id": "SOC-001",
        "title": "Possible brute-force attack",
        "severity": "high",
    }

    incident = engine.create_incident(alert)

    assert incident is None

    print("PASS | Brute force does not trigger automatic containment")


def test_incident_timeline():

    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "ALERT-004",
        "rule_id": "SOC-005",
        "title": "Privileged group modification",
        "severity": "high",
    }

    incident = engine.create_incident(alert)

    assert len(incident.timeline) == 1
    assert "PB-003" in incident.timeline[0]["message"]

    print("PASS | Incident creation recorded in timeline")


def test_ransomware_playbook():
    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "test-ransomware-001",
        "rule_id": "SOC-006",
        "title": "Possible ransomware-like file activity",
        "severity": "high"
    }

    incident = engine.create_incident(alert)

    assert incident is not None
    assert incident.incident_type == "ransomware"
    assert incident.playbook_id == "PB-001"
    assert len(incident.steps) == 6

    print("PASS | Ransomware playbook selected")


if __name__ == "__main__":
    test_phishing_incident()
    test_admin_incident()
    test_brute_force_not_automatically_escalated()
    test_incident_timeline()
    test_ransomware_playbook()



