
from mini_soc.models.incident import Incident, IncidentStep


def test_incident_creation():

    alert = {
        "alert_id": "ALERT-001",
        "title": "Suspicious PowerShell execution",
        "severity": "high",
    }

    incident = Incident.from_alert(
        alert,
        incident_type="phishing_payload",
        playbook_id="PB-002",
    )

    assert incident.alert_id == "ALERT-001"
    assert incident.incident_type == "phishing_payload"
    assert incident.status == "open"
    assert incident.playbook_id == "PB-002"

    print("PASS | Incident created from security alert")


def test_incident_steps():

    alert = {
        "alert_id": "ALERT-002",
        "title": "Possible ransomware activity",
        "severity": "critical",
    }

    incident = Incident.from_alert(
        alert,
        incident_type="ransomware",
        playbook_id="PB-001",
    )

    step = IncidentStep(
        step_id="STEP-001",
        phase="containment",
        action="isolate_host",
        description="Simulate host isolation",
    )

    incident.add_step(step)

    result = incident.to_dict()

    assert len(result["steps"]) == 1
    assert result["steps"][0]["status"] == "pending"
    assert result["steps"][0]["phase"] == "containment"

    print("PASS | Incident step added")
    print("PASS | Incident serialization")


def test_incident_timeline():

    alert = {
        "alert_id": "ALERT-003",
        "title": "Privileged account compromise",
        "severity": "high",
    }

    incident = Incident.from_alert(
        alert,
        incident_type="admin_compromise",
    )

    incident.add_timeline_entry("Incident created")

    assert len(incident.timeline) == 1
    assert incident.timeline[0]["message"] == "Incident created"
    assert incident.timeline[0]["timestamp"]

    print("PASS | Incident timeline recorded")


if __name__ == "__main__":
    test_incident_creation()
    test_incident_steps()
    test_incident_timeline()
