
from mini_soc.response.engine import IncidentResponseEngine
from mini_soc.response.executor import IncidentResponseExecutor


def create_test_incident():
    engine = IncidentResponseEngine()

    alert = {
        "alert_id": "ALERT-EXEC-001",
        "rule_id": "SOC-005",
        "title": "Privileged group membership modification",
        "severity": "high",
    }

    return engine.create_incident(alert)


def test_containment_requires_approval():
    incident = create_test_incident()
    executor = IncidentResponseExecutor()

    executor.execute(incident)

    assert incident.status == "awaiting_approval"
    assert incident.steps[0].status == "simulated"
    assert incident.steps[1].status == "simulated"
    assert incident.steps[2].status == "pending"

    print("PASS | Containment requires analyst approval")


def test_approved_simulation():
    incident = create_test_incident()
    executor = IncidentResponseExecutor()

    executor.execute(incident, approve_containment=True)

    assert incident.status == "simulated"
    assert all(step.status == "simulated" for step in incident.steps)

    print("PASS | All playbook steps simulated")
    print("PASS | No real system modification performed")


if __name__ == "__main__":
    test_containment_requires_approval()
    test_approved_simulation()
