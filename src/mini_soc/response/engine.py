
from mini_soc.models.incident import Incident, IncidentStep
from mini_soc.response.playbook import build_playbooks


class IncidentResponseEngine:

    def __init__(self):
        self.playbooks = build_playbooks()
        self.incidents: list[Incident] = []

    def classify_alert(self, alert: dict) -> str | None:

        rule_id = alert.get("rule_id")

        # SOC-001 to SOC-004: authentication and suspicious execution
        if rule_id in {"SOC-001", "SOC-004"}:
            return None

        if rule_id == "SOC-003":
            return "phishing_payload"

        if rule_id in {"SOC-002", "SOC-005"}:
            return "admin_compromise"

        # Ransomware requires a dedicated detection rule
        if rule_id == "SOC-006":
            return "ransomware"

        return None

    def create_incident(self, alert: dict) -> Incident | None:

        incident_type = self.classify_alert(alert)

        if incident_type is None:
            return None

        playbook = self.playbooks.get(incident_type)

        if not playbook:
            return None

        incident = Incident.from_alert(
            alert,
            incident_type=incident_type,
            playbook_id=playbook.playbook_id,
        )

        for step in playbook.steps:

            incident.add_step(
                IncidentStep(
                    step_id=step.step_id,
                    phase=step.phase,
                    action=step.action,
                    description=step.description,
                )
            )

        incident.add_timeline_entry(
            f"Incident created using playbook {playbook.playbook_id}"
        )

        self.incidents.append(incident)

        return incident

    def process_alerts(self, alerts: list[dict]) -> list[Incident]:

        created_incidents = []

        for alert in alerts:

            incident = self.create_incident(alert)

            if incident:
                created_incidents.append(incident)

        return created_incidents
