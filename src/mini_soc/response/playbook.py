
from dataclasses import dataclass


@dataclass
class PlaybookStep:

    step_id: str
    phase: str
    action: str
    description: str


@dataclass
class Playbook:

    playbook_id: str
    name: str
    incident_type: str
    steps: list[PlaybookStep]


def build_playbooks() -> dict[str, Playbook]:

    return {

        "ransomware": Playbook(
            playbook_id="PB-001",
            name="Ransomware Response",
            incident_type="ransomware",
            steps=[
                PlaybookStep("R01", "preparation", "verify_backups",
                             "Verify backup availability and integrity."),
                PlaybookStep("R02", "identification", "analyze_alert",
                             "Analyze ransomware indicators and affected host."),
                PlaybookStep("R03", "containment", "isolate_host",
                             "Simulate isolation of the affected host."),
                PlaybookStep("R04", "eradication", "remove_malware",
                             "Simulate malware removal after investigation."),
                PlaybookStep("R05", "recovery", "restore_system",
                             "Simulate restoration from verified backups."),
                PlaybookStep("R06", "lessons_learned", "document_incident",
                             "Document impact, root cause and improvements."),
            ],
        ),

        "phishing_payload": Playbook(
            playbook_id="PB-002",
            name="Phishing with Payload Execution Response",
            incident_type="phishing_payload",
            steps=[
                PlaybookStep("P01", "preparation", "verify_email_security",
                             "Verify email security controls and reporting."),
                PlaybookStep("P02", "identification", "analyze_execution",
                             "Investigate suspicious process execution."),
                PlaybookStep("P03", "containment", "isolate_host",
                             "Simulate isolation of the affected host."),
                PlaybookStep("P04", "eradication", "remove_payload",
                             "Simulate removal of the malicious payload."),
                PlaybookStep("P05", "recovery", "restore_user_environment",
                             "Simulate restoration of the user environment."),
                PlaybookStep("P06", "lessons_learned", "document_incident",
                             "Document the phishing vector and improvements."),
            ],
        ),

        "admin_compromise": Playbook(
            playbook_id="PB-003",
            name="Administrator Account Compromise Response",
            incident_type="admin_compromise",
            steps=[
                PlaybookStep("A01", "preparation", "verify_admin_inventory",
                             "Verify privileged account inventory."),
                PlaybookStep("A02", "identification", "investigate_admin_activity",
                             "Investigate privileged logins and group changes."),
                PlaybookStep("A03", "containment", "disable_account",
                             "Simulate disabling the compromised account."),
                PlaybookStep("A04", "eradication", "revoke_sessions",
                             "Simulate revoking active sessions and credentials."),
                PlaybookStep("A05", "recovery", "restore_access",
                             "Simulate controlled restoration of authorized access."),
                PlaybookStep("A06", "lessons_learned", "document_incident",
                             "Document root cause and privileged access improvements."),
            ],
        ),
    }
