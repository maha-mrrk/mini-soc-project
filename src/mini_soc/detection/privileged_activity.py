
from datetime import datetime


class PrivilegedActivityDetector:

    RULE_ID = "SOC-002"

    def detect(self, events: list) -> list[dict]:
        successful_logons = {}
        privilege_events = []
        alerts = []

        # First pass: collect successful logons and privilege events.
        for event in events:
            if not event.logon_id:
                continue

            if event.event_id == "4624":
                if event.logon_type == "5":
                    continue

                successful_logons[event.logon_id] = event

            elif event.event_id == "4672":
                privilege_events.append(event)

        # Second pass: correlate independently of event order.
        for event in privilege_events:
            logon = successful_logons.get(event.logon_id)

            if logon is None:
                continue

            username = (logon.username or "").strip().casefold()

            if username in {"system", "système", "systÃ¨me"}:
                continue

            alerts.append({
                "rule_id": self.RULE_ID,
                "title": "Privileged account activity",
                "severity": "medium",
                "mitre_attack": "T1078",
                "username": logon.username,
                "host": logon.host,
                "logon_id": event.logon_id,
                "description": (
                    f"User {logon.username} successfully logged in "
                    "and received special privileges."
                )
            })

        return alerts