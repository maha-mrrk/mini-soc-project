
from mini_soc.models.event import SecurityEvent


class WazuhEventNormalizer:

    EVENT_MAPPING = {
        "4624": ("authentication", "info"),
        "4625": ("authentication", "medium"),
        "4672": ("privilege_assignment", "info"),
        "4688": ("process_creation", "info"),
        "4728": ("privileged_group_modification", "high"),
        "4732": ("privileged_group_modification", "high"),
        "4756": ("privileged_group_modification", "high"),
	"11": ("file_creation", "medium"),
    }

    @staticmethod
    def clean(value):
        if value is None or value in ("", "-"):
            return None
        return str(value).strip()

    def normalize(self, alert: dict) -> SecurityEvent:
        agent = alert.get("agent", {})
        rule = alert.get("rule", {})
        win = alert.get("data", {}).get("win", {})

        eventdata = win.get("eventdata", {})
        system = win.get("system", {})

        event_id = self.clean(system.get("eventID")) or ""

        event_type, severity = self.EVENT_MAPPING.get(
            event_id, ("wazuh_alert", "info")
        )

        username = (
            self.clean(eventdata.get("targetUserName"))
            or self.clean(eventdata.get("subjectUserName"))
        )

        source_ip = self.clean(eventdata.get("ipAddress"))

        # Ignore loopback as a remote source, but preserve the event.
        if source_ip in ("127.0.0.1", "::1"):
            source_ip = None

        process_name = (
            self.clean(eventdata.get("newProcessName"))
            or self.clean(eventdata.get("processName"))
        )

        return SecurityEvent(
            timestamp=(
                alert.get("timestamp")
                or system.get("systemTime")
                or ""
            ),
            event_type=event_type,
            source="wazuh",
            host=agent.get("name") or system.get("computer") or "unknown",
            severity=severity,
            source_ip=source_ip,
            username=username,
            process_name=process_name,
            event_id=event_id or self.clean(rule.get("id")),
            logon_type=self.clean(eventdata.get("logonType")),
            logon_id=(
                self.clean(eventdata.get("targetLogonId"))
                or self.clean(eventdata.get("subjectLogonId"))
            ),
            process_id=(
                self.clean(eventdata.get("newProcessId"))
                or self.clean(eventdata.get("processId"))
            ),
            command_line=self.clean(eventdata.get("commandLine")),
            raw_data=alert,
        )

    def normalize_many(self, alerts: list[dict]) -> list[SecurityEvent]:
        return [self.normalize(alert) for alert in alerts]
