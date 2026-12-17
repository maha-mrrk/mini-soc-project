
from mini_soc.models.event import SecurityEvent


class WindowsEventNormalizer:

    EVENT_MAPPING = {
        4624: ("authentication", "info"),
        4625: ("authentication", "medium"),
        4672: ("privilege_assignment", "info"),
        4688: ("process_creation", "info"),
        4728: ("privileged_group_modification", "high"),
        4732: ("privileged_group_modification", "high"),
        4756: ("privileged_group_modification", "high"),
    }

    @staticmethod
    def clean(value):
        if value is None or value in ("", "-"):
            return None
        return value.strip() if isinstance(value, str) else value

    def normalize(self, raw_event: dict) -> SecurityEvent:
        event_id = int(raw_event["EventId"])
        data = raw_event.get("EventData", {})

        event_type, severity = self.EVENT_MAPPING.get(
            event_id, ("unknown", "info")
        )

        # For authentication events, identify the target account.
        # For process and group events, identify the initiating account.
        if event_id in (4624, 4625):
            username = self.clean(data.get("TargetUserName"))
        else:
            username = (
                self.clean(data.get("SubjectUserName"))
                or self.clean(data.get("TargetUserName"))
            )

        return SecurityEvent(
            timestamp=raw_event["TimeCreated"],
            event_type=event_type,
            source="windows_security",
            host=raw_event["MachineName"],
            severity=severity,

            source_ip=self.clean(data.get("IpAddress")),

            username=username,

            process_name=(
                self.clean(data.get("NewProcessName"))
                or self.clean(data.get("ProcessName"))
            ),

            command_line=self.clean(data.get("CommandLine")),

            event_id=str(event_id),

            logon_type=self.clean(data.get("LogonType")),

            logon_id=(
                self.clean(data.get("TargetLogonId"))
                or self.clean(data.get("SubjectLogonId"))
            ),

            process_id=(
                self.clean(data.get("NewProcessId"))
                or self.clean(data.get("ProcessId"))
            ),

            raw_data=data,
        )

    def normalize_many(self, raw_events: list[dict]) -> list[SecurityEvent]:
        return [self.normalize(event) for event in raw_events]
