
from collections import defaultdict
from datetime import datetime, timedelta, timezone


class RansomwareDetector:

    RULE_ID = "SOC-006"
    THRESHOLD = 20
    MIN_DISTINCT_FILES = 10
    WINDOW_SECONDS = 120

    FILE_EVENT_TYPES = {
        "file_activity",
        "file_creation",
        "file_modification",
        "file_deletion",
        "file_rename",
    }

    SYSmon_FILE_EVENT_IDS = {"11", "23", "26"}

    @staticmethod
    def _parse_timestamp(value):
        try:
            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            return timestamp
        except (ValueError, AttributeError):
            return None

    @staticmethod
    def _get_file_path(event):
        data = event.raw_data or {}

        nested = (
            data.get("data", {})
            .get("win", {})
            .get("eventdata", {})
            .get("targetFilename")
        )
        if nested and nested != "-":
            return nested

        for field in (
            "TargetFilename",
            "FileName",
            "file_path",
            "path",
        ):
            value = data.get(field)
            if value and value != "-":
                return value

        return None

    def detect(self, events: list) -> list[dict]:
        host_events = defaultdict(list)

        for event in events:
            is_file_event = (
                event.event_type in self.FILE_EVENT_TYPES
                or str(event.event_id) in self.SYSmon_FILE_EVENT_IDS
            )

            if not is_file_event:
                continue

            timestamp = self._parse_timestamp(event.timestamp)
            file_path = self._get_file_path(event)

            if not timestamp or not file_path:
                continue

            host_events[event.host].append(
                (timestamp, file_path)
            )

        alerts = []

        for host, records in host_events.items():
            records.sort(key=lambda item: item[0])
            window = []
            best = None

            for timestamp, file_path in records:
                window.append((timestamp, file_path))

                cutoff = timestamp - timedelta(
                    seconds=self.WINDOW_SECONDS
                )

                window = [
                    item for item in window
                    if item[0] >= cutoff
                ]

                distinct_files = {
                    item[1] for item in window
                }

                if (
                    len(window) >= self.THRESHOLD
                    and len(distinct_files) >= self.MIN_DISTINCT_FILES
                ):
                    candidate = {
                        "rule_id": self.RULE_ID,
                        "title": "Possible ransomware-like file activity",
                        "severity": "high",
                        "mitre_attack": "T1486",
                        "host": host,
                        "file_events": len(window),
                        "distinct_files": len(distinct_files),
                        "affected_files": sorted(distinct_files),
                        "description": (
                            f"Detected {len(window)} file events affecting "
                            f"{len(distinct_files)} distinct files on {host} "
                            f"within {self.WINDOW_SECONDS} seconds."
                        ),
                    }
                    if (
                        best is None
                        or candidate["file_events"] > best["file_events"]
                    ):
                        best = candidate

            if best:
                alerts.append(best)

        return alerts
