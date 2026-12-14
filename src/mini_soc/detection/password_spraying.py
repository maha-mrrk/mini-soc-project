
from collections import defaultdict
from datetime import datetime, timedelta


class PasswordSprayingDetector:

    RULE_ID = "SOC-004"
    THRESHOLD = 5
    WINDOW_MINUTES = 5

    @staticmethod
    def parse_timestamp(timestamp):
        return datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

    def detect(self, events: list) -> list[dict]:
        grouped_events = defaultdict(list)

        for event in events:
            if event.event_id != "4625":
                continue

            if not event.username or not event.source_ip:
                continue

            grouped_events[event.source_ip].append(event)

        alerts = []

        for source_ip, failures in grouped_events.items():
            failures.sort(
                key=lambda event: self.parse_timestamp(event.timestamp)
            )

            for index, event in enumerate(failures):
                start = self.parse_timestamp(event.timestamp)
                window_end = start + timedelta(
                    minutes=self.WINDOW_MINUTES
                )

                matching_events = [
                    candidate
                    for candidate in failures[index:]
                    if self.parse_timestamp(candidate.timestamp) <= window_end
                ]

                targeted_accounts = sorted({
                    candidate.username
                    for candidate in matching_events
                })

                if len(targeted_accounts) >= self.THRESHOLD:
                    alerts.append({
                        "rule_id": self.RULE_ID,
                        "title": "Possible password spraying attack",
                        "severity": "high",
                        "mitre_attack": "T1110.003",
                        "source_ip": source_ip,
                        "targeted_accounts": targeted_accounts,
                        "distinct_accounts": len(targeted_accounts),
                        "failed_attempts": len(matching_events),
                        "description": (
                            f"Failed login attempts against "
                            f"{len(targeted_accounts)} different accounts "
                            f"from {source_ip} within "
                            f"{self.WINDOW_MINUTES} minutes."
                        )
                    })
                    break

        return alerts
