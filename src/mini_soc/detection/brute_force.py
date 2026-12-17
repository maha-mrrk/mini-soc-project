
from collections import defaultdict
from datetime import datetime, timedelta


class BruteForceDetector:

    RULE_ID = "SOC-001"
    THRESHOLD = 5
    WINDOW_MINUTES = 5

    def detect(self, events: list) -> list[dict]:
        grouped_events = defaultdict(list)

        for event in events:
            if event.event_id != "4625":
                continue

            if not event.username or not event.source_ip:
                continue

            key = (event.username, event.source_ip)
            grouped_events[key].append(event)

        alerts = []

        for (username, source_ip), failures in grouped_events.items():
            failures.sort(
                key=lambda event: datetime.fromisoformat(
                    event.timestamp.replace("Z", "+00:00")
                )
            )

            for index, event in enumerate(failures):
                start = datetime.fromisoformat(
                    event.timestamp.replace("Z", "+00:00")
                )

                window_end = start + timedelta(
                    minutes=self.WINDOW_MINUTES
                )

                matching_events = [
                    candidate
                    for candidate in failures[index:]
                    if datetime.fromisoformat(
                        candidate.timestamp.replace("Z", "+00:00")
                    ) <= window_end
                ]

                if len(matching_events) >= self.THRESHOLD:
                    alerts.append({
                        "rule_id": self.RULE_ID,
                        "title": "Possible brute-force attack",
                        "severity": "high",
                        "mitre_attack": "T1110",
                        "username": username,
                        "source_ip": source_ip,
                        "failed_attempts": len(matching_events),
                        "description": (
                            f"{len(matching_events)} failed login attempts "
                            f"for user {username} from {source_ip} "
                            f"within {self.WINDOW_MINUTES} minutes."
                        )
                    })
                    break

        return alerts
