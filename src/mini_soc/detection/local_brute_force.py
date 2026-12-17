
from collections import defaultdict
from datetime import datetime, timedelta


class LocalBruteForceDetector:

    RULE_ID = "SOC-007"
    THRESHOLD = 5
    WINDOW_MINUTES = 5

    def detect(self, events: list) -> list[dict]:
        grouped = defaultdict(list)

        for event in events:
            if event.event_id != "4625":
                continue

            if event.source_ip is not None:
                continue

            if event.logon_type not in ("2", "7", "11"):
                continue

            if not event.username:
                continue

            grouped[(event.host, event.username)].append(event)

        alerts = []

        for (host, username), failures in grouped.items():
            failures.sort(
                key=lambda e: datetime.fromisoformat(
                    e.timestamp.replace("Z", "+00:00")
                )
            )

            for index, event in enumerate(failures):
                start = datetime.fromisoformat(
                    event.timestamp.replace("Z", "+00:00")
                )
                end = start + timedelta(minutes=self.WINDOW_MINUTES)

                matching = [
                    candidate
                    for candidate in failures[index:]
                    if datetime.fromisoformat(
                        candidate.timestamp.replace("Z", "+00:00")
                    ) <= end
                ]

                if len(matching) >= self.THRESHOLD:
                    alerts.append({
                        "rule_id": self.RULE_ID,
                        "title": "Repeated local login failures",
                        "severity": "medium",
                        "description": (
                            f"{len(matching)} failed local login attempts "
                            f"for {username} on {host} within "
                            f"{self.WINDOW_MINUTES} minutes."
                        ),
                        "host": host,
                        "mitre_attack": "T1110",
                        "username": username,
                        "failed_attempts": len(matching),
                        "logon_type": event.logon_type,
                    })
                    break

        return alerts
