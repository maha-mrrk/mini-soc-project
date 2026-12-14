
class PowerShellDetector:

    RULE_ID = "SOC-003"

    SUSPICIOUS_INDICATORS = [
        "-encodedcommand",
        "frombase64string",
        "downloadstring",
        "invoke-expression",
        "invoke-webrequest",
    ]

    def detect(self, events: list) -> list[dict]:
        alerts = []

        for event in events:
            process_name = (event.process_name or "").lower()
            command_line = (event.command_line or "").lower()

            if not (
                process_name.endswith("powershell.exe")
                or process_name.endswith("pwsh.exe")
            ):
                continue

            matched_indicators = [
                indicator
                for indicator in self.SUSPICIOUS_INDICATORS
                if indicator in command_line
            ]

            if not matched_indicators:
                continue

            alerts.append({
                "rule_id": self.RULE_ID,
                "title": "Suspicious PowerShell execution",
                "severity": "high",
                "mitre_attack": "T1059.001",
                "username": event.username,
                "host": event.host,
                "process": event.process_name,
                "indicators": matched_indicators,
                "description": (
                    "PowerShell execution contains suspicious indicators: "
                    + ", ".join(matched_indicators)
                )
            })

        return alerts
