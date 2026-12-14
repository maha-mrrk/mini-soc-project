
from mini_soc.detection.brute_force import BruteForceDetector
from mini_soc.detection.privileged_activity import PrivilegedActivityDetector
from mini_soc.detection.powershell_detector import PowerShellDetector
from mini_soc.detection.password_spraying import PasswordSprayingDetector
from mini_soc.detection.privileged_group_detector import PrivilegedGroupDetector

from mini_soc.models.alert import SecurityAlert


class DetectionEngine:

    def __init__(self):
        self.detectors = [
            BruteForceDetector(),
            PrivilegedActivityDetector(),
            PowerShellDetector(),
            PasswordSprayingDetector(),
            PrivilegedGroupDetector(),
        ]

    def analyze(self, events: list) -> list[dict]:
        alerts = []

        for detector in self.detectors:
            detected_alerts = detector.detect(events)

            for alert_data in detected_alerts:
                alert = SecurityAlert.from_dict(alert_data)
                alerts.append(alert.to_dict())

        return alerts
