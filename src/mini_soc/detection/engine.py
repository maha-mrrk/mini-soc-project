from mini_soc.detection.local_brute_force import LocalBruteForceDetector
from mini_soc.detection.brute_force import BruteForceDetector
from mini_soc.detection.privileged_activity import PrivilegedActivityDetector
from mini_soc.detection.powershell_detector import PowerShellDetector
from mini_soc.detection.password_spraying import PasswordSprayingDetector
from mini_soc.detection.ransomware_detector import RansomwareDetector
from mini_soc.detection.privileged_group_detector import PrivilegedGroupDetector

from mini_soc.models.alert import SecurityAlert
from mini_soc.threat_intel.ioc_matcher import IOCMatcher


class DetectionEngine:

    def __init__(self, ioc_matcher: IOCMatcher | None = None):
        self.ioc_matcher = ioc_matcher

        self.detectors = [
	    LocalBruteForceDetector(),
            BruteForceDetector(),
   	    PrivilegedActivityDetector(),
            PowerShellDetector(),
            PasswordSprayingDetector(),
            PrivilegedGroupDetector(),
            RansomwareDetector(),
        ]

    def analyze(self, events: list) -> list[dict]:
        alerts = []

        for detector in self.detectors:
            detected_alerts = detector.detect(events)

            for alert_data in detected_alerts:
                alert = SecurityAlert.from_dict(alert_data)

                if self.ioc_matcher:
                    matches = self.ioc_matcher.match_alert(alert)
                    alert.enrich_with_cti(matches)

                alerts.append(alert.to_dict())

        return alerts
