from mini_soc.detection.engine import DetectionEngine
from mini_soc.response.engine import IncidentResponseEngine


class MiniSOCPipeline:

    def __init__(
        self,
        detection_engine: DetectionEngine | None = None,
        response_engine: IncidentResponseEngine | None = None,
    ):
        self.detection_engine = detection_engine or DetectionEngine()
        self.response_engine = response_engine or IncidentResponseEngine()

    def process_events(self, events: list) -> dict:
        # 1. Detect suspicious activity and enrich alerts with CTI
        alerts = self.detection_engine.analyze(events)

        # 2. Create incidents and assign response playbooks
        incidents = self.response_engine.process_alerts(alerts)

        return {
            "events_analyzed": len(events),
            "alerts_generated": len(alerts),
            "incidents_created": len(incidents),
            "alerts": alerts,
            "incidents": [
                incident.to_dict() for incident in incidents
            ],
        }