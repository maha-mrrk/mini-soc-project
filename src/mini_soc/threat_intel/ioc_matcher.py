
from mini_soc.threat_intel.ioc_store import IOCStore


class IOCMatcher:

    def __init__(self, ioc_store: IOCStore):
        self.ioc_store = ioc_store

    def _build_match(self, field: str, value: str) -> dict | None:
        ioc = self.ioc_store.find("ip", value)

        if not ioc:
            return None

        return {
            "ioc_id": ioc.id,
            "ioc_type": ioc.type,
            "ioc_value": ioc.value,
            "matched_field": field,
            "source": ioc.source,
            "threat_type": ioc.threat_type,
            "confidence": ioc.confidence,
            "description": ioc.description,
        }

    def match_event(self, event) -> list[dict]:
        matches = []

        indicators = {
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
        }

        for field, value in indicators.items():
            if not value:
                continue

            match = self._build_match(field, value)

            if match:
                matches.append(match)

        return matches

    def match_alert(self, alert) -> list[dict]:
        matches = []

        indicators = {
            "source_ip": alert.evidence.get("source_ip"),
            "destination_ip": alert.evidence.get("destination_ip"),
        }

        for field, value in indicators.items():
            if not value:
                continue

            match = self._build_match(field, value)

            if match:
                matches.append(match)

        return matches
