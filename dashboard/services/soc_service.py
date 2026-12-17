
from __future__ import annotations


from mini_soc.collectors.wazuh_collector import WazuhCollector
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mini_soc.detection.engine import DetectionEngine
from mini_soc.pipeline import MiniSOCPipeline
from mini_soc.response.engine import IncidentResponseEngine
from mini_soc.response.executor import IncidentResponseExecutor
from mini_soc.response.playbook import build_playbooks
from mini_soc.threat_intel.ioc_matcher import IOCMatcher
from mini_soc.threat_intel.ioc_store import IOCStore

try:
    from ..data_service import (
        IOC_FILE,
        LOGS_DIR,
        RULE_METADATA,
        SEVERITY_ORDER,
        _aggregate_iocs,
        _extract_users,
        load_events,
    )
except ImportError:
    from data_service import (
        IOC_FILE,
        LOGS_DIR,
        RULE_METADATA,
        SEVERITY_ORDER,
        _aggregate_iocs,
        _extract_users,
        load_events,
    )


SIMULATION_WARNING = (
    "Toutes les actions du Response Center sont des simulations. "
    "Aucune isolation rÃƒÂ©seau, suppression de malware, dÃƒÂ©sactivation de compte "
    "ou modification rÃƒÂ©elle du systÃƒÂ¨me n'est effectuÃƒÂ©e."
)


def _parse_timestamp(value: Any) -> datetime:
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _matches_text(query: str | None, *values: Any) -> bool:
    if not query:
        return True
    needle = query.casefold()
    return any(needle in str(value or "").casefold() for value in values)


def _equals_filter(actual: Any, expected: str | None) -> bool:
    if expected is None or str(expected).strip() == "":
        return True
    return str(actual or "").casefold() == str(expected).strip().casefold()


def _in_time_range(
    value: Any,
    start: datetime | None,
    end: datetime | None,
) -> bool:
    if start is None and end is None:
        return True
    try:
        timestamp = _parse_timestamp(value)
    except (TypeError, ValueError):
        return False
    if start is not None and timestamp < start:
        return False
    if end is not None and timestamp > end:
        return False
    return True


class SOCService:
    """In-memory orchestration layer over the existing Mini-SOC components.

    The service reuses the real models, engines, pipeline and playbooks from
    ``src/mini_soc``. It never reimplements detection, CTI matching or
    incident classification logic.
    """



    def __init__(
        self,
        logs_dir: Path | str = LOGS_DIR,
        ioc_file: Path | str = IOC_FILE,
    ):
        self.logs_dir = Path(logs_dir)
        self.ioc_file = Path(ioc_file)
        self._lock = threading.RLock()
        self._response_audit: list[dict[str, Any]] = []
        self._load_snapshot()


    def refresh(self) -> None:
        """Fetch the latest Wazuh events and rebuild the SOC snapshot."""
        print("[SOC] Refreshing data from Wazuh...")
        self._load_snapshot()




    # ------------------------------------------------------------------
    # Snapshot / lifecycle
    # ------------------------------------------------------------------
    



    def _load_snapshot(self) -> None:
        data_mode = "demo"
        synthetic_data = True
    
        try:
            config_path = Path(__file__).resolve().parents[2] / "config" / "wazuh.json"
            collector = WazuhCollector(config_path=config_path)
            events = collector.collect(size=10000)
    
            if events:
                data_mode = "wazuh"
                synthetic_data = False
                self.wazuh_collector = collector
                print(f"[SOC] {len(events)} events loaded from Wazuh.")
            else:
                print("[SOC] No new Wazuh events. Using demo data.")
                events = load_events(self.logs_dir)
    
        except (OSError, ValueError, KeyError, RuntimeError) as exc:
            print(f"[SOC] Wazuh unavailable: {exc}")
            print("[SOC] Falling back to demo data.")
            events = load_events(self.logs_dir)
    
        ioc_store = IOCStore()
        if self.ioc_file.exists():
            ioc_store.load_from_file(str(self.ioc_file))
    
        ioc_matcher = IOCMatcher(ioc_store)
        detection_engine = DetectionEngine(ioc_matcher=ioc_matcher)
        response_engine = IncidentResponseEngine()
    
        pipeline = MiniSOCPipeline(
            detection_engine=detection_engine,
            response_engine=response_engine,
        )
    
        result = pipeline.process_events(events)
    
        with self._lock:
            self.events = events
            self.data_mode = data_mode
            self.synthetic_data = synthetic_data
            self.ioc_store = ioc_store
            self.ioc_matcher = ioc_matcher
            self.detection_engine = detection_engine
            self.response_engine = response_engine
            self.pipeline = pipeline
            self.executor = IncidentResponseExecutor()
            self.playbooks = build_playbooks()
            self.playbooks_by_id = {
                playbook.playbook_id: playbook
                for playbook in self.playbooks.values()
            }
            self.alerts = list(result.get("alerts", []))
            self.incidents = response_engine.incidents
            self.result = result
            self._events_analyzed = result.get("events_analyzed", len(events))
            self._alerts_generated = result.get("alerts_generated", len(self.alerts))
            self._incidents_created = result.get("incidents_created", len(self.incidents))
            self._response_audit = []
            self.snapshot_created_at = datetime.now(timezone.utc).isoformat()




    # ------------------------------------------------------------------
    # Serialization helpers (API projections only, no domain duplication)
    # ------------------------------------------------------------------
    @staticmethod
    def _serialize_event(event: Any) -> dict[str, Any]:
        return {
            "event_uid": event.event_uid,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "source": event.source,
            "host": event.host,
            "severity": event.severity,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "username": event.username,
            "process_name": event.process_name,
            "event_id": event.event_id,
            "logon_type": event.logon_type,
            "logon_id": event.logon_id,
            "process_id": event.process_id,
            "command_line": event.command_line,
            "raw_data": event.raw_data,
        }

    def _serialize_incident(self, incident: Any) -> dict[str, Any]:
        data = incident.to_dict()
        playbook = self.playbooks_by_id.get(incident.playbook_id)
        data["playbook_name"] = playbook.name if playbook else None
        return data

    @staticmethod
    def _serialize_playbook(playbook: Any) -> dict[str, Any]:
        return {
            "playbook_id": playbook.playbook_id,
            "name": playbook.name,
            "incident_type": playbook.incident_type,
            "steps_count": len(playbook.steps),
            "steps": [
                {
                    "step_id": step.step_id,
                    "phase": step.phase,
                    "action": step.action,
                    "description": step.description,
                }
                for step in playbook.steps
            ],
        }

    def _ioc_match_index(self) -> dict[str, dict[str, Any]]:
        index: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "matched_fields": set(),
                "rule_ids": set(),
                "alert_ids": set(),
            }
        )
        for alert in self.alerts:
            for match in alert.get("cti_matches") or []:
                ioc_id = match.get("ioc_id")
                if not ioc_id:
                    continue
                entry = index[str(ioc_id)]
                if match.get("matched_field"):
                    entry["matched_fields"].add(str(match["matched_field"]))
                if alert.get("rule_id"):
                    entry["rule_ids"].add(str(alert["rule_id"]))
                if alert.get("alert_id"):
                    entry["alert_ids"].add(str(alert["alert_id"]))
        return index

    @staticmethod
    def _serialize_ioc(
        ioc: Any,
        match_index: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        entry = match_index.get(ioc.id) or {
            "matched_fields": set(),
            "rule_ids": set(),
            "alert_ids": set(),
        }
        alert_ids = sorted(entry["alert_ids"])
        return {
            "ioc_id": ioc.id,
            "ioc_type": ioc.type,
            "ioc_value": ioc.value,
            "source": ioc.source,
            "threat_type": ioc.threat_type,
            "confidence": ioc.confidence,
            "description": ioc.description,
            "matched": bool(alert_ids),
            "matched_fields": sorted(entry["matched_fields"]),
            "rule_ids": sorted(entry["rule_ids"]),
            "alert_ids": alert_ids,
            "alert_count": len(alert_ids),
        }

    @staticmethod
    def _paginate(
        items: list[dict[str, Any]],
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        total = len(items)
        safe_limit = max(0, limit)
        safe_offset = max(0, offset)
        return {
            "items": items[safe_offset: safe_offset + safe_limit],
            "total": total,
            "limit": safe_limit,
            "offset": safe_offset,
        }

    # ------------------------------------------------------------------
    # Health / overview
    # ------------------------------------------------------------------
    def health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": "ok",
                "service": "mini-soc-dashboard",
                "data_mode": self.data_mode,
		"synthetic_data": self.synthetic_data,
                "persistence": "in-memory",
                "snapshot_created_at": self.snapshot_created_at,
                "events_loaded": len(self.events),
                "alerts_loaded": len(self.alerts),
                "incidents_loaded": len(self.incidents),
                "iocs_loaded": len(self.ioc_store.get_all()),
                "playbooks_loaded": len(self.playbooks_by_id),
                "response_actions_recorded": len(self._response_audit),
                "restart_note": (
                    "Les donnees sont conservees en memoire pendant la session "
                    "du serveur ; un redemarrage reinitialise l'etat."
                ),
            }

    def get_overview(self) -> dict[str, Any]:
        with self._lock:
            alerts = self.alerts
            incidents = self.incidents

            severity_counts = Counter(
                str(alert.get("severity") or "unknown").lower()
                for alert in alerts
            )
            ordered_severities = [
                severity
                for severity in SEVERITY_ORDER
                if severity_counts.get(severity)
            ] + sorted(
                severity
                for severity in severity_counts
                if severity not in SEVERITY_ORDER
            )
            alerts_by_severity = [
                {"severity": severity, "count": severity_counts[severity]}
                for severity in ordered_severities
            ]

            rule_counts = Counter(
                str(alert.get("rule_id")) for alert in alerts
            )
            rules = [
                {
                    "rule_id": rule_id,
                    "name": metadata["name"],
                    "mitre_attack": metadata["mitre_attack"],
                    "severity": metadata["severity"],
                    "count": rule_counts.get(rule_id, 0),
                }
                for rule_id, metadata in RULE_METADATA.items()
            ]

            host_counts: Counter[str] = Counter()
            user_counts: Counter[str] = Counter()
            for alert in alerts:
                evidence = alert.get("evidence") or {}
                host = alert.get("host") or evidence.get("host")
                if host and str(host).strip():
                    host_counts[str(host).strip()] += 1
                for user in _extract_users(alert):
                    user_counts[user] += 1

            hosts = [
                {"name": name, "count": count}
                for name, count in sorted(
                    host_counts.items(),
                    key=lambda item: (-item[1], item[0]),
                )
            ]
            users = [
                {"name": name, "count": count}
                for name, count in sorted(
                    user_counts.items(),
                    key=lambda item: (-item[1], item[0]),
                )
            ]

            open_incidents = []
            for incident in incidents:
                if str(incident.status).lower() != "open":
                    continue
                playbook = self.playbooks_by_id.get(incident.playbook_id)
                open_incidents.append(
                    {
                        "incident_id": incident.incident_id,
                        "alert_id": incident.alert_id,
                        "title": incident.title,
                        "incident_type": incident.incident_type,
                        "severity": incident.severity,
                        "status": incident.status,
                        "playbook_id": incident.playbook_id,
                        "playbook_name": playbook.name if playbook else None,
                        "created_at": incident.created_at,
                        "steps_count": len(incident.steps),
                    }
                )

            alerts_table = []
            for alert in alerts:
                evidence = alert.get("evidence") or {}
                alerts_table.append(
                    {
                        "alert_id": alert.get("alert_id"),
                        "rule_id": alert.get("rule_id"),
                        "title": alert.get("title"),
                        "severity": alert.get("severity"),
                        "mitre_attack": alert.get("mitre_attack"),
                        "host": alert.get("host") or evidence.get("host"),
                        "timestamp": alert.get("timestamp"),
                        "cti_matches": [
                            {
                                "ioc_id": match.get("ioc_id"),
                                "ioc_value": match.get("ioc_value"),
                            }
                            for match in (alert.get("cti_matches") or [])
                        ],
                    }
                )

            return {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "events_analyzed": self._events_analyzed,
                "alerts_generated": self._alerts_generated,
                "incidents_created": self._incidents_created,
                "open_incident_count": len(open_incidents),
                "alerts_by_severity": alerts_by_severity,
                "rules": rules,
                "hosts": hosts,
                "users": users,
                "iocs": _aggregate_iocs(alerts, self.ioc_store),
                "ioc_catalog_count": len(self.ioc_store.get_all()),
                "open_incidents": open_incidents,
                "alerts": alerts_table,
                "data_mode": self.data_mode,
            }

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def list_events(
        self,
        *,
        q: str | None = None,
        host: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        event_type: str | None = None,
        source: str | None = None,
        severity: str | None = None,
        event_id: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        start_dt = _parse_timestamp(start) if start else None
        end_dt = _parse_timestamp(end) if end else None
        with self._lock:
            items = []
            for event in self.events:
                payload = self._serialize_event(event)
                if not _matches_text(
                    q,
                    payload["event_uid"],
                    payload["timestamp"],
                    payload["event_type"],
                    payload["source"],
                    payload["host"],
                    payload["severity"],
                    payload["source_ip"],
                    payload["destination_ip"],
                    payload["username"],
                    payload["process_name"],
                    payload["event_id"],
                    payload["command_line"],
                    payload["raw_data"],
                ):
                    continue
                if not _equals_filter(payload["host"], host):
                    continue
                if not _equals_filter(payload["username"], username):
                    continue
                if not _equals_filter(payload["source_ip"], source_ip):
                    continue
                if not _equals_filter(payload["event_type"], event_type):
                    continue
                if not _equals_filter(payload["source"], source):
                    continue
                if not _equals_filter(payload["severity"], severity):
                    continue
                if not _equals_filter(payload["event_id"], event_id):
                    continue
                if not _in_time_range(payload["timestamp"], start_dt, end_dt):
                    continue
                items.append(payload)
            return self._paginate(items, limit, offset)

    def get_event(self, event_uid: str) -> dict[str, Any] | None:
        with self._lock:
            for event in self.events:
                if event.event_uid == event_uid:
                    return self._serialize_event(event)
            return None

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    @staticmethod
    def _alert_matches_filters(
        alert: dict[str, Any],
        *,
        q: str | None,
        rule_id: str | None,
        severity: str | None,
        host: str | None,
        username: str | None,
        source_ip: str | None,
        has_cti: bool | None,
        start_dt: datetime | None,
        end_dt: datetime | None,
    ) -> bool:
        evidence = alert.get("evidence") or {}
        users = _extract_users(alert)
        matches = alert.get("cti_matches") or []
        if not _matches_text(
            q,
            alert.get("alert_id"),
            alert.get("rule_id"),
            alert.get("title"),
            alert.get("severity"),
            alert.get("description"),
            alert.get("host"),
            alert.get("mitre_attack"),
            evidence,
            matches,
        ):
            return False
        if not _equals_filter(alert.get("rule_id"), rule_id):
            return False
        if not _equals_filter(alert.get("severity"), severity):
            return False
        if not _equals_filter(alert.get("host") or evidence.get("host"), host):
            return False
        if expected_username := (username or "").strip():
            if expected_username.casefold() not in {
                user.casefold() for user in users
            }:
                return False
        if expected_source_ip := (source_ip or "").strip():
            if expected_source_ip.casefold() != str(
                evidence.get("source_ip") or ""
            ).casefold():
                return False
        if has_cti is not None and bool(matches) is not has_cti:
            return False
        if not _in_time_range(alert.get("timestamp"), start_dt, end_dt):
            return False
        return True

    def list_alerts(
        self,
        *,
        q: str | None = None,
        rule_id: str | None = None,
        severity: str | None = None,
        host: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        has_cti: bool | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        start_dt = _parse_timestamp(start) if start else None
        end_dt = _parse_timestamp(end) if end else None
        with self._lock:
            incident_by_alert = {
                incident.alert_id: incident.incident_id
                for incident in self.incidents
            }
            items = []
            for alert in self.alerts:
                if not self._alert_matches_filters(
                    alert,
                    q=q,
                    rule_id=rule_id,
                    severity=severity,
                    host=host,
                    username=username,
                    source_ip=source_ip,
                    has_cti=has_cti,
                    start_dt=start_dt,
                    end_dt=end_dt,
                ):
                    continue
                payload = dict(alert)
                payload["incident_id"] = incident_by_alert.get(
                    alert.get("alert_id")
                )
                items.append(payload)
            return self._paginate(items, limit, offset)

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            for alert in self.alerts:
                if alert.get("alert_id") == alert_id:
                    payload = dict(alert)
                    incident = next(
                        (
                            item
                            for item in self.incidents
                            if item.alert_id == alert_id
                        ),
                        None,
                    )
                    payload["incident_id"] = (
                        incident.incident_id if incident else None
                    )
                    return payload
            return None

    # ------------------------------------------------------------------
    # Threat Intelligence / IOCs
    # ------------------------------------------------------------------
    def list_iocs(
        self,
        *,
        q: str | None = None,
        ioc_type: str | None = None,
        source: str | None = None,
        threat_type: str | None = None,
        min_confidence: int | None = None,
        matched: bool | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            match_index = self._ioc_match_index()
            items = []
            for ioc in self.ioc_store.get_all():
                payload = self._serialize_ioc(ioc, match_index)
                if not _matches_text(
                    q,
                    payload["ioc_id"],
                    payload["ioc_type"],
                    payload["ioc_value"],
                    payload["source"],
                    payload["threat_type"],
                    payload["description"],
                ):
                    continue
                if not _equals_filter(payload["ioc_type"], ioc_type):
                    continue
                if not _equals_filter(payload["source"], source):
                    continue
                if not _equals_filter(payload["threat_type"], threat_type):
                    continue
                if (
                    min_confidence is not None
                    and int(payload["confidence"] or 0) < min_confidence
                ):
                    continue
                if matched is not None and payload["matched"] is not matched:
                    continue
                items.append(payload)
            return self._paginate(items, limit, offset)

    def get_ioc(self, ioc_id: str) -> dict[str, Any] | None:
        with self._lock:
            match_index = self._ioc_match_index()
            for ioc in self.ioc_store.get_all():
                if ioc.id == ioc_id:
                    return self._serialize_ioc(ioc, match_index)
            return None

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------
    def _incident_payloads(self) -> list[dict[str, Any]]:
        return [self._serialize_incident(incident) for incident in self.incidents]

    @staticmethod
    def _incident_matches_filters(
        incident: dict[str, Any],
        *,
        q: str | None,
        status: str | None,
        severity: str | None,
        incident_type: str | None,
        playbook_id: str | None,
        start_dt: datetime | None,
        end_dt: datetime | None,
    ) -> bool:
        if not _matches_text(
            q,
            incident.get("incident_id"),
            incident.get("alert_id"),
            incident.get("title"),
            incident.get("incident_type"),
            incident.get("severity"),
            incident.get("status"),
            incident.get("playbook_id"),
            incident.get("playbook_name"),
        ):
            return False
        if not _equals_filter(incident.get("status"), status):
            return False
        if not _equals_filter(incident.get("severity"), severity):
            return False
        if not _equals_filter(incident.get("incident_type"), incident_type):
            return False
        if not _equals_filter(incident.get("playbook_id"), playbook_id):
            return False
        if not _in_time_range(incident.get("created_at"), start_dt, end_dt):
            return False
        return True

    def list_incidents(
        self,
        *,
        q: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        incident_type: str | None = None,
        playbook_id: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        start_dt = _parse_timestamp(start) if start else None
        end_dt = _parse_timestamp(end) if end else None
        with self._lock:
            items = [
                payload
                for payload in self._incident_payloads()
                if self._incident_matches_filters(
                    payload,
                    q=q,
                    status=status,
                    severity=severity,
                    incident_type=incident_type,
                    playbook_id=playbook_id,
                    start_dt=start_dt,
                    end_dt=end_dt,
                )
            ]
            return self._paginate(items, limit, offset)

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            for incident in self.incidents:
                if incident.incident_id == incident_id:
                    return self._serialize_incident(incident)
            return None

    # ------------------------------------------------------------------
    # Playbooks
    # ------------------------------------------------------------------
    def list_playbooks(
        self,
        *,
        q: str | None = None,
        incident_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            items = []
            for playbook in sorted(
                self.playbooks.values(),
                key=lambda item: item.playbook_id,
            ):
                payload = self._serialize_playbook(playbook)
                if not _matches_text(
                    q,
                    payload["playbook_id"],
                    payload["name"],
                    payload["incident_type"],
                    payload["steps"],
                ):
                    continue
                if not _equals_filter(payload["incident_type"], incident_type):
                    continue
                items.append(payload)
            return self._paginate(items, limit, offset)

    def get_playbook(self, playbook_id: str) -> dict[str, Any] | None:
        with self._lock:
            playbook = self.playbooks_by_id.get(playbook_id)
            if not playbook:
                return None
            return self._serialize_playbook(playbook)

    # ------------------------------------------------------------------
    # Response Center (simulation + human approval)
    # ------------------------------------------------------------------
    def _find_incident(self, incident_id: str) -> Any | None:
        for incident in self.incidents:
            if incident.incident_id == incident_id:
                return incident
        return None

    def get_response_center(self) -> dict[str, Any]:
        with self._lock:
            return {
                "simulation_only": True,
                "warning": SIMULATION_WARNING,
                "items": self._incident_payloads(),
                "audit_log": list(reversed(self._response_audit)),
            }

    def simulate_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            incident = self._find_incident(incident_id)
            if incident is None:
                return None

            self.executor.execute(incident, approve_containment=False)
            self._response_audit.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "incident_id": incident.incident_id,
                    "action": "simulate",
                    "analyst": "system",
                    "reason": "Simulation du playbook sans approbation de containment.",
                    "resulting_status": incident.status,
                    "simulation_only": True,
                }
            )
            return {
                "simulation_only": True,
                "warning": SIMULATION_WARNING,
                "message": (
                    "Simulation executee. Le containment reste en attente "
                    "d'approbation humaine."
                ),
                "incident": self._serialize_incident(incident),
            }

    def approve_containment(
        self,
        incident_id: str,
        *,
        analyst: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            incident = self._find_incident(incident_id)
            if incident is None:
                return None
            if incident.status == "simulated":
                raise ValueError(
                    "Incident deja en statut simulated ; aucune action supplementaire."
                )

            previous_status = incident.status
            self.executor.execute(incident, approve_containment=True)
            self._response_audit.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "incident_id": incident.incident_id,
                    "action": "approve_containment",
                    "analyst": (analyst or "analyste").strip() or "analyste",
                    "reason": (reason or "Approbation explicite via dashboard.").strip(),
                    "previous_status": previous_status,
                    "resulting_status": incident.status,
                    "simulation_only": True,
                }
            )
            return {
                "simulation_only": True,
                "warning": SIMULATION_WARNING,
                "message": (
                    "Approbation enregistree. Les etapes restent simulees : "
                    "aucune action reelle n'a ete effectuee."
                ),
                "incident": self._serialize_incident(incident),
            }

    # ------------------------------------------------------------------
    # Backward-compatible dashboard payload
    # ------------------------------------------------------------------
    def build_dashboard_data(self) -> dict[str, Any]:
        return self.get_overview()


_service_lock = threading.Lock()
_service_instance: SOCService | None = None


def get_soc_service() -> SOCService:
    global _service_instance
    if _service_instance is None:
        with _service_lock:
            if _service_instance is None:
                _service_instance = SOCService()
    return _service_instance


def reset_soc_service() -> None:
    """Reset the in-memory singleton (mainly useful for tests/dev)."""
    global _service_instance
    with _service_lock:
        _service_instance = None
