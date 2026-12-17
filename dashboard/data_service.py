from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mini_soc.detection.engine import DetectionEngine
from mini_soc.models.event import SecurityEvent
from mini_soc.normalizers.windows_normalizer import WindowsEventNormalizer
from mini_soc.pipeline import MiniSOCPipeline
from mini_soc.response.playbook import build_playbooks
from mini_soc.threat_intel.ioc_matcher import IOCMatcher
from mini_soc.threat_intel.ioc_store import IOCStore


ROOT_DIR = Path(__file__).resolve().parent.parent
LOGS_DIR = ROOT_DIR / "data" / "sample-logs"
IOC_FILE = ROOT_DIR / "data" / "ioc" / "sample_iocs.json"

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

RULE_METADATA = {
    "SOC-001": {
        "name": "Brute-force attack",
        "mitre_attack": "T1110",
        "severity": "high",
    },
    "SOC-002": {
        "name": "Privileged account activity",
        "mitre_attack": "T1078",
        "severity": "medium",
    },
    "SOC-003": {
        "name": "Suspicious PowerShell execution",
        "mitre_attack": "T1059.001",
        "severity": "high",
    },
    "SOC-004": {
        "name": "Password spraying",
        "mitre_attack": "T1110.003",
        "severity": "high",
    },
    "SOC-005": {
        "name": "Privileged group modification",
        "mitre_attack": "T1098",
        "severity": "high",
    },
    "SOC-006": {
        "name": "Ransomware-like file activity",
        "mitre_attack": "T1486",
        "severity": "high",
    },
    "SOC-007": {
        "name": "Repeated local login failures",
        "mitre_attack": "T1110",
        "severity": "medium",
    },	
}

EVENT_FIELDS = {
    "timestamp",
    "event_type",
    "source",
    "host",
    "severity",
    "source_ip",
    "destination_ip",
    "username",
    "process_name",
    "event_id",
    "logon_type",
    "logon_id",
    "process_id",
    "command_line",
    "raw_data",
    "event_uid",
}


def _read_log_file(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8-sig")

    if not text.strip():
        return []

    if path.suffix.lower() == ".jsonl":
        records = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSONL in {path.name} at line {line_number}: {exc}"
                ) from exc
            records.extend(item if isinstance(item, list) else [item])
        return records

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path.name}: {exc}") from exc

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if isinstance(data.get("events"), list):
            return data["events"]
        return [data]
    return []


def load_event_records(logs_dir: Path | str = LOGS_DIR) -> list[dict[str, Any]]:
    logs_path = Path(logs_dir)

    if not logs_path.exists():
        return []

    records: list[dict[str, Any]] = []
    for path in sorted(logs_path.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl"}:
            continue
        for item in _read_log_file(path):
            if isinstance(item, dict):
                records.append(item)
    return records


def _to_security_event(
    record: dict[str, Any],
    normalizer: WindowsEventNormalizer,
    source_name: str,
) -> SecurityEvent:
    # Raw Windows security events (EventId/EventData/...) are normalized
    # without using the WindowsEventCollector.
    if "EventId" in record:
        try:
            return normalizer.normalize(record)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid raw Windows event in {source_name}: {exc}"
            ) from exc

    payload = {key: value for key, value in record.items() if key in EVENT_FIELDS}
    missing = [
        field
        for field in ("timestamp", "event_type", "source", "host")
        if field not in payload
    ]
    if missing:
        raise ValueError(
            f"Invalid event in {source_name}: missing field(s) {', '.join(missing)}"
        )

    try:
        return SecurityEvent(**payload)
    except TypeError as exc:
        raise ValueError(f"Invalid event in {source_name}: {exc}") from exc


def load_events(
    logs_dir: Path | str = LOGS_DIR,
) -> list[SecurityEvent]:
    logs_path = Path(logs_dir)
    normalizer = WindowsEventNormalizer()

    events: list[SecurityEvent] = []
    if not logs_path.exists():
        return events

    for path in sorted(logs_path.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl"}:
            continue
        for record in _read_log_file(path):
            if isinstance(record, dict):
                events.append(_to_security_event(record, normalizer, path.name))
    return events


def _extract_users(alert: dict[str, Any]) -> set[str]:
    evidence = alert.get("evidence") or {}
    users: set[str] = set()

    for key in ("username", "actor", "added_member"):
        value = evidence.get(key)
        if value and str(value).strip() and str(value).strip() != "Unknown":
            users.add(str(value).strip())

    targeted_accounts = evidence.get("targeted_accounts") or []
    if isinstance(targeted_accounts, list):
        for account in targeted_accounts:
            if account and str(account).strip() != "Unknown":
                users.add(str(account).strip())

    return users


def _aggregate_iocs(
    alerts: list[dict[str, Any]],
    store: IOCStore,
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}

    for alert in alerts:
        for match in alert.get("cti_matches") or []:
            ioc_id = match.get("ioc_id")
            if not ioc_id:
                continue

            entry = by_id.get(ioc_id)
            if entry is None:
                entry = {
                    "ioc_id": ioc_id,
                    "ioc_type": match.get("ioc_type"),
                    "ioc_value": match.get("ioc_value"),
                    "source": match.get("source"),
                    "threat_type": match.get("threat_type"),
                    "confidence": match.get("confidence"),
                    "description": match.get("description"),
                    "matched_fields": set(),
                    "rule_ids": set(),
                    "alert_ids": set(),
                }
                by_id[ioc_id] = entry

            if match.get("matched_field"):
                entry["matched_fields"].add(str(match["matched_field"]))
            if alert.get("rule_id"):
                entry["rule_ids"].add(str(alert["rule_id"]))
            if alert.get("alert_id"):
                entry["alert_ids"].add(str(alert["alert_id"]))

    results = []
    for ioc_id in sorted(by_id):
        entry = by_id[ioc_id]
        entry["matched_fields"] = sorted(entry["matched_fields"])
        entry["rule_ids"] = sorted(entry["rule_ids"])
        alert_ids = sorted(entry["alert_ids"])
        entry["alert_ids"] = alert_ids
        entry["alert_count"] = len(alert_ids)
        results.append(entry)

    # Complete missing metadata from the store when available.
    for entry in results:
        ioc = next(
            (item for item in store.get_all() if item.id == entry["ioc_id"]),
            None,
        )
        if ioc:
            entry.setdefault("ioc_type", ioc.type)
            entry.setdefault("ioc_value", ioc.value)
            entry.setdefault("source", ioc.source)
            entry.setdefault("threat_type", ioc.threat_type)
            entry.setdefault("confidence", ioc.confidence)
            entry.setdefault("description", ioc.description)

    results.sort(key=lambda item: (-item["alert_count"], item["ioc_id"]))
    return results


def build_dashboard_data(
    logs_dir: Path | str = LOGS_DIR,
    ioc_file: Path | str = IOC_FILE,
) -> dict[str, Any]:
    """Backward-compatible dashboard payload.

    Uses the shared in-memory SOCService singleton for the default demo
    dataset, so incident/alert IDs stay stable across requests. Custom paths
    still get a dedicated in-memory service instance.
    """
    try:
        from .services.soc_service import SOCService, get_soc_service
    except ImportError:
        from services.soc_service import SOCService, get_soc_service

    if (
        Path(logs_dir).resolve() == Path(LOGS_DIR).resolve()
        and Path(ioc_file).resolve() == Path(IOC_FILE).resolve()
    ):
        return get_soc_service().get_overview()

    return SOCService(logs_dir=logs_dir, ioc_file=ioc_file).get_overview()
