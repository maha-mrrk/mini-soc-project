from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from flask import Flask, jsonify, render_template, request

try:
    from .data_service import build_dashboard_data
except ImportError:
    from data_service import build_dashboard_data

try:
    from .services.soc_service import get_soc_service
except ImportError:
    from services.soc_service import get_soc_service


app = Flask(__name__)


def _int_param(name: str, default: int, minimum: int = 0, maximum: int = 500) -> int:
    raw = request.args.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"Parametre '{name}' invalide : entier attendu."
        ) from exc
    if value < minimum:
        raise ValueError(
            f"Parametre '{name}' invalide : doit etre >= {minimum}."
        )
    return min(value, maximum)


def _bool_param(name: str) -> bool | None:
    raw = request.args.get(name)
    if raw is None or not raw.strip():
        return None
    normalized = raw.strip().lower()
    if normalized in {"all", "any", "tous", "toutes"}:
        return None
    if normalized in {"1", "true", "yes", "oui", "on"}:
        return True
    if normalized in {"0", "false", "no", "non", "off"}:
        return False
    raise ValueError(
        f"Parametre '{name}' invalide : booleen attendu (true/false)."
    )


def _text_param(name: str) -> str | None:
    raw = request.args.get(name)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped or None


@app.errorhandler(ValueError)
def handle_value_error(error: ValueError):
    return jsonify({"error": str(error)}), 400


@app.get("/")
def index():
    return render_template("index.html")


# ----------------------------------------------------------------------
# Overview / compatibility
# ----------------------------------------------------------------------
@app.get("/api/health")
def health_api():
    return jsonify(get_soc_service().health())


@app.get("/api/overview")
def overview_api():
    try:
        data = get_soc_service().get_overview()
    except Exception as error:
        app.logger.exception("Unable to build overview data")
        return jsonify({"error": str(error)}), 500
    return jsonify(data)



@app.post("/api/refresh")
def refresh_api():
    try:
        service = get_soc_service()
        service.refresh()
        return jsonify({
            "status": "ok",
            "data": service.get_overview()
        })
    except Exception as error:
        app.logger.exception("Unable to refresh SOC data")
        return jsonify({"error": str(error)}), 500


@app.get("/api/dashboard")
def dashboard_api():
    try:
        data = build_dashboard_data()
    except Exception as error:  # Surface data-loading errors in the UI.
        app.logger.exception("Unable to build dashboard data")
        return jsonify({"error": str(error)}), 500

    return jsonify(data)


# ----------------------------------------------------------------------
# Events Explorer
# ----------------------------------------------------------------------
@app.get("/api/events")
def events_api():
    service = get_soc_service()
    return jsonify(
        service.list_events(
            q=_text_param("q"),
            host=_text_param("host"),
            username=_text_param("username"),
            source_ip=_text_param("source_ip"),
            event_type=_text_param("event_type"),
            source=_text_param("source"),
            severity=_text_param("severity"),
            event_id=_text_param("event_id"),
            start=_text_param("start"),
            end=_text_param("end"),
            limit=_int_param("limit", 100, maximum=500),
            offset=_int_param("offset", 0, maximum=100000),
        )
    )


@app.get("/api/events/<event_uid>")
def event_detail_api(event_uid: str):
    event = get_soc_service().get_event(event_uid)
    if event is None:
        return jsonify({"error": "Evenement introuvable."}), 404
    return jsonify(event)


# ----------------------------------------------------------------------
# Alerts Management
# ----------------------------------------------------------------------
@app.get("/api/alerts")
def alerts_api():
    service = get_soc_service()
    return jsonify(
        service.list_alerts(
            q=_text_param("q"),
            rule_id=_text_param("rule_id"),
            severity=_text_param("severity"),
            host=_text_param("host"),
            username=_text_param("username"),
            source_ip=_text_param("source_ip"),
            has_cti=_bool_param("has_cti"),
            start=_text_param("start"),
            end=_text_param("end"),
            limit=_int_param("limit", 100, maximum=500),
            offset=_int_param("offset", 0, maximum=100000),
        )
    )


@app.get("/api/alerts/<alert_id>")
def alert_detail_api(alert_id: str):
    alert = get_soc_service().get_alert(alert_id)
    if alert is None:
        return jsonify({"error": "Alerte introuvable."}), 404
    return jsonify(alert)


# ----------------------------------------------------------------------
# Threat Intelligence / IOCs
# ----------------------------------------------------------------------
@app.get("/api/iocs")
def iocs_api():
    service = get_soc_service()
    min_confidence = request.args.get("min_confidence")
    min_conf_value = None
    if min_confidence is not None and min_confidence.strip():
        try:
            min_conf_value = int(min_confidence)
        except ValueError as exc:
            raise ValueError(
                "Parametre 'min_confidence' invalide : entier attendu."
            ) from exc
    return jsonify(
        service.list_iocs(
            q=_text_param("q"),
            ioc_type=_text_param("type") or _text_param("ioc_type"),
            source=_text_param("source"),
            threat_type=_text_param("threat_type"),
            min_confidence=min_conf_value,
            matched=_bool_param("matched"),
            limit=_int_param("limit", 100, maximum=500),
            offset=_int_param("offset", 0, maximum=100000),
        )
    )


@app.get("/api/iocs/<ioc_id>")
def ioc_detail_api(ioc_id: str):
    ioc = get_soc_service().get_ioc(ioc_id)
    if ioc is None:
        return jsonify({"error": "IoC introuvable."}), 404
    return jsonify(ioc)


# ----------------------------------------------------------------------
# Incident Management
# ----------------------------------------------------------------------
@app.get("/api/incidents")
def incidents_api():
    service = get_soc_service()
    return jsonify(
        service.list_incidents(
            q=_text_param("q"),
            status=_text_param("status"),
            severity=_text_param("severity"),
            incident_type=_text_param("incident_type"),
            playbook_id=_text_param("playbook_id"),
            start=_text_param("start"),
            end=_text_param("end"),
            limit=_int_param("limit", 100, maximum=500),
            offset=_int_param("offset", 0, maximum=100000),
        )
    )


@app.get("/api/incidents/<incident_id>")
def incident_detail_api(incident_id: str):
    incident = get_soc_service().get_incident(incident_id)
    if incident is None:
        return jsonify({"error": "Incident introuvable."}), 404
    return jsonify(incident)


# ----------------------------------------------------------------------
# Playbooks
# ----------------------------------------------------------------------
@app.get("/api/playbooks")
def playbooks_api():
    service = get_soc_service()
    return jsonify(
        service.list_playbooks(
            q=_text_param("q"),
            incident_type=_text_param("incident_type"),
            limit=_int_param("limit", 100, maximum=500),
            offset=_int_param("offset", 0, maximum=100000),
        )
    )


@app.get("/api/playbooks/<playbook_id>")
def playbook_detail_api(playbook_id: str):
    playbook = get_soc_service().get_playbook(playbook_id)
    if playbook is None:
        return jsonify({"error": "Playbook introuvable."}), 404
    return jsonify(playbook)


# ----------------------------------------------------------------------
# Response Center (simulation only, human approval required)
# ----------------------------------------------------------------------
@app.get("/api/response")
def response_api():
    return jsonify(get_soc_service().get_response_center())


@app.post("/api/incidents/<incident_id>/response/simulate")
def response_simulate_api(incident_id: str):
    result = get_soc_service().simulate_incident(incident_id)
    if result is None:
        return jsonify({"error": "Incident introuvable."}), 404
    return jsonify(result)


@app.post("/api/incidents/<incident_id>/response/approve")
def response_approve_api(incident_id: str):
    body = request.get_json(silent=True) or {}
    approved = body.get("approved")
    if not (
        approved is True
        or (isinstance(approved, str) and approved.strip().lower() in {"true", "1", "yes", "oui"})
    ):
        return (
            jsonify(
                {
                    "error": (
                        "Approbation humaine explicite requise "
                        "(champ JSON 'approved': true)."
                    )
                }
            ),
            400,
        )

    try:
        result = get_soc_service().approve_containment(
            incident_id,
            analyst=body.get("analyst"),
            reason=body.get("reason"),
        )
    except ValueError as error:
        return jsonify({"error": str(error)}), 409

    if result is None:
        return jsonify({"error": "Incident introuvable."}), 404
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
