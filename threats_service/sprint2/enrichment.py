"""GET /threats/<id>/enrichment - external threat-intelligence enrichment.

Author: Serena Stephan (Sprint II enhancement: External Threat-Intelligence Feed)

Roles: Security Administrator and Security Analyst (same as search).
Responses:
  200  {"found": true|false, "enrichment": {...}|null, "source": {...}}
  401/403  from the Sprint I roles_required decorator
  404  the threat id does not exist
  502  the feed answered with data that is not valid/safe to use
  503  the feed is not configured, unreachable, timed out or failing
Every response carries the source attribution block.
"""
from flask import Blueprint, g, jsonify

from common.auth import ADMIN, ANALYST, log_event, roles_required
from threats_service.sprint2 import threat_feed

bp = Blueprint("threat_enrichment", __name__)


def _fail(message, code, source):
    return jsonify({"status": "error", "message": message, "source": source}), code


@bp.route("/threats/<int:threat_id>/enrichment", methods=["GET"])
@roles_required(ADMIN, ANALYST)
def enrich_threat(threat_id):
    """Enrich a stored threat indicator from the external feed."""
    import threats_service.app as threats_app   # resolves the active (optimised) model
    threat = threats_app.ThreatModel.get_by_id(threat_id)
    if not threat:
        return jsonify({"status": "error", "message": "Threat indicator not found"}), 404
    cfg = threat_feed.settings()
    try:
        found, record, source = threat_feed.lookup(threat["threat_value"])
    except threat_feed.FeedUnavailable as exc:
        return _fail(str(exc), 503, threat_feed.attribution(cfg))
    except threat_feed.FeedInvalidData as exc:
        log_event(g.user["user_id"], g.user["username"], "FEED_INVALID_DATA",
                  f"Feed data rejected for threat {threat_id}: {exc}", "Warning", "Threats")
        return _fail(f"Threat-intelligence feed returned invalid data: {exc}", 502,
                     threat_feed.attribution(cfg))
    return jsonify({"status": "success", "threat_id": threat_id,
                    "indicator": threat["threat_value"], "threat_type": threat["threat_type"],
                    "found": found, "enrichment": record, "source": source}), 200


def install(app):
    if "threat_enrichment" not in app.blueprints:
        app.register_blueprint(bp)
