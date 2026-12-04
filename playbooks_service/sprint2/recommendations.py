"""Professional enhancement: Security Response Recommendation (Playbooks, Sprint II).

Author: Serena Stephan

GET /playbooks/recommendations?incident_category=<free text>&severity=<level>[&limit=n]
Roles: Security Administrator, Security Analyst.

Given an incident's category and severity, the endpoint recommends the
playbooks to run. Both sides are free text in Sprint I: an analyst may write
"ransomware outbreak" and a playbook may be filed under "Malware". Each text is
therefore mapped onto the incident category list of the Incidents service
(incidents_service/models.py CATEGORIES) in three steps:

  1. exact   the text is a category name                       confidence 1.00
  2. keyword the text contains a known keyword of one category  confidence 0.90
             (0.60 if keywords of several categories match; the category
              with the longest matching keyword wins, the others are listed)
  3. fuzzy   a word is a close misspelling of a keyword          confidence = similarity
             (difflib ratio >= 0.80, e.g. "phising", "ransomwear")
  otherwise  "Other", confidence 0.00

Playbooks mapped to the same category are ranked by how well their severity
fits the incident (same level first, then a higher level, then a lower one)
and by how confidently their own category was mapped. Each recommendation
explains why it was chosen.
"""
import difflib
import re

from flask import Blueprint, g, jsonify, request

import common.db as shared_db
from common.auth import ADMIN, ANALYST, roles_required
from playbooks_service import models as base
from serena_shared.service_runtime import error_response

# Same list, same order as incidents_service/models.py CATEGORIES (a test checks this).
INCIDENT_CATEGORIES = ["Malware Infection", "Unauthorized Access", "Phishing Attack",
                       "Data Leakage", "Account Compromise", "Denial of Service", "Other"]

KEYWORDS = {
    "Malware Infection": ["malware", "virus", "ransomware", "trojan", "worm", "spyware",
                          "botnet", "rootkit", "keylogger", "cryptominer", "infection",
                          "infected", "malicious software"],
    "Unauthorized Access": ["unauthorized access", "unauthorised access", "unauthorized",
                            "unauthorised", "intrusion", "break in", "privilege escalation",
                            "brute force", "access violation"],
    "Phishing Attack": ["phishing", "phish", "spear phishing", "smishing", "vishing",
                        "whaling", "spoofed email", "suspicious email",
                        "business email compromise"],
    "Data Leakage": ["data leak", "data leakage", "leak", "data breach", "breach",
                     "exfiltration", "data loss", "data exposure"],
    "Account Compromise": ["account compromise", "account takeover", "compromised account",
                           "credential theft", "stolen credentials", "hijacked account"],
    "Denial of Service": ["denial of service", "dos", "ddos", "syn flood", "flood"],
}
FUZZY_CUTOFF = 0.80
SEVERITY_FIT = {0: 1.0, 1: 0.8, 2: 0.6, 3: 0.4}
LOWER_PENALTY = 0.1          # a playbook written for a less severe incident fits less well
MAX_LIMIT = 20

bp = Blueprint("playbook_recommendations", __name__)


def normalise(text):
    return " ".join(re.sub(r"[^a-z0-9]+", " ", text.lower()).split())


def map_category(text):
    """Map free text onto INCIDENT_CATEGORIES. Returns a dict with the category,
    the method (exact/keyword/fuzzy/none), the confidence and what matched."""
    norm = normalise(text)
    padded = f" {norm} "
    for category in INCIDENT_CATEGORIES:
        if norm == normalise(category):
            return {"category": category, "method": "exact", "confidence": 1.0,
                    "matched": category}

    best = {}                                     # category -> longest matching keyword
    for category, words in KEYWORDS.items():
        for word in words:
            if f" {word} " in padded and len(word) > len(best.get(category, "")):
                best[category] = word
    if best:
        category = max(best, key=lambda c: (len(best[c]), -INCIDENT_CATEGORIES.index(c)))
        result = {"category": category, "method": "keyword",
                  "confidence": 0.9 if len(best) == 1 else 0.6, "matched": best[category]}
        if len(best) > 1:
            result["also_matched"] = sorted(c for c in best if c != category)
        return result

    candidates = {w: c for c, words in KEYWORDS.items() for w in words if " " not in w}
    top = None
    for token in norm.split():
        for word in difflib.get_close_matches(token, candidates, n=1, cutoff=FUZZY_CUTOFF):
            ratio = difflib.SequenceMatcher(None, token, word).ratio()
            if top is None or ratio > top[0]:
                top = (ratio, word, token)
    if top:
        return {"category": candidates[top[1]], "method": "fuzzy",
                "confidence": round(top[0], 2), "matched": f"{top[2]} ~ {top[1]}"}
    return {"category": "Other", "method": "none", "confidence": 0.0, "matched": None}


def _playbooks_with_action_counts():
    conn = shared_db.get_connection()
    try:
        rows = conn.execute(
            "SELECT p.id, p.name, p.incident_category, p.severity, COUNT(a.id) AS action_count "
            "FROM playbooks p LEFT JOIN response_actions a ON a.playbook_id = p.id "
            "GROUP BY p.id ORDER BY p.id").fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def recommend(incident_category, severity, limit=5):
    """Return (incident mapping, ranked recommendations)."""
    incident = map_category(incident_category)
    wanted = base.SEVERITIES.index(severity)
    ranked = []
    for pb in _playbooks_with_action_counts():
        mapping = map_category(pb["incident_category"])
        if incident["category"] == "Other":       # no category: only an identical label counts
            if normalise(pb["incident_category"]) != normalise(incident_category):
                continue
        elif mapping["category"] != incident["category"]:
            continue
        level = base.SEVERITIES.index(pb["severity"]) if pb["severity"] in base.SEVERITIES else 0
        distance = abs(level - wanted)
        fit = "exact" if distance == 0 else ("higher" if level > wanted else "lower")
        factor = SEVERITY_FIT[distance] - (LOWER_PENALTY if fit == "lower" else 0)
        score = round(100 * factor * max(mapping["confidence"], 0.5))
        reason = (f"category '{pb['incident_category']}' maps to {mapping['category']} "
                  f"({mapping['method']}); severity {pb['severity']} is "
                  + ("the same as the incident" if fit == "exact"
                     else f"{fit} than the incident ({severity})"))
        ranked.append({"playbook_id": pb["id"], "name": pb["name"],
                       "incident_category": pb["incident_category"],
                       "mapped_category": mapping["category"], "severity": pb["severity"],
                       "severity_fit": fit, "action_count": pb["action_count"],
                       "score": score, "reason": reason})
    ranked.sort(key=lambda r: (-r["score"], -r["action_count"], r["playbook_id"]))
    return incident, ranked[:limit]


@bp.route("/playbooks/recommendations", methods=["GET"])
@roles_required(ADMIN, ANALYST)
def get_recommendations():
    """Recommend playbooks for an incident category (free text) and severity."""
    import playbooks_service.app as sprint1
    category = request.args.get("incident_category", "").strip()
    if not category:
        return error_response("incident_category is required", 400)
    if len(category) > 100:
        return error_response("incident_category must be at most 100 characters", 400)
    severity = base.match_choice(request.args.get("severity"), base.SEVERITIES)
    if not severity:
        return error_response(f"severity must be one of: {', '.join(base.SEVERITIES)}", 400)
    raw_limit = request.args.get("limit", "5").strip()
    if not (raw_limit.isascii() and raw_limit.isdigit()) or not 1 <= int(raw_limit) <= MAX_LIMIT:
        return error_response(f"limit must be an integer from 1 to {MAX_LIMIT}", 400)

    incident, ranked = recommend(category, severity, int(raw_limit))
    sprint1.audit("PLAYBOOK_RECOMMENDATION",
                  f"Recommended {len(ranked)} playbook(s) for '{category}' "
                  f"({incident['category']}, {severity}) to {g.user['username']}")
    body = {"status": "success",
            "incident": {"incident_category": category, "severity": severity,
                         "mapped_category": incident["category"],
                         "mapping": {k: v for k, v in incident.items() if k != "category"}},
            "count": len(ranked), "recommendations": ranked}
    if not ranked:
        body["message"] = ("No playbook matches this incident category yet; "
                           "consider creating one for " + incident["category"] + ".")
    return jsonify(body), 200


def install(app):
    """Register the blueprint once (before the first request)."""
    if "playbook_recommendations" not in app.blueprints:
        app.register_blueprint(bp)
    return app
