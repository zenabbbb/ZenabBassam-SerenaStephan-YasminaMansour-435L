"""Local mock external threat-intelligence feed (Sprint II demo dependency).

Author: Serena Stephan

Imitates a third-party feed API: GET /v1/indicators?value=<indicator> with
an X-API-Key header. Records deliberately use another vendor's schema and
contain messy/unsafe data (string confidence, out-of-range values, HTML and
control characters, odd tag formats, extra fields) so the client's
normalisation and sanitisation can be demonstrated. Special indicators
simulate failures:
  slow.example.com     answers after 5 s       (client timeout)
  broken.example.com   HTTP 500                (feed failure)
  garbage.example.com  HTML instead of JSON    (invalid data)
  huge.example.com     ~200 KiB body           (size limit)
  spoofed.example.com  record for a different indicator

Run:  python -m threats_service.sprint2.mock_feed   (port MOCK_FEED_PORT, default 8099)
"""
import os
import time

from flask import Flask, jsonify, request

app = Flask(__name__)
API_KEY = os.environ.get("FEED_API_KEY", "")

RECORDS = {
    "203.0.113.45": {
        "indicator": "203.0.113.45", "kind": "ipv4", "verdict": "MALICIOUS",
        "confidence": "87", "tags": ["C2", "Emotet", "<script>alert(1)</script>", " botnet ", "c2"],
        "first_seen": "2026-11-02T10:15:00+02:00", "last_seen": "2026-12-01 08:00:00",
        "description": "Command-and-control node <b>active</b>\x00 in phishing wave",
        "internal_analyst_notes": "should never be shown to clients",
    },
    "evil-login.example.com": {
        "indicator": "EVIL-LOGIN.example.com", "kind": "domain", "verdict": "Suspicious",
        "confidence": 140, "tags": "phishing,credential-theft,UNICODE-évil",
        "first_seen": "not-a-date", "last_seen": "2026-11-30T23:59:59Z",
        "description": "Look-alike login page",
    },
    "spoofed.example.com": {"indicator": "other.example.org", "verdict": "benign"},
}


@app.get("/v1/indicators")
def indicator():
    if API_KEY and request.headers.get("X-API-Key") != API_KEY:
        return jsonify({"error": "invalid api key"}), 401
    value = (request.args.get("value") or "").strip().lower()
    if value == "slow.example.com":
        time.sleep(5)
        return jsonify({"indicator": value, "verdict": "unknown"})
    if value == "broken.example.com":
        return jsonify({"error": "internal feed error"}), 500
    if value == "garbage.example.com":
        return "<html><body>Service maintenance</body></html>", 200, {"Content-Type": "text/html"}
    if value == "huge.example.com":
        return jsonify({"indicator": value, "verdict": "malicious", "padding": "A" * 200_000})
    record = RECORDS.get(value)
    if record is None:
        return jsonify({"error": "indicator not found"}), 404
    return jsonify(record)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("MOCK_FEED_PORT", "8099")), debug=False)
