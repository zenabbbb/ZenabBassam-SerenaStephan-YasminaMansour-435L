"""External threat-intelligence feed client (Sprint II enhancement).

Author: Serena Stephan

Looks an indicator up in an external feed (a local mock in this project,
see mock_feed.py), then normalises the answer into this service's own
schema. Everything coming from the feed is treated as untrusted:

  * hard timeout on connect and read (FEED_TIMEOUT, default 2 s);
  * the body is read in a stream and rejected above MAX_BYTES (64 KiB);
  * the body must be a JSON object, and the indicator it describes must be
    the one we asked about;
  * only whitelisted fields are kept, each with its own type check:
      verdict    -> one of malicious/suspicious/benign/unknown
      confidence -> integer clamped to 0..100
      tags       -> list of short [a-z0-9 ._:-] labels (max 10), others dropped
      first_seen / last_seen -> normalised ISO-8601 UTC, or null
      description -> control characters removed, HTML-escaped, max 500 chars
  * unknown fields are discarded and never echoed back.

Configuration (environment): FEED_URL, FEED_API_KEY, FEED_TIMEOUT, FEED_NAME.
The API key is sent in a header and never logged or returned.
"""
import datetime
import html
import json
import os
import re

import requests

MAX_BYTES = 64 * 1024
VERDICTS = {"malicious", "suspicious", "benign", "unknown"}
TAG_RE = re.compile(r"^[a-z0-9 ._:-]{1,40}$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class FeedUnavailable(Exception):
    """Feed not configured, unreachable, timed out or answered with a server error."""


class FeedInvalidData(Exception):
    """Feed answered, but the data is not safe/valid to use."""


def settings():
    return {"url": os.environ.get("FEED_URL", "").rstrip("/"),
            "api_key": os.environ.get("FEED_API_KEY", ""),
            "timeout": float(os.environ.get("FEED_TIMEOUT", "2")),
            "name": os.environ.get("FEED_NAME", "MockIntel Threat Feed")}


def attribution(cfg, retrieved_at=None):
    return {"name": cfg["name"], "url": cfg["url"] or None,
            "retrieved_at": retrieved_at, "trust": "external - normalised and sanitised"}


# ---------------------------------------------------------------- normalisation
def _confidence(raw):
    try:
        value = int(float(raw))
    except (TypeError, ValueError, OverflowError):
        return None
    return max(0, min(100, value))


def _tags(raw):
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        return [], 0
    kept, dropped = [], 0
    for item in raw:
        tag = item.strip().lower() if isinstance(item, str) else None
        if tag and TAG_RE.match(tag):
            if tag not in kept and len(kept) < 10:
                kept.append(tag)
        else:
            dropped += 1
    return kept, dropped


def _timestamp(raw):
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _description(raw):
    if not isinstance(raw, str):
        return None
    cleaned = CONTROL_RE.sub("", raw).strip()
    return html.escape(cleaned[:500]) or None


def normalise(indicator, payload):
    """Map an untrusted feed record to the service's enrichment schema."""
    if not isinstance(payload, dict):
        raise FeedInvalidData("feed record is not a JSON object")
    reported = payload.get("indicator")
    if not isinstance(reported, str) or reported.strip().lower() != indicator.lower():
        raise FeedInvalidData("feed record describes a different indicator")
    verdict = payload.get("verdict")
    verdict = verdict.strip().lower() if isinstance(verdict, str) else "unknown"
    tags, dropped = _tags(payload.get("tags"))
    return {"verdict": verdict if verdict in VERDICTS else "unknown",
            "confidence": _confidence(payload.get("confidence")),
            "tags": tags,
            "dropped_tags": dropped,
            "first_seen": _timestamp(payload.get("first_seen")),
            "last_seen": _timestamp(payload.get("last_seen")),
            "description": _description(payload.get("description"))}


# ---------------------------------------------------------------- retrieval
def lookup(indicator):
    """Return (found, normalised_record_or_None, attribution)."""
    cfg = settings()
    if not cfg["url"]:
        raise FeedUnavailable("threat-intelligence feed is not configured (FEED_URL)")
    try:
        resp = requests.get(f"{cfg['url']}/v1/indicators", params={"value": indicator},
                            headers={"X-API-Key": cfg["api_key"], "Accept": "application/json"},
                            timeout=(cfg["timeout"], cfg["timeout"]), stream=True)
    except requests.Timeout:
        raise FeedUnavailable(f"threat-intelligence feed timed out after {cfg['timeout']:g} s")
    except requests.RequestException:
        raise FeedUnavailable("threat-intelligence feed is unreachable")
    retrieved_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source = attribution(cfg, retrieved_at)
    try:
        if resp.status_code == 404:
            return False, None, source
        if resp.status_code in (401, 403):
            raise FeedUnavailable("threat-intelligence feed rejected our credentials")
        if resp.status_code >= 500 or resp.status_code != 200:
            raise FeedUnavailable(f"threat-intelligence feed returned HTTP {resp.status_code}")
        body = b""
        try:
            for chunk in resp.iter_content(8192):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise FeedInvalidData(f"feed response exceeds {MAX_BYTES // 1024} KiB")
        except requests.Timeout:
            raise FeedUnavailable(f"threat-intelligence feed timed out after {cfg['timeout']:g} s")
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FeedInvalidData("feed response is not valid JSON")
        return True, normalise(indicator, payload), source
    finally:
        resp.close()
