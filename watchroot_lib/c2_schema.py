"""Independent, expiring network-indicator format. Mirrored by the offline publisher."""
import datetime
import ipaddress
import re
from urllib.parse import urlsplit

C2_FORMAT = "watchroot-c2-signed-1"
C2_MAX = 2 * 1024 * 1024
C2_FIELDS = {"as_of", "expires", "indicators"}


def iso_day(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("expected an ISO date")
    return datetime.date.fromisoformat(value)


def domain(value):
    if not isinstance(value, str) or not 3 <= len(value) <= 253 or not value.isascii():
        raise ValueError("invalid hostname")
    labels = value.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels):
        raise ValueError("invalid hostname")
    return value


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid IP")
    addr = ipaddress.ip_address(value)
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    if not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_loopback:
        raise ValueError("expected a globally routable unicast IP")
    return str(addr)


def advisory(url):
    if not isinstance(url, str) or not re.fullmatch(r"https://[!-~]{1,504}", url) or "\\" in url:
        raise ValueError("invalid HTTPS advisory")
    parts = urlsplit(url)
    if parts.username is not None or not parts.hostname or parts.port not in (443, None):
        raise ValueError("invalid advisory authority")
    domain(parts.hostname)


def validate_snapshot(data):
    if not isinstance(data, dict) or set(data) != C2_FIELDS:
        raise ValueError("invalid C2 snapshot")
    day, end = iso_day(data["as_of"]), iso_day(data["expires"])
    if not 1 <= (end-day).days <= 14:
        raise ValueError("invalid C2 snapshot lifetime")
    rows = data["indicators"]
    if not isinstance(rows, list) or len(rows) > 2000:
        raise ValueError("invalid C2 indicator list")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
                "type","value","family","observed","expires","source","confidence"}:
            raise ValueError("invalid C2 indicator")
        kind, value = row["type"], row["value"]
        if kind not in ("ip", "domain") or value != (public_ip if kind == "ip" else domain)(value):
            raise ValueError("noncanonical C2 indicator")
        if value in seen:
            raise ValueError("duplicate or conflicting C2 label")
        seen.add(value)
        if (row["confidence"] not in ("shared", "medium", "high")
                or not isinstance(row["family"], str)
                or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}", row["family"])):
            raise ValueError("invalid C2 label or confidence")
        observed, expiry = iso_day(row["observed"]), iso_day(row["expires"])
        if not observed <= day < expiry or (expiry-observed).days > 30:
            raise ValueError("C2 indicator outside observation window")
        advisory(row["source"])
    return data


def payload_check(payload, repo):
    if (not isinstance(payload, dict) or set(payload) != C2_FIELDS | {"repository","revision"}
            or payload["repository"] != repo or type(payload["revision"]) != int
            or not 1 <= payload["revision"] <= 2**53-1):
        raise ValueError("invalid C2 payload or wrong repository")
    validate_snapshot({k:payload[k] for k in C2_FIELDS})
    return payload


def forward(old, new):
    """Compare two authenticated envelopes. Omitted entries are withdrawals."""
    if old is None:
        return True
    a, b = old["payload"], new["payload"]
    if b["revision"] < a["revision"] or b["as_of"] < a["as_of"]:
        raise ValueError("C2 rollback rejected")
    if b["revision"] == a["revision"]:
        if old["sha256"] != new["sha256"]:
            raise ValueError("changed C2 content at same revision")
        return False
    previous = {r["value"]:r for r in a["indicators"]}
    for row in b["indicators"]:
        prior = previous.get(row["value"])
        if prior and (row["observed"] < prior["observed"] or (
                row["expires"] > prior["expires"] and row["observed"] == prior["observed"])):
            raise ValueError("new evidence required to extend or backdate an indicator")
    return True


def utcday():
    return datetime.datetime.now(datetime.timezone.utc).date()


def active_snapshot(env, today=None):
    today = today or utcday()
    p = env["payload"]
    if not iso_day(p["as_of"]) <= today < iso_day(p["expires"]):
        raise ValueError("C2 snapshot expired or from the future. Check the clock and update")
    return [r for r in p["indicators"] if today < iso_day(r["expires"])]
