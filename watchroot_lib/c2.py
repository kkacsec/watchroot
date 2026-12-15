"""Verify independent C2 snapshots. Ordinary scans only read local data."""
import hmac
import os

from . import verify as feed
from .c2_schema import C2_FORMAT, C2_MAX, active_snapshot, forward, payload_check

ERRORS = (OSError, ValueError, RecursionError, OverflowError)


def checked(raw, config):
    if len(raw) > C2_MAX:
        raise ValueError("C2 snapshot too large")
    obj = feed.decode(raw)
    if set(obj) != {"format", "sha256", "ed25519", "payload"} or obj["format"] != C2_FORMAT:
        raise ValueError("expected signed C2 snapshot")
    payload = payload_check(obj["payload"], config["repository"])
    sha = obj["sha256"]
    if (not isinstance(sha, str) or not feed.HEX.fullmatch(sha)
            or not hmac.compare_digest(feed.digest(feed.canonical(payload)), sha)):
        raise ValueError("C2 payload SHA-256 mismatch")
    feed.verify(config, sha, obj["ed25519"], C2_FORMAT)
    return obj


def current(config):
    if feed.STATE.is_symlink():
        raise ValueError("invalid updates directory")
    copies = []
    for path in (feed.ROOT/"c2.json", feed.STATE/"c2.json"):
        if os.path.lexists(path):
            copies.append(checked(feed.read(path, C2_MAX), config))
    if not copies:
        return None
    copies.sort(key=lambda e:e["payload"]["revision"])
    if len(copies) == 2:
        forward(*copies)
    return copies[-1]


def describe(env, today=None):
    if env is None:
        return {"status":"missing", "active":0, "detail":"No signed c2.json installed"}
    p = env["payload"]
    info = dict(revision=p["revision"], as_of=p["as_of"], expires=p["expires"],
                sha256=env["sha256"], trust="verified Ed25519", total=len(p["indicators"]))
    try:
        rows = active_snapshot(env, today)
    except ValueError as error:
        return dict(info, status="stale", detail=str(error), active=0)
    return dict(info, status="ready" if rows else "empty", active=len(rows),
                ips=sum(r["type"]=="ip" for r in rows),
                domains=sum(r["type"]=="domain" for r in rows))


def load(today=None):
    try:
        env = current(feed.pin())
        info = describe(env, today)
        rows = active_snapshot(env, today) if info["active"] else []
        return info, {row["value"]:row for row in rows}
    except ERRORS as error:
        return dict(status="invalid", detail=str(error), active=0), {}


def refresh(config):
    """Called under the core update lock. Never mutate the installed file on error."""
    old = current(config)
    raw = feed.download(config["repository"], "c2.json")
    new = checked(raw, config)
    changed = forward(old, new)
    active_snapshot(new)
    cache=feed.STATE/"c2.json"
    if changed or not cache.exists() or feed.read(cache,C2_MAX)!=raw:
        feed.atomic(feed.STATE/"c2.json", raw)
    return dict(describe(new), update="updated" if changed else "current")
