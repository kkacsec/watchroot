"""Advisory release metadata only. Never fetch, install or run application code."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import stat
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import verify as feed

REPOSITORY = "kkacsec/watchroot"
API = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
TAGS = f"https://github.com/{REPOSITORY}/releases/tag/"
MAX_BODY = 256 * 1024
CACHE_LIFETIME = timedelta(days=7)
TIMEOUT = 5
TAG = re.compile(r"v?((?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){1,2})")
STAMP = "%Y-%m-%dT%H:%M:%SZ"
CACHE_ERRORS = (OSError, ValueError, RecursionError, OverflowError)


def _version(tag):
    match = TAG.fullmatch(tag) if isinstance(tag, str) else None
    if not match:
        raise ValueError("expected a stable numeric version")
    value = match[1]
    parts = tuple(map(int, value.split(".")))
    return value, parts if len(parts) == 3 else parts + (0,)


def _compare(installed, tag, checked, cached):
    latest, remote = _version(tag)
    local = _version(installed)[1]
    status = "update_available" if remote > local else "current" if remote == local else "ahead"
    return dict(installed=installed, latest=latest, status=status, cached=cached,
                checked_at=checked, release_url=TAGS + tag)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def _bad_number(_):
    raise ValueError("invalid JSON value")


def _request():
    request = Request(API, headers={
        "User-Agent": "Watchroot-release-check",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
        "Accept-Encoding": "identity",
    })
    with build_opener(_NoRedirect()).open(request, timeout=TIMEOUT) as response:
        if response.status != 200 or response.geturl() != API:
            raise ValueError("invalid release response")
        raw = response.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise ValueError("release response too large")
    release = json.loads(raw.decode("utf-8"), object_pairs_hook=feed.unique_object,
                         parse_constant=_bad_number)
    if (not isinstance(release, dict) or release.get("draft") is not False
            or release.get("prerelease") is not False):
        raise ValueError("expected a published stable release")
    tag = release.get("tag_name")
    _version(tag)
    # Never use a remote URL, asset, release body or title for display or navigation.
    if release.get("html_url") != TAGS + tag:
        raise ValueError("unexpected release location")
    return tag


@contextmanager
def _cache_path(create=False):
    """Pin the scanner's own updates directory. Never use an inspected image's cache."""
    if create:
        feed.STATE.mkdir(mode=0o755, exist_ok=True)
    fd = os.open(feed.STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        if meta.st_uid not in (0, os.geteuid()) or meta.st_mode & 0o022:
            raise ValueError("unsafe version cache directory")
        # Linux /proc keeps the directory anchored across the atomic replacement.
        path = Path("/proc/self/fd") / str(fd) / "version.json"
        if os.path.lexists(path):
            entry = path.lstat()
            if (not stat.S_ISREG(entry.st_mode) or entry.st_uid not in (0, os.geteuid())
                    or entry.st_mode & 0o022):
                raise ValueError("unsafe version cache file")
        yield path
    finally:
        os.close(fd)


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def cached(installed):
    """Local only. Ignore missing, corrupt, future or stale advisory metadata."""
    try:
        with _cache_path() as path:
            record = feed.decode(feed.read(path, 512))
        if (set(record) != {"repository", "tag", "checked_at"}
                or record["repository"] != REPOSITORY or not isinstance(record["checked_at"], str)):
            raise ValueError("invalid version cache")
        stamp = record["checked_at"]
        checked = datetime.strptime(stamp, STAMP).replace(tzinfo=timezone.utc)
        if checked.strftime(STAMP) != stamp or not timedelta(0) <= _now() - checked < CACHE_LIFETIME:
            raise ValueError("invalid cache age")
        return _compare(installed, record["tag"], stamp, True)
    except CACHE_ERRORS:
        return dict(installed=installed, status="not_checked", cached=False)


def check(installed):
    """Perform one explicit lookup. Failures never alter scanner data or scan coverage."""
    try:
        tag = _request()
    except HTTPError as exc:
        with exc:
            if exc.code == 404:
                reason = "No public stable release was found at GitHub."
            elif exc.code in (403, 429):
                reason = "GitHub denied or rate-limited the request. Retry later."
            else:
                reason = "GitHub did not return a release. Retry later."
    except (HTTPException, OSError):
        reason = "GitHub could not be reached. Check the connection and retry."
    except (ValueError, RecursionError, OverflowError):
        reason = "GitHub returned invalid or unsupported release metadata."
    else:
        stamp = _now().strftime(STAMP)
        info = _compare(installed, tag, stamp, False)
        try:
            record = dict(repository=REPOSITORY, tag=tag, checked_at=stamp)
            with _cache_path(create=True) as path:
                feed.atomic(path, feed.pretty(record))
        except CACHE_ERRORS:
            info["cache_warning"] = "Could not save this version check for offline scans."
        return info
    info = dict(installed=installed, status="unavailable", cached=False, detail=reason)
    last = cached(installed)
    if last["status"] == "update_available":
        info["last_success"] = last
    return info


def lines(info):
    """One presentation for the terminal, saved text and escaped offline HTML."""
    if not info or info["status"] == "not_checked":
        return []
    local = info["installed"]
    if info["status"] == "unavailable":
        return [f"Watchroot {local}  |  Version check unavailable. {info['detail']}"] + lines(
            info.get("last_success"))
    latest = info["latest"]
    if info["status"] == "update_available":
        result = [f"NOTICE  Watchroot {latest} is available (installed {local}).",
                  "Release notes  " + info["release_url"]]
        if info["cached"]:
            result.insert(1, "Cached GitHub check  " + info["checked_at"])
    elif info["cached"]:
        return []
    elif info["status"] == "ahead":
        result = [f"Watchroot {local}  |  Ahead of GitHub release {latest}. Keep the installed version."]
    else:
        result = [f"Watchroot {local}  |  Current with GitHub release {latest}."]
    if "cache_warning" in info:
        result.append(info["cache_warning"])
    return result
