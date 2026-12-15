"""Verify signed Watchroot updates against an installed public key."""
import base64
import contextlib
import datetime
import fcntl
import hashlib
from . import c2_schema
import hmac
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

ROOT = Path(__file__).resolve().parent.parent
SEED = ROOT / "seed.json"
PIN = ROOT / "publisher.json"
PUBLIC = ROOT / "signatures.json"
STATE = ROOT / "updates"
INSTALLED = STATE / "current.json"
MAX = 16 * 1024**2
FORMAT = "watchroot-signed-1"
HEX = re.compile(r"[a-f0-9]{64}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def pretty(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True)+"\n").encode("ascii")


def read(path, limit=MAX):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"expected regular file {path!r}")
        raw = f.read(limit+1)
    if len(raw) > limit:
        raise ValueError("file too large")
    return raw


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if type(obj) != dict:
        raise ValueError("expected a JSON object")
    return obj


def read_signatures(path):
    return validate_database(decode(read(path, 8*1024**2)))


def version_parts(value):
    """Parse only final upstream releases, including X.Y as X.Y.0."""
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,2}\.(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,4}))?", value):
        raise ValueError("invalid upstream kernel version")
    parts = tuple(map(int, value.split(".")))
    return parts if len(parts) == 3 else parts+(0,)


def validate_kernel(data):
    if (type(data) != dict or set(data) != {"as_of", "stable", "longterm"}
            or not isinstance(data["as_of"], str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", data["as_of"])
            or type(data["longterm"]) != list or not 1 <= len(data["longterm"]) <= 16):
        raise ValueError("invalid kernel reference")
    datetime.date.fromisoformat(data["as_of"])
    stable = version_parts(data["stable"])
    seen = set()
    for version in data["longterm"]:
        branch = version_parts(version)[:2]
        if branch >= stable[:2] or branch in seen:
            raise ValueError("invalid or duplicate longterm branch")
        seen.add(branch)
    return data


def compare_kernel(old, new):
    if not old:
        return
    if not new or new["as_of"] < old["as_of"] or version_parts(new["stable"]) < version_parts(old["stable"]):
        raise ValueError("kernel reference rollback rejected")
    previous = {version_parts(v)[:2]:version_parts(v) for v in [old["stable"]]+old["longterm"]}
    for v in new["longterm"]:
        parts = version_parts(v)
        if parts < previous.get(parts[:2], parts):
            raise ValueError("kernel branch rollback rejected")


def validate_database(db):
    if (type(db) != dict or set(db)-{'kernel'} != {'schema','revision','paths','sha256'}
            or db['schema'] != 'watchroot-1' or type(db['revision']) != int
            or not 1 <= db['revision'] <= 2**53-1):
        raise ValueError('invalid signature schema or revision')
    if 'kernel' in db:
        validate_kernel(db['kernel'])
    for field in ('paths','sha256'):
        entries = db[field]
        if type(entries) != dict or not entries or len(entries)>50000:
            raise ValueError('invalid indicator collection')
        for key,label in entries.items():
            if not isinstance(label,str) or not label.strip() or len(label)>90 or not label.isascii() or not label.isprintable():
                raise ValueError('invalid indicator label')
            if field == 'paths':
                parts = key.split('/')
                if (parts[0] or len(parts)<2 or len(parts)>42 or len(key)>4095
                        or not key.isascii() or not key.isprintable()
                        or any(p in ('','.','..') or len(p)>255 for p in parts[1:])):
                    raise ValueError('invalid indicator path')
            elif not re.fullmatch('[a-f0-9]{64}', key):
                raise ValueError('invalid SHA-256 digest')
    return db


def ensure_repo(repo):
    if (not isinstance(repo,str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}",repo)
            or repo.split("/")[1] in (".","..") or repo.lower() in ("owner/repo","owner/watchroot")):
        raise ValueError("provide the actual public GitHub OWNER/REPO")
    return repo


def source_ok(url):
    if not isinstance(url,str) or not re.fullmatch(r"https://[!-~]{1,504}",url):
        return False
    parts = urlsplit(url)
    return bool(parts.hostname and parts.username is None and "\\" not in url)


def pin():
    if not os.path.lexists(PIN):
        raise ValueError("signed updates are not configured. Obtain the configured scanner from a trusted source")
    config = decode(read(PIN,4096))
    if set(config) != {"repository","public_key"} or not isinstance(config["public_key"],str):
        raise ValueError("invalid publisher.json")
    ensure_repo(config["repository"])
    key = config["public_key"].encode("ascii")
    # Ed25519 SubjectPublicKeyInfo is a fixed DER prefix and a 32-byte public key.
    match = re.fullmatch(b"-----BEGIN PUBLIC KEY-----\n([a-zA-Z0-9+/=]+)\n-----END PUBLIC KEY-----\n",key)
    der = base64.b64decode(match[1],validate=True) if match else b""
    if len(der)!=44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("invalid Ed25519 public key")
    if (config['repository'] != 'kkacsec/watchroot' or
            digest(key) != '084edaf083775f0c885233fd0691174de1501ab10f03a2daf4ae23f92e5db8f6'):
        raise ValueError("unexpected publisher repository or key fingerprint")
    return config


def verify(config, checksum, signature, prefix=FORMAT):
    """Verify the signed database digest. Use regular input for Ed25519 one-shot mode."""
    with tempfile.TemporaryDirectory() as td:
        message = Path(td)/"message"
        message.write_bytes((prefix+"\n"+checksum).encode("ascii"))
        if not isinstance(signature,str) or len(signature)!=88:
            raise ValueError("invalid signature encoding")
        raw = base64.b64decode(signature,validate=True)
        if len(raw)!=64 or base64.b64encode(raw).decode("ascii")!=signature:
            raise ValueError("invalid signature length or encoding")
        key = Path(td)/"public"
        key.write_bytes(config["public_key"].encode("ascii"))
        sig = Path(td)/"signature"
        sig.write_bytes(raw)
        try:
            subprocess.run(
                ["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",key,
                 "-in",message,"-sigfile",sig],
                check=True,capture_output=True,timeout=30,
                env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C'})
        except FileNotFoundError as exc:
            raise ValueError("OpenSSL is missing. Install OpenSSL 3+ to verify the signed database. "
                             "Watchroot cannot continue without verification.") from exc
        except PermissionError as exc:
            raise ValueError("Cannot run OpenSSL. Check permissions before retrying signature verification.") from exc
        except subprocess.TimeoutExpired as exc:
            raise ValueError("OpenSSL timed out during signature verification") from exc
        except subprocess.CalledProcessError as exc:
            raise ValueError("Ed25519 signature verification failed") from exc


def checked(raw,config):
    env = decode(raw)
    if set(env)!={"format","payload","sha256","ed25519"} or env["format"]!=FORMAT:
        raise ValueError("expected a signed Watchroot database")
    payload = env["payload"]
    if (type(payload)!=dict or set(payload)!={"repository","database","sources"}
            or payload["repository"]!=config["repository"]):
        raise ValueError("invalid payload or wrong repository")
    checksum = env["sha256"]
    if not isinstance(checksum,str) or not HEX.fullmatch(checksum) or not hmac.compare_digest(digest(canonical(payload)),checksum):
        raise ValueError("payload SHA-256 mismatch")
    verify(config, checksum, env["ed25519"])
    db = validate_database(payload["database"])
    seed = read_signatures(SEED)
    sources = payload["sources"]
    if (db["paths"]!=seed["paths"] or not seed["sha256"].items() <= db["sha256"].items()
            or type(sources)!=dict or set(sources)!=(db["sha256"].keys()-seed["sha256"].keys())
            or not all(source_ok(s) for s in sources.values())
            or not all(LABEL.fullmatch(db["sha256"][h]) for h in sources)):
        raise ValueError("unexpected path, seed, label or source change")
    return env


def atomic(path,raw):
    if path.is_symlink():
        raise ValueError("refusing a symlink destination")
    fd, temp = tempfile.mkstemp(dir=path.parent,prefix=".watchroot-")
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            os.fchmod(fd,0o644)
            stream.flush()
            os.fsync(fd)
        os.replace(temp,path)
    finally:
        Path(temp).unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    STATE.mkdir(mode=0o755,exist_ok=True)
    if STATE.is_symlink() or not STATE.is_dir():
        raise ValueError("invalid updates directory")
    fd = os.open(STATE/".lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def stamp(env):
    return env["payload"]["database"]["revision"]


def compare(old,new):
    if stamp(new)<stamp(old):
        raise ValueError("signature rollback rejected")
    if stamp(new)==stamp(old):
        if new["sha256"] != old["sha256"]:
            raise ValueError("different database with same revision")
        return False
    a,b = old["payload"],new["payload"]
    compare_kernel(a["database"].get("kernel"), b["database"].get("kernel"))
    if (not a["database"]["sha256"].items() <= b["database"]["sha256"].items()
            or not a["sources"].items() <= b["sources"].items()):
        raise ValueError("update would remove or relabel trusted entries")
    return True


def current(config):
    if STATE.is_symlink():
        raise ValueError("invalid updates directory")
    env = checked(read(PUBLIC),config)
    if os.path.lexists(INSTALLED):
        other = checked(read(INSTALLED),config)
        if stamp(other)>stamp(env):
            compare(env,other)
            return other
        compare(other,env)
    return env


def load_database(override=None):
    if override is not None:
        raw = read(override)
        if decode(raw).get("format")==FORMAT:
            env = checked(raw,pin())
        else:
            return validate_database(decode(raw)), "local override, unsigned"
    elif any(os.path.lexists(p) for p in (PIN,PUBLIC,INSTALLED)):
        env = current(pin())
    else:
        return read_signatures(SEED),"bundled seed, unsigned"
    return env["payload"]["database"], "verified Ed25519"


def download(repo, filename="signatures.json"):
    if filename not in ("signatures.json","c2.json"):
        raise ValueError("unknown update file")
    limit=MAX if filename=="signatures.json" else c2_schema.C2_MAX
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            raise ValueError("unexpected GitHub redirect")
    url = f"https://raw.githubusercontent.com/{ensure_repo(repo)}/main/{filename}"
    try:
        with build_opener(NoRedirect()).open(Request(url,headers={"User-Agent":"Watchroot/1.1"}),timeout=30) as resp:
            if resp.status!=200:
                raise ValueError("GitHub did not return a complete update")
            raw = resp.read(limit+1)
    except HTTPException as e:
        raise ValueError(f"download failed: {e}") from e
    if len(raw)>limit:
        raise ValueError("download exceeds size limit")
    return raw


def update():
    with locked():
        config = pin()
        old = current(config)
        raw = download(config["repository"])
        new = checked(raw,config)
        changed = compare(old,new)
        if changed:
            atomic(STATE/"previous.json",pretty(old))
            atomic(INSTALLED,raw)
        added = len(new["payload"]["sources"])-len(old["payload"]["sources"])
        from . import c2
        try:
            network = c2.refresh(config)
        except c2.ERRORS as err:
            network, _ = c2.load()
            network.update(update="failed", error=str(err))
        return dict(c2=network, status="updated" if changed else "current",revision=stamp(new),added=added,
                    repository=config["repository"],sha256=new["sha256"],verified=True,
                    kernel_as_of=new["payload"]["database"].get("kernel",{}).get("as_of"))
