"""Exact local network evidence. Never resolve, visit or probe an indicator."""
import datetime
import json
import os
import stat
from collections import defaultdict

from . import c2, verify
from .c2_schema import domain, public_ip, iso_day, utcday

LIVE = "c2_peer"
LOGS = "c2_history"
MAX_EVENTS = 10000
MAX_BYTES = 4 * 1024 * 1024
ADVICE = ("Validate the endpoint, its owner and the timing against trusted records. "
          "Infrastructure can change hands. A match alone does not establish compromise.")


def records(path, today):
    """Read an explicit local JSONL export. Discard arbitrary log fields and secrets."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_BYTES:
            raise ValueError("expected a regular events file up to 4 MiB")
        total = 0
        for n in range(1, MAX_EVENTS+2):
            line = f.readline(4097)
            if not line:
                break
            total += len(line)
            if n > MAX_EVENTS or total > MAX_BYTES or len(line) > 4096:
                raise ValueError("local event budget exceeded")
            try:
                row = verify.decode(line)
                if (set(row) - {"time","event","ip","host","direction","process"} or
                        row["event"] not in ("dns","connect","proxy") or
                        row.get("direction","unknown") not in ("inbound","outbound","unknown")):
                    raise ValueError
                when = datetime.datetime.strptime(row["time"],"%Y-%m-%dT%H:%M:%SZ")
                if when > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) or when.date() > today or (today-when.date()).days > 30:
                    continue
                identity = row.get("process","")
                if type(identity) != str or len(identity)>256 or not identity.isprintable():
                    raise ValueError
                if row["event"]=="dns" and "host" not in row:
                    raise ValueError
                if "ip" not in row and "host" not in row:
                    raise ValueError
                if "host" in row:
                    row["host"] = domain(row["host"].lower().removesuffix("."))
                if "ip" in row:
                    try:
                        row["ip"] = public_ip(row["ip"])
                    except ValueError:
                        import ipaddress
                        if type(row["ip"]) != str:
                            raise ValueError
                        ipaddress.ip_address(row.pop("ip"))  # Ignore private addresses.
            except (TypeError, KeyError, ValueError, AttributeError, RecursionError, OverflowError):
                raise ValueError(f"unrecognized local network event on line {n}") from None
            yield row, when
        end = os.fstat(fd)
        if total != meta.st_size or end.st_ctime_ns != meta.st_ctime_ns:
            raise ValueError("events changed during read")


def history(scan, index, path):
    groups = defaultdict(set)
    today = utcday()
    seen = 0
    try:
        for record, when in records(path, today):
            seen += 1
            event = record["event"]
            keys = ("host",) if event=="dns" else ("host","ip")
            for key in keys:
                value = record.get(key)
                if value not in index or when.date()<iso_day(index[value]["observed"]):
                    continue
                direction = "unknown" if event=="dns" else record.get("direction","unknown")
                groups[value,event,direction,record.get("process","")].add(when)
    except (OSError,ValueError) as err:
        scan.problem(LOGS, "network events", err)
    scan.counts["network_events"] = seen
    for (value,event,direction,process), times in sorted(groups.items()):
        row = index[value]
        repeated = len(times)>=3 and event!="dns" and direction=="outbound" and bool(process)
        level = "info" if event=="dns" or direction=="inbound" or row["confidence"]=="shared" else "medium"
        reason = ("Name lookup only, no connection established by this record" if event=="dns" else
                  "Repeated outbound contacts at distinct times" if repeated else "Recorded connection")
        scan.alert(level, LOGS, value, event=event, direction=direction, process=process,
                   distinct_times=len(times), first_utc=min(times).isoformat()+"Z",
                   last_utc=max(times).isoformat()+"Z", reason=reason,
                   indicator=row, review=ADVICE)
    scan.note(LOGS,"NO MATCH",f"{seen} recent local records reviewed")


def inspect(scan, table, owners):
    info, index = c2.load()
    scan.c2 = info
    if not scan.events:
        scan.note(LOGS, "SKIP", "No local network history selected")
    if not index:
        message = info.get("detail", "Signed snapshot has no current indicators")
        scan.note(LIVE,"UNAVAILABLE",message)
        scan.problem(LIVE,"C2 inventory",message)
        if scan.events:
            scan.note(LOGS, "UNAVAILABLE", message)
            scan.mark_rule(LOGS)
        return
    if not info["ips"]:
        scan.note(LIVE,"UNAVAILABLE","Snapshot contains no current peer IPs")
        scan.problem(LIVE,"C2 inventory","No active peer IPs")
    seen=set()
    for inode, sock in table.items():
        peer=sock["peer"]
        if sock["state"] not in ("established","udp") or not peer["port"]:
            continue
        try:
            ip=public_ip(peer["ip"])
        except ValueError:
            continue
        if ip not in index:
            continue
        row=index[ip]
        entities=owners.get(inode) or [None]
        for entity in entities:
            identity=(entity["pid"],entity["start"]) if entity else inode
            key=(identity,ip,peer["port"],sock["protocol"])
            if key in seen:
                continue
            seen.add(key)
            evidence=entity or {}
            exact=evidence.get("confirmed_file_match") and set(evidence.get("files",[])).intersection({"family_hash","hash_match"})
            level="high" if exact else "info" if row["confidence"]=="shared" else "medium"
            scan.alert(level,LIVE,evidence.get("executable",ip),peer=peer,
                       protocol=sock["protocol"],direction="unknown",process=evidence,
                       indicator=row,review=ADVICE)
    scan.counts["c2_matches"]=len(seen)
    scan.note(LIVE,"NO MATCH",f'{info["ips"]} active IPs, {info["domains"]} domains for supplied history')
    if scan.events:
        history(scan,index,scan.events)


def file_id(st):
    return st.st_dev,st.st_ino,st.st_size,st.st_ctime_ns,st.st_mtime_ns


def identity(scan,pid,start,exe,context,maps):
    path=exe.removesuffix(' (deleted)')
    return dict(pid=pid,start=start,executable=exe,uid=context.get("uid"),
                confirmed_file_match=bool(context.get("confirmed_file_match")),
                files=sorted(scan.file_findings.get(path,())),
                memory=sorted(maps),privileges=context.get("caps",[]),
                startup=sorted({x for x,_,_ in scan.targets.get(path,())} | scan.refs.get(path,set())))
