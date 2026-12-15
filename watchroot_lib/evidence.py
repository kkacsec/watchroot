"""Evidence refinement and presentation. No external activity."""
from collections import defaultdict
import ipaddress
import json
import re

AGENT_SOURCE="https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/"
# Public sample identifiers in NVISO Labs' 2026-11-23 incident report.
# Kept independent of the historical signed seed. Prefer later signed entries.
ZQAGENT=frozenset((
    "c5d1358ece7dff7834507a29f59fdc35a1a2afa3045ae8d754fb497f6f999296",
    "0319739869e1aadb2d598152a0290215c057c8364257f3a84a42164cf863019f",
    "a49f43d0ae373cb35df2cb7a5542bc58234764dad15a628d28a5c67fc6834357",
))
SCRIPT=re.compile(r"\.(?:jsp[x]?|php[0-9]?|phtml|aspx?)$",re.I)
ODD=re.compile(r"^(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[a-zA-Z])[a-zA-Z0-9_-]{10,64}$")
RUN=re.compile(rb"\b(?:eval|exec|system|shell_exec|passthru|proc_open|processbuilder|popen|execute)\s*\(",re.I)
TCP=re.compile(rb'/dev/tcp/([^/\s]{1,253})/([^\s;&|<>"\']{1,32})')


def web(scan,path,data,digest,match):
    if not SCRIPT.search(path):
        return
    parent,name=path.rsplit('/',1)
    named=ODD.fullmatch(name.rsplit('.',1)[0])
    mark=b'X-ARTX-KEY' in data.upper() or b'### ARTX-AGENT' in data.upper()
    suspicious=bool(match or (mark and RUN.search(data)))
    if mark and suspicious:
        scan.alert('medium','web_agent_marker',path,sha256=digest,
                   reason="ARTEX-associated marker together with execution logic",
                   review="Check deployment records and execution evidence. A marker cannot identify an operator.")
    if named and len(scan.web_groups)<4096:
        group=scan.web_groups.setdefault(parent,[0,[],False])
        group[0]+=1
        if len(group[1])<5:
            group[1].append(name)
        group[2]|=suspicious


def finish_web(scan):
    for parent,(count,names,signal) in scan.web_groups.items():
        if count>=3 and signal:
            scan.alert('medium','web_script_cluster',parent,count=count,examples=sorted(names),
                       reason="Unusual script names with corroborating webshell evidence",
                       review="Compare the directory with a known deployment and review server logs.")


def tcp(line):
    m=TCP.search(line)
    local=False
    if m:
        host=m[1].decode("ascii","replace").lower().strip("[]")
        try:
            local=ipaddress.ip_address(host).is_loopback
        except ValueError:
            local=host=="localhost"
    interactive=bool(re.search(rb'(?:^|[\s;/])(?:ba|da|z|k)?sh\s+-[a-z]*i\b',line)
                     and re.search(rb'(?:0\s*>\s*&|<\s*&|2\s*>\s*&\s*1)',line))
    if interactive:
        return "high","Interactive shell and redirected descriptors on a TCP line"
    if local and re.search(rb'(?:^|\s)(?:if|until|while|timeout|echo|printf|true|:)(?:\s|$)',line):
        return "info","Possible loopback service check. Confirm the local listener"
    return "medium",("Loopback" if local else "Remote or unresolved")+" TCP redirection"


def summarize(scan):
    """Keep per-PID evidence in inventory while collapsing equivalent low-risk workers."""
    kept=[]
    seen={}
    groups=[]
    for item in scan.alerts:
        if item['rule']!='process' or item['level']=='high' or item.get("sockets"):
            kept.append(item)
            continue
        ctx=item["context"]
        if ctx.get("uid") is None or not ctx.get("exe_id"):
            kept.append(item)
            continue
        key=json.dumps([item[k] for k in ("path","level","signals","file_findings","startup_files",
                                          "related_tests","nonlocal_tcp")]+[
            {k:v for k,v in ctx.items() if k!='start'},
            {k:v["count"] for k,v in item["memory"].items()}],sort_keys=True)
        if key not in seen:
            seen[key]=item
            kept.append(item)
            continue
        first=seen[key]
        if "workers" not in first:
            group=[dict(first)]
            groups.append(group)
            first.update(workers=1,worker_group=len(groups),pids=[first["pid"]])
        first["workers"]+=1
        if len(first["pids"])<16:
            first["pids"].append(item["pid"])
        groups[first["worker_group"]-1].append(item)
    scan.alerts=kept
    if groups:
        scan.inventory["worker_groups"]=groups


def grouped_gaps(gaps):
    counts=defaultdict(list)
    for path,reason in gaps:
        cause=reason.split(': ',2)
        key=cause[0] if reason.startswith('[Errno ') else reason
        counts[key].append(path)
    return [{"reason":reason,"count":len(paths),"paths":sorted(paths)[:4]}
            for reason,paths in sorted(counts.items())]
