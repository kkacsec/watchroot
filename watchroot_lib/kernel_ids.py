"""Read-only, bounded Linux eBPF ID inventory when bpftool is absent.

Run in a separate, short-lived interpreter so a seccomp denial or a missing
ctypes module cannot take down the main scan. No program, map or link fd is
acquired. There are no write, load, attach or content-reading operations.
"""
import errno
import json
import os
import subprocess
import sys
import time

COMMANDS={'bpf_programs':11, 'bpf_maps':12, 'bpf_links':31}
LIMIT=2048


def enumerate_ids(next_id,deadline):
    ids=[]
    current=0
    for _ in range(LIMIT+1):
        if time.monotonic()>=deadline:
            return ids,"time budget reached"
        try:
            value=next_id(current)
        except OSError as err:
            if err.errno==errno.ENOENT:
                return ids,""
            if err.errno in (errno.EPERM,errno.EACCES):
                return ids,"permission denied"
            if err.errno in (errno.EINVAL,errno.ENOSYS,errno.EOPNOTSUPP):
                return ids,"unsupported kernel interface"
            return ids,"kernel inventory read failed"
        if value<=current or len(ids)==LIMIT:
            return ids,"unstable or over-limit inventory"
        ids.append(value)
        current=value


def collect():
    import ctypes
    machine=os.uname().machine
    number={'x86_64':321,'aarch64':280}.get(machine)
    if not number or ctypes.sizeof(ctypes.c_void_p)!=8 or sys.byteorder!='little':
        raise OSError("unsupported ABI")
    syscall=ctypes.CDLL(None,use_errno=True).syscall
    syscall.restype=ctypes.c_long
    result={}
    deadline=time.monotonic()+2
    for name,cmd in COMMANDS.items():
        def next_id(start):
            query=(ctypes.c_uint32*3)(start,0,0)
            rc=syscall(number,cmd,ctypes.byref(query),ctypes.sizeof(query))
            if rc<0:
                raise OSError(ctypes.get_errno(),"kernel inventory")
            return int(query[1])
        result[name]=enumerate_ids(next_id,deadline)
    return result


def probe():
    run=subprocess.run([sys.executable,'-I','-B',os.path.abspath(__file__)],
                       timeout=4,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    if run.returncode or len(run.stdout)>100000:
        raise OSError("kernel inventory blocked or unsupported")
    return json.loads(run.stdout)


def fallback(scan,missing):
    try:
        table=probe()
    except (OSError,ValueError,subprocess.TimeoutExpired):
        table={}
    scan.inventory['bpf_collector']='kernel ID inventory'
    incomplete=['bpf_helpers','bpf_attachments']
    for rule in incomplete:
        scan.mark_rule(rule)
        scan.note(rule,'UNAVAILABLE','Requires bpftool')
    for rule in COMMANDS:
        ids,reason=table.get(rule,([],"unsupported ABI or blocked interface"))
        scan.inventory[rule]=[dict(id=i) for i in ids]
        scan.counts[rule]=len(ids)
        if reason:
            scan.mark_rule(rule)
            incomplete.append(rule)
        scan.note(rule,'UNAVAILABLE' if reason else 'OBSERVED',
                  f'Kernel ID inventory, {len(ids)} visible IDs'+(' - '+reason if reason else ''))
    scan.problem('bpf_helpers','eBPF inventory',
                 f'{missing}. {len(incomplete)} eBPF checks incomplete. Kernel fallback lists IDs only.')
    if scan.policy.get("expected_bpf_tags") is not None:
        scan.problem('bpf_programs','BPF tag policy','IDs cannot verify expected program tags')


if __name__=="__main__":
    try:
        print(json.dumps(collect()))
    except (ImportError,AttributeError,OSError):
        sys.exit(2)
