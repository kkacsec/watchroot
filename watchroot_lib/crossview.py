"""Bounded comparisons of local process and TCP inventories, without changing namespaces."""
import errno
import ipaddress
import os
from pathlib import Path
import socket
import struct
import time

from watchroot_lib.runtime import text, process_start

NL_HEADER=struct.Struct('=IHHII')
DIAG=20
DONE=3
ERROR=2
MAX_ENTRIES=200000


def decode_packet(raw,seq,family,sender=0):
    """Read multipart SOCK_DIAG_BY_FAMILY replies. Reject interrupted or partial dumps."""
    if sender!=0 or not raw:
        raise ValueError('invalid netlink sender or empty response')
    offset=0
    rows=set()
    while offset<len(raw):
        if len(raw)-offset<NL_HEADER.size:
            raise ValueError('short netlink header')
        length,kind,flags,number,_=NL_HEADER.unpack_from(raw,offset)
        if length<16 or length>len(raw)-offset or number!=seq or flags & 0x10:
            raise ValueError('incomplete netlink dump')
        payload=raw[offset+16:offset+length]
        offset+=(length+3)&~3
        if kind in (DONE,ERROR):
            if (kind==ERROR and len(payload)<4) or (payload and len(payload)<4):
                raise ValueError('short netlink result')
            status=struct.unpack_from('=i',payload)[0] if payload else 0
            if status:
                raise OSError(abs(status),'socket diagnostics unavailable')
            if kind==DONE:
                return rows,True
            continue
        if kind!=DIAG or len(payload)<72 or payload[0]!=family:
            raise ValueError('unexpected socket diagnostic record')
        inode=struct.unpack_from('=I',payload,68)[0]
        if inode and payload[1] in (1,10):
            width=4 if family==socket.AF_INET else 16
            src,dst=struct.unpack_from('!HH',payload,4)
            rows.add((inode,payload[1],str(ipaddress.ip_address(payload[8:8+width])),src,
                      str(ipaddress.ip_address(payload[24:24+width])),dst))
    return rows,False


def diagnostic(family):
    # Local read-only inet_diag_req_v2 for established and listening TCP sockets.
    seq=1
    request=struct.pack('=BBBBI',family,socket.IPPROTO_TCP,0,0,(1<<1)|(1<<10))+bytes(48)
    msg=NL_HEADER.pack(16+len(request),DIAG,0x301,seq,0)+request
    rows=set()
    deadline=time.monotonic()+3
    with socket.socket(socket.AF_NETLINK,socket.SOCK_DGRAM,4) as sock:
        sock.settimeout(2)
        sock.sendto(msg,(0,0))
        while True:
            if time.monotonic()>deadline or len(rows)>MAX_ENTRIES:
                raise ValueError('socket inventory limit exceeded')
            data,_,flags,sender=sock.recvmsg(256*1024)
            if flags & socket.MSG_TRUNC:
                raise ValueError('truncated socket dump')
            items,end=decode_packet(data,seq,family,sender[0])
            rows.update(items)
            if end:
                return rows


def proc_sockets(table,protocol):
    return {(int(key[8:-1]),1 if row['state']=='established' else 10,
             row['local']['ip'],row['local']['port'],row['peer']['ip'],row['peer']['port'])
            for key,row in table.items() if row['protocol']==protocol}


def repeated(samples):
    first,second=samples
    return ((first[0]-first[1]) & (second[0]-second[1]),
            (first[1]-first[0]) & (second[1]-second[0]))


def network(scan,read_connections,net=Path('/proc/net')):
    if not hasattr(socket,'AF_NETLINK'):
        scan.note('socket_views','UNSUPPORTED','Netlink is unavailable in this Python build.')
        return
    successful=0
    for name,family in [('tcp',socket.AF_INET),('tcp6',socket.AF_INET6)]:
        try:
            if not (net/name).exists():
                if name=='tcp6':
                    continue
                raise ValueError('TCP table not visible')
            snapshots=[]
            for _ in range(2):
                errors=[]
                records=read_connections(net,lambda file,err: errors.append(file))
                if str(net/name) in errors:
                    raise ValueError('incomplete procfs socket table')
                snapshots.append((proc_sockets(records,name),diagnostic(family)))
                if len(snapshots)==1:
                    time.sleep(.04)
            successful+=1
            for view,diff in zip(('proc_only','netlink_only'),repeated(snapshots)):
                if diff:
                    scan.alert('medium','socket_views','/proc/net/'+name,view=view,count=len(diff),
                               examples=[dict(inode=r[0],local=r[2],port=r[3]) for r in sorted(diff)[:12]],
                               review='Repeat in the same network namespace and verify local services and socket ownership.')
        except (OSError,ValueError,struct.error) as err:
            scan.problem('socket_views','/proc/net/'+name,err)
    if successful:
        scan.note('socket_views','NO MATCH',f'{successful} TCP families compared twice in the current network namespace')
    else:
        scan.note('socket_views','UNAVAILABLE','No complete TCP comparison available.')


def group_view(root):
    """Read visible cgroup v2 process lists only. Do not follow symlinked groups."""
    if not (root/'cgroup.controllers').exists():
        return None
    ids=set()
    def failed(err):
        raise err
    for i,(folder,dirs,files) in enumerate(os.walk(root,followlinks=False,onerror=failed)):
        if i>=4096 or len(ids)>MAX_ENTRIES:
            raise ValueError('cgroup inventory limit exceeded')
        if 'cgroup.procs' not in files:
            continue
        try:
            for pid in text(Path(folder)/'cgroup.procs',4*1024**2).splitlines():
                if pid.isdigit() and 0<int(pid)<2**31:
                    ids.add(int(pid))
        except FileNotFoundError:
            continue
        except OSError as err:
            if err.errno!=errno.EOPNOTSUPP:
                raise
    return ids


def exists(pid):
    # Zero performs an existence/permission check only. Never pass a process group.
    if not 0<pid<2**31:
        return False
    try:
        os.kill(pid,0)
        if hasattr(os,'sched_getaffinity'):
            os.sched_getaffinity(pid)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return None


def identity(path,pid):
    try:
        value=text(path/'status',65536)
        if 'Tgid:' not in value:
            return None
        tgid=int(value.split('Tgid:',1)[1].split()[0])
        return process_start(path) if tgid==pid else None
    except (OSError,ValueError,IndexError):
        return None


def pid_sample(proc,groups,progress=None,sample=0):
    before={int(x) for x in os.listdir(proc) if x.isdigit()}
    if not before or len(before)>MAX_ENTRIES:
        raise ValueError('no bounded procfs PID view')
    cgroup=group_view(groups)
    # Sample bounded holes and include every positive cgroup-only candidate.
    holes=set(range(1,min(max(before)+1,4097)))-before
    candidates=holes | ((cgroup or set())-before)
    if len(candidates)>16384:
        raise ValueError('too many process candidates')
    observed=set()
    denied=0
    for pos,pid in enumerate(candidates):
        if progress and pos%64==0:
            progress.step(pos+sample*len(candidates),2*len(candidates))
        state=exists(pid)
        if state is None:
            denied+=1
            continue
        if not state:
            continue
        key=identity(proc/str(pid),pid)
        # A TID is addressable directly but absent from the PID listing.
        # Only cgroup membership corroborates a completely unreadable PID.
        if key or (cgroup and pid in cgroup):
            observed.add((pid,key,'cgroup' if cgroup and pid in cgroup else 'direct'))
    after={int(x) for x in os.listdir(proc) if x.isdigit()}
    return {entry for entry in observed if entry[0] not in after},cgroup is not None,denied,len(candidates)


def processes(scan,proc=Path('/proc'),groups=Path('/sys/fs/cgroup')):
    try:
        a,groups_a,denied,n=pid_sample(proc,groups,scan.monitor,0)
        time.sleep(.04)
        b,groups_b,more,m=pid_sample(proc,groups,scan.monitor,1)
        persistent=sorted(a & b)
        scan.counts.update(pid_probes=n+m,pid_denied=denied+more)
        scan.inventory['pid_samples']=dict(candidates=[n,m],denied=[denied,more],
                                          cgroup_v2=[groups_a,groups_b],hole_ceiling=4096)
        if groups_a and groups_b:
            scan.note('cgroup_view','OBSERVED','Two snapshots of the visible cgroup v2 hierarchy')
        else:
            scan.note('cgroup_view','UNSUPPORTED','No consistent cgroup v2 view. Direct checks only.')
        scan.note('process_views','NO MATCH',f'Two bounded samples, {n+m} checks including repeats, {denied+more} denied. Holes through PID 4096 plus visible cgroup candidates.')
        if denied or more:
            scan.problem('process_views','PID visibility','permission-limited process probes')
        if persistent:
            scan.alert('medium','process_views','/proc',count=len(persistent),
                       candidates=[dict(pid=pid,source=origin) for pid,_,origin in persistent[:32]],
                       review='Verify hidepid, procfs mount and cgroup namespace boundaries with a trusted host view.')
    except (OSError,ValueError) as err:
        scan.problem('process_views','/proc and cgroups',err)
        scan.mark_rule('cgroup_view')
