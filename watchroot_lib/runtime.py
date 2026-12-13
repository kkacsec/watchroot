"""One-shot observations from the current kernel and the scanner's namespaces."""
import json
import os
from pathlib import Path
import re
import time

from watchroot_lib.rules import capabilities, POWERFUL
from watchroot_lib.tools import run, ToolError, ToolMissing

TAINTS = ('proprietary module','forced module load','out-of-spec platform',
          'forced module unload','machine check','bad page','userspace taint',
          'kernel fault','ACPI override','kernel warning','staging driver',
          'firmware workaround','external module','unsigned module','soft lockup',
          'live patch','distribution flag','randomized structures','kernel test',
          'firmware debug change')
KERNEL_RULES={'kernel_taint','kernel_lockdown','signature_enforcement','module_policy'}
BPF_RULES={'bpf_programs','bpf_maps','bpf_links','bpf_attachments','bpf_helpers'}
TRACE_RULES={'tracing_callbacks','kprobes'} | BPF_RULES
PROCESS_RULES={'tracer','loader_override','io_uring'}
NAMESPACE_RULES={'capabilities','namespaces','isolation'}
DEEP=TRACE_RULES | {'loader_override','io_uring','process_views','socket_views','recent_change'}
WATCHED=re.compile(r'^(?:(?:__[\w]+_|compat_|sys_))?(?:getdents(?:64)?|filldir(?:64)?|iterate_dir|'
                   r'tcp[46]_seq_show|udp[46]_seq_show|vfs_(?:read|write|readdir)|proc_pid_readdir)'
                   r'(?:[.+]|$)',re.I)
TRACE_TYPES={'kprobe','tracepoint','raw_tracepoint','tracing','raw_tracepoint_writable',
             'raw_tp','tp_btf','fentry','fexit','perf_event'}
HELPERS=re.compile(rb'\b(?:bpf_)?(probe_write_user|override_return)\b')


def read(path,maximum=1024**2):
    with path.open('rb') as f:
        data=f.read(maximum+1)
    if len(data)>maximum:
        raise ValueError('kernel metadata exceeds read limit')
    return data


def text(path,maximum=1024**2):
    return read(path,maximum).decode('utf-8','replace').strip()


def taint(value):
    if not 0 <= value < 2**64:
        raise ValueError('invalid taint mask')
    return [TAINTS[i] if i<len(TAINTS) else 'unknown bit '+str(i)
            for i in range(value.bit_length()) if value & (1<<i)]


def integrity(scan,root=Path('/')):
    specs={'kernel_taint':'proc/sys/kernel/tainted',
           'kernel_lockdown':'sys/kernel/security/lockdown',
           'signature_enforcement':'sys/module/module/parameters/sig_enforce'}
    for rule,rel in specs.items():
        try:
            value=text(root/rel,256)
            if rule=='kernel_taint':
                mask=int(value)
                flags=taint(mask)
                scan.inventory[rule]=dict(mask=mask,flags=flags)
                if flags:
                    scan.alert('medium' if mask & 0xA else 'info',rule,'/'+rel,
                               flags=flags,mask=mask,
                               review='Compare with driver installation, live patches and recent kernel warnings.')
                else:
                    scan.note(rule,'NO MATCH','No taint flags set')
            elif rule=='kernel_lockdown':
                mode=re.search(r'\[(none|integrity|confidentiality)\]',value)
                if not mode:
                    raise ValueError('unrecognized lockdown state')
                scan.inventory[rule]=mode[1]
                scan.note(rule,'OBSERVED','Mode '+mode[1])
            else:
                if value not in ('1','0','Y','N','y','n'):
                    raise ValueError('unrecognized enforcement state')
                enabled=value in ('1','Y','y')
                scan.note(rule,'OBSERVED','Module signature parameter (sig_enforce) is '+('on' if enabled else 'off'))
                scan.inventory[rule]='enforced' if enabled else 'parameter off'
        except FileNotFoundError:
            scan.note(rule,'UNAVAILABLE','The running kernel does not expose this control here.')
        except (OSError,ValueError) as err:
            scan.problem(rule,'/'+rel,err)


def isolation(root=Path('/')):
    found=[]
    if (root/'.dockerenv').exists():
        found.append('Docker marker')
    if (root/'run/.containerenv').exists():
        found.append('container environment marker')
    if (root/'run/systemd/container').exists():
        found.append('systemd container marker')
    try:
        if re.search(r'docker|kubepods|libpod|lxc|containerd',text(root/'proc/self/cgroup',65536)):
            found.append('container cgroup marker')
    except (OSError,ValueError):
        pass
    for attr in ('product_name','sys_vendor'):
        try:
            value=text(root/'sys/class/dmi/id'/attr,256)
            provider=re.search(r'KVM|VMware|VirtualBox|QEMU|Virtual Machine|Amazon EC2|Google Compute Engine|Xen',
                               value,re.I)
            if provider:
                found.append('VM marker '+provider[0])
                break
        except (OSError,ValueError):
            pass
    return found


def namespace_ids(process):
    ids={}
    for name in ('user','mnt','pid','net'):
        try:
            value=os.readlink(process/'ns'/name)
            if re.fullmatch(name+r':\[[0-9]+\]',value):
                ids[name]=value
        except FileNotFoundError:
            continue
    return ids


def process_start(p):
    # The comm field can contain both spaces and ')'.
    values=text(p/'stat',8192).rpartition(')')[2].split()
    if len(values)<20 or not values[19].isdigit():
        raise ValueError('invalid process start time')
    return values[19]


def status(raw):
    fields={}
    for line in raw.splitlines():
        key,_,value=line.partition(':')
        if key in ('Uid','TracerPid','CapEff','Tgid'):
            fields[key]=value.split()
    if not all(fields.get(k) for k in ('Uid','TracerPid','CapEff')):
        raise ValueError('missing process status fields')
    return dict(uid=int(fields['Uid'][1] if len(fields['Uid'])>1 else fields['Uid'][0]),
                tracer=int(fields['TracerPid'][0]),caps=capabilities(int(fields['CapEff'][0],16)))


def loader(raw):
    """Only keep variable names and a risk marker. Never retain environment values."""
    result={}
    for entry in raw.split(b'\0'):
        name,_,value=entry.partition(b'=')
        if name in (b'LD_PRELOAD',b'LD_AUDIT') and value:
            risky=any(v.startswith((b'/tmp/',b'/var/tmp/',b'/dev/shm/',b'/home/',b'/run/user/',b'./'))
                      or b'/.' in v for v in re.split(rb'[:\s]+',value))
            result[name.decode()]='unusual location' if risky else 'set'
    return result


def ring(fdinfo):
    return any(s.startswith(('SqMask:','SqHead:','SqTail:','CqMask:','SQEs:','SqEntries:'))
               for s in fdinfo.splitlines())


def observe(scan,p,refs,deep):
    data={'caps':[],'uid':None,'tracer':0,'different':[],'loader':{},'rings':0}
    try:
        data.update(status(text(p/'status',65536)))
    except FileNotFoundError:
        raise
    except (OSError,ValueError) as err:
        scan.problem('tracer',str(p/'status'),err)
        scan.mark_rule('capabilities')
    try:
        ids=namespace_ids(p)
        if len(ids)<4 or len(refs)<4:
            scan.note('namespaces','UNAVAILABLE','Namespace identifiers unavailable for some tasks.')
        data['different']=[n for n in ids if n in refs and refs[n]!=ids[n]]
        data['namespace_ids']=ids
    except OSError as err:
        scan.problem('namespaces',str(p/'ns'),err)
    if deep:
        try:
            data['loader']=loader(read(p/'environ',2*1024**2))
        except FileNotFoundError:
            raise
        except (OSError,ValueError) as err:
            scan.problem('loader_override',str(p/'environ'),err)
    return data


def record(scan,pid,exe,data):
    if not data:
        return
    if data['different']:
        scan.counts['isolated_processes']+=1
    if data['rings']:
        scan.counts['io_uring_handles']+=data['rings']
    if POWERFUL.intersection(data['caps']):
        scan.counts['powerful_processes']+=1
    if data['different'] or data['rings'] or POWERFUL.intersection(data['caps']):
        scan.inventory['process_context'].append(dict(pid=pid,path=exe,**data))


def trace(scan,root=Path('/')):
    for rule,choices in {
        'tracing_callbacks':['sys/kernel/tracing/enabled_functions',
                             'sys/kernel/debug/tracing/enabled_functions'],
        'kprobes':['sys/kernel/debug/kprobes/list']}.items():
        for rel in choices:
            try:
                lines=text(root/rel,4*1024**2).splitlines()
            except FileNotFoundError:
                continue
            except (OSError,ValueError) as err:
                scan.problem(rule,'/'+rel,err)
                break
            matches=set()
            for line in lines:
                cols=line.split()
                if not cols:
                    continue
                names=cols[:1] if rule=='tracing_callbacks' else cols[1:4]
                matches.update(name.split('+')[0] for name in names if WATCHED.match(name))
            scan.counts[rule]=len(lines)
            if matches:
                scan.alert('info',rule,'/'+rel,functions=sorted(matches)[:64],
                           review='Check which approved profiler, monitoring agent or kernel component registered these callbacks.')
            else:
                scan.note(rule,'NO MATCH',f'{len(lines)} visible registrations')
            break
        else:
            scan.note(rule,'UNAVAILABLE','Tracing interface is absent or not mounted. Nothing was mounted.')


def bpf_rows(kind):
    args=['bpftool','--nomount','-j']
    if kind in ('prog','map','link') and Path('/sys/fs/bpf').is_mount():
        args.append('--bpffs')
    code,out,err=run(args+[kind,'show'],timeout=6,limit=8*1024**2)
    if code or err.strip():
        raise ToolError('bpftool could not list '+kind+' objects')
    obj=json.loads(out)
    if not isinstance(obj,list) or not all(isinstance(row,dict) for row in obj):
        raise ValueError('unrecognized bpftool response')
    return obj


def bpf(scan):
    programs=[]
    failed=0
    for kind,rule in [('prog','bpf_programs'),('map','bpf_maps'),('link','bpf_links'),('perf','bpf_attachments')]:
        try:
            rows=bpf_rows(kind)
            if kind=='prog':
                programs=rows
            scan.counts[rule]=len(rows)
            fields=('id','type','name','tag','prog_id','pid','func','tracepoint','event','attach_type')
            scan.inventory[rule]=[{k:v for k,v in row.items() if k in fields and
                                   type(v) in (str,int) and len(str(v))<=160} for row in rows[:2048]]
            for visible,row in zip(scan.inventory[rule],rows):
                paths=row.get('pinned')
                if isinstance(paths,list):
                    visible['pinned']=[x for x in paths[:20] if isinstance(x,str) and x.startswith('/sys/fs/bpf/')]
            scan.note(rule,'OBSERVED',f'{len(rows)} visible objects')
            if len(rows)>2048:
                scan.problem(rule,kind,'report limited to 2048 entries')
        except ToolMissing as err:
            if kind=='prog':
                # All five checks depend on this single executable. Keep the gap
                # and the individual statuses without retrying a missing tool.
                for test in sorted(BPF_RULES):
                    scan.mark_rule(test)
                    scan.note(test,'UNAVAILABLE','')
                scan.problem(rule,'eBPF inventory',
                             f'{err}. {len(BPF_RULES)} eBPF checks could not run.')
                return
            scan.note(rule,'UNAVAILABLE',str(err))
            scan.problem(rule,kind,err)
        except (OSError,ToolError,ValueError,RecursionError) as err:
            failed+=1
            scan.note(rule,'UNAVAILABLE',str(err))
            if failed==1:
                scan.problem(rule,'eBPF inventory',err)
            else:
                scan.mark_rule(rule)
    if 'bpf_programs' not in scan.inventory:
        scan.mark_rule('bpf_helpers')
        scan.note('bpf_helpers','UNAVAILABLE','Program inventory unavailable.')
        return
    expected=scan.policy.get('expected_bpf_tags')
    attachments={}
    for source in ('bpf_links','bpf_attachments'):
        for entry in scan.inventory.get(source,[]):
            if type(entry.get('prog_id'))==int:
                attachments.setdefault(entry['prog_id'],[]).append(entry)
    examined=0
    helper_error=False
    deadline=time.monotonic()+15
    for row in programs:
        pid=row.get('id')
        if type(pid)!=int or not 1<=pid<2**32:
            scan.problem('bpf_programs','bpftool','invalid program identifier')
            continue
        tag=str(row.get('tag',''))[:32]
        kind=str(row.get('type','unknown'))[:60]
        unusual=expected is not None and tag not in expected
        if unusual or (kind in TRACE_TYPES and expected is None):
            scan.alert('medium' if unusual else 'info','bpf_programs','program '+str(pid),
                       program_type=kind,tag=tag,attachments=attachments.get(pid,[])[:8],
                       reason='outside local policy' if unusual else 'tracing program loaded',
                       review='Check the program tag, owning service and observed attachments against local policy.')
        if helper_error:
            continue
        if examined>=128 or time.monotonic()>deadline:
            scan.problem('bpf_helpers','bpftool','inspection budget exhausted')
            helper_error=True
            continue
        try:
            code,out,err=run(['bpftool','--nomount','-j','prog','dump','xlated','id',str(pid)],
                             timeout=2,limit=2*1024**2)
            if code or err.strip() or not out.strip():
                raise ToolError('translated instruction metadata unavailable')
            decoded=json.loads(out)
            if not isinstance(decoded,list) or not decoded:
                raise ValueError('unrecognized translated instruction metadata')
            # Only retain the names of explicitly identified helper calls.
            calls=set()
            recognized=False
            for insn in decoded:
                if not isinstance(insn,dict):
                    raise ValueError('unrecognized instruction')
                line=' '.join(str(insn.get(k,'')) for k in ('operation','disasm','instruction'))
                recognized |= bool(line.strip())
                if re.search(r'\bcall\b',line):
                    calls.update(x.decode() for x in HELPERS.findall(line.encode()))
            if not recognized:
                raise ValueError('unsupported instruction field layout')
            examined+=1
            if calls:
                scan.alert('medium','bpf_helpers','program '+str(pid),tag=tag,
                           helpers=['bpf_'+x for x in sorted(calls)],
                           review='Assess these helper references against the expected diagnostic or tracing workload.')
        except (OSError,ValueError,ToolError,RecursionError) as err:
            scan.problem('bpf_helpers','program '+str(pid),err)
            helper_error=True
    scan.counts['helper_inspections']=examined
    if not helper_error:
        scan.note('bpf_helpers','NO MATCH',f'Named helper calls reviewed in {examined} programs')
