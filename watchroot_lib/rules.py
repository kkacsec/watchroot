"""Static configuration and policy checks. Inspected text is never evaluated."""
import datetime
import errno
import os
import re
import shlex
import stat

from watchroot_lib.checks import open_parent, TEMP
from watchroot_lib import verify as feed

PREFIXES = ('/etc', '/usr/lib', '/usr/local/lib')
UNIT_DIRS = ('systemd/system', 'systemd/user', 'systemd/system-generators',
             'systemd/user-generators', 'udev/rules.d', 'modules-load.d')
STABLE = [base+'/'+leaf for base in PREFIXES for leaf in UNIT_DIRS]
STABLE += ['/etc/update-motd.d', '/etc/environment', '/usr/lib/pam.d',
           '/etc/security/limits.d', '/etc/ssh/sshrc']
RUNTIME = ['/run/'+leaf for leaf in UNIT_DIRS] + [
    '/run/systemd/transient', '/run/systemd/generator', '/run/systemd/generator.early',
    '/run/systemd/generator.late']
BINS = ('/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/')
PATH_DIRS = ('/usr/local/sbin','/usr/local/bin','/usr/sbin','/usr/bin','/bin','/sbin')
AUTH = {'pam_exec', 'login_script', 'ssh_key_policy', 'sudo_policy', 'privileged_group',
        'additional_uid_zero', 'empty_password_field'}
BOOT = {'systemd_unit', 'systemd_timer', 'systemd_generator', 'device_rule', 'module_autoload',
        'startup_ownership'}
PERMS = {'file_capabilities', 'writable_search_path','recent_change'}
# Names are Linux capability numbers from uapi/linux/capability.h.
CAPS = {1:'DAC_OVERRIDE', 2:'DAC_READ_SEARCH', 6:'SETGID', 7:'SETUID', 8:'SETPCAP',
        12:'NET_ADMIN', 13:'NET_RAW', 16:'SYS_MODULE', 17:'SYS_RAWIO', 19:'SYS_PTRACE',
        21:'SYS_ADMIN', 22:'SYS_BOOT', 27:'MKNOD', 31:'SETFCAP', 38:'PERFMON',
        39:'BPF', 40:'CHECKPOINT_RESTORE'}
POWERFUL = {'CAP_SYS_ADMIN','CAP_SYS_PTRACE','CAP_SYS_MODULE','CAP_BPF','CAP_SYS_RAWIO'}
ALLOWED = {'recent_change','hidden_program','pam_exec','login_script',
           'module_autoload','ssh_key_policy','systemd_unit','device_rule','sudo_policy',
           'systemd_generator','startup_temp_reference','unowned_program'}
DIGEST = re.compile('[0-9a-f]{64}')
NAME = re.compile('[a-zA-Z0-9_.-]{1,128}')


def capabilities(mask):
    return ['CAP_'+name for bit,name in CAPS.items() if mask & (1 << bit)]


def load_policy(path):
    if path is None:
        return {}
    raw = feed.decode(feed.read(path, 256*1024))
    if set(raw)-{'approved','expected_modules','expected_bpf_tags'}:
        raise ValueError('unknown exception policy key')
    for key, pattern in (('expected_modules',NAME), ('expected_bpf_tags',re.compile('[a-f0-9]{16}'))):
        if key in raw:
            values = raw[key]
            if (not isinstance(values,list) or len(values)>4096 or
                    not all(isinstance(v,str) and pattern.fullmatch(v) for v in values)):
                raise ValueError('invalid '+key)
    approved = raw.get('approved',[])
    if not isinstance(approved, list) or len(approved)>500:
        raise ValueError('expected a list of up to 500 approved entries')
    for row in approved:
        if (type(row) != dict or set(row) != {'path','rule','sha256','reason'}
                or not all(isinstance(x,str) for x in row.values())
                or row['rule'] not in ALLOWED or not safe_path(row['path'])
                or not DIGEST.fullmatch(row['sha256']) or not 1 <= len(row['reason'].strip()) <= 160):
            raise ValueError('each exception needs an eligible rule, exact path, SHA-256 and reason')
    return raw


def apply_policy(scan):
    """Keep approved observations visible. No broad rules, process or high alerts."""
    approvals = {(x['rule'],x['path'],x['sha256']):x['reason']
                 for x in scan.policy.get('approved',[])}
    active = []
    for item in scan.alerts:
        path = item['path']
        sha = scan.digests.get(path)
        key = item['rule'],path,sha
        if sha and item['rule'] in ALLOWED:
            item.setdefault('sha256',sha)
        if key in approvals and item['level']!='high' and path not in scan.unsafe:
            scan.approved.append(dict(item,approval=approvals[key]))
        else:
            active.append(item)
    scan.alerts = active


def safe_path(path):
    return (path.startswith('/') and len(path)<=4095 and '\x00' not in path
            and not any(p in ('','.','..') for p in path[1:].split('/'))
            and path.split('/')[1] not in ('proc','sys','dev'))


def metadata(base, path):
    if not safe_path(path):
        return None
    parent = open_parent(base,path)
    try:
        return os.stat(path.rsplit('/',1)[1], dir_fd=parent, follow_symlinks=False)
    finally:
        os.close(parent)


def inspect_search_dirs(scan,base,paths):
    for path in sorted(set(paths)):
        if not safe_path(path):
            continue
        try:
            s = metadata(base,path)
            if stat.S_ISDIR(s.st_mode) and s.st_mode & 2:
                scan.alert('high','writable_search_path',path,mode=f'{stat.S_IMODE(s.st_mode):04o}',
                           review='Check which users and services search this directory for programs.')
        except FileNotFoundError:
            continue
        except OSError as e:
            scan.problem('writable_search_path',path,e)


def file_caps(scan,fd,path,meta):
    try:
        raw = os.getxattr(fd,'security.capability')
    except OSError as e:
        if e.errno == errno.ENODATA:
            return
        if e.errno in (errno.ENOTSUP, errno.ENOSYS):
            scan.note('file_capabilities','UNSUPPORTED','Some filesystems do not expose capability attributes.')
        elif 'file_capabilities' not in scan.limits:
            scan.problem('file_capabilities',path,e)
        return
    ver = int.from_bytes(raw[:4],'little') >> 24
    if len(raw) != {1:12,2:20,3:24}.get(ver):
        scan.problem('file_capabilities',path,'unknown file capability format')
        return
    mask = int.from_bytes(raw[4:8],'little') | int.from_bytes(raw[8:12],'little')
    if ver >= 2:
        mask |= (int.from_bytes(raw[12:16],'little') | int.from_bytes(raw[16:20],'little')) << 32
    names = capabilities(mask)
    scan.inventory['file_capabilities'].append(dict(path=path,grants=names,mask=hex(mask)))
    if mask and (POWERFUL.intersection(names) or meta['mode'] & 0o022 or path.startswith(TEMP)):
        scan.alert('high' if meta['mode'] & 0o002 or path.startswith(TEMP) else 'medium',
                   'file_capabilities',path,capabilities=names,mask=hex(mask),
                   review='Verify these file privileges against the owning package and service role.')


def category(path):
    name = path.rsplit('/',1)[-1]
    if '/systemd/' in path:
        if '-generators/' in path:
            return 'systemd_generator'
        return 'systemd_timer' if name.endswith('.timer') or '.timer.d/' in path else 'systemd_unit'
    if '/udev/rules.d/' in path:
        return 'device_rule'
    if path.startswith('/etc/update-motd.d/') or path=='/etc/ssh/sshrc':
        return 'login_script'
    if '/pam.d/' in path:
        return 'pam_exec'
    if '/modules-load.d/' in path or path=='/etc/modules':
        return 'module_autoload'
    return None


def startup_link(scan,path,target):
    kind=category(path)
    if not kind or target=='/dev/null':
        return
    resolved=os.path.normpath(os.path.join(os.path.dirname(path),target))
    if resolved.startswith(TEMP) and not target.startswith(TEMP):
        scan.alert('high','startup_temp_link',path,target=resolved,
                   review='Check the startup link destination inside the scanned root.')


def remember(scan,path,kind,target,line):
    if not target or not target.startswith('/') or len(target)>4095 or '\x00' in target:
        return
    target=os.path.normpath(target)
    if '%' in target or '$' in target:
        return
    scan.targets.setdefault(target,set()).add((path,kind,line))


def commands(text,kind):
    """Extract literal command names only. Do not retain arguments or credentials."""
    if kind=='systemd_unit':
        match=re.match(r'Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Condition|Reload)\s*=\s*[-+!:@|]*(.*)',text)
        if match:
            yield match[1]
    elif kind=='device_rule':
        yield from re.findall(r'(?:RUN(?:\{program\})?|PROGRAM|IMPORT\{program\})\s*[+:]?=\s*"([^"]+)"',text)
    elif kind=='pam_exec':
        match=re.search(r'(?:^|\s)(?:\S*/)?pam_exec\.so\s+(.+)',text)
        if match:
            yield match[1]


def first_program(command,kind):
    try:
        words=shlex.split(command,comments=True)
    except ValueError:
        return None
    if kind=='pam_exec':
        words=[x for x in words if x.startswith('/')]
    return words[0] if words else None


def inspect_config(scan,path,data,meta,startup):
    if scan.building:
        return
    mode=meta['mode']
    kind=category(path) if startup else None
    if mode & 0o022:
        scan.unsafe.add(path)
    if path.startswith(BINS) and mode & 0o111:
        scan.owned_candidates.add(path)
    if kind:
        scan.counts[kind]=scan.counts.get(kind,0)+1
        if path.startswith(('/usr/lib/','/etc/')) and kind not in ('pam_exec','module_autoload'):
            scan.startup_candidates.add(path)
        if ((scan.host and meta['uid']!=0 and not path.startswith(('/home/','/run/user/')))
                or mode & 0o020 and not mode & 0o002):
            scan.unsafe.add(path)
            scan.alert('medium','startup_ownership',path,uid=meta['uid'],mode=f'{mode:04o}',
                       review='Confirm that the owner and writable group can safely control startup.')
        if kind in ('systemd_generator','login_script') and mode & 0o111:
            scan.inventory['login_and_generators'].append(path)
            if mode & 0o022 or '/.' in path:
                scan.alert('medium',kind,path,reason='Unusual startup executable location or write access')
    if b'\x00' in data or not (kind or path.startswith('/etc/sudoers') or
            path.endswith('/.ssh/authorized_keys') or path in ('/etc/group','/etc/environment')):
        return
    explicit_timer=False
    for n,raw in enumerate(data.splitlines(),1):
        if len(raw)>16384:
            continue
        line=raw.decode('utf-8','replace').strip()
        if not line or line.startswith(('#',';')):
            continue
        if path=='/etc/environment' and line.startswith('PATH='):
            scan.search_dirs.update(v for v in line[5:].strip(chr(34)+chr(39)).split(":") if safe_path(v))
        if path=='/etc/group':
            cols=line.split(':')
            if len(cols)==4 and cols[0] in ('sudo','wheel','docker','lxd','adm'):
                scan.inventory['privileged_groups'][cols[0]]=[s for s in cols[3].split(',') if s]
            if len(cols)==4 and cols[2]=='0' and cols[0]!='root':
                scan.alert('medium','privileged_group',path,group=cols[0],line=n)
        if path.startswith('/etc/sudoers') and re.search(r'\bNOPASSWD\s*:\s*ALL\b',line,re.I):
            advice='Confirm this broad passwordless grant is necessary. Validate the effective sudo policy.'
            if path=='/etc/sudoers.d/kali-grant-root':
                advice=('Kali uses this path for optional passwordless sudo. Verify the package, '
                        'effective policy and who belongs to the authorized group.')
            scan.alert('medium','sudo_policy',path,line=n,reason='Possible broad NOPASSWD grant',
                       review=advice)
        if path.endswith('/.ssh/authorized_keys') and re.search(r'(?:^|,)command="',line):
            scan.alert('info','ssh_key_policy',path,line=n,
                       review='Check the forced command and key owner against the approved access policy.')
        if kind=='module_autoload':
            if NAME.fullmatch(line):
                scan.inventory['autoload'].append(dict(module=line,path=path))
                if 'expected_modules' in scan.policy and line.replace('-','_') not in scan.expected_modules:
                    scan.alert('medium',kind,path,module=line,line=n)
            elif line.startswith(('/','.')):
                scan.alert('medium',kind,path,line=n,reason='Path in a module-name list')
        if kind=='systemd_timer' and line.startswith('Unit='):
            explicit_timer=True
            unit=line[5:].strip()
            if re.fullmatch(r'[-.@a-zA-Z0-9_:]+',unit) and unit:
                scan.timers.setdefault(unit,set()).add(path)
            else:
                scan.alert('info',kind,path,line=n,reason='Non-literal timer target, review effective unit')
        if kind=='device_rule' and 'SYSTEMD_WANTS' in line:
            scan.inventory['device_triggers'].append(dict(path=path,line=n))
        if kind in ('systemd_unit','device_rule','pam_exec'):
            for command in commands(line,kind):
                target=first_program(command,kind)
                if kind=='pam_exec':
                    scan.inventory['pam_commands'].append(dict(path=path,line=n))
                    if not target or not target.startswith(TEMP):
                        scan.alert('info',kind,path,line=n,review='Verify the configured PAM helper and its owner.')
                remember(scan,path,kind,target,n)
    if kind=='systemd_timer' and not explicit_timer and path.endswith('.timer'):
        service=path.rsplit('/',1)[1][:-6]+'.service'
        scan.timers.setdefault(service,set()).add(path)


def finish(scan,base):
    inspect_search_dirs(scan,base,scan.search_dirs)
    explained=set()
    for target, sources in scan.targets.items():
        risky = target.startswith(TEMP) or '/.' in target or target.startswith('/run/user/')
        issues=[]
        if risky:
            issues.append('temporary or hidden execution path')
        if safe_path(target):
            for loc in (target,os.path.dirname(target)):
                if not safe_path(loc):
                    continue
                try:
                    meta=metadata(base,loc)
                    if not stat.S_ISLNK(meta.st_mode) and meta.st_mode & 0o002:
                        issues.append('program or its directory is world-writable')
                        break
                except (FileNotFoundError,NotADirectoryError):
                    continue
                except OSError as err:
                    scan.problem('startup_ownership',loc,err)
                    break
        for path,kind,n in sorted(sources):
            if issues:
                scan.refs.setdefault(target,set()).add(path)
                scan.unsafe.add(path)
                explained.add((path,n,target))
                timers=sorted(scan.timers.get(path.rsplit('/',1)[-1],()))
                scan.alert('high' if len(issues)>1 or 'world-writable' in issues[-1] else 'medium',
                           kind,path,line=n,target=target,reasons=issues,timers=timers,
                           review='Verify the command, service account, target and parent directory.')
    scan.alerts=[a for a in scan.alerts if a['rule']!='startup_temp_reference' or
                 (a['path'],a['line'],a['target']) not in explained]
    scan.inventory['timers']={key:sorted(items) for key,items in scan.timers.items()}
    for rule in sorted(BOOT | {'login_script','pam_exec'}):
        if rule in scan.counts:
            scan.note(rule,'NO MATCH',str(scan.counts[rule])+' files inspected')
    scan.counts['startup_targets']=len(scan.targets)
    scan.counts['timers']=sum(map(len,scan.timers.values()))


def recent(scan,path,s):
    if not scan.deep or scan.building:
        return
    if not (path.startswith(('/etc/sudoers','/etc/ssh/','/etc/pam.d/','/etc/systemd/','/etc/udev/'))
            or path in ('/etc/passwd','/etc/group','/etc/ld.so.preload')
            or path.endswith('/.ssh/authorized_keys')):
        return
    if s.st_mtime >= scan.since:
        try:
            stamp=datetime.datetime.fromtimestamp(s.st_mtime,datetime.timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            stamp='timestamp outside supported range'
        scan.alert('info','recent_change',path,modified_utc=stamp,
                   review='Check recent changes against deployment records. File timestamps can be changed.')
