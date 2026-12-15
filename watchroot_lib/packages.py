"""Opt-in native verification on the live host. No repair or installation commands."""
import os
from pathlib import Path
import re
from watchroot_lib.tools import run, ToolError

DB = {'dpkg':('/var/lib/dpkg/status',), 'rpm':('/usr/lib/sysimage/rpm/rpmdb.sqlite',
      '/var/lib/rpm/rpmdb.sqlite','/var/lib/rpm/Packages','/var/lib/rpm/Packages.db'),
      'pacman':('/var/lib/pacman/local/ALPM_DB_VERSION',),
      'apk':('/lib/apk/db/installed','/usr/lib/apk/db/installed')}
VERIFY = {'dpkg':['dpkg','--verify','--verify-format=rpm'],
          'rpm':['rpm','--noplugins','-Va','--noscripts'],
          'pacman':['pacman','-Qkk','--quiet','--color','never'],
          'apk':['apk','--no-network','audit','--system','--check-permissions']}
LIST = {'dpkg':['dpkg-query','-S','/*'], 'rpm':['rpm','--noplugins','-qal'],
        'pacman':['pacman','-Qlq','--color','never']}
RULES={'package_changes','unowned_program','unowned_startup'}
MAX_LINES=250


def choose():
    available=[n for n,paths in DB.items() if any(
        Path(p).is_file() and Path(p).stat().st_size>0 for p in paths)]
    if not available:
        raise ToolError('no supported installed package database was found')
    if len(available)>1:
        distro=''
        try:
            for line in Path('/etc/os-release').read_text().splitlines():
                if line.startswith('ID='):
                    distro=line[3:].strip('"')
        except OSError:
            pass
        for name,ids in {'dpkg':('debian','ubuntu','kali','linuxmint','raspbian'),
                         'rpm':('fedora','rhel','sles','opensuse','rocky','almalinux'),
                         'apk':('alpine',),'pacman':('arch','manjaro')}.items():
            if name in available and distro in ids:
                return name
        raise ToolError('multiple package databases, native manager unclear')
    return available[0]


def required_tools():
    """Derive helper requirements from the same native commands used by inspect()."""
    manager = choose()
    verify = VERIFY[manager][0]
    query = LIST[manager][0] if manager in LIST else None
    if verify == query:
        return {verify: 'package integrity and file ownership checks'}
    required = {verify: 'package integrity checks'}
    if query:
        required[query] = 'file ownership checks'
    return required


def parse(manager,out,err):
    """Treat unfamiliar output as partial coverage. Never echo package tool diagnostics."""
    failures=0
    rows=[]
    for part in (out,err):
        for line in os.fsdecode(part).splitlines():
            if not line.strip():
                continue
            if manager=='pacman':
                # Quiet mode prints package and pathname, warnings may use stderr.
                m=re.match(r'(?:warning: )?[^: ]+:?\s+(/.+?)(?: \([^)]+\))?$',line)
                if m:
                    rows.append((m[1],'package metadata difference',False))
                    continue
                if re.fullmatch(r'[^: ]+: \d+ total files, \d+ altered files',line):
                    if not line.endswith(', 0 altered files') and not rows:
                        failures+=1
                    continue
            elif manager=='apk':
                if len(line)>2 and line[0] in 'UAMmXxDd' and line[1]==' ':
                    rows.append(('/'+line[2:].lstrip('/'),line[0],False))
                    continue
            else:
                m=re.match(r'^(missing|[.A-Za-z0-9?]{8,10})\s+(?:([a-z])\s+)?(/.+)$',line)
                if m:
                    rows.append((m[3],m[1],m[2]=='c'))
                    continue
            failures+=1
    return list(dict.fromkeys(rows)),failures


def normalize(path):
    if path.startswith(('/bin/','/sbin/','/lib/','/lib64/')):
        return '/usr'+path
    return path


def ownership(manager, candidates):
    needed={normalize(path) for path in candidates}
    owned=set()
    if manager=='apk':
        # Use the installed package inventory. No package scripts or network.
        file=next((Path(p) for p in DB['apk'] if Path(p).is_file()),None)
        if file is None:
            raise ToolError('missing installed file list')
        with file.open('rb') as stream:
            out=stream.read(64*1024**2+1)
        if len(out)>64*1024**2:
            raise ToolError('installed file list exceeds limit')
        parent=''
        for line in out.splitlines():
            if line.startswith(b'F:'):
                parent='/'+os.fsdecode(line[2:]).strip('/')
            elif line.startswith(b'R:'):
                path=normalize(parent.rstrip('/')+'/'+os.fsdecode(line[2:]))
                if path in needed:
                    owned.add(path)
    else:
        code,out,err=run(LIST[manager],timeout=90,limit=64*1024**2)
        if code!=0 or err.strip():
            raise ToolError('native file ownership query incomplete')
        for line in out.splitlines():
            if manager=='dpkg':
                line=line.partition(b': ')[2]
            path=normalize(os.fsdecode(line))
            if path in needed:
                owned.add(path)
    if needed and not owned:
        raise ToolError('no overlap with package inventory, cannot establish ownership')
    return {path for path in candidates if normalize(path) not in owned}


def inspect(scan):
    try:
        manager=choose()
    except (OSError,ToolError) as err:
        for rule in sorted(RULES):
            scan.note(rule,'UNAVAILABLE',str(err))
        scan.problem('package_changes','package database',err)
        return
    scan.inventory['package_manager']=manager
    try:
        code,out,err=run(VERIFY[manager],timeout=180,limit=16*1024**2)
        rows,errors=parse(manager,out,err)
        if code not in (0,1) or (code and not rows) or errors:
            scan.problem('package_changes',manager,'incomplete verification or unrecognized output')
        scan.counts['package_differences']=len(rows)
        summarize(scan,manager,rows)
    except (ToolError,OSError) as err:
        scan.note('package_changes','UNAVAILABLE',str(err))
        scan.problem('package_changes',manager,err)
    scan.monitor.stage('Package owners')
    try:
        candidates=scan.owned_candidates | scan.startup_candidates
        missing=ownership(manager,candidates)
        scan.counts.update(ownership_checked=len(candidates),unowned=len(missing))
        scan.note('unowned_program','NO MATCH',f'{len(scan.owned_candidates)} executable paths checked')
        scan.note('unowned_startup','NO MATCH',f'{len(scan.startup_candidates)} startup paths checked')
        ordered=sorted(missing,key=lambda p:(p not in scan.owned_candidates,p))
        for path in ordered[:MAX_LINES]:
            program=path in scan.owned_candidates
            scan.alert('medium' if program else 'info',
                       'unowned_program' if program else 'unowned_startup',path,manager=manager,
                       review='Check locally installed programs or custom startup policy against deployment records.')
        scan.counts['ownership_omitted']=max(0,len(missing)-MAX_LINES)
        if len(missing)>MAX_LINES:
            omitted=ordered[MAX_LINES:]
            programs=sum(p in scan.owned_candidates for p in omitted)
            scan.alert('medium' if programs else 'info','unowned_program' if programs else 'unowned_startup',
                       'Additional unowned files',manager=manager,omitted=len(omitted),programs=programs,
                       review='Individual details capped. Review native ownership records.')
    except (ToolError,OSError) as err:
        scan.problem('unowned_program',manager,err)
        scan.mark_rule('unowned_startup')

ROUTINE={'/usr/share/doc/':'documentation','/usr/share/man/':'manuals',
         '/usr/share/locale/':'translations'}
CRITICAL=('/bin/','/sbin/','/lib/','/lib64/','/usr/bin/','/usr/sbin/','/usr/lib/',
          '/usr/lib64/','/usr/local/bin/','/etc/ld.so','/etc/systemd/','/etc/init.d/',
          '/etc/cron','/etc/pam','/etc/ssh/','/etc/sudoers','/etc/passwd','/etc/shadow',
          '/etc/group','/etc/security/','/etc/udev/')


def summarize(scan,manager,rows):
    """Classify the full result first. Budget limits on detail never erase severity."""
    buckets={}
    individual=[]
    for path,change,config in rows:
        kind=next((v for k,v in ROUTINE.items() if path.startswith(k)),None)
        if (kind and change=='missing' and not config and '/..' not in path
                and not path.endswith(('.so','.service','.sh','.py'))):
            buckets.setdefault(kind,[]).append(path)
        else:
            individual.append((path,change,config))
    individual.sort(key=lambda r:(not r[0].startswith(CRITICAL),r[2],r[0],r[1]))
    omitted=individual[MAX_LINES:]
    scan.counts.update(package_displayed=min(len(individual),MAX_LINES),
                       package_grouped=sum(map(len,buckets.values())),package_omitted=len(omitted))
    scan.note('package_changes','NO MATCH',
              f'{manager} reported {len(rows)} file differences, {scan.counts["package_displayed"]} detailed, '
              f'{scan.counts["package_grouped"]} grouped, {len(omitted)} omitted')
    advice='Check local customizations, diversions and updates against trusted package records.'
    for path,change,config in individual[:MAX_LINES]:
        scan.alert('info' if config else 'medium','package_changes',path,manager=manager,
                   change=change,configuration=config,review=advice)
    for name,paths in sorted(buckets.items()):
        scan.alert('info','package_changes','Missing '+name,manager=manager,count=len(paths),
                   examples=sorted(paths)[:4],review='Check the image build policy for intentionally removed data.')
    if omitted:
        scan.alert('medium' if any(not r[2] for r in omitted) else 'info','package_changes',
                   'Additional package differences',manager=manager,omitted=len(omitted),
                   review='Review the complete local package verification output. Individual evidence is capped.')
