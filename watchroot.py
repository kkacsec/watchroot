#!/usr/bin/env python3
"""Watchroot 1.1 — on-demand Linux host triage. Python 3.9+."""
import argparse
import contextlib
import io
import time
import datetime
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
from pathlib import Path

VERSION = '1.1'

START = """/etc/ld.so.preload /etc/ld.so.conf.d /etc/systemd/system
/usr/lib/systemd/system /lib/systemd/system /etc/init.d /etc/rc.local
/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly
/etc/cron.monthly /var/spool/cron /etc/profile /etc/profile.d /etc/bash.bashrc
/etc/modules /etc/modules-load.d /etc/modprobe.d /etc/pam.d""".split()
CORE = """/usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin
/etc/passwd /etc/group /etc/ssh/sshd_config /etc/ssh/sshd_config.d
/etc/sudoers /etc/sudoers.d /root/.ssh/authorized_keys /root/.bashrc
/root/.profile""".split()
TEMP = ('/tmp/', '/var/tmp/', '/dev/shm/')
REF = re.compile(rb"""(?<![\w/])/(?:tmp|var/tmp|dev/shm)/[^\s'";|&<>]+""")
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
LIMIT = 128 * 1024**2
PREFIX = 512 * 1024


def x11_setup_lines(path, lines):
    """Recognize only complete, expected operations in Debian's X11 init script."""
    if path != '/etc/init.d/x11-common':
        return set()
    if not {b'SOCKET_DIR=.X11-unix', b'ICE_DIR=.ICE-unix',
            b'set_up_dir "$SOCKET_DIR"', b'set_up_dir "$ICE_DIR"'}.issubset(lines):
        return set()
    routine = set()
    for i, line in enumerate(lines):
        previous = lines[i-1] if i else None
        following = lines[i+1] if i+1 < len(lines) else None
        assignment = previous == b'set_up_dir () {' and line == b'DIR="/tmp/$1"'
        write_test = (line == b'fn="$(mktemp /tmp/testwriteable.XXXXXXXXXX)" || return 1'
                      and following == b'rm "$fn"')
        dir_check = (previous == b'do_status () {'
                     and line == b'if [ -d "/tmp/$ICE_DIR" ] && [ -d "/tmp/$SOCKET_DIR" ]; then')
        if assignment or write_test or dir_check:
            routine.add(i+1)
    return routine


def proc_signals(exe, streams):
    signals = []
    if exe.startswith(('/memfd:', 'memfd:')):
        signals.append('memory-backed executable')
    elif exe.endswith(' (deleted)'):
        signals.append('deleted executable')
    if exe.startswith(TEMP):
        signals.append('temporary executable')
    if os.path.basename(exe).removesuffix(' (deleted)') in (
            'sh', 'bash', 'dash', 'zsh', 'ksh', 'fish', 'ash'):
        if streams[0].startswith('socket:[') and streams[0] in streams[1:]:
            signals.append('shell input and output share a socket')
    return signals


def endpoint(value):
    addr, port = value.split(':')
    raw = b''.join(int(addr[i:i+8], 16).to_bytes(4, sys.byteorder)
                   for i in range(0, len(addr), 8))
    return dict(ip=str(ipaddress.ip_address(raw)), port=int(port, 16))


def connections(net, gap):
    table = {}
    for proto in ('tcp','tcp6','udp','udp6'):
        path = net/proto
        try:
            with path.open() as f:
                next(f, None)
                for line in f:
                    fields = line.split()
                    if fields[9] == '0':
                        continue
                    state = {'01':'established','0A':'listen'}.get(fields[3]) if proto.startswith('tcp') else 'udp'
                    if state:
                        table['socket:['+fields[9]+']'] = dict(
                            protocol=proto, state=state, local=endpoint(fields[1]),
                            peer=endpoint(fields[2]))
        except (OSError, ValueError, IndexError, OverflowError) as e:
            gap(str(path), e)
    return table


def memory(lines):
    result = {}
    for line in lines:
        cols = line.split(None, 5)
        if len(cols) < 5:
            raise ValueError('invalid maps row')
        perms = cols[1]
        if 'x' not in perms:
            continue
        path = cols[5].rstrip('\n') if len(cols) > 5 else ''
        flags = []
        if 'w' in perms:
            flags.append('writable_executable')
        if path.startswith(TEMP):
            flags.append('temporary_mapping')
        elif path.startswith(('/memfd:', 'memfd:')):
            flags.append('memory_backed')
        elif path.endswith(' (deleted)'):
            flags.append('deleted_mapping')
        elif path.startswith(('/run/user/','/home/','/root/')) and '/.' in path and '.so' in path:
            flags.append('user_library')
        elif not path or path.startswith('[anon:'):
            flags.append('anonymous_executable')
        for flag in flags:
            entry = result.setdefault(flag, dict(count=0, examples=[]))
            entry['count'] += 1
            if len(entry['examples']) < 3:
                entry['examples'].append(dict(range=cols[0], permissions=perms, file=path))
    return result


# Resolve the bundled module even under python3 -I.
sys.path.insert(0,str(Path(__file__).resolve().parent))
try:
    from watchroot_lib import verify as feed
    from watchroot_lib import checks as policy
    from watchroot_lib import report as reports
    from watchroot_lib import rules as rules
    from watchroot_lib import runtime as runtime
    from watchroot_lib import crossview as cross
    from watchroot_lib import packages as packages
    from watchroot_lib import tools, contacts, c2, evidence, scope, releases
    from watchroot_lib.progress import Monitor
finally:
    sys.path.pop(0)
DEFAULT_DB = feed.SEED
read_signatures = feed.read_signatures
ARTIFACTS, FAMILIES = {}, {}
if __name__ != '__main__':
    data = read_signatures(DEFAULT_DB)
    ARTIFACTS, FAMILIES = data['paths'], data['sha256']

WEB = ['/var/www','/srv/www','/usr/share/nginx/html','/usr/local/apache2/htdocs']

PHP_INPUT = rb'\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\['
PHP_EXEC = rb'\b(?:eval|assert|exec|system|shell_exec|passthru|popen|proc_open)\s*\('
WEB_RULES = [
    ('PHP request passed to execution', re.compile(PHP_EXEC + rb'[^;)]{0,180}?' + PHP_INPUT, re.I)),
    ('PHP encoded evaluation', re.compile(rb'\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(', re.I)),
    ('JSP request passed to execution', re.compile(rb'(?:\.exec|new\s+ProcessBuilder)\s*\([^;]{0,180}?request\.getParameter', re.I)),
    ('ASP request passed to execution', re.compile(rb'(?:\bExecute(?:Global)?\s*|\bProcess\.Start\s*\([^;]{0,120}?)Request\s*[\[(.]', re.I)),
    ('Python request passed to execution', re.compile(rb'(?:os\.system|subprocess\.(?:run|Popen|call)|eval|exec)\s*\([^;]{0,120}?request\.(?:args|form|values|GET|POST)', re.I))
]


def web_match(path, data):
    lower = path.lower()
    php = lower.endswith(('.php','.php3','.php5','.php7','.php8','.inc','.phtml','.phar')) or b'<?php' in data.lower()
    for label, pattern in WEB_RULES:
        if label.startswith('PHP') and not php:
            continue
        if label.startswith('JSP') and not lower.endswith(('.jsp','.jspx')):
            continue
        if label.startswith('ASP') and not lower.endswith(('.asp','.aspx','.ashx')):
            continue
        if label.startswith('Python') and not lower.endswith(('.py','.wsgi')):
            continue
        match = pattern.search(data)
        if match:
            return label, data.count(b'\n', 0, match.start())+1


# Keep numeric scope IDs stable for the gap ledger, independent of display order.
AREAS = ['Known rootkit and worm paths', 'Malware hashes', 'Potential webshells',
         'Startup and persistence', 'Processes and memory', 'Kernel modules and integrity',
         'Hidden files and directories', 'Filesystem permissions', 'Kernel release',
         'Baseline changes', 'Authentication and accounts', 'Network connections',
         'Process and socket cross-view', 'eBPF and tracing interfaces',
         'Capabilities and namespaces', 'Package verification']
ORDER = (0,1,2,6,3,10,7,4,11,12,5,13,14,15,8,9)
SECTIONS = [AREAS[i] for i in ORDER]
EXEC_TEST = 'Executable and startup anomalies'
MAP_TEST = 'Executable memory mappings'
SOCKET_TEST = 'Socket correlation'
MODULE_TEST = 'Module view differences'
BOOT_RULES = set('global_preload startup_temp_link startup_temp_reference download_to_shell shell_network_redirection world_writable_startup'.split())
GROUPS = {3:BOOT_RULES | rules.BOOT,
          4:{EXEC_TEST,MAP_TEST} | runtime.PROCESS_RULES,
          5:{MODULE_TEST} | runtime.KERNEL_RULES,
          6:policy.HIDDEN_RULES,
          7:(policy.PERMISSION_RULES - rules.AUTH) | rules.PERMS | {'temporary_program','risky_setid'},
          8:{policy.KERNEL_TEST},9:{'added','changed','missing_or_unreadable'},
          10:rules.AUTH,11:{SOCKET_TEST,contacts.LIVE,contacts.LOGS},12:{'process_views','socket_views','cgroup_view'},
          13:runtime.TRACE_RULES,14:runtime.NAMESPACE_RULES,15:packages.RULES}
BY_RULE={name:i for i,group in GROUPS.items() for name in group}
BY_RULE.update(web_agent_marker=2,web_script_cluster=2,known_path=0,family_hash=1,hash_match=1,webshell=2,process=4,module_view_difference=5)
LEVELS = ['high','medium','info']
COLORS = {'HIGH':91,'WARNING':93,'INFO':96,'NO MATCH':92,'PARTIAL':93,'SKIP':90,
          'UNSUPPORTED':90,'UNAVAILABLE':93,'OBSERVED':96,'APPROVED':96}


def section(rule):
    return BY_RULE[rule]


def progress(stage):
    if sys.stderr.isatty():
        print(stage, file=sys.stderr, flush=True)


def preflight(deep, verify_packages):
    """Only probe selected live helpers. Each collector rechecks its tool at use."""
    required = {}
    warnings = []
    if deep:
        required['bpftool'] = f'{len(runtime.BPF_RULES)} eBPF checks'
    if verify_packages:
        try:
            required.update(packages.required_tools())
        except (tools.ToolError, OSError):
            warnings.append(dict(tool=None, status='unavailable', affects='package checks',
                                 message='Cannot select a native package database. Check its availability and permissions.'))
    for name, purpose in required.items():
        try:
            tools.executable(name)
        except tools.ToolMissing:
            action = ('Restore dpkg-query from the dpkg package' if name == 'dpkg-query'
                      else 'Install '+name)
            warnings.append(dict(tool=name, status='missing', affects=purpose,
                                 message=f'{action} to run {purpose}.' + (' Trying a limited kernel ID inventory.' if name=='bpftool' else '')))
        except (tools.ToolError, OSError):
            warnings.append(dict(tool=name, status='unavailable', affects=purpose,
                                 message=f'Cannot use {name} for {purpose}. Check its location, owner and permissions.'))
    return warnings


def paint(text, code, stream=None):
    stream = sys.stdout if stream is None else stream
    color = stream.isatty() and 'NO_COLOR' not in os.environ and os.getenv('TERM')!='dumb'
    return f'\033[{code}m{text}\033[0m' if color else text


def banner(warnings, stream):
    print(paint(reports.BRAND,'1;96',stream), file=stream)
    print(reports.DISCLAIMER, file=stream)
    if warnings:
        print(file=stream)
        print(paint('WARNING  '+reports.warning_title(warnings),'1;93',stream), file=stream)
        for warning in warnings:
            print('  '+warning['message'], file=stream)
        print('  Watchroot can still run the remaining checks.', file=stream)
    print(file=stream,flush=True)


def finding_keys(item):
    rule=item['rule']
    if rule=='process':
        keys=[]
        if item['signals'] or item['startup_files']:
            keys.append((4,EXEC_TEST))
        if item['memory']:
            keys.append((4,MAP_TEST))
        if item['sockets'] or any('socket' in t or 'TCP' in t for t in item['signals']):
            keys.append((11,SOCKET_TEST))
        for test in item.get('related_tests',[]):
            keys.append((section(test),test))
        return keys
    label={'module_view_difference':MODULE_TEST,'hash_match':'Custom hashes'}.get(rule,rule)
    return [(section(rule),item.get('family',item.get('evidence',label)))]


def checks(report, incomplete):
    labels={0:set(ARTIFACTS.values()),1:set(FAMILIES.values()),2:{label for label,_ in WEB_RULES}|{'web_agent_marker','web_script_cluster'}}
    labels.update({i:set(names) for i,names in GROUPS.items()})
    if report.get("supplemental_zqagent"):
        labels[1].add("ZQAgent")
    if report['hashes']:
        labels[1].add('Custom hashes')
    matched={}
    for item in report['findings']:
        for i,key in finding_keys(item):
            labels[i].add(key)
            matched.setdefault((i,key),[]).append(item)
    approved={item['rule'] for item in report.get('approved',[])}
    offline={family for path,family in ARTIFACTS.items() if not path.startswith('/proc/')}
    rows=[]
    for i in ORDER:
        if ((i in (4,5,11,12,13,14) and not report['live']) or
                (i==policy.BASELINE and not report['compared']) or
                (i in (0,6,7,8,15) and report['building']) or
                (i in (12,13) and not report.get('deep')) or
                (i==15 and not report.get('verify_packages'))):
            continue
        if i==policy.KERNEL:
            if report.get('kernel'):
                rows.append(dict(section=AREAS[i],test=policy.KERNEL_TEST,
                                 status=report['kernel']['status'],findings=0,incomplete=False))
            continue
        for name in sorted(labels[i],key=str.casefold):
            items=matched.get((i,name),[])
            partial=(i,None) in incomplete or (i,name) in incomplete
            note=report.get('observations',{}).get(name,{}) if i>=3 else {}
            state=note.get('status','NO MATCH')
            if i>=3 and name in runtime.DEEP and not report.get('deep') and 'deep' in report:
                state='SKIP'
            if i==0 and not report['live'] and name not in offline:
                state='SKIP'
            if state=='SKIP':
                partial=False
            elif partial and state not in ('UNSUPPORTED','UNAVAILABLE'):
                state='PARTIAL'
            elif i>=3 and name in approved:
                state='APPROVED'
            if items:
                rank=min(LEVELS.index(x['level']) for x in items)
                state=['HIGH','WARNING','INFO'][rank]
            rows.append(dict(section=AREAS[i],test=name,status=state,findings=len(items),
                             incomplete=partial,detail=note.get('detail','')))
    return rows


def display(r, *, include_banner=True):
    if include_banner:
        banner(r.get('tool_warnings', []), sys.stdout)
        for line in releases.lines(r.get('application')):
            print(line)
    print(paint('WATCHROOT   /   '+VERSION, '1;96'), '   Live Linux' if r['live'] else '   Disk only', ascii(r['root']))
    print('Scan time',r['time'])
    print(f"Signatures r{r['revision']}    {r['path_indicators']} paths    {r['bundled_hashes']} hashes")
    print('Database trust:', r['signature_trust'])
    if r.get('evidence_trust'):
        print(r['evidence_trust']['detail'])
    print('File scope', 'full' if r.get('full') else 'targeted', '| Bytes read',r['counts'].get('bytes_read',0))
    if r.get('supplemental_zqagent'):
        print('Additional ZQAgent scanner rules from NVISO',r['supplemental_zqagent'],'hashes outside the signed database')
    if r.get('c2'):
        print('C2 inventory',json.dumps(r['c2'],ensure_ascii=True,sort_keys=True))
    if r.get('full'):
        print('Excluded entries',json.dumps(r["inventory"].get("excluded",{}),ensure_ascii=True))
    if r['inventory'].get('bpf_collector'):
        print('BPF collector',r['inventory']['bpf_collector'])
    print('Mode', 'deep' if r['deep'] else 'standard', '| Native packages', 'requested' if r['verify_packages'] else 'off')
    if not r['building']:
        print('Default web directories found:', ', '.join(r['web_roots']) or 'none (use --extra for custom sites)')
    for i,title in enumerate(SECTIONS,1):
        rows = [x for x in r['checks'] if x['section']==title]
        print(paint(f'\n{i:02}   {title}', '1;36'), '' if rows else '  skipped')
        for row in rows:
            name = row['test'].replace('_',' ') if i > 3 else row['test']
            state = row['status']
            count = str(row['findings']) if row['findings'] else ''
            if row['findings'] and row['incomplete']:
                count += ' (partial coverage)'
            print('     '+name.ljust(49,'.'),paint(f'{state:>10}', COLORS.get(state,96)),count)
            if row.get('detail'):
                print('       ',ascii(row['detail'])[1:-1])
        if rows and title == AREAS[policy.KERNEL]:
            for line in policy.kernel_lines(r['kernel']):
                print('     ',line)
    if r['approved']:
        print(paint('\nLOCALLY APPROVED','1;36'),len(r['approved']))
        for entry in r['approved']:
            print('     ',entry['rule'],ascii(entry['path']),ascii(entry['approval']))
    print(paint('\n17   Coverage gaps','1;36'),len(r['gaps']))
    for group in evidence.grouped_gaps(r['gaps']):
        print('     ',group['count'],'x',ascii(group['reason']),ascii(group['paths']))
    if r['findings']:
        print(paint('\nEVIDENCE   /   highest priority first','1;36'))
    for n,item in enumerate(r.get('grouped_findings',r['findings']),1):
        state = ['HIGH','WARNING','INFO'][LEVELS.index(item['level'])]
        print(f"\n{n:03}", paint(state,COLORS[state]), item['rule'],ascii(item['path']))
        for key,value in item.items():
            if key in ('rule','path','section','level','review') or value in (None,[],{}):
                continue
            if key=='sockets':
                for sock in value[:5]:
                    print('     ',sock['protocol'],sock['state'],sock['local'],'->',sock['peer'])
                if len(value)>5:
                    print('      More sockets in JSON')
            else:
                print('     ',key,json.dumps(value))
        print('     ',item['review'])
    if r['building']:
        print('Baseline saved for review' if r['baseline_saved'] else 'Baseline NOT saved')
    c = r['counts']
    print(paint('\nSCAN SUMMARY','1;36'))
    if not r['building']:
        print(f"Hidden entries reviewed {c['hidden_entries']}   Permission checks {c['permissions']}")
    if c['routine_temp_refs']:
        print('Recognized X11 socket setup references', c['routine_temp_refs'])
    print(f"Files {c['files']}   Processes {c['processes']}   Socket records {c.get('sockets',0)}   Elapsed {r['seconds']:.2f}s")
    print('   '.join(f'{k.upper()} {v}' for k,v in r['totals'].items()),'  Gaps',len(r['gaps']))
    limited=sum(row['status'] in ('UNSUPPORTED','UNAVAILABLE') for row in r['checks'])
    if limited:
        print(limited,'checks unavailable or unsupported. Review test details.')
    print('Assessment',paint(r['assessment'],COLORS[r['assessment']]),' | Exit',r['exit'])
    if r['gaps']:
        print('Incomplete coverage. Review gaps above.')


class Scan:
    def __init__(self, hashes=(), *, deep=False, config=None, days=7, verify_packages=False):
        self.full=False
        self.events=None
        self.monitor=Monitor(enabled=False)
        self.c2={}
        self.boundary=None
        self.web_groups={}
        self.deep=deep
        self.verify_packages=verify_packages
        self.host=False
        self.since=time.time()-days*86400
        self.policy=config or {}
        self.expected_modules={x.replace('-','_') for x in self.policy.get('expected_modules',[])}
        self.digests={}
        self.approved=[]
        self.unsafe=set()
        self.limits={}
        self.targets={}
        self.timers={}
        self.search_dirs=set(rules.PATH_DIRS)
        self.startup_candidates=set()
        self.owned_candidates=set()
        self.file_findings={}
        self.legacy_scope=set()
        self.legacy_path=False
        self.inventory=dict(file_capabilities=[],autoload=[],privileged_groups={},device_triggers=[],
                            pam_commands=[],login_and_generators=[],process_context=[])
        self.hashes = set(hashes)
        self.files = {}
        self.refs = {}
        self.network = []
        self.web_roots = []
        self.alerts = []
        self.match_ids = {}
        self.gaps = []
        self.incomplete = set()
        self.home_owners = {}
        self.hidden_seen = set()
        self.building = False
        self.extra = []
        self.counts = dict(bytes_read=0,reused_hashes=0,ring_processes=0,files=0, links=0, processes=0, vanished=0, special=0,
                           routine_temp_refs=0, hidden_entries=0, permissions=0,
                           isolated_processes=0, powerful_processes=0, io_uring_handles=0)

    def note(self,rule,state,detail):
        if self.limits.get(rule,{}).get('status') in ('UNSUPPORTED','UNAVAILABLE'):
            return
        self.limits[rule]=dict(status=state,detail=detail)

    def mark_rule(self,rule):
        self.mark_incomplete(section(rule),rule)

    def problem(self,rule,path,error):
        self.gap(str(path),error,section(rule),rule)

    def alert(self, level, rule, path, **details):
        self.alerts.append(dict(level=level, rule=rule, path=path, **details))

    def mark_incomplete(self, area, *tests):
        # A None test applies to the whole section at this index in AREAS.
        self.incomplete.update((area, test) for test in tests or (None,))

    def gap(self, path, error, area, *tests):
        self.gaps.append([path, str(error)])
        self.mark_incomplete(area, *tests)

    def file_gap(self, path, error, startup, stable):
        # All files in the walk are eligible for hashes, inline PHP and shell checks.
        self.gap(path, error, 1)
        if not self.building:
            self.mark_incomplete(policy.HIDDEN)
            self.mark_rule('file_capabilities')
            if self.deep:
                self.mark_rule('recent_change')
            if self.verify_packages:
                self.mark_incomplete(15,'unowned_program','unowned_startup')
            if rules.category(path):
                self.mark_rule(rules.category(path))
            if path.startswith('/etc/sudoers'):
                self.mark_rule('sudo_policy')
            if path.endswith('/.ssh/authorized_keys'):
                self.mark_rule('ssh_key_policy')
            if path=='/etc/group':
                self.mark_rule('privileged_group')
            if path in ('/home','/etc/passwd'):
                self.mark_incomplete(policy.PERMISSIONS, 'home_permissions', 'ssh_permissions')
            if path == '/etc/passwd':
                self.mark_rule('empty_password_field')
        self.mark_incomplete(2)
        self.mark_rule('risky_setid')
        self.mark_incomplete(3, 'download_to_shell', 'shell_network_redirection')
        if path.startswith(TEMP) or path+'/' in TEMP:
            self.mark_rule('temporary_program')
        if path == '/etc/passwd':
            self.mark_rule('additional_uid_zero')
        if path == '/etc/ld.so.preload':
            self.mark_incomplete(3, 'global_preload')
        if startup:
            self.mark_rule('startup_ownership')
            self.mark_incomplete(3, 'world_writable_startup', 'startup_temp_link',
                                 'startup_temp_reference')
            self.mark_incomplete(4, EXEC_TEST)
        if stable:
            self.mark_incomplete(policy.BASELINE)

    def inspect(self, path, data, meta, startup, *, complete=True):
        digest = meta['sha256']
        self.digests[path]=digest
        rules.inspect_config(self,path,data,meta,startup)
        if digest in evidence.ZQAGENT and digest not in FAMILIES:
            self.alert('high','family_hash',path,family="ZQAgent",sha256=digest,source=evidence.AGENT_SOURCE,
                       origin="scanner rule",review="Verify this file independently. File presence cannot establish execution or ARTEX attribution.")
        if digest in FAMILIES:
            self.alert('high','family_hash',path,family=FAMILIES[digest],sha256=digest,
                       review='Preserve the file and verify this exact sample hash independently.')
        web = web_match(path, data)
        if any(path.startswith(p+'/') for p in WEB+self.extra) or (self.full and web):
            evidence.web(self,path,data,digest,web)
        if web:
            self.alert('high' if 'request' in web[0] else 'medium','webshell',path,
                       evidence=web[0],line=web[1],sha256=digest,
                       review='Review source context, deployment history and access logs. Do not execute the file.')
        if digest in self.hashes:
            self.alert('high', 'hash_match', path, sha256=digest)
        elf = data.startswith(b'\x7fELF')
        mode = meta['mode']
        if not self.building:
            policy.hidden(self, path, mode, False, startup=startup, prefix=data, complete=complete,
                          web=any(path.startswith(p+'/') for p in WEB+self.extra))
        if path.startswith(TEMP) and (elf or data.startswith(b'#!') and mode & 0o111):
            self.alert('medium', 'temporary_program', path, sha256=digest)
        if mode & 0o6000 and mode & 0o111 and (mode & 2 or path.startswith(TEMP)):
            self.alert('high', 'risky_setid', path, sha256=digest)
        if startup and mode & 2:
            self.alert('high', 'world_writable_startup', path)
        if elf or b'\x00' in data:
            return
        if (self.full and not startup and path not in ('/etc/passwd','/etc/ld.so.preload')
                and not path.startswith(TEMP) and not data.startswith(b'#!')
                and not any(path==x or path.startswith(x+'/') for x in self.extra)):
            return
        source = [line.strip() for line in data.splitlines()]
        lines = [line for line in source if line and not line.startswith((b'#', b';'))]
        if path == '/etc/ld.so.preload' and lines:
            self.alert('medium', 'global_preload', path, entries=len(lines))
        if path == '/etc/passwd':
            for line in lines:
                fields = line.split(b':')
                if not self.building and len(fields) == 7:
                    if not fields[1]:
                        self.alert('medium','empty_password_field',path,account=os.fsdecode(fields[0]),
                                   review='Check authentication policy and account lock status. An empty field may allow passwordless access.')
                    if fields[2].isdigit() and len(fields[2]) <= 10:
                        self.home_owners.setdefault(os.fsdecode(fields[5]),set()).add(int(fields[2]))
                if len(fields) >= 3 and fields[2] == b'0' and fields[0] != b'root':
                    self.alert('high', 'additional_uid_zero', path,
                               account=os.fsdecode(fields[0]))
        if startup or path.startswith(TEMP) or data.startswith(b'#!') or any(
                path == x or path.startswith(x+'/') for x in self.extra):
            routine = x11_setup_lines(path, source) if startup else set()
            for n, line in enumerate(source, 1):
                if line.startswith((b'#', b';')):
                    continue
                if startup:
                    for m in REF.finditer(line):
                        if n in routine:
                            self.counts['routine_temp_refs'] += 1
                            continue
                        target = os.fsdecode(m.group())
                        if target.endswith(')') and line.rfind(b'$(', 0, m.start()) > line.rfind(b')', 0, m.start()):
                            target = target.removesuffix(')')
                        self.refs.setdefault(target, set()).add(path)
                        self.alert('medium', 'startup_temp_reference', path,
                                   line=n, target=target)
                if (re.search(rb'\b(?:curl|wget)\b', line)
                        and re.search(rb'\|\s*(?:/\w+/)*(?:ba|da|z)?sh\b', line)):
                    self.alert('high' if startup else 'medium',
                               'download_to_shell', path, line=n)
                if b'/dev/tcp/' in line and b'>&' in line:
                    level,reason=evidence.tcp(line)
                    self.alert(level,'shell_network_redirection',path,line=n,reason=reason)

    def visit(self, parent, name, path, startup, stable, optional=False, depth=0):
        if self.full:
            if not self.boundary.entry(path):
                return
            startup=startup or path in self.starts
            stable=stable or path in self.stable_paths
            if path in self.extra:
                self.found_extra.add(path)
        try:
            s = os.stat(name, dir_fd=parent, follow_symlinks=False)
            meta = dict(uid=s.st_uid, gid=s.st_gid, mode=stat.S_IMODE(s.st_mode))
            if path in WEB and stat.S_ISDIR(s.st_mode):
                self.web_roots.append(path)
            if stat.S_ISDIR(s.st_mode):
                if not self.building:
                    policy.hidden(self,path,meta['mode'],True,startup=startup)
                if depth >= 40:
                    return self.file_gap(path, 'directory depth limit', startup, stable)
                fd = os.open(name, DIR, dir_fd=parent)
                key=None
                try:
                    if self.full:
                        key=self.boundary.directory(fd,path,s)
                        if key is None:
                            return
                    if self.full and path=='/dev':
                        self.boundary.omit(path,'devices except shared memory')
                        self.visit(fd,'shm','/dev/shm',False,False,optional=True,depth=depth+1)
                    else:
                        with os.scandir(fd) as entries:
                            for item in self.monitor.entries(entries):
                                self.visit(fd, item.name, path+'/'+item.name,
                                           startup, stable, depth=depth+1)
                finally:
                    if key is not None:
                        self.boundary.active.discard(key)
                    os.close(fd)
                return
            if stat.S_ISLNK(s.st_mode):
                meta['link'] = os.readlink(name, dir_fd=parent)
                self.counts['links'] += 1
                alias = {'/bin': 'usr/bin', '/sbin': 'usr/sbin'}.get(path)
                if self.full:
                    self.boundary.omit(path,'symlink')
                    if path in self.extra:
                        self.file_gap(path,'extra path is a symlink',startup,stable)
                if not self.full and depth == 0 and (not alias or meta['link'].lstrip('/') != alias):
                    self.file_gap(path, 'scope root is a symlink, target skipped', startup, stable)
                if startup and not self.building:
                    rules.startup_link(self,path,meta['link'])
                if startup and meta['link'].startswith(TEMP):
                    self.alert('high', 'startup_temp_link', path, target=meta['link'])
            elif stat.S_ISREG(s.st_mode):
                if not self.full and s.st_size > LIMIT:
                    return self.file_gap(path, 'over 128 MiB', startup, stable)
                meta['sha256'],data=scope.read_regular(self,parent,name,path,s,LIMIT,PREFIX,rules.file_caps)
                size=s.st_size
                self.counts['files'] += 1
                before=len(self.alerts)
                self.inspect(path, data, meta, startup, complete=size==len(data))
                if any(a['rule'] in ('family_hash','hash_match') for a in self.alerts[before:]):
                    self.match_ids[path]=contacts.file_id(s)
                rules.recent(self,path,s)
                if self.full and not stable and len(self.alerts)==before and path not in self.owned_candidates:
                    self.digests.pop(path,None)
            else:
                if self.full:
                    self.boundary.omit(path,'special file')
                self.counts['special'] += 1
                return
            if stable:
                self.files[path] = meta
                if (self.legacy_path if not self.full else any(
                        path==x or path.startswith(x+'/') for x in self.legacy_paths)):
                    self.legacy_scope.add(path)
        except FileNotFoundError as e:
            if not optional:
                self.file_gap(path, e, startup, stable)
        except OSError as e:
            self.file_gap(path, e, startup, stable)

    def known_paths(self, base, live):
        for path, family in ARTIFACTS.items():
            if path.startswith('/proc/') and not live:
                continue
            if self.full and not self.boundary.allowed(path) and not (live and path.startswith('/proc/')):
                self.gap(path,'known path outside filesystem scope',0,family)
                continue
            fd = os.dup(base)
            parts = path[1:].split('/')
            try:
                if parts[0] in ('lib','bin','sbin'):
                    try:
                        alias = os.readlink(parts[0], dir_fd=fd)
                    except OSError:
                        alias = ''
                    if alias in ('usr/'+parts[0], '/usr/'+parts[0]):
                        parts.insert(0,'usr')
                for i, component in enumerate(parts[:-1]):
                    # Reopen the two conventional lock aliases relative to the
                    # scan root. Never ask the OS to follow a link into the host.
                    if (i == 1 and parts[:2] == ['var', 'lock'] and
                            stat.S_ISLNK(os.stat('lock', dir_fd=fd, follow_symlinks=False).st_mode)):
                        target = os.readlink('lock', dir_fd=fd).rstrip('/')
                        if target not in ('../run/lock', '/run/lock'):
                            raise OSError('unexpected /var/lock symlink, target skipped')
                        run = os.open('run', DIR, dir_fd=base)
                        os.close(fd)
                        fd = run
                        parts[0] = 'run'
                    child = os.open(component, DIR, dir_fd=fd)
                    os.close(fd)
                    fd = child
                os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
                self.alert('medium','known_path','/'+ '/'.join(parts),family=family,
                           review='Historical path match only. Verify owner and contents against trusted records.')
            except FileNotFoundError:
                pass
            except OSError as e:
                self.gap(path, e, 0, family)
            finally:
                os.close(fd)

    def disk(self, root, extra, building):
        self.extra = extra
        self.building = building
        self.host=str(root)=='/'
        homes = []
        base = os.open(root, DIR)
        token=None
        try:
            if self.full:
                try:
                    self.boundary=scope.Boundary(base,self.host,self)
                except (OSError,ValueError,IndexError) as err:
                    self.file_gap('/',"cannot establish filesystem boundaries: "+str(err),True,True)
                    self.mark_incomplete(0)
                    return
                token=scope.BOUNDARY.set(self.boundary)
            paths = START + CORE
            try:
                scope.guard('/home')
                home = os.open('home', DIR, dir_fd=base)
                try:
                    for user in os.listdir(home):
                        if self.full and not self.boundary.allowed('/home/'+user):
                            continue
                        if stat.S_ISDIR(os.stat(user, dir_fd=home, follow_symlinks=False).st_mode):
                            homes.append('/home/'+user)
                            paths.append('/home/'+user+'/.ssh/authorized_keys')
                finally:
                    os.close(home)
            except FileNotFoundError:
                pass
            except OSError as e:
                self.file_gap('/home', e, False, True)
            legacy = set(paths)
            starts=set(START) | set(rules.STABLE) | {'/root/.bashrc','/root/.profile'}
            for directory in ['/root']+homes:
                for location in ('/.config/systemd/user','/.local/share/systemd/user',
                                 '/.config/systemd/user-generators'):
                    starts.add(directory+location)
            paths += sorted(starts-legacy)
            stable_paths = set(paths)
            if not building:
                self.known_paths(base, str(root)=="/")
                starts.update(rules.RUNTIME)
                paths += rules.RUNTIME + WEB + [p.rstrip('/') for p in TEMP] + extra
            if self.full:
                self.starts,self.stable_paths,self.legacy_paths=starts,stable_paths,legacy
                self.found_extra=set()
                try:
                    with os.scandir(base) as entries:
                        for item in self.monitor.entries(entries):
                            self.visit(base,item.name,'/'+item.name,False,False,depth=1)
                except OSError as err:
                    self.file_gap('/',err,True,True)
                for absent in sorted(set(extra)-self.found_extra):
                    self.file_gap(absent,'extra path missing or excluded',False,False)
            for path in self.monitor.entries(iter(() if self.full else dict.fromkeys(paths))):
                fd = os.dup(base)
                parts = path[1:].split('/')
                startup = path in starts
                self.legacy_path = path in legacy
                stable = path in stable_paths
                try:
                    for part in parts[:-1]:
                        child = os.open(part, DIR, dir_fd=fd)
                        os.close(fd)
                        fd = child
                    self.visit(fd, parts[-1], path, startup, stable, optional=path not in extra)
                except FileNotFoundError as e:
                    if path in extra:
                        self.file_gap(path, e, startup, stable)
                except OSError as e:
                    # On merged /usr hosts /lib aliases /usr/lib.
                    if not (path == '/lib/systemd/system' and path not in extra
                            and os.path.islink(os.path.join(root, 'lib'))
                            and os.readlink('lib', dir_fd=base) in ('usr/lib','/usr/lib')):
                        self.file_gap(path, e, startup, stable)
                finally:
                    os.close(fd)
            if not building:
                evidence.finish_web(self)
                policy.audit(self, base, homes, self.host)
                rules.finish(self,base)
                if self.counts.get('htaccess_files'):
                    n = self.counts['htaccess_files']
                    detail = f"{n} .htaccess {'file' if n == 1 else 'files'} inspected"
                    recognized = self.counts.get('htaccess_executable_config', 0)
                    if recognized:
                        detail += f", {recognized} with recognized syntax and execute bits set."
                    self.note('apache_config','NO MATCH',detail)
        finally:
            if token is not None:
                scope.BOUNDARY.reset(token)
                self.boundary.finish()
            os.close(base)
        if '/etc/passwd' not in self.files:
            self.file_gap('/etc/passwd', 'missing Linux root marker', False, True)

    def process(self, pid, exe, streams, maps=None, sockets=None, context=None):
        signals=proc_signals(exe,streams)
        path=exe.removesuffix(' (deleted)')
        refs=set(self.refs.get(path,()))
        startup=set(owner for owner,_,_ in self.targets.get(path,()))
        maps,sockets=maps or {},sockets or []
        context=context or {}
        capset=rules.POWERFUL.intersection(context.get('caps',[]))
        nested='user' in context.get('different',[])
        tracer=context.get('tracer',0)
        loader=context.get('loader',{})
        rings=context.get('rings',0)
        linked=[]
        exposed=any(not ipaddress.ip_address(x['peer' if x['state']=='established' else 'local']['ip']).is_loopback
                    for x in sockets if x['state']!='udp')
        shell=os.path.basename(path) in ('sh','bash','dash','zsh','ksh','ash','fish')
        if shell and any(x['state'] in ('established','listen') for x in sockets):
            signals.append('shell owns TCP connection or listener')
        strong=('temporary_mapping' in maps or exe.startswith(TEMP+('/memfd:','memfd:'))
                or 'unusual location' in loader.values())
        privileged=bool(capset and not nested and context.get('uid') not in (0,None))
        suspicious=bool(signals or refs or strong or privileged or loader or tracer or
                        (set(maps)-{'anonymous_executable','memory_backed'}))
        isolated_privileged=(bool(capset) and not nested and
                             {'pid','mnt'} <= set(context.get('different',[])))
        if not (suspicious or maps or (shell and rings) or isolated_privileged):
            return
        if loader:
            linked.append('loader_override')
            signals.append('process loader override')
        if tracer:
            linked.append('tracer')
            signals.append('process traced')
        if isolated_privileged:
            signals.append('privileges shared across a PID and mount namespace boundary')
        if capset and (suspicious or isolated_privileged):
            linked.append('capabilities')
            if privileged:
                signals.append('sensitive effective capabilities on non-root process')
        if rings and (suspicious or shell):
            linked.append('io_uring')
            signals.append('io_uring with additional context')
        if context.get('different') and (suspicious or isolated_privileged):
            linked.append('namespaces')
        # Multiple ordinary facts (such as a debugger and a JIT) are not high severity.
        high=(bool(refs) or any('socket' in x for x in signals)
              or bool(strong and (exposed or privileged or startup))
              or bool(privileged and exposed and ('writable_executable' in maps or loader)))
        weak=(not strong and not privileged and not refs
              and set(maps)<={'anonymous_executable','memory_backed','user_library'}
              and all(x in ('process traced','process loader override','io_uring with additional context',
                            'privileges shared across a PID and mount namespace boundary') for x in signals))
        level='high' if high else 'info' if weak else 'medium'
        linked_files=refs | startup | {path}
        correlated=sorted({rule for file in linked_files for rule in self.file_findings.get(file,())})
        self.alert(level,'process',exe,pid=pid,memory=maps,sockets=sockets,
                   file_findings=correlated,
                   review='Verify process identity, service configuration, namespace, expected privileges and socket ownership.',
                   signals=signals,startup_files=sorted(refs | startup),context=context,
                   related_tests=linked,nonlocal_tcp=exposed)

    def modules(self, listing=Path('/proc/modules'), tree=Path('/sys/module')):
        def snapshot():
            loaded = {line.split()[0] for line in listing.read_text().splitlines()
                      if line.strip()}
            visible = set()
            dynamic = set()
            for item in tree.iterdir():
                try:
                    # /sys/module also exposes attributes such as compression.
                    if not stat.S_ISDIR(item.lstat().st_mode):
                        continue
                    visible.add(item.name)
                    (item/'initstate').lstat()
                    dynamic.add(item.name)
                except FileNotFoundError:
                    pass
            self.counts['modules'] = len(loaded)
            self.inventory['modules']=sorted(loaded)
            return loaded - visible, dynamic - loaded

        try:
            first = snapshot()
            if 'expected_modules' in self.policy:
                unexpected=set(self.inventory['modules'])-self.expected_modules
                if unexpected:
                    self.alert('medium','module_policy','/proc/modules',modules=sorted(unexpected),
                               review='Verify loaded modules outside the local approved inventory.')
            else:
                self.note('module_policy','SKIP','No module policy supplied')
            if any(first):
                second = snapshot()
                for label, a, b in zip(('proc_only','sys_dynamic_only'), first, second):
                    for name in sorted(a & b):
                        self.alert('medium', 'module_view_difference', '/sys/module/'+name,
                                   view=label)
        except (OSError, UnicodeError) as e:
            self.gap('kernel module views', e, 5, MODULE_TEST)
            if 'expected_modules' in self.policy:
                self.mark_rule('module_policy')
            else:
                self.note('module_policy','SKIP','No module policy supplied')

    def live(self):
        self.file_findings={}
        for item in self.alerts:
            self.file_findings.setdefault(item['path'],set()).add(item['rule'])
        self.monitor.stage('Processes')
        self.modules()
        runtime.integrity(self)
        markers=runtime.isolation()
        self.inventory['isolation']=markers
        self.note('isolation','OBSERVED',', '.join(markers) or 'No recognized container or VM markers')
        try:
            ns=runtime.namespace_ids(Path('/proc/self'))
        except OSError as err:
            self.problem('namespaces','/proc/self/ns',err)
            ns={}
        def socket_gap(path,err):
            self.problem(SOCKET_TEST,path,err)
            self.mark_rule(contacts.LIVE)
        table=connections(Path('/proc/net'),socket_gap)
        self.counts.update(mapped_processes=0,socket_owners=0,sockets=len(table))
        try:
            entries=[p for p in Path('/proc').iterdir() if p.name.isdigit()]
        except OSError as err:
            self.gap('/proc',err,4)
            self.mark_incomplete(11)
            self.mark_incomplete(14)
            entries=[]
        owners={}
        for pos,p in enumerate(entries):
            self.monitor.step(pos,len(entries))
            try:
                exe=os.readlink(p/'exe')
                start=runtime.process_start(p)
                try:
                    exe_info=os.stat(p/'exe')
                    exe_id=[exe_info.st_dev,exe_info.st_ino]
                except OSError:
                    exe_id=None
                pid=int(p.name)
                context=runtime.observe(self,p,ns,self.deep)
                maps=None
                try:
                    with (p/'maps').open(errors='replace') as f:
                        maps=memory(f)
                except FileNotFoundError:
                    raise
                except (OSError,ValueError) as err:
                    self.problem(MAP_TEST,str(p/'maps'),err)
                context.update(start=start,exe_id=exe_id)
                streams=['']*3
                owned={}
                try:
                    for name in os.listdir(p/'fd'):
                        try:
                            target=os.readlink(p/'fd'/name)
                        except FileNotFoundError:
                            continue
                        if name in ('0','1','2'):
                            streams[int(name)]=target
                        if target in table:
                            owned[target]=table[target]
                        if self.deep and target in ('anon_inode:[io_uring]','anon_inode:io_uring'):
                            try:
                                if runtime.ring(runtime.text(p/'fdinfo'/name,256*1024)):
                                    context['rings']+=1
                                else:
                                    self.problem('io_uring',str(p/'fdinfo'/name),'Unrecognized ring metadata')
                            except FileNotFoundError:
                                continue
                            except (OSError,ValueError) as err:
                                self.problem('io_uring',str(p/'fdinfo'),err)
                except OSError as err:
                    self.problem(SOCKET_TEST,str(p/'fd'),err)
                    self.mark_rule(EXEC_TEST)
                    if self.deep:
                        self.mark_rule('io_uring')
                if os.readlink(p/'exe')!=exe or runtime.process_start(p)!=start:
                    self.gap(str(p),'process identity changed during scan',4)
                    self.mark_incomplete(11)
                    self.mark_incomplete(14)
                    continue
                self.counts['processes']+=1
                self.counts['mapped_processes']+=int(maps is not None)
                sockets=list(owned.values())
                if sockets:
                    self.counts['socket_owners']+=1
                    self.network.append(dict(pid=pid,path=exe,sockets=sockets))
                if owned:
                    if exe_id and exe in self.match_ids:
                        try:
                            first=contacts.file_id(exe_info)
                            if first == self.match_ids[exe] == contacts.file_id(os.stat(p/'exe')) and runtime.process_start(p)==start:
                                context['confirmed_file_match']=True
                        except OSError:
                            pass
                    entity=contacts.identity(self,pid,start,exe,context,maps)
                    for inode in owned:
                        owners.setdefault(inode,[]).append(entity)
                runtime.record(self,pid,exe,context)
                self.process(pid,exe,streams,maps,sockets,context)
            except (FileNotFoundError,ProcessLookupError):
                self.counts['vanished']+=1
            except (OSError,ValueError) as err:
                self.gap(str(p),err,4)
                self.mark_incomplete(11)
                self.mark_incomplete(14)
        contacts.inspect(self,table,owners)
        if not self.counts['processes']:
            self.gap('/proc','no process executables readable',4)
            self.mark_incomplete(11)
            self.mark_incomplete(14)
        self.note('capabilities','OBSERVED',str(self.counts['powerful_processes'])+' processes with sensitive capabilities')
        self.note('namespaces','OBSERVED',str(self.counts['isolated_processes'])+' processes in different namespaces')
        if self.deep:
            self.note('io_uring','OBSERVED',f"{self.counts['io_uring_handles']} visible ring descriptors in {self.counts['ring_processes']} processes")
            self.monitor.stage('PID views')
            cross.processes(self)
            self.monitor.stage('TCP views')
            cross.network(self,connections)
            self.monitor.stage('Tracing')
            runtime.trace(self)
            self.monitor.stage('eBPF')
            runtime.bpf(self)

    def compare(self, old, legacy=False):
        scope=self.legacy_scope if legacy else self.files.keys()
        for path in sorted(old.keys() | scope):
            before, after = old.get(path), self.files.get(path)
            if before != after:
                rule = 'added' if before is None else 'missing_or_unreadable' if after is None else 'changed'
                change='file'
                if path.endswith('/.ssh/authorized_keys'):
                    change='SSH authorized keys'
                elif path in ('/etc/passwd','/etc/group') or path.startswith('/etc/sudoers'):
                    change='account or privilege policy'
                self.alert('medium', rule, path, before=before, after=after, change=change)


def main():
    parser = argparse.ArgumentParser(description=reports.BRAND+'\n'+__doc__+'\n'+reports.DISCLAIMER,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    started = time.monotonic()
    parser.add_argument('action', choices=['scan','fullscan','update','baseline','check-signatures','check-version'],
                        help='check-version queries GitHub for a stable release without installing code')
    parser.add_argument('--signatures',type=Path,help='override the active database with trusted local JSON')
    parser.add_argument('--update',action='store_true',help='refresh signed data and check the GitHub release before scanning')
    parser.add_argument('--root', default='/', help='mounted Linux root, disables live checks outside /')
    parser.add_argument('--baseline', help='trusted JSON reference to read or create')
    parser.add_argument('--hashes', help='local SHA-256 list, one per line')
    parser.add_argument('--extra', action='append', default=[], help='additional absolute path inside root')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--output', type=Path, action='append', default=[], metavar='FILE',
                        help='save a new private .txt, .html or .json scan report. Repeat for multiple formats')
    parser.add_argument('--deep',action='store_true',help='include recent changes and optional live cross-checks')
    parser.add_argument('--verify-packages',action='store_true',help='verify installed packages on a live host')
    parser.add_argument('--recent-days',type=int,metavar='N',help='recent change window with --deep (default 7)')
    parser.add_argument('--exceptions',type=Path,metavar='FILE',help='explicit local approval policy')
    parser.add_argument('--full',action='store_true',help='scan eligible local filesystems, including large files (alias: fullscan)')
    parser.add_argument('--events',type=Path,help='optional local network events JSONL for live deep scans')
    a = parser.parse_args()
    if a.action=='fullscan':
        a.full=True
        a.action='scan'
    if a.full and a.action!='scan':
        parser.error('--full is for scan only')
    if a.events and (not a.deep or a.action!='scan' or os.path.abspath(a.root)!='/'):
        parser.error('--events requires a live deep scan')
    if a.action!='scan' and (a.deep or a.verify_packages or a.exceptions or a.recent_days is not None):
        parser.error('deep checks, package verification and exception policies are for scan only')
    if a.recent_days is not None and (not a.deep or not 1<=a.recent_days<=365):
        parser.error('--recent-days requires --deep and a value from 1 to 365')
    if a.verify_packages and os.path.abspath(a.root)!='/':
        parser.error('--verify-packages is live-only. Image tools are never executed')
    config=rules.load_policy(a.exceptions)
    if a.output:
        if a.action != 'scan':
            parser.error('--output is for scan only')
        reports.validate_outputs(a.output)
    if a.update and a.action != 'scan':
        parser.error('--update is for scan only')
    if (a.action == 'update' or a.update) and a.signatures:
        parser.error('cannot combine update with a local signature override')
    if a.action in ('update', 'check-version') and (a.extra or a.root != '/' or a.hashes or a.baseline or a.signatures):
        parser.error(a.action+' accepts only --json')
    root = os.path.abspath(a.root)
    building = a.action == 'baseline'
    live = a.action == 'scan' and root == '/'
    warnings = preflight(a.deep,a.verify_packages) if live else []
    if a.json or a.action == 'check-signatures':
        # Keep standard output parseable for automation and redirected JSON.
        if sys.stderr.isatty() or warnings:
            banner(warnings, sys.stderr)
    else:
        banner(warnings, sys.stdout)
    global ARTIFACTS,FAMILIES
    previous=ARTIFACTS,FAMILIES
    with Monitor(live=live,deep=a.deep,full=a.full,packages=a.verify_packages,
                 update=a.update,enabled=a.action=='scan' or building) as monitor:
        try:
            return execute(a,root,live,building,parser,started,warnings,monitor,config)
        finally:
            ARTIFACTS,FAMILIES=previous


def execute(a,root,live,building,parser,started,warnings,monitor,config):
    global ARTIFACTS, FAMILIES
    refresh={}
    application = None
    if a.action == 'check-version':
        application = releases.check(VERSION)
        if a.json:
            print(json.dumps(application, indent=2))
        else:
            for line in releases.lines(application):
                print(line)
        return 2 if application['status'] == 'unavailable' else 0
    if a.action == 'update' or a.update:
        monitor.stage('Update')
        result = feed.update()
        refresh=result.get('c2',{})
        # Check only after the signed update has finished and released the data lock.
        application = releases.check(VERSION)
        result['application'] = application
        if a.action == 'update':
            if a.json:
                print(json.dumps(result))
            else:
                print(f"Watchroot signatures {result['status']}   r{result['revision']}   {result['added']} new hashes   {result['repository']}")
                print('Core SHA-256 and Ed25519 verified')
                print('C2',json.dumps(refresh,sort_keys=True))
                for line in releases.lines(application):
                    print(line)
            return 2 if refresh.get('update')=='failed' else 0
        monitor.clear()
        if not a.json:
            print(f"Signatures {result['status']}   r{result['revision']}   verified",file=sys.stderr)
    elif a.action == 'scan':
        application = releases.cached(VERSION)
    db, trust = feed.load_database(a.signatures)
    ARTIFACTS, FAMILIES = db['paths'], db['sha256']
    if a.action == 'check-signatures':
        info = dict(revision=db['revision'],paths=len(ARTIFACTS),hashes=len(FAMILIES),trust=trust)
        if trust == 'verified Ed25519':
            config = feed.pin()
            info.update(repository=config['repository'],public_key_sha256=feed.digest(config['public_key'].encode('ascii')))
        ref, origin = policy.kernel_reference(db, trust)
        info.update(kernel=ref, kernel_source=origin)
        info['c2']=c2.load()[0]
        print(json.dumps(info,indent=2))
        return 2 if info['c2']['status'] in ('invalid','stale') else 0
    if building and (not a.baseline or a.extra or a.hashes):
        parser.error('baseline requires --baseline and excludes --extra and --hashes')
    for p in a.extra:
        if not p.startswith('/') or any(x in ('','.','..') for x in p[1:].split('/')):
            parser.error('use absolute normalized extra paths without trailing slashes')
        if p.split('/')[1] in ('proc','sys','dev'):
            parser.error('extra paths must be outside /proc, /sys and /dev')
    hashes = []
    if a.hashes:
        hashes = [x.strip().lower() for x in Path(a.hashes).read_text().splitlines()
                  if x.strip() and not x.lstrip().startswith('#')]
        if not hashes or not all(re.fullmatch('[a-f0-9]{64}', x) for x in hashes):
            parser.error('empty or invalid SHA-256 list')
    scan = Scan(hashes,deep=a.deep,config=config,days=a.recent_days or 7,verify_packages=a.verify_packages)
    if not a.json:
        for line in releases.lines(application):
            print(line, flush=True)
    scan.full,scan.events,scan.monitor=a.full,a.events,monitor
    estimate=None
    if a.full and live and monitor.enabled:
        try:
            fs=os.statvfs(root)
            estimate=(fs.f_blocks-fs.f_bfree)*fs.f_frsize or None
        except OSError:
            pass
    monitor.stage('Files',estimate,scan.counts)
    if refresh.get('update')=='failed':
        scan.problem(contacts.LIVE,'C2 refresh',refresh.get('error','refresh failed'))
        if not a.json:
            print('C2 refresh failed. Checking installed snapshot.',file=sys.stderr)
    scan.disk(root, a.extra, building)
    if live:
        scan.live()
        if a.verify_packages:
            monitor.stage('Package checks')
            packages.inspect(scan)
    monitor.stage('Report')
    if a.baseline and not building:
        ref = feed.decode(Path(a.baseline).read_bytes())
        if (not isinstance(ref, dict) or ref.get('format') != 'watchroot-1'
                or not isinstance(ref.get('files'), dict) or not ref['files']
                or not all(isinstance(v,dict) for v in ref['files'].values())):
            parser.error('invalid baseline')
        if ref.get('scope') not in (None,'1.0'):
            parser.error('unknown baseline scope')
        scan.compare(ref['files'],legacy='scope' not in ref)
    rules.apply_policy(scan)
    ungrouped=[dict(a) if a['rule']=='process' else a for a in scan.alerts]
    evidence.summarize(scan)
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    saved = False
    if building and not scan.gaps:
        with os.fdopen(os.open(a.baseline, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            json.dump(dict(format='watchroot-1', scope='1.0', created=timestamp, files=scan.files), f, sort_keys=True)
        saved = True
    scan.alerts.sort(key=lambda x: (['high','medium','info'].index(x['level']), x['path'], x['rule']))
    ungrouped.sort(key=lambda x: (['high','medium','info'].index(x['level']), x['path'], x['rule']))
    for item in scan.alerts+ungrouped:
        item['section'] = AREAS[section(item['rule'])]
        item.setdefault('review', 'Compare with trusted package records and authorized configuration changes before acting.')
    status = 2 if scan.gaps else int(any(x['level'] != 'info' for x in scan.alerts))
    kernel = policy.kernel_status(db, trust, os.uname().release if live else None)
    if live:
        message='Live evidence depends on local userspace and the kernel. Compromise can hide activity. NO MATCH cannot rule it out.'
    else:
        message='File evidence depends on the inspecting host and the supplied filesystem. Live process and network state are outside this scan.'
    evidence_trust=dict(attested=False,mode='live' if live else 'files',detail=message)
    report = dict(evidence_trust=evidence_trust,full=a.full,c2=scan.c2,c2_refresh=refresh,gap_groups=evidence.grouped_gaps(scan.gaps),
                  supplemental_zqagent=len(evidence.ZQAGENT-FAMILIES.keys()),
                  organization=reports.ORGANIZATION,website=reports.WEBSITE,disclaimer=reports.DISCLAIMER,
                  tool_warnings=warnings,deep=a.deep,verify_packages=a.verify_packages,inventory=scan.inventory,
                  observations=scan.limits,approved=scan.approved,policy_used=bool(a.exceptions),
                  recent_days=(a.recent_days or 7) if a.deep else None,
                  kernel=kernel, signature_trust=trust, web_roots=scan.web_roots, building=building, bundled_hashes=len(FAMILIES), web_defaults=[] if building else WEB,
                  path_indicators=0 if building else sum(live or not p.startswith('/proc/') for p in ARTIFACTS),
                  version=VERSION, time=timestamp, root=root, live=live,
                  baseline_saved=saved, compared=bool(a.baseline and not building),
                  hashes=len(hashes), extra=a.extra, counts=scan.counts,
                  network=scan.network, findings=ungrouped, gaps=scan.gaps, exit=status)
    if application is not None:
        report['application'] = application
    if len(ungrouped)!=len(scan.alerts):
        report['grouped_findings']=scan.alerts
    totals = {k:sum(item['level']==k for item in ungrouped) for k in LEVELS}
    assessment = ('HIGH' if totals['high'] else 'WARNING' if totals['medium'] else
                  'PARTIAL' if scan.gaps else 'INFO' if totals['info'] else 'NO MATCH')
    report.update(totals=totals, assessment=assessment, revision=db['revision'],
                  checks=checks(report, scan.incomplete), seconds=round(time.monotonic()-started,3))
    assessed = {row['section'] for row in report['checks'] if row['status'] not in ('SKIP','UNSUPPORTED','UNAVAILABLE')}
    report['skipped_sections'] = [name for name in SECTIONS if name not in assessed]
    if a.output:
        for output in a.output:
            kind = output.suffix.lower()
            if kind == '.txt':
                with contextlib.redirect_stdout(io.StringIO()) as buff:
                    display(report)
                content = buff.getvalue()
            elif kind == '.json':
                content = json.dumps(report, indent=2)+'\n'
            else:
                content = reports.html_report(report, SECTIONS, policy.kernel_lines(kernel))
            reports.write_new(output, content)
    monitor.finish()
    for output in a.output or []:
        print('Report saved',ascii(str(output)),file=sys.stderr)
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        display(report, include_banner=False)
    return status


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('Watchroot interrupted. Scan incomplete.',file=sys.stderr)
        sys.exit(130)
    except (OSError, ValueError, RecursionError) as error:
        print('Watchroot error:', ascii(str(error)), file=sys.stderr)
        sys.exit(2)
