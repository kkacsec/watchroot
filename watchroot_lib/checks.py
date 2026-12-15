"""Read-only, descriptor-relative metadata checks and offline kernel context."""
import datetime
import os
import re
import stat

from watchroot_lib.verify import validate_kernel, version_parts

HIDDEN = 6
PERMISSIONS = 7
KERNEL = 8
BASELINE = 9
HIDDEN_RULES = {'hidden_program', 'hidden_directory', 'deceptive_name', 'hidden_writable_file',
                'apache_config'}
PERMISSION_RULES = {'home_permissions', 'ssh_permissions', 'system_permissions',
                    'temporary_directory_permissions', 'empty_password_field'}
KERNEL_TEST = 'Upstream kernel comparison'
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
TEMP = ('/tmp/', '/var/tmp/', '/dev/shm/')
COMMON_TEMP_DIRS = {'.X11-unix', '.ICE-unix', '.XIM-unix', '.font-unix', '.Test-unix'}
COMMON_SHELL_FILES = {'.bashrc', '.profile', '.bash_profile', '.zshrc', '.xsession', '.xinitrc'}
PRIVATE_KEYS = ('id_rsa','id_dsa','id_ecdsa','id_ed25519','id_ecdsa_sk','id_ed25519_sk')
FILE_MODES = ('/etc/passwd', '/etc/group', '/etc/shadow', '/etc/gshadow', '/etc/sudoers',
              '/etc/ssh/sshd_config', '/etc/crontab')
DIRECTORY_MODES = ('/etc', '/etc/sudoers.d', '/etc/cron.d', '/etc/systemd/system',
                   '/etc/init.d', '/etc/ssh', '/etc/ssh/sshd_config.d')
# Snapshot from https://www.kernel.org/releases.json. Excludes RC and EOL rows.
BUNDLED_KERNEL = {'as_of':'2026-12-13', 'stable':'7.3.8',
                  'longterm':['6.18.67','6.12.121','6.6.164','6.1.194']}


def kernel_reference(db, trust):
    kernel = db.get('kernel')
    if kernel:
        origin = 'signed database' if trust == 'verified Ed25519' else 'unsigned override'
    else:
        kernel, origin = BUNDLED_KERNEL, 'bundled snapshot'
    return validate_kernel(kernel), origin


def kernel_status(db, trust, running, today=None):
    """Compare release numbers only. Vendor patch levels require vendor advisories."""
    ref, origin = kernel_reference(db, trust)
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    age = (today - datetime.date.fromisoformat(ref['as_of'])).days
    result = dict(running=running, source=origin, as_of=ref['as_of'], stable=ref['stable'],
                  series_latest=None, age_days=age, status='SKIP', relation=None,
                  note='Running kernel comparison is available on live scans only.')
    if running is None:
        return result
    if age < -1 or age > 14:
        result.update(status='STALE', note='Reference date is outside the freshness window. Check the clock and update signatures.')
        return result
    match = re.fullmatch(r'([0-9]+\.[0-9]+(?:\.[0-9]+)?)([-+_].*)?', running)
    try:
        version = version_parts(match[1] if match else '')
    except ValueError:
        result.update(status='UNKNOWN', note='Unrecognized release format. Check the distribution advisory.')
        return result
    if re.search(r'(?:^|[-+_.])rc\d+', running, re.I):
        result.update(status='PREVIEW', note='Pre-release kernel. Stable patch numbers are not comparable.')
        return result
    stable = version_parts(ref['stable'])
    branches = {version_parts(v)[:2]:v for v in [ref['stable']]+ref['longterm']}
    same = branches.get(version[:2])
    result.update(series_latest=same, relation='older' if version < stable else
                  'newer' if version > stable else 'equal')
    if same:
        upstream = version_parts(same)
        label = 'BEHIND' if version < upstream else 'AHEAD' if version > upstream else 'MATCHES'
        reason = {'BEHIND':'Newer upstream patch available for this series.',
                  'AHEAD':'Running version is newer than this series snapshot.',
                  'MATCHES':'Base version matches the upstream series snapshot.'}[label]
    else:
        label = 'AHEAD' if version > stable else 'UNLISTED'
        reason = 'No active matching series in this snapshot.'
    if match[2]:
        label = 'REVIEW'
        reason = 'Vendor or custom build. Numeric comparisons may miss backports.'
    result.update(status=label, note=reason+' Check distribution updates for security fixes.')
    return result


def kernel_lines(k):
    if k['status'] == 'SKIP':
        return [k['note']]
    lines = ['Running kernel  '+ascii(k['running']),
             f"Upstream stable  {k['stable']}    {k['source']} as of {k['as_of']}"]
    if k['relation']:
        relation = {'newer':'newer than', 'older':'older than', 'equal':'equal to'}[k['relation']]
        lines.append('Base version is '+relation+' upstream stable.')
    if k['series_latest']:
        lines.append('Latest in matching series  '+k['series_latest'])
    return lines+[k['note']]


def deceptive(name):
    return (len(name) >= 3 and not name.strip('. ') or name != name.strip()
            or any(ord(c)<32 or ord(c)==127 or c in '\u200b\u200c\u200d\u202d\u202e\u2066\u2067\u2068\u2069\ufeff'
                   for c in name))


# A positive match only discounts the execute bit. Other checks still inspect this file.
APACHE_DIRECTIVES = frozenset(b"""
    order allow deny require satisfy authtype authname authuserfile authgroupfile
    authbasicprovider authbasicauthoritative directoryindex directoryslash errordocument
    options indexignore indexoptions allowoverride adddefaultcharset addcharset addtype
    defaulttype forcetype removetype removehandler addencoding addlanguage addoutputfilterbytype
    rewriteengine rewritebase rewritecond rewriterule rewriteoptions redirect redirectmatch
    header requestheader expiresactive expiresdefault expiresbytype fileetag
    setenv unsetenv setenvif setenvifnocase browsermatch browsermatchnocase
    php_flag php_value php_admin_value php_admin_flag limitrequestbody acceptpathinfo
    """.split())
APACHE_BLOCK = re.compile(rb'</?(?:ifmodule|ifversion|if|elseif|else|files|filesmatch|limit|'
                          rb'limitexcept|requireall|requireany|requirenone)(?:\s+[^<>]*)?>')
APACHE_EXEC = re.compile(
    rb'^(?:(?:sethandler|addhandler|action)\s+(?!none(?:\s|$)|default-handler(?:\s|$))'
    rb'|(?:addtype|forcetype)\s+\S*(?:php|cgi|perl|python)'
    rb'|php_(?:admin_)?value\s+["\x27]?auto_(?:prepend|append)_file\b'
    rb'|options\b.*\s\+?execcgi(?:\s|$))')


def inspect_htaccess(scan, path, mode, data, complete):
    """Recognize common configuration syntax without evaluating Apache directives."""
    scan.counts['htaccess_files'] = scan.counts.get('htaccess_files', 0) + 1
    access = f'{mode:04o}'
    if not complete:
        scan.problem('apache_config',path,'Only the first 512 KiB of .htaccess could be classified')
    if mode & 0o022:
        scan.alert('medium', 'hidden_writable_file', path, mode=access,
                   reason='Apache configuration is writable by '+('everyone' if mode & 2 else 'the group'),
                   review='Verify the intended owner and who can change the web server configuration.')
    content = data.removeprefix(b'\xef\xbb\xbf').lower()
    if (b'\x00' in content or b'\x7felf' in content or content.lstrip().startswith(b'#!')
            or any(marker in content for marker in (b'<?php', b'<?=', b'<%', b'<script'))):
        scan.alert('medium','hidden_program',path,mode=access,
                   reason='Binary data or script markers inside .htaccess',
                   review='Compare this file with the deployed site configuration. Do not execute it.')
        return
    unknown = None
    for number,raw in enumerate(content.splitlines(),1):
        line = b' '.join(raw.split())
        if not line or line.startswith(b'#'):
            continue
        if APACHE_EXEC.search(line):
            scan.alert('medium','apache_config',path,mode=access,line=number,
                       sha256=scan.digests.get(path),
                       reason='Directive can change request handling or script execution',
                       review='Check which handlers and overrides the site is intended to use.')
            return
        if (unknown is None and line.split(None,1)[0] not in APACHE_DIRECTIVES
                and line not in (b'sethandler none', b'sethandler default-handler')
                and not APACHE_BLOCK.fullmatch(line)):
            unknown = number
    if mode & 0o111:
        if unknown or not complete or mode & 0o6000:
            scan.alert('medium','apache_config',path,mode=access,line=unknown,
                       sha256=scan.digests.get(path),
                       reason='Executable .htaccess with special mode bits or unrecognized content',
                       review='Verify the format and permissions against the site deployment.')
        elif not mode & 0o022:
            key = 'htaccess_executable_config'
            scan.counts[key] = scan.counts.get(key, 0) + 1


def hidden(scan, path, mode, directory, *, startup=False, web=False, prefix=b'', metadata_only=False,
           complete=True):
    """A dot alone is weak evidence. Include the observable reason in each alert."""
    name = path.rsplit('/',1)[1]
    direct = name.startswith('.')
    temporary = path.startswith(TEMP)
    hidden_parent = '/.' in path.rsplit('/',1)[0]
    disguised = deceptive(name)
    if not (direct or disguised or (hidden_parent and (temporary or startup))):
        return
    if path in scan.hidden_seen:
        return
    scan.hidden_seen.add(path)
    scan.counts['hidden_entries'] += 1
    rule, reason, level = None, None, 'medium'
    if disguised:
        rule, reason = 'deceptive_name', 'Dots only, edge whitespace or invisible control characters'
    elif directory:
        if not direct:
            return
        if mode & 0o002 and not mode & stat.S_ISVTX:
            rule, reason = 'hidden_directory', 'World-writable hidden directory without sticky bit'
        elif (temporary and path.count('/') == (2 if path.startswith('/tmp/') else 3)
              and name not in COMMON_TEMP_DIRS and not name.startswith(('.org.chromium.', '.com.google.Chrome.', '.mount_'))):
            rule, reason, level = 'hidden_directory', 'Hidden directory at the top of a shared temporary area', 'info'
    else:
        if name == '.htaccess' and web and not (temporary or startup or metadata_only):
            inspect_htaccess(scan, path, mode, prefix, complete)
            return
        executable = bool(mode & 0o111)
        code = prefix.startswith(b'\x7fELF') or (executable and prefix.startswith(b'#!'))
        web_script = web and name.lower().endswith(('.php','.phtml','.jsp','.aspx','.cgi'))
        if (code or web_script or (executable and (temporary or startup or web))
                or (metadata_only and executable and name not in COMMON_SHELL_FILES)):
            rule = 'hidden_program'
            if code:
                reason = 'Hidden file with an ELF header or executable script marker'
            elif web_script:
                reason = 'Hidden file with a web script extension'
            else:
                location = ('temporary storage' if temporary else 'a startup location' if startup
                            else 'a web root' if web else 'a metadata-only scan location')
                reason = 'Execute permission on a hidden file in '+location
            if metadata_only and not mode & 0o022 and path.startswith(('/root/','/home/')):
                level = 'info'
        elif direct and mode & 0o002:
            rule, reason = 'hidden_writable_file', 'Hidden file is writable by other users'
    if rule:
        scan.alert(level,rule,path,mode=f'{mode:04o}',reason=reason,
                   review='Confirm who created the entry and whether its location and permissions are expected.')


def open_parent(base, path):
    from . import scope
    scope.guard(path)
    fd = os.dup(base)
    try:
        for component in path[1:].split('/')[:-1]:
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            scope.checked_fd(fd,path)
        return fd
    except BaseException:
        os.close(fd)
        raise


def permission(scan, path, meta, rule, *, expected=None, private=False, directory=False):
    mode = stat.S_IMODE(meta.st_mode)
    issues, level = [], 'info'
    if rule == 'temporary_directory_permissions':
        if mode & 0o002 and not mode & stat.S_ISVTX:
            issues.append('Shared directory is world-writable without the sticky bit')
            level = 'high'
    else:
        if mode & 0o002:
            issues.append('Writable by all users')
            level = 'high'
        elif mode & 0o020:
            issues.append('Writable by group')
            level = 'medium'
        if private and mode & (0o077 if rule == 'ssh_permissions' else 0o007):
            issues.append('Access outside intended private scope')
            level = 'high' if mode & 0o004 or level == 'high' else 'medium'
        if rule == 'home_permissions' and path != '/home' and mode & 0o005:
            issues.append('Other users can list or traverse the home directory')
        if rule == 'ssh_permissions' and directory and mode & 0o077:
            issues.append('SSH directory allows group or other access')
    owners=expected if isinstance(expected,set) else {expected}
    if expected is not None and meta.st_uid not in owners:
        issues.append('Unexpected owner UID, expected '+','.join(map(str,sorted(owners))))
        level = 'high' if owners == {0} or level == 'high' else 'medium'
    if issues:
        scan.alert(level,rule,path,mode=f'{mode:04o}',uid=meta.st_uid,gid=meta.st_gid,
                   reasons=issues,review='Verify the intended owner, shared groups, ACLs and local policy before changing access.')


def audit(scan, base, homes, live):
    """Stat only. Do not read private keys, shadow files or full home trees."""
    def check(path, rule, directory=False, expected=None, private=False):
        try:
            fd = open_parent(base, path)
            try:
                meta = os.stat(path.rsplit('/',1)[1], dir_fd=fd, follow_symlinks=False)
            finally:
                os.close(fd)
            if not (stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode)):
                scan.gap(path, 'unexpected file type or link, permissions not assessed', PERMISSIONS, rule)
                return False
            scan.counts['permissions'] += 1
            permission(scan, path, meta, rule, expected=expected, private=private, directory=directory)
            return True
        except FileNotFoundError:
            return False
        except OSError as err:
            scan.gap(path, err, PERMISSIONS, rule)
            return False

    root_uid = 0 if live else None
    for path in FILE_MODES:
        check(path, 'system_permissions', expected=root_uid, private=path in ('/etc/shadow','/etc/gshadow'))
    for path in DIRECTORY_MODES:
        check(path, 'system_permissions', True, root_uid)
    for path in TEMP:
        check(path.rstrip('/'), 'temporary_directory_permissions', True, root_uid)
    check('/home', 'home_permissions', True, root_uid)
    shallow = ['/', '/etc', '/var', '/usr/local', '/dev', '/usr/lib', '/home']
    for path in ['/root']+sorted(homes):
        owner = root_uid if path == '/root' else scan.home_owners.get(path)
        if not check(path, 'home_permissions', True, owner):
            continue
        shallow.append(path)
        ssh = path+'/.ssh'
        if isinstance(owner,set) and len(owner)>1:
            scan.inventory.setdefault('shared_homes',[]).append(dict(path=path,uids=sorted(owner)))
            scan.note('home_permissions','OBSERVED',f"{len(scan.inventory['shared_homes'])} shared home directories")
            try:
                fd=open_parent(base,path)
                try:
                    owner=os.stat(path.rsplit('/',1)[1],dir_fd=fd,follow_symlinks=False).st_uid
                finally:
                    os.close(fd)
            except OSError as err:
                scan.problem('ssh_permissions',path,err)
                continue
        if check(ssh, 'ssh_permissions', True, owner):
            check(ssh+'/authorized_keys', 'ssh_permissions', expected=owner)
            for name in PRIVATE_KEYS:
                check(ssh+'/'+name, 'ssh_permissions', expected=owner, private=True)
    for path in shallow:
        prefix = path.rstrip('/')+'/'
        try:
            fd = open_parent(base, prefix+'entry')
            try:
                with os.scandir(fd) as entries:
                    for item in entries:
                        if scan.full and not scan.boundary.allowed(prefix+item.name):
                            continue
                        if not item.name.startswith('.') and not deceptive(item.name):
                            continue
                        try:
                            meta = item.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISDIR(meta.st_mode) or stat.S_ISREG(meta.st_mode):
                            hidden(scan,prefix+item.name,stat.S_IMODE(meta.st_mode),
                                   stat.S_ISDIR(meta.st_mode),metadata_only=True)
            finally:
                os.close(fd)
        except FileNotFoundError:
            continue
        except OSError as err:
            scan.gap(path, err, HIDDEN)
