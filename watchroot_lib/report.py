"""Private, offline Watchroot report files. No third-party dependencies."""
import contextlib
import html
import json
import os

from . import releases

ORGANIZATION = 'AC Information Security'
WEBSITE = 'https://www.acsecurity.eu'
BRAND = ORGANIZATION+'  |  '+WEBSITE
DISCLAIMER = 'Use Watchroot at your own risk. Verify findings before taking action.'


def warning_title(warnings):
    if all(w['status']=='missing' for w in warnings):
        return 'Missing tools limit scan coverage'
    return 'Scan coverage is limited'


@contextlib.contextmanager
def output_parent(path):
    """Walk parent directories without following symbolic links."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open('/' if path.is_absolute() else '.', flags)
    try:
        for name in path.parent.parts:
            if name == path.anchor:
                continue
            new = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        yield fd
    finally:
        os.close(fd)


def validate_outputs(paths):
    seen = set()
    for path in paths:
        if path.suffix.lower() not in ('.html', '.htm', '.txt', '.json'):
            raise ValueError('use --output with a .txt, .html or .json filename')
        with output_parent(path) as parent:
            st = os.fstat(parent)
            key = st.st_dev, st.st_ino, path.name
            if key in seen:
                raise ValueError('duplicate output path')
            seen.add(key)
            try:
                os.stat(path.name, follow_symlinks=False, dir_fd=parent)
            except FileNotFoundError:
                continue
            raise ValueError(f'output exists, choose another name: {str(path)!r}')


def write_new(path, content):
    with output_parent(path) as parent:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        with os.fdopen(fd, 'w', encoding='utf-8', errors='backslashreplace') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())


STYLE = """
:root{color-scheme:light;--ink:#152c37;--muted:#48606c;--rule:#d8e2e5;--teal:#086654;--paper:#fff;--mono:ui-monospace,"DejaVu Sans Mono",monospace}
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:#f3f6f7;font:15px/1.53 system-ui,sans-serif}
main,header>div{max-width:1072px;margin:auto;padding:0 36px}main{padding-bottom:32px}
header{background:#122c38;color:#fff}header>div,.brand,.head,nav,.note,summary,.line{display:flex;align-items:center;gap:12px}
header>div,.head,summary,.line{justify-content:space-between}header>div{padding-block:18px}
.brand{font-weight:750;letter-spacing:2px}.brand small{font:12px var(--mono);letter-spacing:0;color:#a6e2d3}
.owner{font-size:14px;font-weight:650}.owner span{display:block;color:#a6e2d3;font:12px/1.6 var(--mono)}
.disclaimer{font-size:13px;color:var(--muted);margin:14px 0 0}.notice{border-left:4px solid #c67313;background:#fff3dd;color:#693708;padding:13px 18px;margin:15px 0 0;border-radius:6px;break-inside:avoid}
.notice p{font-size:14px;margin:4px 0 0}
svg{color:#7ce6c8}time{font:13px var(--mono);color:#e2edef}.head{margin:30px 0 18px}
small,.meta,footer{font-size:13px;color:var(--muted)}h1,h2,h3,p{margin:0}
h1{font-size:30px;line-height:1.3;letter-spacing:-.8px}h2{font-size:19px;margin:27px 0 11px;letter-spacing:-.35px}
.head p{margin-top:5px}h2 span{color:var(--muted);font:13px var(--mono);padding-left:6px}
nav{flex-wrap:wrap;gap:20px;margin-top:15px}a{color:var(--teal);font-size:13px;font-weight:650;text-underline-offset:4px}
.panel,article{background:var(--paper);border:1px solid var(--rule);border-radius:11px;overflow:hidden}
.counts{display:grid;grid-template-columns:repeat(4,1fr);padding:19px 0}.counts div{padding:0 23px}.counts div+div{border-left:1px solid var(--rule)}
.counts b{display:block;font:600 29px/1.15 var(--mono)}.counts span{color:var(--muted);font-size:13px}
.badge{display:inline-block;font:700 11px/1.4 var(--mono);letter-spacing:.35px;padding:4px 9px;border-radius:5px;white-space:nowrap}
.head .badge{font-size:13px;padding:7px 12px}.bad{color:#9e262d;background:#fce6e6}.warn{color:#884202;background:#fff0d6}
.info{color:#145879;background:#e5f3fd}.quiet{color:#445a67;background:#e8eef0}.good{color:#006651;background:#def6eb}
.counts .bad,.counts .warn,.counts .info,.counts .quiet{background:none}.strip{padding:14px 23px;background:#f9fbfc;border-top:1px solid var(--rule);display:flex;gap:7px 23px;flex-wrap:wrap;color:var(--muted);font-size:13px}
.strip b{color:var(--ink)}.note{padding:14px 20px;align-items:baseline;flex-wrap:wrap}
article{padding:16px 21px;margin:10px 0;break-inside:avoid}article h3{font-size:15px}article p{font-size:14px;margin-top:9px}
.loc{display:block;margin:10px 0 7px;font:600 14px/1.5 var(--mono);overflow-wrap:anywhere}
code{font:13px/1.55 var(--mono);overflow-wrap:anywhere;white-space:pre-wrap}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 20px;margin:0;font-size:13px}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}.number{font:12px var(--mono);color:#51737e}
summary{list-style:none;padding:14px 20px;font-weight:640;cursor:pointer}summary::-webkit-details-marker{display:none}
summary>span:first-child{display:flex;align-items:baseline;gap:12px}summary:hover{background:#f4faf8}
summary:after{content:"+";font:18px var(--mono);width:13px;color:var(--teal)}details[open] summary:after{content:"−"}
summary>span:nth-child(2){margin-left:auto}details+details{border-top:1px solid var(--rule)}
.line{padding:7px 45px;border-top:1px solid #e8edef;font-size:14px}.line span:first-child{overflow-wrap:anywhere}
.context,.empty{padding:14px 20px;color:var(--muted);font-size:14px}.context{border-top:1px solid var(--rule)}
.context p+p{margin-top:3px}.context p:last-child{font-weight:600}.gap{padding:12px 20px}.gap+.gap{border-top:1px solid var(--rule)}
footer{margin-top:25px;border-top:1px solid var(--rule);padding-top:15px}.head p,.meta{overflow-wrap:anywhere}
@media(max-width:670px){main,header>div{padding-inline:15px}header>div,.head{flex-wrap:wrap}.head{margin-top:20px}
h1{font-size:25px}.counts div{padding-inline:11px}.counts b{font-size:23px}.counts span{font-size:12px}
summary,article,.strip,.line{padding-inline:12px}summary{font-size:13px;gap:6px}summary>span:first-child{gap:7px}
.line{font-size:13px}.badge{font-size:10px}dl{display:block}dt{margin-top:6px}nav{gap:14px}.note{gap:8px}}
@media print{body{background:white;font-size:11pt}nav,summary:after{display:none}header{background:white}
.brand,.brand small,.owner,.owner span,time{color:var(--ink)}main,header>div{padding:0}details::details-content{content-visibility:visible;display:block}
details:not([open])>*:not(summary){display:flex}details:not([open]) .context{display:block}.panel{overflow:visible}
h2,summary{break-after:avoid}.line,.gap,.note{break-inside:avoid}.line{padding-block:3px}article{margin:6px 0}}
"""


def esc(value):
    # Paths may contain control bytes, invalid UTF-8, quotes or HTML.
    text = str(value).encode('ascii','backslashreplace').decode('ascii')
    return html.escape(''.join(c if ' ' <= c <= '~' else f'\\x{ord(c):02x}' for c in text))


def badge(state):
    style = {'HIGH':'bad','WARNING':'warn','INFO':'info','NO MATCH':'good',
             'PARTIAL':'warn','UNAVAILABLE':'warn','APPROVED':'info','OBSERVED':'info','MATCHES':'good','REVIEW':'info','BEHIND':'info'}.get(state,'quiet')
    return f'<span class="badge {style}">{esc(state)}</span>'


def html_report(r, sections, kernel_lines):
    """Self-contained HTML with escaped evidence, no scripts and no network resources."""
    c, totals = r['counts'], r['totals']
    stamp = r['time'][:19].replace('T',' ')+' UTC'
    kind = 'Live Linux' if r['live'] else 'Mounted Linux image'
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
           '<title>Watchroot | Linux scan | '+esc(stamp)+'</title><style>'+STYLE+'</style></head><body>',
           '<header><div><div class="owner">'+esc(ORGANIZATION)+'<span>'+esc(WEBSITE)+'</span></div>',
           '<div class="brand"><svg aria-hidden="true" width="27" height="31" viewBox="0 0 28 32" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2 26 6v9q0 9-12 15Q2 24 2 15V6Z"/><path d="m7 11 3 9 4-6 4 6 3-9"/></svg>',
           'WATCHROOT <small>v'+esc(r['version'])+'</small></div><time>'+esc(stamp)+'</time></div></header><main>',
           '<p class="disclaimer">'+esc(DISCLAIMER)+'</p>']
    if r.get('evidence_trust'):
        out.append('<p class="disclaimer">'+esc(r['evidence_trust']['detail'])+'</p>')
    notice = releases.lines(r.get('application'))
    if notice:
        out.append('<aside class="notice">'+'<br>'.join(esc(line) for line in notice)+'</aside>')
    warnings = r.get('tool_warnings', [])
    if warnings:
        out.append('<aside class="notice"><strong>WARNING &nbsp; '+esc(warning_title(warnings))+'</strong>')
        out.extend('<p>'+esc(w['message'])+'</p>' for w in warnings)
        out.append('</aside>')
    out.extend([
           '<div class="head"><div><h1>Linux host scan</h1><p class="meta">'+kind+' &nbsp; / &nbsp; <code>'+esc(r['root'])+
           '</code> &nbsp; &middot; &nbsp; Exit '+esc(r['exit'])+'</p></div>'+badge(r['assessment'])+'</div>',
           '<section class="panel" aria-label="Scan totals"><div class="counts">'])
    for title, tone, n in [('High','bad',totals['high']),('Medium','warn',totals['medium']),
                           ('Info','info',totals['info']),('Gaps','warn',len(r['gaps']))]:
        out.append(f'<div><b class="{tone if n else "quiet"}">{n:,}</b><span>{title}</span></div>')
    out.append('</div><div class="strip">')
    for title, number in [('files',c['files']),('processes',c['processes']),('sockets',c.get('sockets',0)),
                          ('hidden entries',c['hidden_entries']),('permission checks',c['permissions'])]:
        out.append(f'<span><b>{number:,}</b> {title}</span>')
    out.append(f'<span><b>{r["seconds"]:.2f}s</b> elapsed</span></div></section>')
    limits = sum(row['status'] in ('UNSUPPORTED','UNAVAILABLE') for row in r['checks'])
    if limits:
        out.append('<p class="meta" style="margin-top:12px">'+str(limits)+' checks unavailable or unsupported. See test results.</p>')
    out.append('<nav><a href="#evidence">Evidence</a><a href="#checks">Test results</a><a href="#gaps">Coverage gaps</a><a href="#scope">Scan details</a></nav>')
    out.append(f'<h2 id="evidence">Evidence <span>{len(r["findings"])}</span></h2>')
    if not r['findings']:
        text = 'No findings in the inspected data.'
        if r['gaps']:
            text += ' Review the coverage gaps below.'
        out.append('<div class="panel empty">'+text+'</div>')
    for n,item in enumerate(r.get('grouped_findings',r['findings']),1):
        state = {'high':'HIGH','medium':'WARNING','info':'INFO'}[item['level']]
        title = item['rule'].replace('_',' ').capitalize()
        out.append('<article><div class="line" style="border:0;padding:0"><h3><span class="number">'+
                   f'{n:03} &nbsp;</span>'+esc(title)+'</h3>'+badge(state)+'</div>')
        out.append('<code class="loc">'+esc(item['path'])+'</code><dl>')
        for key,value in item.items():
            if key in ('rule','path','level','review') or value in (None,[],{}):
                continue
            if type(value) in (dict,list):
                value = json.dumps(value,ensure_ascii=True)
            out.append('<dt>'+esc(key.replace('_',' ').capitalize())+'</dt><dd><code>'+esc(value)+'</code></dd>')
        out.append('</dl><p>'+esc(item['review'])+'</p></article>')
    if r['approved']:
        out.append('<h2>Locally approved <span>'+str(len(r['approved']))+'</span></h2>')
        for item in r['approved']:
            out.append('<article><h3>'+esc(item['rule'])+'</h3><code class="loc">'+esc(item['path'])+
                       '</code><p>'+esc(item['approval'])+'</p><code>'+esc(item['sha256'])+'</code></article>')
    out.append('<h2 id="checks">Test results <span>'+str(len(r['checks']))+' checks</span></h2><section class="panel">')
    for n,section in enumerate(sections,1):
        rows = [x for x in r['checks'] if x['section']==section]
        statuses = {x['status'] for x in rows}
        k = section == 'Kernel release'
        summary = next((s for s in ('HIGH','WARNING','PARTIAL','UNAVAILABLE','UNSUPPORTED','INFO','APPROVED','OBSERVED','NO MATCH') if s in statuses),'SKIP')
        if k and rows:
            summary = rows[0]['status']
        opened = summary not in ('NO MATCH','SKIP')
        out.append(('<details open>' if opened else '<details>')+'<summary><span><span class="number">'+
                   f'{n:02}</span>'+esc(section)+'</span>'+badge(summary)+'</summary>')
        for row in rows:
            name = row['test'].replace('_',' ') if n>3 else row['test']
            count = f" ({row['findings']})" if row['findings'] else ''
            if row['findings'] and row['incomplete']:
                count += ' (partial coverage)'
            extra='<br><small>'+esc(row['detail'])+'</small>' if row.get('detail') else ''
            out.append('<div class="line"><span>'+esc(name+count)+extra+'</span>'+badge(row['status'])+'</div>')
        if not rows:
            out.append('<div class="empty">Outside this scan scope.</div>')
        if k:
            out.append('<div class="context">'+''.join('<p>'+esc(line)+'</p>' for line in kernel_lines)+'</div>')
        out.append('</details>')
    out.append('</section><h2 id="gaps">Coverage gaps <span>'+str(len(r['gaps']))+'</span></h2><section class="panel">')
    if not r['gaps']:
        out.append('<div class="empty">No coverage errors were recorded.</div>')
    from .evidence import grouped_gaps
    for group in grouped_gaps(r['gaps']):
        out.append('<div class="gap"><code>'+esc(group['count'])+' x '+esc(group['reason'])+'</code><p>'+
                   esc(', '.join(group['paths']))+'</p></div>')
    out.append('</section><h2 id="scope">Scan details</h2><section class="panel"><div class="note"><dl>')
    details = [('Inspection', 'Deep' if r['deep'] else 'Standard'),
               ('Packages',r['inventory'].get('package_manager','Unavailable' if r['verify_packages'] else 'Off')),
               ('Local policy','Supplied' if r['policy_used'] else 'None'),
               ('Database', f"Revision {r['revision']} / {r['signature_trust']}"),
               ('Indicators', f"{r['path_indicators']} paths, {r['bundled_hashes']} database hashes, {r['hashes']} custom hashes"),
               ('Default web roots', ', '.join(r['web_roots']) or 'None detected'),
               ('Additional paths', ', '.join(r['extra']) or 'None'),
               ('Baseline', 'Compared' if r['compared'] else 'Skipped'),
               ('X11 setup', str(c['routine_temp_refs'])+' recognized references')]
    details.extend([('File scope','Full' if r.get('full') else 'Targeted'),
                    ('Bytes read',c.get('bytes_read',0)),
                    ('Additional ZQAgent scanner hashes',r.get('supplemental_zqagent',0)),
                    ('C2 inventory',json.dumps(r.get('c2')) if r.get('c2') else 'Outside scope'),
                    ('BPF collector',r['inventory'].get('bpf_collector','Outside scope'))])
    if r.get('full'):
        details.append(('Excluded entries',json.dumps(r["inventory"].get('excluded',{}))))
    for title, value in details:
        out.append('<dt>'+esc(title)+'</dt><dd>'+esc(value)+'</dd>')
    out.append('</dl></div></section><footer>Private report. Inspect findings and coverage before acting. A scan cannot establish that the host is free of malware.</footer></main></body></html>')
    return '\n'.join(out)+'\n'
