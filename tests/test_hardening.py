"""Small inert fixtures for metadata, offline kernel comparison and private reports."""
import datetime
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w
from watchroot_lib import checks as p
from watchroot_lib import verify as feed


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work/'host'
        self.put('etc/passwd', b'root:x:0:0::/root:/bin/sh\n')
        self.folder('root',0o700)
        self.folder('home',0o755)
        self.folder('home/test',0o750)
        self.folder('home/test/.ssh',0o700)
        self.folder('tmp',0o1777)

    def put(self, rel, raw=b'', mode=0o644):
        path = self.root/rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def folder(self, rel, mode):
        path = self.root/rel
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(mode)
        return path

    def scan(self):
        scan = w.Scan()
        scan.disk(str(self.root),[],False)
        return scan

    def cli(self, *args, status=0):
        proc = subprocess.run([sys.executable,'-I','-B',w.__file__,'scan',
                               '--root',self.root,*args], cwd=self.work, text=True,
                              capture_output=True, timeout=15)
        self.assertEqual(proc.returncode,status,proc.stderr+proc.stdout[:300])
        return proc


class Audit(Fixture):
    def test_quiet(self):
        self.put('root/.bashrc')
        self.put('etc/shadow',mode=0o640)
        self.folder('tmp/.X11-unix',0o1777)
        self.folder('home/test/.cache',0o750)
        self.put('home/test/.ssh/authorized_keys',mode=0o644)
        self.put('home/test/.ssh/id_ed25519',mode=0o600)
        s = self.scan()
        self.assertFalse(s.gaps or s.alerts, s.alerts)
        self.assertGreaterEqual(s.counts['permissions'], 10)

    def test_shallow_hidden_entries(self):
        self.put('etc/.example',mode=0o755)
        self.put('var/.ordinary',mode=0o600)
        self.put('.dockerenv',mode=0o644)
        self.folder('...',0o700)
        self.assertEqual({a['path']:a['rule'] for a in self.scan().alerts},
                         {'/etc/.example':'hidden_program','/...':'deceptive_name'})

    def test_world_writable_and_privacy(self):
        self.folder('root',0o777)
        self.folder('home',0o775)
        self.folder('home/test',0o755)
        s = self.scan()
        self.assertEqual({a['path']:a['level'] for a in s.alerts},
                         {'/root':'high','/home':'medium','/home/test':'info'})
        self.assertTrue(all(a['rule']=='home_permissions' and len(a['mode'])==4 for a in s.alerts))

    def test_ssh_metadata_only(self):
        marker = b'inert private example that must never appear in a report'
        self.put('home/test/.ssh/id_ed25519',marker,0o644)
        self.put('home/test/.ssh/authorized_keys',mode=0o666)
        self.put('etc/shadow',marker,0o644)
        s = w.Scan([hashlib.sha256(marker).hexdigest()])
        s.disk(str(self.root), [], False)
        self.assertEqual([a['level'] for a in s.alerts],['high']*3)
        self.assertEqual({a['rule'] for a in s.alerts},{'ssh_permissions','system_permissions'})
        self.assertNotIn(marker.decode(), json.dumps(s.alerts))

    def test_tmp_sticky(self):
        self.folder('tmp',0o777)
        self.folder('dev/shm',0o1777)
        self.folder('var/tmp',0o1777)
        self.assertEqual([(a['path'],a['rule']) for a in self.scan().alerts],
                         [('/tmp','temporary_directory_permissions')])

    def test_empty_field_and_unexpected_home_uid(self):
        self.put('etc/passwd',f"guest::{os.getuid()+1}:2::/home/test:/bin/sh\n".encode())
        s = self.scan()
        self.assertIn('empty_password_field',[a['rule'] for a in s.alerts])
        self.assertTrue(any(a['path']=='/home/test' and 'owner' in str(a['reasons']) for a in s.alerts))

    def test_system_and_shadow(self):
        self.put('etc/sudoers', mode=0o666)
        self.put('etc/shadow', mode=0o640)
        self.folder('etc/cron.d',0o775)
        self.assertEqual({a['path']:a['level'] for a in self.scan().alerts},
                         {'/etc/sudoers':'high','/etc/cron.d':'medium'})

    def test_hidden_and_misleading(self):
        self.put('tmp/.demo/work', b'#!/bin/sh\n# fixture',0o700)
        self.put('var/www/.build.php',b'<?php /* harmless */')
        self.put('root/.program',mode=0o700)
        self.put('home/test/.share',mode=0o666)
        self.folder('home/test/...',0o700)
        self.put('tmp/end\u202e',b'')
        s=self.scan()
        paths={a['path']:a['rule'] for a in s.alerts if a['rule'] in p.HIDDEN_RULES}
        self.assertEqual(paths,{'/tmp/.demo':'hidden_directory','/tmp/.demo/work':'hidden_program',
                     '/var/www/.build.php':'hidden_program','/root/.program':'hidden_program',
                     '/home/test/.share':'hidden_writable_file','/home/test/...':'deceptive_name',
                     '/tmp/end\u202e':'deceptive_name'})

    def test_does_not_follow_links(self):
        self.put('../outside/id_rsa',mode=0o666)
        (self.root/'home/test/.ssh').rmdir()
        (self.root/'home/test/.ssh').symlink_to(self.work/'outside')
        doc=json.loads(self.cli('--json',status=2).stdout)
        self.assertTrue(doc['gaps'])
        self.assertNotIn('id_rsa',json.dumps(doc))
        self.assertTrue(any(row['test']=='ssh_permissions' and row['incomplete'] for row in doc['checks']))

    def test_non_directory_treated_as_gap(self):
        self.put('etc/shadow',mode=0o600).unlink()
        os.mkfifo(self.root/'etc/shadow')
        s=self.scan()
        self.assertEqual(len(s.gaps),1)
        self.assertIn((p.PERMISSIONS,'system_permissions'),s.incomplete)


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags=[]
        self.remote=[]
    def handle_starttag(self,tag,attrs):
        self.tags.append(tag)
        for key,value in attrs:
            if key in ('src','href') and not value.startswith('#'):
                self.remote.append(value)


class Reports(Fixture):
    def test_three_formats_and_stdout(self):
        self.put('home/test/.ssh/authorized_keys',mode=0o666)
        args=['--output','demo.txt','--output','demo.html','--output','demo.json']
        proc=self.cli(*args,'--json',status=1)
        doc=json.loads(proc.stdout)
        self.assertEqual(doc,json.loads((self.work/'demo.json').read_text()))
        self.assertEqual(doc['kernel']['status'],'SKIP')
        for file in ('demo.txt','demo.html','demo.json'):
            path=self.work/file
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            text=path.read_text()
            self.assertNotIn('\x1b',text)
            self.assertIn('/home/test/.ssh/authorized_keys',text)
            for section in w.SECTIONS:
                self.assertIn(section,text)
        self.assertEqual(doc['totals']['high'],1)

    def test_text_identical_to_terminal(self):
        self.assertEqual(self.cli('--output','scan.TXT').stdout,(self.work/'scan.TXT').read_text())

    def test_html_safe(self):
        self.put('root/.<img src=x onerror=alert(1)>',mode=0o777)
        self.put('tmp/odd\nline',mode=0o777)
        self.cli('--output','scan.html',status=1)
        body=(self.work/'scan.html').read_text()
        tags=Tags()
        tags.feed(body)
        self.assertFalse(tags.remote)
        self.assertFalse(set(tags.tags)&{'script','img','iframe','object','form'})
        self.assertIn('&lt;img',body)
        self.assertIn('Content-Security-Policy',body)
        self.assertEqual(tags.tags.count('details'),len(w.SECTIONS))
        self.assertIn(r'odd\x0aline',body)

    def test_does_not_overwrite(self):
        target=self.work/'old.txt'
        target.write_text('leave me alone')
        self.cli('--output','new.txt','--output',target,status=2)
        self.assertFalse((self.work/'new.txt').exists())
        self.assertEqual(target.read_text(),'leave me alone')
        with self.assertRaises(FileExistsError):
            w.reports.write_new(target,'forbidden')

    def test_symlink_output_rejected(self):
        (self.work/'report.html').symlink_to('elsewhere')
        self.cli('--output','report.html',status=2)
        self.assertFalse((self.work/'elsewhere').exists())
        (self.work/'link').symlink_to(self.root)
        self.cli('--output','link/file.txt',status=2)
        self.assertFalse((self.root/'file.txt').exists())

    def test_format_and_duplicates(self):
        self.cli('--output','demo.pdf',status=2)
        self.cli('--output','a.txt','--output','./a.txt',status=2)
        self.assertFalse((self.work/'a.txt').exists())

    def test_gap_report(self):
        self.cli('--extra','/absent','--output','gap.html',status=2)
        self.assertIn('/absent',(self.work/'gap.html').read_text())


class Kernel(unittest.TestCase):
    ref = dict(stable='7.2.10',longterm=['6.12.10','6.6.1'],as_of='2026-09-10')

    def compare(self,rel,offset=0):
        today=datetime.date(2026,9,10)+datetime.timedelta(days=offset)
        return p.kernel_status(dict(kernel=self.ref),'verified Ed25519',rel,today)

    def test_numeric(self):
        for rel,status in [('7.2.9','BEHIND'),('6.12.10','MATCHES'),('6.12.11','AHEAD'),
                           ('6.12','BEHIND'),('7.3','AHEAD'),('5.8.2','UNLISTED'),
                           ('7.3-rc5','PREVIEW'),('n/a','UNKNOWN'),(None,'SKIP')]:
            with self.subTest(release=rel):
                self.assertEqual(self.compare(rel)['status'],status)

    def test_vendor_aware(self):
        k=self.compare('6.12.0-42-amd64')
        self.assertEqual((k['status'], k['series_latest'], k['relation']),('REVIEW','6.12.10','older'))
        self.assertEqual(k['source'],'signed database')
        self.assertIn('backports',k['note'])
        self.assertEqual(self.compare('6.12.10')['status'],'MATCHES')

    def test_old_freshness_and_fallback(self):
        for offset in (15,-2):
            self.assertEqual(self.compare('7.2.5',offset)['status'],'STALE')
        self.assertEqual(self.compare('7.2.5',14)['status'],'BEHIND')
        self.assertEqual(p.kernel_reference({},'verified Ed25519')[1],'bundled snapshot')

    def test_invalid_ref(self):
        for edit in [dict(stable='7.3-rc1'),dict(stable='07.03.1'),dict(as_of='2026-13-42'),
                     dict(longterm=[]),dict(longterm=['7.2.1']),dict(longterm=['6.1.1','6.1.2']),
                     dict(unknown=0),dict(stable=700)]:
            with self.assertRaises(ValueError):
                feed.validate_kernel(dict(self.ref, **edit))

    def test_downgrades(self):
        for other in [None, dict(self.ref,as_of='2026-09-01'),dict(self.ref, stable='7.2.8'),
                      dict(self.ref,longterm=['6.12.8'])]:
            with self.assertRaisesRegex(ValueError,'rollback'):
                feed.compare_kernel(self.ref,other)

    def test_scan_reference_does_not_trigger_a_download(self):
        with patch.object(feed,'download',side_effect=AssertionError('unexpected network')):
            self.assertEqual(self.compare('7.2.1')['status'],'BEHIND')


if __name__ == '__main__':
    unittest.main()
