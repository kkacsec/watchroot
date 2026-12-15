"""Synthetic filesystems only. All markers are harmless text."""
import hashlib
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
from watchroot_lib import scope


class Full(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work=Path(temp.name).resolve()
        self.root=self.work/'image'
        self.put('etc/passwd',b'root:x:0:0::/root:/bin/sh\n')
        self.sample=b'Harmless test fixture. It has no executable content.\n'
        self.digest=hashlib.sha256(self.sample).hexdigest()
        self.hashes=self.work/'local.sha'
        self.hashes.write_text(self.digest+'\n')
        os.utime(self.root/'etc/passwd',(1,1))

    def put(self,path,data):
        dest=self.root/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(data)
        return dest

    def scan(self,full=True,extra=()):
        s=w.Scan([self.digest])
        s.full=full
        s.disk(str(self.root),list(extra),False)
        return s

    def cli(self,mode,*args,status=0):
        proc=subprocess.run([sys.executable,'-I','-B',w.__file__,mode,'--root',self.root,
                             '--hashes',self.hashes,'--json',*args],capture_output=True,timeout=30)
        self.assertEqual(proc.returncode,status,proc.stderr)
        return json.loads(proc.stdout)

    def test_scopes_and_formats(self):
        self.put('opt/custom/.hidden',self.sample)
        self.assertFalse(self.cli('scan','--deep')['full'])
        a=self.cli('fullscan','--deep','--output',self.work/'out.html','--output',self.work/'out.txt',status=1)
        b=self.cli('scan','--full','--deep',status=1)
        self.assertEqual(a['findings'],b['findings'])
        self.assertEqual(a['findings'][0]['path'],'/opt/custom/.hidden')
        for f in ('out.html','out.txt'):
            doc=(self.work/f).read_text()
            self.assertIn(self.digest,doc)
            self.assertNotIn('[1/3]',doc)

    def test_virtual_and_special_files(self):
        for d in ('proc','sys','dev'):
            self.put(d+'/test',self.sample)
        self.put('dev/shm/review',self.sample)
        os.mkfifo(self.root/'pipe')
        # Simulate the socket inode as some test environments deny socket creation.
        self.put("sock",self.sample)
        real=os.stat
        def stat_entry(path,*args,**kwargs):
            result=real(path,*args,**kwargs)
            if path=="sock" and kwargs.get("dir_fd") is not None:
                return os.stat_result((stat.S_IFSOCK|0o600,)+tuple(result)[1:])
            return result
        with patch.object(os,"stat",side_effect=stat_entry):
            report=self.scan()
        self.assertEqual([x['path'] for x in report.alerts],['/dev/shm/review'])
        self.assertFalse(report.gaps)
        self.assertEqual(report.counts['special'],2)

    def test_no_links_and_no_duplicate_hashing(self):
        first=self.put('srv/one',self.sample)
        os.link(first,self.root/'srv/two')
        (self.work/'outside').write_bytes(self.sample)
        (self.root/'absolute').symlink_to(self.work/'outside')
        (self.root/'loop').symlink_to('.')
        s=self.scan(extra=['/srv','/srv/one'])
        self.assertEqual({i['path'] for i in s.alerts},{'/srv/one','/srv/two'})
        self.assertEqual(s.counts['files'],3)
        self.assertEqual(s.counts['reused_hashes'],1)
        self.assertEqual(s.counts['bytes_read'],len(self.sample)+(self.root/'etc/passwd').stat().st_size)
        self.assertFalse(s.gaps)

    def test_large_file_and_scope_limit(self):
        path=self.put('tmp/large',b'')
        with path.open('wb') as f:
            f.truncate(w.LIMIT+1)
        h=hashlib.sha256()
        for _ in range(128):
            h.update(bytes(1024**2))
        h.update(b'\0')
        self.digest=h.hexdigest()
        self.assertTrue(self.scan(False).gaps)
        s=self.scan()
        self.assertFalse(s.gaps)
        self.assertEqual(s.alerts[0]['sha256'],self.digest)

    def test_full_keeps_baseline_scope(self):
        self.put('opt/other',b'ordinary file')
        self.put('usr/bin/not-a-real-tool',b'inert')
        self.assertEqual(self.scan().files,self.scan(False).files)

    def test_extra_missing(self):
        self.assertTrue(self.scan(extra=['/missing']).gaps)

    def test_mount_policy(self):
        b=scope.Boundary.__new__(scope.Boundary)
        b.live=True
        b.blocked={}
        b.unknown=set()
        b.ids=set()
        for n,(p,f,root) in enumerate([('/home','ext4','/'),('/var','xfs','/'),
                                      ('/mnt','nfs4','/'),('/share','ext4','/home'),
                                      ('/foreign','unknown','/'),('/net','autofs','/')]):
            b.register(p,n,f,root)
        self.assertEqual(b.ids,{0,1})
        self.assertTrue(b.allowed('/home/user'))
        for p in ('/mnt/tmp','/share','/foreign/site','/net'):
            self.assertFalse(b.allowed(p))
        self.assertIn('/foreign',b.unknown)
        b.live=False
        b.register('/host',10,'ext4','/')
        self.assertFalse(b.allowed('/host/root'))
        self.assertEqual(scope.clean(r'/one\040two'),'/one two')

    def test_changed_mount_fails_closed(self):
        with patch.object(scope,'mount_id',return_value=999999999):
            self.assertTrue(self.scan().gaps)

    def test_nested_image_mount(self):
        self.put('opt/mount/file',self.sample)
        original=scope.Boundary.__init__
        def setup(boundary,*args):
            original(boundary,*args)
            boundary.register('/opt/mount',1000,'ext4','/')
        with patch.object(scope.Boundary,'__init__',setup):
            s=self.scan()
        self.assertFalse(s.alerts)
        self.assertIn('nested image mount',s.inventory['excluded']['counts'])

    def test_short_read_never_yields_digest(self):
        real=os.fdopen
        victim=self.put('opt/test',self.sample)
        def changing(fd,*args,**kwargs):
            f=real(fd,*args,**kwargs)
            if os.fstat(fd).st_ino==victim.stat().st_ino:
                victim.write_bytes(b'changed')
            return f
        with patch('os.fdopen',side_effect=changing):
            s=self.scan()
        self.assertTrue(s.gaps)
        self.assertFalse(s.alerts)

    def test_denied_read(self):
        self.put('opt/unreadable',self.sample)
        read=scope.read_regular
        def denied(scan,fd,name,*args):
            if name=='unreadable':
                raise PermissionError("test denial")
            return read(scan,fd,name,*args)
        with patch.object(scope,'read_regular',side_effect=denied):
            s=self.scan()
        self.assertTrue(s.gaps)
        self.assertFalse(s.alerts)
        self.assertIn((1,None),s.incomplete)

    def test_historical_dev_path_is_metadata_only(self):
        self.put("dev/.hijackerz",self.sample)
        self.assertEqual([r["rule"] for r in self.scan().alerts],["known_path"])

    def test_bounded_working_set(self):
        for i in range(700):
            self.put('srv/data/'+str(i),b'regular data')
        s=self.scan()
        self.assertLess(len(s.digests),5)
        self.assertEqual(s.counts['files'],701)

class ChangeDetection(unittest.TestCase):
    def test_same_size_binary_changed_with_restored_mtime(self):
        with tempfile.TemporaryDirectory() as td:
            work=Path(td)
            root=work/'image'
            target=root/'usr/bin/fixture'
            target.parent.mkdir(parents=True)
            (root/'etc').mkdir()
            (root/'etc/passwd').write_bytes(b'root:x:0:0::/root:/bin/sh\n')
            data=Path('/usr/bin/true').read_bytes()
            target.write_bytes(data)
            target.chmod(0o755)
            before=target.stat()
            args=['--root',root,'--baseline',work/'trusted.json','--json']
            def report(mode,*extra):
                p=subprocess.run([sys.executable,'-I','-B',w.__file__,mode,*args,*extra],
                                 capture_output=True,timeout=30)
                self.assertIn(p.returncode,(0,1),p.stderr)
                return json.loads(p.stdout)
            self.assertTrue(report('baseline')['baseline_saved'])
            self.assertFalse(any(f['rule']=='changed' for f in report('scan')['findings']))
            target.write_bytes(data[:-1]+bytes([data[-1]^1]))
            os.utime(target,ns=(before.st_atime_ns,before.st_mtime_ns))
            for mode in ('scan','fullscan'):
                html=work/(mode+'.html')
                txt=work/(mode+'.txt')
                r=report(mode,'--output',html,'--output',txt)
                diff=next(f for f in r['findings'] if f['rule']=='changed' and f['path']=='/usr/bin/fixture')
                self.assertNotEqual(diff['before']['sha256'],diff['after']['sha256'])
                self.assertFalse(r['evidence_trust']['attested'])
                for path in (html,txt):
                    self.assertIn(r['evidence_trust']['detail'],path.read_text())
