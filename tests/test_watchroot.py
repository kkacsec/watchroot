import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import watchroot as w


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/'host'
        self.ref = self.root.parent/'ref'
        self.put('etc/passwd', b'root:x:0:0::/:/bin/sh\n')

    def put(self, name, data):
        path = self.root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def cli(self, *args, status=0):
        r = subprocess.run([sys.executable, '-I', '-B', w.__file__, *args,
                            '--root', self.root, '--json'], text=True, capture_output=True, timeout=10)
        self.assertEqual(r.returncode, status, r.stderr+r.stdout[:500])
        return json.loads(r.stdout) if r.stdout else None

    def test_quiet(self):
        self.put('etc/cron.d/example', b'# /tmp/comment\n')
        self.assertFalse(self.cli('scan')['live'])

    def test_integrity(self):
        self.put('usr/bin/a', b'A')
        self.put('usr/bin/b', b'B')
        self.cli('baseline','--baseline',self.ref)
        self.assertEqual(self.ref.stat().st_mode & 0o777, 0o600)
        self.put('usr/bin/a', b'C')
        (self.root/'usr/bin/b').unlink()
        self.put('home/guest/.ssh/authorized_keys', b'dummy')
        # Keep the baseline fixture private so only integrity changes are expected.
        (self.root/'home/guest').chmod(0o750)
        (self.root/'home/guest/.ssh').chmod(0o700)
        self.put('tmp/volatile', b'x')
        r = self.cli('scan','--baseline',self.ref,status=1)
        self.assertCountEqual([x['rule'] for x in r['findings']], ['added','changed','missing_or_unreadable'])
        data = self.ref.read_bytes()
        self.cli('baseline','--baseline',self.ref,status=2)
        self.assertEqual(data, self.ref.read_bytes())

    def test_hash(self):
        self.put('opt/sample', b'inert')
        self.ref.write_text(hashlib.sha256(b'inert').hexdigest())
        r = self.cli('scan','--hashes',self.ref,'--extra','/opt',status=1)
        self.assertEqual(r['findings'][0]['rule'],'hash_match')

    def test_special(self):
        os.mkfifo(self.root/'etc/pipe')
        (self.root/'etc/cron.d').symlink_to(self.root.parent)
        r = self.cli('scan','--extra','/etc',status=2)
        self.assertEqual(r['counts']['special'],1)
        self.assertEqual(r['gaps'][0][0],'/etc/cron.d')

    def test_escape(self):
        (self.root/'usr').symlink_to(self.root.parent)
        self.assertTrue(self.cli('baseline','--baseline', self.ref,status=2)['gaps'])
        self.assertFalse(self.ref.exists())
        self.cli('scan','--extra','/../etc',status=2)

    def test_large(self):
        with self.put('tmp/large',b'').open('wb') as f:
            f.truncate(w.LIMIT+1)
        self.assertTrue(self.cli('scan',status=2)['gaps'])

    def test_linked_evidence(self):
        self.put('etc/systemd/system/test.service', b'ExecStart=/tmp/inert')
        self.put('tmp/inert',b'\x7fELFfake')
        s=w.Scan()
        s.disk(str(self.root),[],False)
        s.process(42,'/tmp/inert', ['']*3)
        self.assertEqual(s.alerts[-1]['level'],'high')
        self.assertTrue(s.alerts[-1]['startup_files'])
        self.assertIn('temporary_program',[a['rule'] for a in s.alerts])

    def test_live_reader(self):
        pid=Path('/proc')/str(os.getpid())
        with patch.object(Path,'iterdir',return_value=[pid]), patch.object(w.Scan,'modules'), \
                patch.object(w.c2,'load',return_value=({'ips':1,'domains':0,'active':1,'status':'ready'},
                                                        {'192.0.2.1':{'confidence':'medium'}})):
            s=w.Scan()
            s.live()
            self.assertEqual(s.counts['processes'],1)
            self.assertFalse(s.gaps)

    def test_process(self):
        s=w.Scan()
        s.process(11,'/bin/bash',['socket:[1]']*3)
        self.assertEqual(s.alerts[0]['level'],'high')
        self.assertTrue(w.proc_signals('/memfd:example (deleted)', ['']*3))
        self.assertTrue(w.proc_signals('/bin/foo (deleted)', ['']*3))
        self.assertFalse(w.proc_signals('/usr/bin/bash',['']*3))

    def test_modules(self):
        listing = self.put('proc/modules', bytes([10]).join([b'alpha 0', b'beta 0']))
        self.put('sys/module/alpha/initstate', b'live')
        self.put('sys/module/gamma/initstate', b'live')
        self.put('sys/module/builtin/version', b'1')
        s=w.Scan()
        s.modules(listing, self.root/'sys/module')
        self.assertCountEqual([a['view'] for a in s.alerts],['proc_only','sys_dynamic_only'])

    def test_preload(self):
        self.put('etc/ld.so.preload',b'/usr/lib/example.so')
        self.assertEqual(self.cli('scan',status=1)['findings'][0]['rule'],'global_preload')

    def test_invalid_inputs(self):
        self.ref.write_text('{}')
        self.cli('scan','--baseline',self.ref,status=2)
        self.cli('scan','--hashes',self.ref,status=2)
        self.assertTrue(self.cli('scan','--extra','/absent',status=2)['gaps'])


if __name__ == '__main__':
    unittest.main()
