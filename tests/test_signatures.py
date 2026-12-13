import os
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import sys
import watchroot as w


class Signatures(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.put('etc/passwd', b'root:x:0:0::/:/bin/sh')

    def put(self, path, data):
        file=self.root/path
        file.parent.mkdir(parents=True,exist_ok=True)
        file.write_bytes(data)

    def test_paths(self):
        self.put('usr/lib/.kinetic',b'')
        self.put('usr/lib/.sso',b'')
        (self.root/'lib').symlink_to('usr/lib')
        scan=w.Scan()
        scan.disk(str(self.root),[],False)
        self.assertEqual({a['family'] for a in scan.alerts},{'Balaur Rootkit','Dica-Kit Rootkit'})
        self.assertFalse(scan.gaps)

    def test_db(self):
        self.assertEqual(len(w.FAMILIES),98)
        self.assertEqual(len(set(w.FAMILIES.values())),11)
        for digest in w.FAMILIES:
            self.assertRegex(digest,'^[a-f0-9]{64}$')
        self.assertEqual(len(w.ARTIFACTS),99)
        for path in w.ARTIFACTS:
            self.assertNotIn('..',path.split('/'))

    def test_lookup(self):
        self.put('srv/www/inert',b'fixture')
        scan=w.Scan()
        with patch.dict(w.FAMILIES,{hashlib.sha256(b'fixture').hexdigest():'Fixture'}):
            scan.disk(str(self.root),[],False)
        self.assertEqual(scan.alerts[0]['family'],'Fixture')

    def test_web(self):
        for suffix,fragment in [('jpg',b'<?php eval(base64_decode('),
                                ('php',b'passthru($_POST['),
                                ('jsp',b'.exec(request.getParameter'),
                                ('asp',b'Execute Request('),
                                ('py',b'os.system(request.args')]:
            self.assertEqual(w.web_match('sample.'+suffix,b'\n'+fragment)[1],2)
        self.assertIsNone(w.web_match('ok.php',b'echo htmlspecialchars($_GET['))

    def test_report(self):
        self.put('var/www/app.php',b'\nassert($_REQUEST[')
        self.put('etc/khubd.p2/.p2rc',b'')
        res=subprocess.run([sys.executable,'-I','-B',w.__file__,'scan','--root',self.root],
                           text=True,capture_output=True,timeout=10)
        self.assertEqual(res.returncode,1,res.stderr)
        self.assertIn('Phalanx2',res.stdout)
        self.assertIn('line 2',res.stdout)
        for name in ('Processes and memory','Network connections','Process and socket cross-view',
                     'Kernel modules and integrity','eBPF and tracing interfaces',
                     'Capabilities and namespaces','Package verification','Baseline changes'):
            self.assertIn(name+'   skipped',res.stdout)
        offsets=[res.stdout.index(title) for title in w.SECTIONS]
        self.assertEqual(offsets,sorted(offsets))
