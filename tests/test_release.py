import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import watchroot as w


class Release(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.file=self.root/'test.json'
        self.db=w.read_signatures(w.DEFAULT_DB)

    def test_bad_path(self):
        for path in ('/../escape','relative','/abc//def','/dir/.'):
            self.db['paths']={path:'Test'}
            self.file.write_text(json.dumps(self.db))
            with self.assertRaises(ValueError):
                w.read_signatures(self.file)

    def test_duplicate(self):
        self.file.write_text('{"revision":1,'+json.dumps(self.db)[1:])
        with self.assertRaises(ValueError):
            w.read_signatures(self.file)

    def test_bad_hash(self):
        self.db['sha256']={'a'*63:'Test'}
        self.file.write_text(json.dumps(self.db))
        with self.assertRaises(ValueError):
            w.read_signatures(self.file)

    def test_report(self):
        self.db.update(revision=2,paths={'/etc/passwd':'Demo'})
        self.file.write_text(json.dumps(self.db))
        (self.root/'etc').mkdir()
        (self.root/'etc/passwd').write_text('root:x:0:0::/:/bin/sh')
        args=[sys.executable,'-I','-B',w.__file__,'scan','--root',self.root,'--signatures',self.file]
        r=subprocess.run(args,capture_output=True,text=True)
        self.assertNotIn('\x1b',r.stdout)
        self.assertIn('SCAN SUMMARY',r.stdout)
        doc=json.loads(subprocess.run(args+['--json'],capture_output=True,text=True).stdout)
        self.assertEqual(doc['revision'],2)
        self.assertEqual(doc['checks'][0]['status'],'WARNING')
        self.assertEqual(doc['totals']['medium'],1)
