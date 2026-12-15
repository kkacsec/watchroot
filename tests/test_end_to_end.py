"""Integration boundaries with a simulated Linux image and the test process itself."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w


class Combined(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/'etc').mkdir()
        (self.root/'etc/passwd').write_text('root:x:0:0::/root:/bin/sh\n')
        (self.root/'sys/module').mkdir(parents=True)
        (self.root/'proc').mkdir()
        (self.root/'proc/modules').write_text('')
        self.args=['watchroot.py','scan','--update','--deep','--verify-packages','--json']
        for suffix in ('txt','json','html'):
            self.args.extend(['--output',str(self.root/('report.'+suffix))])

    def invoke(self,restricted=False):
        root=self.root
        disk=w.Scan.disk
        modules=w.Scan.modules
        original=Path.iterdir
        self_process=Path('/proc')/str(os.getpid())
        def walk(s,_,extra,building):
            return disk(s,str(root),extra,building)
        def module_fixture(s):
            return modules(s, root/'proc/modules',root/'sys/module')
        def proc(path):
            return iter([self_process]) if path==Path('/proc') else original(path)
        def comparison(s,connections):
            if restricted:
                s.problem('socket_views','socket diagnostics','access denied')
                s.note('socket_views','UNAVAILABLE','access denied')
            else:
                s.note('socket_views','NO MATCH','two test snapshots')
        def inspect(s):
            s.inventory['package_manager']='dpkg'
        context=dict(uid=42,tracer=0,caps=['CAP_SYS_ADMIN'],different=['mnt'],rings=0,
                     loader={'LD_PRELOAD':'unusual location'})
        with contextlib.ExitStack() as stack:
            for mock in (patch.object(w.sys,'argv',self.args),
                         patch.object(w.feed,'update',return_value=dict(status='current',revision=1)),
                         patch.object(w.releases,'check',return_value=dict(status='unavailable',
                             installed=w.VERSION,cached=False,detail='Offline fixture.')),
                         patch.object(w.c2,'load',return_value=({'ips':1,'domains':0,'active':1,'status':'ready'},
                             {'192.0.2.1':{'confidence':'medium'}})),
                         patch.object(w.packages,'choose',return_value='dpkg'),
                         patch.object(w.tools,'executable',return_value='/usr/bin/fixture'),
                         patch.object(w.Scan,'disk',walk),patch.object(w.Scan,'modules',module_fixture),
                         patch.object(Path,'iterdir',proc),patch.object(w.runtime,'observe',return_value=context),
                         patch.object(w.runtime,'integrity'),patch.object(w.runtime,'isolation',return_value=[]),
                         patch.object(w.cross,'processes'),patch.object(w.cross,'network',comparison),
                         patch.object(w.runtime,'trace'),patch.object(w.runtime,'bpf'),
                         patch.object(w.packages,'inspect',inspect)):
                stack.enter_context(mock)
            stdout=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            result=w.main()
        doc=json.loads(stdout.getvalue())
        self.assertEqual(json.loads((root/'report.json').read_text()),doc)
        self.assertEqual(doc['exit'],result)
        self.assertEqual(doc['inventory']['package_manager'],'dpkg')
        self.assertEqual(doc['counts']['processes'],1)
        self.assertEqual(doc['totals']['high'],1)
        self.assertTrue(doc['verify_packages'] and doc['deep'])
        for suffix in ('txt','html'):
            output=(root/('report.'+suffix)).read_text()
            self.assertIn('CAP_SYS_ADMIN',output)
            self.assertIn('eBPF and tracing interfaces',output)
            if restricted:
                self.assertIn('UNAVAILABLE',output)
        return doc

    def test_full_command(self):
        self.assertEqual(self.invoke()['exit'],1)

    def test_high_and_gap(self):
        doc=self.invoke(restricted=True)
        self.assertEqual(doc['exit'],2)
        self.assertEqual(doc['assessment'],'HIGH')
        self.assertTrue(any(row['test']=='socket_views' and row['incomplete'] for row in doc['checks']))
