"""Scope, accuracy and progress assertions with inert observations."""
import errno
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import watchroot as w
from watchroot_lib import evidence, kernel_ids, packages, runtime


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Progress(unittest.TestCase):
    def make(self,**kwargs):
        self.now=0
        return w.Monitor(clock=lambda:self.now,stream=Terminal(),**kwargs)

    def test_estimate_all_modes(self):
        for live in (True,False):
            for deep in (True,False):
                for full in (True,False):
                    for packages_enabled in (True,False) if live else (False,):
                        m=self.make(live=live,deep=deep,full=full,packages=packages_enabled)
                        m.stage("Files",1000,dict(files=20,bytes_read=400))
                        self.assertIn('Estimating',m.stream.getvalue())
                        self.now=2
                        percent,left=m.estimate(self.now)
                        self.assertLess(percent,100)
                        self.assertGreaterEqual(left,3)
                        if packages_enabled:
                            self.assertGreater(left,50)
                        self.assertIn("ETA",m.line(self.now))

    def test_offline_tree_uses_bounded_fraction(self):
        m=self.make(full=True)
        m.stage('Files',counts={'bytes_read':200,'files':2})
        iterator=m.entries(iter('abcd'))
        next(iterator)
        next(iterator)
        self.now=2
        self.assertIn('ETA',m.line(self.now))
        self.assertAlmostEqual(m.estimate(self.now)[1],6.2)

    def test_live_deep_eta_includes_packages(self):
        m=self.make(live=True,deep=True,packages=True)
        m.stage('eBPF')
        m.step(9,13)
        self.now=3
        self.assertGreater(m.estimate(self.now)[1],50)
        self.assertLessEqual(len(m.line(self.now,36)),36)
        m.stage("Package checks")
        self.now=5
        self.assertIn('ETA',m.line(self.now))
        self.now=64
        self.assertIn('Estimating',m.line(self.now))

    def test_quiet_pipe(self):
        stream=io.StringIO()
        with w.Monitor(stream=stream) as monitor:
            monitor.stage('Files')
            monitor.finish()
        self.assertEqual(stream.getvalue(),'')
        self.assertIsNone(monitor.thread)

    def test_stalled_work(self):
        monitor=self.make(live=True)
        monitor.stage("Processes",100)
        monitor.step(5)
        self.now=2
        self.assertIn("ETA",monitor.line(2))
        self.assertIn("Estimating",monitor.line(15))

    def test_interrupted(self):
        m=self.make(live=True,packages=True)
        with self.assertRaises(KeyboardInterrupt):
            with m:
                m.stage('Package checks')
                raise KeyboardInterrupt
        self.assertFalse(m.thread.is_alive())
        self.assertNotIn("finished",m.stream.getvalue())

    def test_tick_during_blocking_tool(self):
        with w.Monitor(stream=Terminal(),live=True,deep=True,packages=True) as m:
            m.stage("Package checks")
            time.sleep(1.2)
            m.finish()
        self.assertIn('ETA',m.stream.getvalue())
        self.assertIn('finished',m.stream.getvalue())


class Quality(unittest.TestCase):
    def test_important_changes_and_grouping(self):
        diff=[(f'/usr/share/man/foo.{i}','missing',False) for i in range(300)]
        diff += [('/etc/pam.d/demo','??5??????',True),('/usr/bin/demo','??5??????',False),
                 ('/usr/share/man/changed','??5??????',False),('/usr/share/doc/manual','missing',False)]
        findings=[]
        for rows in (diff,list(reversed(diff))):
            s=w.Scan()
            packages.summarize(s,'dpkg',rows)
            self.assertFalse(s.gaps)
            self.assertEqual(s.counts['package_grouped'],301)
            self.assertEqual(s.counts['package_displayed'],3)
            self.assertEqual(s.counts['package_omitted'],0)
            paths=[item['path'] for item in s.alerts]
            self.assertIn('/usr/bin/demo',paths)
            self.assertIn('/etc/pam.d/demo',paths)
            self.assertIn('/usr/share/man/changed',paths)
            findings.append(s.alerts)
        self.assertEqual(*findings)

    def test_limit_is_not_a_gap(self):
        s=w.Scan()
        packages.summarize(s,'rpm',[('/etc/pam.d/'+str(i),'changed',True) for i in range(302)]+
                           [('/srv/unusual','changed',False)])
        self.assertEqual(s.counts['package_omitted'],53)
        self.assertEqual(s.alerts[-1]['level'],'medium')
        self.assertFalse(s.gaps)

    def test_loopback_and_other_destinations(self):
        for host in (b'localhost',b'127.0.0.1',b'::1',b'[::1]'):
            self.assertEqual(evidence.tcp(b'if echo >& /dev/tcp/'+host+b'/80')[0],'info')
        for host in (b'example.org',b'127.0.0.1.example.org',b'$TARGET'):
            self.assertEqual(evidence.tcp(b'echo >& /dev/tcp/'+host+b'/80')[0],'medium')
        self.assertEqual(evidence.tcp(b'sh -i [placeholder] 2>&1 [placeholder] /dev/tcp/localhost/80')[0],'high')

    def test_shared_home(self):
        owner=os.getuid()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'etc').mkdir()
            (root/'home/box/.ssh').mkdir(parents=True,mode=0o700)
            (root/'home/box').chmod(0o700)
            lines=[f'one:x:{owner}:4::/home/box:/bin/false\n',f'two:x:{owner+1}:5::/home/box:/bin/false\n']
            for text in (lines,lines[::-1]):
                (root/'etc/passwd').write_text(''.join(text))
                s=w.Scan()
                s.disk(td,[],False)
                self.assertEqual(s.home_owners['/home/box'],{owner,owner+1})
                self.assertEqual(s.inventory["shared_homes"][0]["uids"],[owner,owner+1])
                self.assertFalse([x for x in s.alerts if x['rule'] in ('home_permissions','ssh_permissions')])
            (root/'etc/passwd').write_text(lines[1])
            (root/'home/box/.ssh').chmod(0o777)
            s=w.Scan()
            s.disk(td,[],False)
            self.assertIn('home_permissions',[x['rule'] for x in s.alerts])
            self.assertIn('high',[x['level'] for x in s.alerts if x['rule']=='ssh_permissions'])

    def test_matching_workers_and_outlier(self):
        s=w.Scan()
        for pid in range(20):
            ctx=dict(uid=22,exe_id=[1,33],start=pid,rings=2)
            s.process(pid,'/opt/example',[""]*3,{'anonymous_executable':{'count':1}},context=ctx)
        s.alerts[-1]['level']='high'
        evidence.summarize(s)
        self.assertEqual(len(s.alerts),2)
        self.assertEqual(s.alerts[0]['workers'],19)
        self.assertEqual(len(s.inventory['worker_groups'][0]),19)
        self.assertEqual(s.alerts[1]['pid'],19)

    def test_ring_metrics_and_gap(self):
        s=w.Scan(deep=True)
        for pid,num in enumerate([0,2,1]):
            runtime.record(s,pid,'/usr/bin/test',dict(different=[],caps=[],rings=num))
        self.assertEqual((s.counts['io_uring_handles'],s.counts['ring_processes']),(3,2))
        self.assertFalse(runtime.ring('unsupported: 1'))
        self.assertTrue(runtime.ring('SqMask: 1'))
        s.problem('io_uring','fdinfo','unknown format')
        self.assertIn((4,'io_uring'),s.incomplete)

    def test_grouped_gap_counts(self):
        groups=evidence.grouped_gaps([(str(i),'[Errno 13] Permission denied: '+str(i)) for i in range(10)])
        self.assertEqual((len(groups),groups[0]['count'],len(groups[0]['paths'])),(1,10,4))

    def test_marker_alone(self):
        s=w.Scan()
        evidence.web(s,'/var/www/note.php',b'X-ARTX-KEY: do-not-record','f'*64,None)
        self.assertFalse(s.alerts)
        evidence.web(s,'/var/www/site.php',b'X-ARTX-KEY: do-not-record\nexec(','f'*64,None)
        self.assertEqual(s.alerts[0]['rule'],'web_agent_marker')
        self.assertNotIn('do-not-record',json.dumps(s.alerts))

    def test_cluster_requires_corroboration(self):
        for match in (False,True):
            s=w.Scan()
            for n in range(3):
                evidence.web(s,f'/var/www/file1234567{n}.jsp',b'ordinary',str(n),match and n==2)
            evidence.finish_web(s)
            self.assertEqual(len(s.alerts),int(match))

    def test_hash_without_execution(self):
        for digest in evidence.ZQAGENT:
            s=w.Scan()
            s.inspect('/srv/inert',b'',dict(sha256=digest,mode=0o600),False)
            self.assertEqual(s.alerts[0]['family'],'ZQAgent')
            self.assertIn("cannot establish execution",s.alerts[0]['review'])


class Kernel(unittest.TestCase):
    def test_empty_denied_and_unsupported(self):
        for code,reason in [(errno.ENOENT,''),(errno.EPERM,'permission denied'),(errno.EINVAL,'unsupported kernel interface')]:
            def end(pid):
                raise OSError(code,'test')
            self.assertEqual(kernel_ids.enumerate_ids(end,time.monotonic()+2),([],reason))

    def test_bounded_and_inconsistent(self):
        self.assertEqual(kernel_ids.enumerate_ids(lambda n:n+1,0)[0],[])
        def repeated(n):
            return 7
        self.assertIn("unstable",kernel_ids.enumerate_ids(repeated,time.monotonic()+2)[1])

    def test_id_only_coverage(self):
        s=w.Scan(deep=True)
        with patch.object(kernel_ids,'probe',return_value={k:([1,4],'') for k in kernel_ids.COMMANDS}):
            kernel_ids.fallback(s,"fixture")
        self.assertEqual(s.counts['bpf_maps'],2)
        self.assertTrue(s.gaps)
        self.assertEqual({name for group,name in s.incomplete if group==13},{'bpf_helpers','bpf_attachments'})
        self.assertEqual(s.inventory['bpf_links'],[{'id':1},{'id':4}])
