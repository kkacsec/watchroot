"""Read-only scanner tests with inert filesystem, process and kernel fixtures."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w
from watchroot_lib import runtime as rt, rules, tools


class Filesystem(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work=Path(tmp.name)
        self.root=self.work/'image'
        self.put('etc/passwd','root:x:0:0::/root:/bin/sh\n')

    def put(self,name,body='',mode=0o644):
        path=self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(body)
        path.chmod(mode)
        return path

    def scan(self,**kwargs):
        s=w.Scan(**kwargs)
        s.disk(str(self.root),[],False)
        return s

    def cli(self,*args,code=0):
        proc=subprocess.run([sys.executable,'-I','-B',w.__file__,'scan','--root',self.root,
                             '--json',*args],capture_output=True,text=True,timeout=12)
        self.assertEqual(proc.returncode,code,proc.stderr+proc.stdout[:200])
        return json.loads(proc.stdout) if proc.stdout else None

    def test_timer_and_service(self):
        self.put('etc/systemd/system/demo.timer','[Timer]\nOnCalendar=daily')
        self.put('etc/systemd/system/demo.service','[Service]\nExecStart=/tmp/example --key=REMOVED')
        doc=self.cli(code=1)
        self.assertEqual(len(doc['findings']),1)
        row=doc['findings'][0]
        self.assertEqual(row['rule'],'systemd_unit')
        self.assertEqual(row['timers'],['/etc/systemd/system/demo.timer'])
        self.assertNotIn('REMOVED',json.dumps(doc))

    def test_explicit_timer(self):
        self.put('etc/systemd/system/test.timer','Unit=other.service')
        self.assertEqual(self.scan().inventory['timers'],{'other.service':['/etc/systemd/system/test.timer']})

    def test_runtime_and_user_scope(self):
        self.put('run/systemd/system/demo.service','ExecStart=/tmp/sample')
        self.put('home/demo/.config/systemd/user/demo.service','ExecStart=/tmp/inert')
        (self.root/'home/demo').chmod(0o700)
        s=self.scan()
        self.assertEqual([a['rule'] for a in s.alerts],['systemd_unit']*2)
        self.assertFalse(any(path.startswith('/run/') for path in s.files))
        self.assertTrue(any('/user/demo.service' in path for path in s.files))

    def test_modern_triggers(self):
        self.put('etc/udev/rules.d/90-test.rules','RUN+="/tmp/fixture flag"')
        self.put('etc/pam.d/demo','auth optional pam_exec.so quiet /tmp/another')
        self.put('usr/lib/systemd/system-generators/demo','# harmless fixture',0o775)
        self.put('etc/update-motd.d/demo','# harmless fixture',0o775)
        self.put('etc/modules-load.d/demo.conf','example_module\n')
        s=self.scan(config={'expected_modules':['demo']})
        self.assertTrue({'device_rule','pam_exec','login_script','systemd_generator','module_autoload'}
                        <= {a['rule'] for a in s.alerts})

    def test_path_permissions(self):
        self.put('etc/environment','PATH=/opt/tools:/usr/bin')
        self.put('opt/tools/placeholder')
        (self.root/'opt/tools').chmod(0o777)
        self.assertIn('writable_search_path',[a['rule'] for a in self.scan().alerts])

    def test_world_writable_program(self):
        self.put('etc/systemd/system/example.service','ExecStart=/opt/demo')
        self.put('opt/demo','inert',0o777)
        s=self.scan()
        self.assertEqual(s.alerts[0]['level'],'high')
        self.assertIn('/opt/demo',s.refs)

    def test_user_group_and_auth(self):
        self.put('etc/group','sudo:x:27:demo\nextra:x:0:someone')
        self.put('etc/sudoers.d/sample','demo ALL=(ALL) NOPASSWD: ALL')
        self.put('root/.ssh/authorized_keys','command="example" inert',0o600)
        (self.root/'root').chmod(0o700)
        (self.root/'root/.ssh').chmod(0o700)
        s=self.scan()
        self.assertEqual(s.inventory['privileged_groups']['sudo'],['demo'])
        self.assertEqual({a['rule'] for a in s.alerts},{'privileged_group','ssh_key_policy','sudo_policy'})

    def test_legacy_baseline(self):
        self.put('etc/udev/rules.d/demo.rules','# illustrative only')
        s=self.scan()
        old={p:s.files[p] for p in s.legacy_scope}
        s.compare(old,legacy=True)
        self.assertFalse(s.alerts)
        s.compare(old)
        self.assertEqual(s.alerts[0]['rule'],'added')

    def test_file_capabilities(self):
        self.put('usr/bin/demo','fixture',0o755)
        raw=struct.pack('<IIIII',0x02000001,1<<21,0,1<<7,0)
        with patch.object(os,'getxattr',return_value=raw):
            s=self.scan()
        self.assertEqual(s.alerts[0]['capabilities'],['CAP_SYS_ADMIN','CAP_BPF'])

    def test_policy_file(self):
        data='auth optional pam_exec.so /opt/fixture'
        path=self.put('etc/pam.d/app',data)
        rule={'path':'/etc/pam.d/app','rule':'pam_exec','sha256':hashlib.sha256(data.encode()).hexdigest(),
              'reason':'Approved test helper'}
        policy=self.work/'exceptions.json'
        policy.write_text(json.dumps({'approved':[rule]}))
        doc=self.cli('--exceptions',policy)
        self.assertFalse(doc['findings'])
        self.assertEqual(doc['approved'][0]['approval'],rule['reason'])
        path.write_text(data+' changed')
        second=self.cli('--exceptions',policy)
        self.assertFalse(second['approved'])
        self.assertEqual(second['findings'][0]['rule'],'pam_exec')

    def test_unacceptable_exceptions(self):
        for rule in ('family_hash','known_path','process','package_changes','webshell'):
            path=self.put('policy.json',json.dumps({'approved':[dict(rule=rule,path='/etc/file',
                    sha256='a'*64,reason='test')]}))
            with self.assertRaises(ValueError):
                rules.load_policy(path)

    def test_deep_offline_isolation(self):
        doc=self.cli('--deep')
        self.assertIn('recent_change',[a['rule'] for a in doc['findings']])
        self.assertIsNone(doc['kernel']['running'])
        self.assertTrue('Process and socket cross-view' in doc['skipped_sections'])
        self.assertIsNone(self.cli('--verify-packages',code=2))
        self.assertIsNone(self.cli('--recent-days','7',code=2))

    def test_same_bytes_unsafe_permissions_still_reported(self):
        s=w.Scan(config={'approved':[dict(path='/a',rule='sudo_policy',sha256='a'*64,reason='demo')]})
        s.digests['/a']='a'*64
        s.unsafe.add('/a')
        s.alert('medium','sudo_policy','/a')
        rules.apply_policy(s)
        self.assertEqual(len(s.alerts),1)


class Kernel(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.scan=w.Scan(deep=True)

    def put(self,name,value):
        path=self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(value)
        return path

    def test_kernel_signals(self):
        self.put('proc/sys/kernel/tainted',str((1<<13)|1))
        self.put('sys/kernel/security/lockdown','none [integrity] confidentiality')
        self.put('sys/module/module/parameters/sig_enforce','Y')
        rt.integrity(self.scan,self.root)
        self.assertEqual(self.scan.inventory['signature_enforcement'],'enforced')
        self.assertEqual(self.scan.inventory['kernel_lockdown'],'integrity')
        self.assertIn('unsigned module',self.scan.alerts[0]['flags'])
        self.assertEqual(self.scan.alerts[0]['level'],'info')

    def test_missing_controls_not_clean(self):
        rt.integrity(self.scan,self.root)
        self.assertEqual(self.scan.limits['kernel_lockdown']['status'],'UNAVAILABLE')

    def test_taint_bounds(self):
        self.assertIn('unknown bit 31',rt.taint(1<<31))
        for value in (-1,1<<65):
            with self.assertRaises(ValueError):
                rt.taint(value)

    def test_expected_modules(self):
        self.put('sys/module/test_module/initstate','live')
        path=self.put('proc/modules','test_module 0')
        s=w.Scan(config={'expected_modules':['test-module']})
        s.modules(path,self.root/'sys/module')
        self.assertFalse(s.alerts)
        s=w.Scan(config={'expected_modules':[]})
        s.modules(path,self.root/'sys/module')
        self.assertEqual(s.alerts[0]['modules'],['test_module'])

    def test_tracing(self):
        self.put('sys/kernel/tracing/enabled_functions','tcp4_seq_show (1)\nunrelated (1)')
        self.put('sys/kernel/debug/kprobes/list','0000000000000000 k __x64_sys_getdents64+0x0')
        rt.trace(self.scan,self.root)
        self.assertEqual([a['functions'] for a in self.scan.alerts],[['tcp4_seq_show'],['__x64_sys_getdents64']])
        self.assertTrue(all(a['level']=='info' for a in self.scan.alerts))

    def test_isolation(self):
        self.put('.dockerenv','')
        self.put('sys/class/dmi/id/product_name','VirtualBox')
        self.assertEqual(len(rt.isolation(self.root)),2)

    def test_bpftool_readonly(self):
        responses={'prog':[{'id':11,'name':'audit','tag':'a'*16,'type':'kprobe',
                            'pinned':['/sys/fs/bpf/demo'],'secret':'discard me'}],
                   'map':[{'type':'hash','id':14}],'link':[{'id':15,'prog_id':11}],'perf':[]}
        def tool(args,**kwargs):
            self.assertIn('--nomount',args)
            self.assertIn('-j',args)
            if 'dump' in args:
                self.assertEqual(args[-5:],['prog','dump','xlated','id','11'])
                return 0,b'[{"operation":"call bpf_probe_write_user#36"}]',b''
            self.assertEqual(args[-1],'show')
            return 0,json.dumps(responses[args[-2]]).encode(),b''
        with patch.object(rt,'run',side_effect=tool):
            rt.bpf(self.scan)
        self.assertFalse(self.scan.gaps)
        self.assertEqual(self.scan.counts['bpf_maps'],1)
        self.assertEqual(self.scan.alerts[-1]['helpers'],['bpf_probe_write_user'])
        self.assertNotIn('discard me',json.dumps(self.scan.inventory))
        self.assertNotIn('#36',json.dumps(self.scan.inventory))

    def test_missing_bpftool(self):
        with patch.object(rt,'run',side_effect=tools.ToolError('missing tool')):
            rt.bpf(self.scan)
        self.assertEqual(self.scan.limits['bpf_helpers']['status'],'UNAVAILABLE')
        self.assertTrue(self.scan.gaps)

    def test_known_program_tag(self):
        scan=w.Scan(config={'expected_bpf_tags':['a'*16]})
        with patch.object(rt,'bpf_rows',side_effect=[[{'type':'tracepoint','id':12,'tag':'a'*16}],[],[],[]]),\
             patch.object(rt,'run',return_value=(0,b'[{"operation":"exit"}]',b'')):
            rt.bpf(scan)
        self.assertFalse(scan.alerts)
        self.assertEqual(scan.counts['helper_inspections'],1)


class Correlation(unittest.TestCase):
    def test_redact(self):
        data=rt.loader(b'GITHUB_TOKEN=do-not-log\0LD_PRELOAD=/tmp/test.so\0LD_AUDIT=/opt/path.so\0')
        self.assertEqual(data,{'LD_PRELOAD':'unusual location','LD_AUDIT':'set'})
        self.assertNotIn('/tmp',str(data))

    def test_process_metadata(self):
        fields=rt.status('Tgid:\\t1\nUid: 0 42 43 44\nTracerPid: 12\nCapEff: 0000008000000000')
        self.assertEqual((fields['uid'],fields['tracer'],fields['caps']),(42,12,['CAP_BPF']))
        self.assertTrue(rt.ring('pos: 0\nSqMask:\t0xff\n'))
        self.assertFalse(rt.ring('pos: 0\nflags: 02'))

    def test_one_correlated_record(self):
        s=w.Scan()
        s.targets['/tmp/example']={('/etc/systemd/system/sample.service','systemd_unit',2)}
        s.file_findings['/tmp/example']={'temporary_program'}
        context=dict(uid=1234,caps=['CAP_SYS_ADMIN'],tracer=24,different=['mnt'],rings=1,loader={'LD_PRELOAD':'set'})
        s.process(12,'/tmp/example',['']*3,{'temporary_mapping':{}},
                  [dict(state='listen',local={'ip':'0.0.0.0'})],context)
        self.assertEqual(len(s.alerts),1)
        a=s.alerts[0]
        self.assertEqual(a['level'],'high')
        self.assertEqual(a['file_findings'],['temporary_program'])
        self.assertIn('capabilities',a['related_tests'])
        self.assertTrue(a['startup_files'])
        self.assertIn((11,w.SOCKET_TEST),w.finding_keys(a))

    def test_normal_container(self):
        s=w.Scan()
        s.process(11,'/usr/bin/test',['']*3,context=dict(uid=1001,caps=['CAP_SYS_ADMIN'],
                    different=['user','mnt'],rings=1))
        self.assertFalse(s.alerts)

    def test_tracing_alone_is_informational(self):
        s=w.Scan()
        s.process(11,'/usr/bin/demo',['']*3,context=dict(tracer=12))
        self.assertEqual(s.alerts[0]['level'],'info')

    def test_user_library(self):
        self.assertIn('user_library',w.memory(['1-2 r-xp 0 00:01 1 /home/me/.local/lib/demo.so']))
