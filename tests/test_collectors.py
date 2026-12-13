"""Simulated Linux socket dumps, process views and package manager results."""
import json
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w
from watchroot_lib import crossview as cv, packages as pkg, tools


def packet(kind,payload,flags=0,seq=1):
    return cv.NL_HEADER.pack(16+len(payload),kind,flags,seq,0)+payload


def local_record(family=socket.AF_INET):
    data=bytearray(72)
    data[0:2]=bytes([family,10])
    struct.pack_into('!HH',data,4,12345,0)
    addr='127.0.0.1' if family==socket.AF_INET else '::1'
    raw=socket.inet_pton(family,addr)
    data[8:8+len(raw)]=raw
    struct.pack_into('=I',data,68,901)
    return packet(cv.DIAG,data)


class CrossView(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.s=w.Scan(deep=True)

    def test_inet(self):
        for family,addr in [(socket.AF_INET,'127.0.0.1'),(socket.AF_INET6,'::1')]:
            data=local_record(family)+packet(cv.DONE,bytes(4))
            rows,done=cv.decode_packet(data,1,family)
            self.assertTrue(done)
            self.assertEqual(len(rows),1)
            self.assertEqual(next(iter(rows))[:4],(901,10,addr,12345))

    def test_bad_dump_never_counted(self):
        for data in (b'',b'abc',packet(cv.DONE,b'',flags=16),packet(cv.DONE,b'',seq=18),
                     packet(cv.ERROR,struct.pack('=i',-1)),local_record()[:-1]):
            with self.assertRaises((ValueError,OSError)):
                cv.decode_packet(data,1,socket.AF_INET)

    def test_only_repeat_differences(self):
        a,b=cv.repeated([({1,3},{2,4}),({1,2},{4,5})])
        self.assertEqual((a,b),({1},{4}))

    def test_current_namespace(self):
        (self.root/'tcp').touch()
        records={'socket:[901]':dict(protocol='tcp',state='listen',local=dict(ip='127.0.0.1',port=12345),
                                     peer=dict(ip='0.0.0.0',port=0))}
        rows,_=cv.decode_packet(local_record(),1,socket.AF_INET)
        with patch.object(cv,'diagnostic',return_value=rows):
            cv.network(self.s,lambda root,gap:records,self.root)
        self.assertFalse(self.s.alerts or self.s.gaps)
        with patch.object(cv,'diagnostic',return_value=set()):
            cv.network(self.s,lambda root,gap:records,self.root)
        self.assertEqual(self.s.alerts[0]['view'],'proc_only')

    def test_denied_netlink(self):
        (self.root/'tcp').touch()
        with patch.object(cv,'diagnostic',side_effect=PermissionError('restricted')):
            cv.network(self.s,lambda root,gap:{},self.root)
        self.assertTrue(self.s.gaps)
        self.assertFalse(self.s.alerts)
        self.assertEqual(self.s.limits['socket_views']['status'],'UNAVAILABLE')

    def test_zero_signal_only(self):
        with patch.object(cv.os,'kill') as probe,patch.object(cv.os,'sched_getaffinity',return_value={1}):
            self.assertFalse(cv.exists(0))
            self.assertFalse(cv.exists(-1))
            self.assertTrue(cv.exists(41))
            probe.assert_called_once_with(41,0)

    def test_cgroup_snapshot(self):
        groups=self.root/'groups'
        groups.mkdir()
        (groups/'cgroup.controllers').touch()
        (groups/'cgroup.procs').write_text('0\n3\n3\n42\n')
        proc=self.root/'proc'
        (proc/'3').mkdir(parents=True)
        with patch.object(cv,'exists',side_effect=lambda n:n==42):
            cv.processes(self.s,proc,groups)
        self.assertEqual(self.s.alerts[0]['candidates'],[dict(pid=42,source='cgroup')])

    def test_process_churn(self):
        with patch.object(cv,'pid_sample',side_effect=[
              ({(91,'10','direct')},True,0,1),({(91,'20','direct')},True,0,1)]):
            cv.processes(self.s)
        self.assertFalse(self.s.alerts)

    def test_permissions_are_not_evidence(self):
        with patch.object(cv,'pid_sample',return_value=(set(),False,10,40)):
            cv.processes(self.s)
        self.assertTrue(self.s.gaps)
        self.assertFalse(self.s.alerts)


class Packages(unittest.TestCase):
    def setUp(self):
        self.s=w.Scan(verify_packages=True)

    def test_command_safety(self):
        self.assertIn('--noscripts',pkg.VERIFY['rpm'])
        self.assertIn('--noplugins',pkg.VERIFY['rpm'])
        self.assertIn('--no-network',pkg.VERIFY['apk'])
        self.assertIn('-Qkk',pkg.VERIFY['pacman'])
        self.assertIn('--verify',pkg.VERIFY['dpkg'])
        with self.assertRaises(tools.ToolError):
            tools.executable('unrecognized-helper')

    def test_parsers(self):
        for name,line in [('rpm',b'S.5....T.   /usr/bin/test'),('dpkg',b'??5??????   /usr/bin/test'),
                          ('apk',b'U usr/bin/test'),('pacman',b'example /usr/bin/test')]:
            rows,errors=pkg.parse(name,line,b'')
            self.assertEqual((rows[0][0],errors),('/usr/bin/test',0))
        self.assertTrue(pkg.parse('dpkg',b'??5?????? c /etc/demo',b'')[0][0][2])
        self.assertTrue(pkg.parse('rpm',b'missing   c /etc/demo',b'')[0][0][2])

    def test_inventory(self):
        self.s.owned_candidates={'/usr/bin/a','/usr/bin/b'}
        self.s.startup_candidates={'/etc/systemd/system/example.service'}
        with patch.object(pkg,'choose',return_value='dpkg'),patch.object(pkg,'run',side_effect=[
                (0,b'??5?????? c /etc/test',b''),(0,b'package: /bin/a\n',b'')]):
            pkg.inspect(self.s)
        self.assertEqual({a['rule'] for a in self.s.alerts},
                         {'package_changes','unowned_program','unowned_startup'})
        self.assertFalse(self.s.gaps)
        self.assertFalse(any(a['path']=='/usr/bin/a' for a in self.s.alerts))

    def test_rpm_and_pacman_ownership(self):
        for name in ('rpm','pacman'):
            with patch.object(pkg,'run',return_value=(0,b'/bin/test\n/usr/sbin/demo\n',b'')):
                self.assertEqual(pkg.ownership(name,{'/usr/bin/test','/sbin/demo','/usr/bin/other'}),
                                 {'/usr/bin/other'})

    def test_alpine_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'installed'
            p.write_text('P:fixture\nF:usr/bin\nR:test\n')
            with patch.dict(pkg.DB,apk=(str(p),)):
                self.assertEqual(pkg.ownership('apk',{'/usr/bin/test','/bin/another'}),{'/bin/another'})

    def test_tool_error_is_partial(self):
        with patch.object(pkg,'choose',return_value='rpm'),patch.object(pkg,'run',side_effect=tools.ToolError('no tool')):
            pkg.inspect(self.s)
        self.assertTrue(self.s.gaps)
        self.assertFalse(self.s.alerts)

    def test_bad_output(self):
        with patch.object(pkg,'choose',return_value='dpkg'),patch.object(pkg,'run',return_value=(2,b'',b'untrusted data')):
            pkg.inspect(self.s)
        self.assertTrue(self.s.gaps)
        self.assertNotIn('untrusted data',json.dumps(self.s.gaps))

    def test_absent_manager(self):
        with patch.object(pkg,'choose',side_effect=tools.ToolError('not installed')):
            pkg.inspect(self.s)
        self.assertEqual(self.s.limits['package_changes']['status'],'UNAVAILABLE')
        self.assertTrue(self.s.gaps)

    def test_no_inventory_never_claims_unowned(self):
        with patch.object(pkg,'run',return_value=(0,b'',b'')):
            with self.assertRaises(tools.ToolError):
                pkg.ownership('dpkg',{'/usr/bin/demo'})
