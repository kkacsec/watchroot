import os
import socket
import unittest
from pathlib import Path
from unittest.mock import patch
import watchroot as w


class Runtime(unittest.TestCase):
    def test_loopback(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            sock.listen()
            s = w.Scan()
            with patch.object(Path,'iterdir',return_value=[Path('/proc')/str(os.getpid())]), patch.object(w.Scan,'modules'):
                s.live()
            self.assertTrue(any(x['local']==dict(ip='127.0.0.1',port=sock.getsockname()[1])
                                and x['state']=='listen' for x in s.network[0]['sockets']))
            self.assertEqual(s.counts['mapped_processes'], 1)

    def test_memory(self):
        m = w.memory(['10-20 rwxp 0 00:00 0','20-30 r-xp 0 00:01 1 /tmp/demo',
                      '30-40 rw-p 0 00:00 0','40-50 r-xp 0 00:01 2 /opt/foo (deleted)'])
        self.assertEqual(set(m), {'temporary_mapping','deleted_mapping',
                                  'writable_executable','anonymous_executable'})
        self.assertEqual(m['anonymous_executable']['count'],1)

    def test_jit(self):
        s=w.Scan()
        s.process(5,'/bin/runtime',['']*3,w.memory(['1-2 r-xp 0 00:00 0']))
        self.assertEqual(s.alerts[0]['level'],'info')

    def test_correlated(self):
        s=w.Scan()
        sock=dict(state='established',peer=dict(ip='192.0.2.1'))
        s.process(7,'/usr/bin/example',['']*3,w.memory(['1-2 r-xp 0 00:00 1 /tmp/example']),[sock])
        self.assertEqual(s.alerts[0]['level'],'high')
        s.process(8,'/bin/bash',['']*3,{},[sock])
        self.assertEqual(s.alerts[1]['level'],'medium')

    def test_ipv6(self):
        self.assertEqual(w.endpoint('00000000000000000000000000000000:01BB'),dict(ip='::',port=443))
