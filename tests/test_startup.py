"""Startup messages and precedence. All live collection is simulated."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import watchroot as w
from tests.test_hardening import Fixture


class ProbeTests(unittest.TestCase):
    def test_standard_has_no_optional_helpers(self):
        with patch.object(w.packages,'choose') as choose, patch.object(w.tools,'executable') as probe:
            self.assertEqual(w.preflight(False,False),[])
            choose.assert_not_called()
            probe.assert_not_called()

    def test_only_selected_package_tools(self):
        for manager,names in [('dpkg',['dpkg','dpkg-query']),('apk',['apk']),
                              ('rpm',['rpm']),('pacman',['pacman'])]:
            with self.subTest(manager=manager),patch.object(w.packages,'choose',return_value=manager), \
                 patch.object(w.tools,'executable',side_effect=w.tools.ToolMissing('absent')) as probe:
                warnings=w.preflight(False,True)
                self.assertEqual([x['tool'] for x in warnings],names)
                self.assertEqual(probe.call_count,len(names))
                self.assertTrue(all(x['status']=='missing' for x in warnings))
                if manager=='apk':
                    self.assertNotIn('ownership',warnings[0]['message'])

    def test_missing_bpftool_and_dpkg_query_together(self):
        def probe(name):
            if name!='dpkg':
                raise w.tools.ToolMissing('absent')
            return '/usr/bin/dpkg'
        with patch.object(w.packages,'choose',return_value='dpkg'),patch.object(w.tools,'executable',probe):
            warnings=w.preflight(True,True)
        self.assertEqual([x['tool'] for x in warnings],['bpftool','dpkg-query'])
        self.assertIn('5 eBPF checks',warnings[0]['message'])
        self.assertIn('ownership',warnings[1]['message'])

    def test_available_helpers_never_executed_by_probe(self):
        with patch.object(w.packages,'choose',return_value='rpm'), \
             patch.object(w.tools,'executable',return_value='/usr/bin/fixture'), \
             patch.object(w.tools.subprocess,'Popen') as launch:
            self.assertFalse(w.preflight(True,True))
            launch.assert_not_called()

    def test_database_issue_is_not_an_install_request(self):
        with patch.object(w.packages,'choose',side_effect=w.tools.ToolError('ambiguous')):
            issues=w.preflight(False,True)
        self.assertIsNone(issues[0]['tool'])
        self.assertIn('database',issues[0]['message'])
        self.assertNotIn('Install',issues[0]['message'])

    def test_unavailable_is_distinct_from_missing(self):
        for error in (PermissionError('denied'),w.tools.ToolError('untrusted')):
            with patch.object(w.tools,'executable',side_effect=error):
                issues=w.preflight(True,False)
            self.assertEqual(issues[0]['status'],'unavailable')
            self.assertNotIn('Install',issues[0]['message'])
            self.assertIn('permissions',issues[0]['message'])

    def test_mandatory_verification_fails_closed(self):
        config={'public_key':'test-only'}
        for error,text in ((FileNotFoundError(),'Install OpenSSL 3+'),(PermissionError(),'permissions')):
            with patch.object(w.feed.subprocess,'run',side_effect=error):
                with self.assertRaisesRegex(ValueError,text):
                    w.feed.verify(config,'0'*64,base64.b64encode(bytes(64)).decode())


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Startup(Fixture):
    def invoke(self, *args, machine=False):
        os.utime(self.root/"etc/passwd",(1,1))
        original=w.Scan.disk
        def redirected(scan,root,extra,building):
            return original(scan,str(self.root),extra,building)
        command=['watchroot.py','scan',*args]
        if machine:
            command.append('--json')
        stderr=Terminal()
        stdout=io.StringIO() if machine else stderr
        with patch.object(w.sys,'argv',command),patch.object(w.Scan,'disk',redirected), \
             patch.object(w.Scan,'live',w.runtime.bpf),patch('watchroot_lib.kernel_ids.probe',return_value={}),patch.object(w.tools,'SYSTEM',str(self.work)), \
             patch.dict(os.environ,NO_COLOR='1'),contextlib.redirect_stdout(stdout), \
             contextlib.redirect_stderr(stderr):
            self.assertEqual(w.main(),2)
        return stdout.getvalue(),stderr.getvalue()

    def test_banner_before_progress_and_report(self):
        output,_=self.invoke('--deep','--output',str(self.work/'check.txt'),'--output',str(self.work/'check.html'))
        self.assertTrue(output.startswith(w.reports.BRAND))
        self.assertLess(output.index('at your own risk'),output.index('WARNING'))
        self.assertLess(output.index('Install bpftool'),output.index('[1/3]'))
        self.assertEqual(output.count(w.reports.ORGANIZATION),1)
        self.assertEqual(output.count('Install bpftool'),1)
        self.assertNotIn('\x1b',output)
        for name in ('check.html','check.txt'):
            report=(self.work/name).read_text()
            self.assertIn(w.reports.WEBSITE,report)
            self.assertIn(w.reports.DISCLAIMER,report)
            self.assertLess(report.index('Install bpftool'),report.index('Known rootkit and worm paths'))
            self.assertEqual(report.count(w.reports.ORGANIZATION),1)
            self.assertNotIn('[1/3]',report)

    def test_json_is_parseable_with_startup_warnings(self):
        output,stderr=self.invoke('--deep','--output',str(self.work/'report.json'),machine=True)
        self.assertLess(stderr.index('Install bpftool'),stderr.index('[1/3]'))
        report=json.loads(output)
        self.assertEqual(report,json.loads((self.work/'report.json').read_text()))
        self.assertEqual(report['organization'],'AC Information Security')
        self.assertEqual(report['website'],'https://www.acsecurity.eu')
        self.assertEqual([x['tool'] for x in report['tool_warnings']],['bpftool'])
        self.assertEqual(len(report['gaps']),1)
        self.assertEqual(report['assessment'],'PARTIAL')
        self.assertFalse(report['findings'])

    def test_offline_image_no_live_tool_warning(self):
        proc=self.cli('--deep')
        self.assertTrue(proc.stdout.startswith(w.reports.BRAND))
        self.assertNotIn('Install bpftool',proc.stdout)
        self.assertEqual(json.loads(self.cli('--deep','--json').stdout)['tool_warnings'],[])

    def test_present_non_executable_helper(self):
        blocked=self.work/'bpftool'
        blocked.touch(mode=0o600)
        with patch.object(w.tools,'SYSTEM',str(self.work)):
            issues=w.preflight(True,False)
        self.assertEqual(issues[0]['status'],'unavailable')
        self.assertNotIn('Install',issues[0]['message'])

    def test_website_and_disclaimer_before_quick_start(self):
        readme=(Path(w.__file__).parent/'README.md').read_text()
        self.assertLess(readme.index(w.reports.WEBSITE),readme.index('## Quick start'))
        self.assertLess(readme.index('## Disclaimer'),readme.index('## Quick start'))
        self.assertIn('Use Watchroot at your own risk.',readme)
