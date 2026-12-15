"""Regression cases for executable Apache configuration and live reporting."""
import contextlib
import hashlib
import io
import json
import re
from unittest.mock import patch

import watchroot as w
from tests.test_hardening import Fixture
from watchroot_lib import tools

SITE = 'var/www/html/demo/'
ACCESS = SITE+'.htaccess'
NORMAL = b'<IfModule mod_authz_core.c>\n   Require all denied\n</IfModule>\n'


class WebConfig(Fixture):
    def test_twelve_config_files_and_one_grant(self):
        for i in range(12):
            self.put(f'{SITE}section-{i}/.htaccess', NORMAL, 0o755)
        self.put('etc/sudoers.d/kali-grant-root', b'# fixture\n\n%example ALL=(ALL) NOPASSWD: ALL\n', 0o440)
        proc = self.cli('--json','--output','scan.txt','--output','scan.html',status=1)
        result = json.loads(proc.stdout)
        self.assertEqual(result['totals'],dict(high=0,medium=1,info=0))
        self.assertEqual(result['counts']['htaccess_files'],12)
        self.assertEqual(result['counts']['htaccess_executable_config'],12)
        self.assertEqual(result['findings'][0]['rule'],'sudo_policy')
        self.assertEqual(result['findings'][0]['line'],3)
        self.assertIn('Kali uses',result['findings'][0]['review'])
        self.assertEqual(next(x for x in result['checks'] if x['test']=='hidden_program')['status'],'NO MATCH')
        for file in ('scan.txt','scan.html'):
            text=(self.work/file).read_text()
            self.assertIn('12 .htaccess files inspected',text)
            self.assertNotIn('section-1/.htaccess',text)

    def test_common_apache_rules(self):
        for i,data in enumerate((b'Order Allow,Deny\r\nDeny from all\r\n', b'\xef\xbb\xbf# comment\nOptions -Indexes',
                                 b'RewriteEngine On\nRewriteRule ^index$ index.html [L]', b'Options -ExecCGI',
                                 b'<Files "index.html">\nRequire all granted\n</Files>', b'SetHandler   None')):
            self.put(SITE+str(i)+'/.htaccess',data,0o755)
        self.put(ACCESS, NORMAL, 0o644)
        s=self.scan()
        self.assertFalse(s.alerts or s.gaps, s.alerts)
        self.assertEqual(s.counts['htaccess_files'],7)
        self.assertEqual(s.counts['htaccess_executable_config'],6)

    def test_inert_script_and_binary_markers(self):
        for i, marker in enumerate((b'#!fixture', b'\x7fELF', b'\x00', b'<?php /* fixture */', b'<?=')):
            self.put(f'{SITE}{i}/.htaccess',marker,0o644 if i%2 else 0o755)
        s=self.scan()
        self.assertEqual([a['rule'] for a in s.alerts],['hidden_program']*5)
        self.assertFalse(s.counts.get('htaccess_executable_config'))

    def test_hash_and_web_checks_run_for_configuration(self):
        sha=hashlib.sha256(NORMAL).hexdigest()
        self.put(ACCESS,NORMAL,0o755)
        scan=w.Scan([sha])
        with patch.dict(w.FAMILIES,{sha:'Fixture'}),patch.object(w,'WEB_RULES',
                [('Fixture request marker',re.compile(b'Require all denied'))]):
            scan.disk(str(self.root),[],False)
        self.assertCountEqual([a['rule'] for a in scan.alerts],['hash_match','family_hash','webshell'])
        self.assertTrue(all(a['level']=='high' for a in scan.alerts))

    def test_special_directives_are_reviewed_even_without_execute_bits(self):
        for i, data in enumerate((b'SetHandler test-only', b'AddHandler sample .demo',
                                  b'Options +ExecCGI', b'php_value auto_prepend_file test-only')):
            self.put(f'{SITE}{i}/.htaccess', b'# placeholder\n'+data,0o644)
        s=self.scan()
        self.assertEqual([(a['rule'],a['line']) for a in s.alerts],[('apache_config',2)]*4)
        self.assertNotIn('test-only',json.dumps(s.alerts))

    def test_writes_special_bits_and_unrecognized_content(self):
        for i,mode in enumerate((0o777,0o664,0o4755)):
            self.put(f'{SITE}{i}/.htaccess',NORMAL,mode)
        self.put(ACCESS,NORMAL+b'unknown content',0o755)
        s=self.scan()
        self.assertCountEqual([a['rule'] for a in s.alerts],
                              ['hidden_writable_file']*2+['apache_config']*2)
        self.assertFalse(s.counts.get('htaccess_executable_config'))

    def test_prefix_limit_cannot_classify_entire_file(self):
        self.put(ACCESS,b'#'*w.PREFIX+b'\nRequire all denied',0o755)
        doc=json.loads(self.cli('--json',status=2).stdout)
        self.assertEqual(len(doc['gaps']),1)
        self.assertTrue(next(x for x in doc['checks'] if x['test']=='apache_config')['incomplete'])
        self.assertEqual(doc['findings'][0]['rule'],'apache_config')
        self.assertFalse(doc['counts'].get('htaccess_executable_config'))

    def test_narrow_scope_and_custom_web_root(self):
        for path in ('tmp/.htaccess','etc/init.d/.htaccess',SITE+'.htaccess.old',SITE+'.other','srv/app/.htaccess'):
            self.put(path,NORMAL,0o755)
        s=w.Scan()
        s.disk(str(self.root),['/srv/app'],False)
        self.assertEqual(s.counts['htaccess_executable_config'],1)
        self.assertEqual({a['path'] for a in s.alerts if a['rule']=='hidden_program'},
                         {'/tmp/.htaccess','/etc/init.d/.htaccess','/'+SITE+'.htaccess.old','/'+SITE+'.other'})


class LiveReport(Fixture):
    def test_sig_enforce_off(self):
        self.put('sys/module/module/parameters/sig_enforce',b'N\n')
        s=w.Scan()
        w.runtime.integrity(s,self.root)
        self.assertEqual(s.limits['signature_enforcement']['detail'],
                         'Module signature parameter (sig_enforce) is off')
        self.assertEqual(s.inventory['signature_enforcement'],'parameter off')

    def test_one_missing_dependency_one_gap(self):
        disk=w.Scan.disk
        def redirected(scan,root,extra,building):
            return disk(scan,str(self.root),extra,building)
        args=['watchroot.py','scan','--deep','--json']
        for suffix in ('txt','html'):
            args.extend(['--output',str(self.work/('scan.'+suffix))])
        with patch.object(w.sys,'argv',args),patch.object(w.Scan,'disk',redirected), \
             patch.object(w.Scan,'live',w.runtime.bpf),patch('watchroot_lib.kernel_ids.probe',return_value={}),patch.object(tools,'SYSTEM',str(self.work)), \
             patch.object(w.runtime,'run',wraps=tools.run) as called, \
             contextlib.redirect_stdout(io.StringIO()) as stdout,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(w.main(),2)
        called.assert_called_once()
        doc=json.loads(stdout.getvalue())
        self.assertEqual(doc['totals']['high']+doc['totals']['medium'],0)
        self.assertEqual(len(doc['gaps']),1)
        self.assertIn('5 eBPF checks',doc['gaps'][0][1])
        rows=[r for r in doc['checks'] if r['test'] in w.runtime.BPF_RULES]
        self.assertEqual(len(rows),5)
        self.assertTrue(all(r['status']=='UNAVAILABLE' and r['incomplete'] for r in rows))
        for suffix in ('txt','html'):
            text=(self.work/('scan.'+suffix)).read_text()
            self.assertEqual(text.count('Install bpftool'),1)
            self.assertEqual(text.count('bpftool is unavailable'),1)

    def test_permission_error_is_not_a_missing_package(self):
        s=w.Scan(deep=True)
        with patch.object(w.runtime,'run',side_effect=PermissionError('permission denied')):
            w.runtime.bpf(s)
        self.assertIn('permission denied',str(s.gaps))
        self.assertNotIn('Install bpftool',str(s.gaps))
        self.assertTrue(all((13,t) in s.incomplete for t in w.runtime.BPF_RULES))
