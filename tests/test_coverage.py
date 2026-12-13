"""Regression fixtures for the 0.7 report. No fixture is executed."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import watchroot as w


# Small fragments of the X11 setup operations, deliberately at different lines.
X11 = b'''
SOCKET_DIR=.X11-unix
ICE_DIR=.ICE-unix
set_up_dir () {
  DIR="/tmp/$1"
  fn="$(mktemp /tmp/testwriteable.XXXXXXXXXX)" || return 1
  rm "$fn"
}
do_status () {
    if [ -d "/tmp/$ICE_DIR" ] && [ -d "/tmp/$SOCKET_DIR" ]; then
        return 0
    fi
}
set_up_dir "$SOCKET_DIR"
set_up_dir "$ICE_DIR"
'''
X11_PATH = 'etc/init.d/x11-common'
LOCK = 'subsys/...datafile.../'


def rows(scan):
    report = dict(hashes=0, live=True, compared=False, building=False,
                  findings=scan.alerts, gaps=scan.gaps)
    return {r['test']: r for r in w.checks(report, scan.incomplete)}


class Coverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/'image'
        self.put('etc/passwd', b'root:x:0:0::/:/bin/sh\n')
        (self.root/'var').mkdir()
        self.lock = self.root/'var/lock'

    def put(self, rel, data=b''):
        path = self.root/rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def scan(self):
        s = w.Scan()
        s.disk(str(self.root), [], False)
        return s

    def modules(self, s, listing=b'demo 0\n'):
        self.put('sys/module/compression', b'zstd\n')
        self.put('sys/module/demo/initstate', b'live\n')
        s.modules(self.put('proc/modules', listing), self.root/'sys/module')

    def test_reported_layout(self):
        self.put(X11_PATH, X11)
        (self.root/'run/lock').mkdir(parents=True)
        self.lock.symlink_to('../run/lock')
        s = self.scan()
        self.modules(s)
        self.assertEqual(s.counts['routine_temp_refs'], 4)
        self.assertEqual(s.counts['modules'], 1)
        self.assertFalse(s.alerts or s.gaps or s.refs)
        self.assertTrue(all(r['status'] == 'NO MATCH' for r in rows(s).values()))

    def test_additional_command_still_correlates(self):
        self.put(X11_PATH, X11 + b'exec /tmp/example\n')
        s = self.scan()
        self.assertEqual([x['target'] for x in s.alerts], ['/tmp/example'])
        s.process(42, '/tmp/example', ['']*3)
        self.assertEqual(s.alerts[-1]['level'], 'high')
        self.assertEqual(s.alerts[-1]['startup_files'], ['/'+X11_PATH])

    def test_same_line_change_is_checked(self):
        data = X11.replace(b'DIR="/tmp/$1"', b'DIR="/tmp/$1"; exec /tmp/example')
        self.put(X11_PATH, data)
        self.assertCountEqual([a['target'] for a in self.scan().alerts],
                              ['/tmp/$1', '/tmp/example'])

    def test_unrelated_script_and_changed_context(self):
        self.put('etc/init.d/another', X11)
        self.put(X11_PATH, X11.replace(b'.ICE-unix', b'.other'))
        s = self.scan()
        self.assertEqual(len(s.alerts), 8)
        self.assertEqual(s.counts['routine_temp_refs'], 0)
        self.assertIn('/tmp/testwriteable.XXXXXXXXXX', s.refs)

    def test_other_x11_checks_stay_active(self):
        self.put(X11_PATH, X11).chmod(0o777)
        self.assertEqual([a['rule'] for a in self.scan().alerts], ['world_writable_startup'])

    def test_both_lock_aliases_reach_markers_inside_image(self):
        self.put('run/lock/'+LOCK+'...net...')
        self.put('run/lock/'+LOCK+'...port...')
        self.put('run/lock/'+LOCK+'...datafile.../in.smbd.log')
        for target in ('../run/lock', '/run/lock', '/run/lock/'):
            with self.subTest(target=target):
                self.lock.symlink_to(target)
                s = self.scan()
                self.lock.unlink()
                self.assertFalse(s.gaps)
                self.assertCountEqual([a['family'] for a in s.alerts],
                                      ['Ni0 Rootkit']*2 + ['Ohhara Rootkit']*2)
                self.assertTrue(all(a['path'].startswith('/run/lock/') for a in s.alerts))

    def test_regular_lock_directory(self):
        self.put('var/lock/'+LOCK+'...port...')
        s = self.scan()
        self.assertFalse(s.gaps)
        self.assertEqual([a['family'] for a in s.alerts], ['Ni0 Rootkit'])

    def test_unexpected_link_is_scoped_in_cli(self):
        self.put('../outside/'+LOCK+'...net...')
        self.lock.symlink_to('../../outside')
        cmd = [sys.executable, '-I', '-B', w.__file__, 'scan', '--root', self.root]
        result = subprocess.run(cmd+['--json'], text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 2, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(len(doc['gaps']), 4)
        self.assertFalse(doc['findings'])
        self.assertEqual(doc['assessment'], 'PARTIAL')
        self.assertCountEqual([r['test'] for r in doc['checks'] if r['status']=='PARTIAL'],
                              ['Ni0 Rootkit', 'Ohhara Rootkit'])
        plain = subprocess.run(cmd, text=True, capture_output=True, timeout=15)
        self.assertEqual(plain.returncode, 2)
        self.assertEqual(plain.stdout.count('PARTIAL'), 3)  # includes the assessment

    def test_second_link_is_not_followed(self):
        self.put('../outside/lock/'+LOCK+'...net...')
        self.lock.symlink_to('/run/lock')
        (self.root/'run').symlink_to('../outside')
        s = self.scan()
        self.assertFalse(s.alerts)
        self.assertEqual(sum(name.startswith('/var/lock/') for name, _ in s.gaps), 4)
        self.assertTrue(any(name.startswith('/run/systemd/') for name, _ in s.gaps))

    def test_real_non_directory_retains_gap(self):
        self.put('var/lock')
        s = self.scan()
        self.assertEqual(len(s.gaps), 4)
        self.assertFalse(s.alerts)
        self.assertEqual(rows(s)['BPFDoor']['status'], 'NO MATCH')

    def test_match_and_gap_for_same_family(self):
        self.put('var/lock/'+LOCK+'...datafile...')
        s = self.scan()
        self.assertEqual(len(s.gaps), 1)
        check = rows(s)['Ohhara Rootkit']
        self.assertEqual(check['status'], 'WARNING')
        self.assertTrue(check['incomplete'])
        self.assertEqual(rows(s)['Ni0 Rootkit']['status'], 'NO MATCH')

    def test_attribute_does_not_mask_module_mismatches(self):
        s = w.Scan()
        self.modules(s, b'compression 0\n')
        self.assertFalse(s.gaps)
        self.assertCountEqual([a['view'] for a in s.alerts], ['proc_only', 'sys_dynamic_only'])

    def test_missing_module_view_is_local(self):
        s = w.Scan()
        s.modules(self.put('proc/modules'), self.root/'missing')
        self.assertEqual(len(s.gaps), 1)
        self.assertEqual([k for k, r in rows(s).items() if r['incomplete']],
                         ['Module view differences'])

    def test_disk_gap_does_not_invalidate_module_or_process_results(self):
        with patch.object(w, 'LIMIT', 100):
            self.put('var/www/large.php', b'a'*101)
            s = self.scan()
        self.assertEqual(len(s.gaps), 1)
        checks = rows(s)
        for test in ('BPFDoor', 'PHP encoded evaluation', 'risky_setid'):
            self.assertEqual(checks[test]['status'], 'PARTIAL')
        for test in ('Ni0 Rootkit', 'Module view differences', 'global_preload',
                     w.MAP_TEST, w.EXEC_TEST, w.SOCKET_TEST):
            self.assertEqual(checks[test]['status'], 'NO MATCH')

    def test_missing_map_is_local(self):
        s = w.Scan()
        s.gap('/proc/1/maps', PermissionError('unreadable maps'), 4, w.MAP_TEST)
        self.assertEqual([k for k, r in rows(s).items() if r['incomplete']], [w.MAP_TEST])


if __name__ == '__main__':
    unittest.main()
