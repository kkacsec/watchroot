"""Release metadata checks. All network responses are simulated."""
import contextlib
from datetime import datetime, timedelta, timezone
from http.client import IncompleteRead
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import watchroot as w
from watchroot_lib import releases as r, verify as feed


NOW = datetime(2026, 12, 14, 8, 3, 5, tzinfo=timezone.utc)


def document(tag="v1.2", **overrides):
    data = {"tag_name": tag, "html_url": r.TAGS + str(tag), "draft": False,
            "prerelease": False, "name": "Ignored title", "body": "Ignored body",
            "assets": [{"browser_download_url": "https://example.org/ignored"}]}
    data.update(overrides)
    return json.dumps(data).encode()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.work / "updates"
        self.path = self.state / "version.json"
        stack.enter_context(patch.object(feed, "STATE", self.state))
        stack.enter_context(patch.object(feed, "INSTALLED", self.state / "current.json"))
        self.clock = stack.enter_context(patch.object(r, "_now", return_value=NOW))
        self.opener = stack.enter_context(patch.object(r, "build_opener"))
        self.client = self.opener.return_value.open
        self.response = self.client.return_value.__enter__.return_value
        self.response.status = 200
        self.response.geturl.return_value = r.API
        self.response.read.return_value = document()
        self.root = self.work / "image"
        (self.root / "etc").mkdir(parents=True)
        passwd = self.root / "etc/passwd"
        passwd.write_bytes(b"root:x:0:0::/root:/bin/sh\n")
        os.utime(passwd, (1, 1))

    def cli(self, *args):
        with patch.object(w.sys, "argv", ["watchroot.py", *map(str, args)]), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = w.main()
        return code, out.getvalue(), err.getvalue()

    def test_numeric_comparison_and_exact_tag_link(self):
        for tag, status in (("v1.10", "update_available"), ("v2.0.0", "update_available"),
                            ("1.9.1", "update_available"), ("v1.9", "current"),
                            ("1.9.0", "current"), ("v1.8.99", "ahead"), ("v0.9", "ahead")):
            with self.subTest(tag=tag):
                self.response.read.return_value = document(tag)
                result = r.check("1.9")
                self.assertEqual(result["status"], status)
                self.assertEqual(result["release_url"], r.TAGS + tag)
                self.assertNotIn("upgrade", " ".join(r.lines(result)).lower())

    def test_metadata_only(self):
        with patch.object(feed, "download", side_effect=AssertionError), \
                patch.object(feed, "load_database", side_effect=AssertionError):
            code, out, err = self.cli("check-version", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["status"], "update_available")
        self.client.assert_called_once()
        req = self.client.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.github.com/repos/kkacsec/watchroot/releases/latest")
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        self.assertFalse(req.has_header("Authorization"))
        self.assertLessEqual(self.client.call_args.kwargs["timeout"], 5)
        self.response.read.assert_called_once_with(r.MAX_BODY + 1)
        self.assertEqual([x.name for x in self.state.iterdir()], ["version.json"])
        self.assertEqual(set(json.loads(self.path.read_bytes())), {"tag", "checked_at", "repository"})
        for value in ("Ignored", "example.org", "assets"):
            self.assertNotIn(value, out + self.path.read_text())

    def test_excludes_drafts_prereleases_and_invalid_versions(self):
        for tag in ("v1.2-rc1", "main", "tags/v2.0", "v2", "1.02", "1.4.0+build",
                    "2.0\n", "2.0\x1b", "v1.2.3.4", "v٢.0", "9" * 512 + ".0", None, 2):
            with self.subTest(tag=tag):
                self.response.read.return_value = document(tag)
                self.assertEqual(r.check("1.1")["status"], "unavailable")
        for args in ({"draft": True}, {"prerelease": True}, {"draft": 0}, {"prerelease": None},
                     {"html_url": "https://example.org/evil"}, {"html_url": r.TAGS + "v1.3"}):
            self.response.read.return_value = document(**args)
            self.assertEqual(r.check("1.1")["status"], "unavailable")
        self.assertFalse(self.state.exists())

    def test_malformed_and_oversized_response(self):
        for raw in (b"[]", b"null", b"\xff", b"{}", b'{"a":', b'{"a":1,"a":2}',
                    document()[:-1] + b',"draft":false}', document()[:-1] + b',"other":NaN}',
                    document() + b" " * r.MAX_BODY, b"[" * 1200):
            self.response.read.return_value = raw
            self.assertEqual(r.check("1.1")["status"], "unavailable")
        self.assertFalse(self.state.exists())

    def test_redirects_partial_content_and_wrong_origin(self):
        self.response.status = 206
        self.assertEqual(r.check("1.1")["status"], "unavailable")
        handler = self.opener.call_args.args[0]
        with self.assertRaises(ValueError):
            handler.redirect_request(None, None, 302, "", {}, "https://example.org/")
        self.response.status = 200
        self.response.geturl.return_value = r.API + "/different"
        self.assertEqual(r.check("1.1")["status"], "unavailable")
        self.response.read.assert_not_called()

    def test_404_rate_limit_and_server_error(self):
        for code, detail in ((404, "No public stable"), (403, "rate-limited"),
                             (429, "rate-limited"), (503, "Retry later")):
            self.client.side_effect = HTTPError(r.API, code, "ignored\x1b", {}, io.BytesIO())
            status, out, _ = self.cli("check-version")
            self.assertEqual(status, 2)
            self.assertIn(detail, out)
            self.assertNotIn("ignored", out)
            self.assertFalse(self.state.exists())

    def test_network_failure_preserves_fresh_notice(self):
        r.check("1.1")
        original = self.path.read_bytes()
        for error in (TimeoutError("secret"), ConnectionError("secret"), IncompleteRead(b"secret")):
            self.client.side_effect = error
            code, out, _ = self.cli("check-version", "--json")
            self.assertEqual(code, 2)
            data = json.loads(out)
            self.assertEqual(data["status"], "unavailable")
            self.assertTrue(data["last_success"]["cached"])
            self.assertIn("Cached GitHub check", " ".join(r.lines(data)))
            self.assertEqual(original, self.path.read_bytes())
            self.assertNotIn("secret", out)

    def test_expiry_future_clock_and_recomparison(self):
        r.check("1.1")
        self.assertFalse(r.lines(r.cached("1.2")))
        self.assertFalse(r.lines(r.cached("1.3")))
        self.clock.return_value = NOW + timedelta(days=7, seconds=-1)
        self.assertTrue(r.cached("1.1")["cached"])
        for moment in (NOW + timedelta(days=7), NOW - timedelta(seconds=1)):
            self.clock.return_value = moment
            self.assertEqual(r.cached("1.1")["status"], "not_checked")
        self.client.assert_called_once()

    def test_unsafe_cache_paths(self):
        self.state.symlink_to(self.root, target_is_directory=True)
        self.assertIn("cache_warning", r.check("1.1"))
        self.assertFalse((self.root / "version.json").exists())
        self.state.unlink()
        self.state.mkdir(mode=0o700)
        target = self.work / "keep"
        target.write_bytes(b"unchanged")
        self.path.symlink_to(target)
        self.assertIn("cache_warning", r.check("1.1"))
        self.assertEqual(target.read_bytes(), b"unchanged")
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertIn("cache_warning", r.check("1.1"))
        self.assertEqual(r.cached("1.1")["status"], "not_checked")
        self.path.unlink()
        self.state.chmod(0o777)
        self.assertIn("cache_warning", r.check("1.1"))

    def test_corrupt_misdirected_or_injected_cache(self):
        r.check("1.1")
        original = json.loads(self.path.read_bytes())
        for data in (dict(original, tag="1.8\nFAKE"), dict(original, repository="other/watchroot"),
                     dict(original, tag=["1.2"]), dict(original, checked_at=123),
                     dict(original, checked_at="2026-02-31T12:12:12Z"),
                     dict(original, url=r.TAGS), {"junk": "x" * 513}):
            self.path.write_bytes(feed.pretty(data))
            self.assertEqual(r.cached("1.1")["status"], "not_checked")
        self.path.write_bytes(b"not json")
        self.assertEqual(r.cached("1.1")["status"], "not_checked")
        self.client.assert_called_once()

    def test_read_only_or_interrupted_write(self):
        r.check("1.1")
        old = self.path.read_bytes()
        self.response.read.return_value = document("v1.3")
        with patch.object(os, "replace", side_effect=PermissionError("read-only")):
            code, out, _ = self.cli("check-version")
        self.assertEqual(code, 0)
        self.assertIn("1.3 is available", out)
        self.assertIn("Could not save", out)
        self.assertEqual(self.path.read_bytes(), old)
        self.assertEqual(list(self.state.iterdir()), [self.path])

    def test_offline_notifications_in_all_formats(self):
        r.check(w.VERSION)
        actual = self.path.read_bytes()
        self.client.side_effect = AssertionError("ordinary scans must stay offline")
        txt, html, data = [self.work / ("out." + ext) for ext in ("txt", "html", "json")]
        with patch.object(feed, "download", side_effect=AssertionError):
            code, out, _ = self.cli("fullscan", "--deep", "--root", self.root,
                                    "--output", txt, "--output", html, "--output", data)
            self.assertEqual(code, 0)
            for summary in (out, txt.read_text(), html.read_text()):
                self.assertEqual(summary.count("Watchroot 1.2 is available"), 1)
                self.assertIn("Cached GitHub check", summary)
                self.assertIn(r.TAGS + "v1.2", summary)
                self.assertNotIn("Ignored body", summary)
            report = json.loads(data.read_bytes())
            self.assertTrue(report["application"]["cached"])
            self.assertFalse(report["gaps"])
            self.assertEqual(report["totals"], {"high": 0, "medium": 0, "info": 0})
            _, out, _ = self.cli("scan", "--root", self.root, "--json")
            self.assertEqual(json.loads(out)["application"], report["application"])
        self.assertEqual(self.path.read_bytes(), actual)

    def test_no_implicit_writes_or_network(self):
        self.client.side_effect = AssertionError("unexpected lookup")
        with patch.object(feed, "download", side_effect=AssertionError):
            for args in (("scan", "--root", self.root), ("fullscan", "--root", self.root),
                         ("baseline", "--baseline", self.work / "baseline.json", "--root", self.root),
                         ("check-signatures",)):
                code, out, _ = self.cli(*args)
                self.assertEqual(code, 0)
                self.assertNotIn("Cached GitHub", out)
        self.assertFalse(self.state.exists())

    def test_both_update_entry_points(self):
        result = dict(status="current", revision=2, added=0, repository=r.REPOSITORY,
                      verified=True, c2={"update": "current"})
        for args in (("update",), ("scan", "--update", "--root", self.root),
                     ("fullscan", "--update", "--deep", "--root", self.root)):
            with self.subTest(args=args), patch.object(feed, "update", return_value=result.copy()) as core:
                self.client.reset_mock()
                code, out, _ = self.cli(*args, "--json")
                self.assertEqual(code, 0)
                check = json.loads(out)["application"]
                self.assertEqual(check["status"], "update_available")
                self.assertFalse(check["cached"])
                self.client.assert_called_once()
                core.assert_called_once()

    def test_current_replaces_old_notice(self):
        r.check("1.1")
        self.response.read.return_value = document("v1.1.0")
        with patch.object(feed, "update", return_value=dict(status="current", revision=2,
                         added=0, repository=r.REPOSITORY, c2={"update": "current"})):
            code, out, _ = self.cli("update")
        self.assertEqual(code, 0)
        self.assertIn("Current with GitHub release", out)
        self.assertFalse(r.lines(r.cached("1.1")))

    def test_advisory_error_does_not_change_results(self):
        self.client.side_effect = TimeoutError()
        for outcome, expected in (("current", 0), ("failed", 2)):
            result = dict(status="current", revision=2, added=0, repository=r.REPOSITORY,
                          verified=True, c2={"update": outcome})
            with patch.object(feed, "update", return_value=result.copy()):
                code, out, _ = self.cli("update", "--json")
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(out), dict(result, application=json.loads(out)["application"]))
                self.assertEqual(json.loads(out)["application"]["status"], "unavailable")
                status, out, _ = self.cli("scan", "--update", "--root", self.root, "--json")
                self.assertEqual(status, expected)
                self.assertEqual(len(json.loads(out)["gaps"]), int(expected == 2))

    def test_core_failure_aborts_before_optional_request(self):
        with patch.object(feed, "update", side_effect=ValueError("test failure")), self.assertRaises(ValueError):
            self.cli("update")
        self.client.assert_not_called()

    def test_invalid_cli_combinations(self):
        for options in (("--deep",), ("--full",), ("--root", self.root), ("--verify-packages",),
                        ("--output", self.work / "bad.txt"), ("--update",), ("--signatures", "x")):
            with self.assertRaises(SystemExit) as exc:
                self.cli("check-version", *options)
            self.assertEqual(exc.exception.code, 2)
        self.client.assert_not_called()
