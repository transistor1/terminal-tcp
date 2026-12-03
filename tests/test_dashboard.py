"""Dashboard tests: polling API, security, read-only.

Hermetic: stub sessions via __new__ with an exploding PTY
(proves the dashboard never touches the live PTY), injected
process observers (no real `ps`), and the socket-free
`DashboardApp.handle()` entry point, which is the exact code
path the HTTP adapter serves. One optional live-socket test
verifies real HTTP wiring where binding is permitted and
skips otherwise.

Covers: opt-in/token gating, public UI vs authed API,
Host/Origin (scheme/host/port) guards, method guards,
incarnation-required resume, opaque cursor pagination (int
and string), replay gaps, reconnect resume, invalid
cursors, incarnation mismatch on name reuse,
incarnation-keyed health, concurrent independent viewers,
concurrent list health, injected registries, read-only
guarantees (consuming MCP buffer untouched), health
throttling, args redaction, no-descendants=unknown,
Windows-unsupported observation, fixed client geometry,
pinned asset install, and missing-asset failure.
"""

import hashlib
import json
import os
import queue
import re
import sys
import tempfile
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from unittest import mock
from urllib.parse import quote

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
)

import terminal_mcp
from dashboard.server import (
    DASHBOARD_MAX_CONCURRENT_REQUESTS,
    DASHBOARD_SOCKET_TIMEOUT,
    DashboardApp,
    DashboardConfig,
    DashboardHandler,
    DashboardServer,
    DashboardSessionSource,
    start_dashboard,
    stop_dashboard,
)
from terminal_mcp import TerminalSession

TOKEN = "test-dashboard-token-0123456789"


class ExplodingPTY:
    def __getattribute__(self, name):
        raise AssertionError(f"PTY touched: {name}")


def make_stub(name="dash-stub", system="Linux", pid=4242):
    session = TerminalSession.__new__(TerminalSession)
    session.name = name
    session.system = system
    session.pid = pid
    session.closed = False
    session.output = deque()
    session.output_chars = 0
    session.dropped_chars = 0
    session.last_output_at = time.monotonic()
    session.output_cv = threading.Condition()
    session.write_queue = queue.Queue(
        maxsize=terminal_mcp.MAX_WRITE_QUEUE
    )
    session.exited = threading.Event()
    session.job_lock = threading.Lock()
    session.active_job = None
    session._init_observability_state()
    session.pty = ExplodingPTY()
    return session


def idle_observer(pid, timeout):
    return {
        "supported": True,
        "method": "fake-ps",
        "shell_pid": pid,
        "children": [],
        "foreground": None,
        "foreground_note": "fake",
        "error": None,
    }


def busy_observer(pid, timeout):
    return {
        "supported": True,
        "method": "fake-ps",
        "shell_pid": pid,
        "children": [
            {
                "pid": pid + 1,
                "ppid": pid,
                "name": "sleep",
                "args": "sleep 100 --secret-token-hunter2",
            }
        ],
        "foreground": None,
        "foreground_note": "fake",
        "error": None,
    }


def unsupported_observer(pid, timeout):
    return {
        "supported": False,
        "method": None,
        "shell_pid": pid,
        "children": [],
        "foreground": None,
        "foreground_note": "fake",
        "error": "unsupported on Windows in phase 1",
    }


class DashboardCase(unittest.TestCase):
    def setUp(self):
        self._sessions = []
        self.app = DashboardApp(
            DashboardConfig(
                enabled=True, port=0, token=TOKEN
            )
        )

    def tearDown(self):
        with terminal_mcp._sessions_lock:
            for name in self._sessions:
                terminal_mcp._sessions.pop(name, None)
        self._sessions = []

    # -- helpers ------------------------------------------

    def register(self, stub):
        with terminal_mcp._sessions_lock:
            terminal_mcp._sessions[stub.name] = stub
        self._sessions.append(stub.name)
        return stub

    def request(
        self,
        method,
        path,
        token=TOKEN,
        headers=None,
        app=None,
    ):
        target = app or self.app
        all_headers = dict(headers or {})
        all_headers.setdefault("Host", "127.0.0.1")
        if token is not None:
            all_headers["Authorization"] = f"Bearer {token}"
        return target.handle(method, path, all_headers)

    def get_json(self, path, **kwargs):
        result = self.request("GET", path, **kwargs)
        return result, json.loads(
            result.body.decode("utf-8")
        )

    # -- opt-in / token gating ----------------------------

    def test_disabled_by_default(self):
        self.assertFalse(DashboardConfig().enabled)
        with self.assertRaises(ValueError):
            DashboardConfig().validate()

    def test_token_required_fail_closed(self):
        with self.assertRaises(ValueError):
            DashboardConfig(enabled=True, token="").validate()
        with self.assertRaises(ValueError):
            DashboardApp(
                DashboardConfig(enabled=True, token="")
            )

    def test_default_binds_loopback(self):
        config = DashboardConfig(enabled=True, token=TOKEN)
        self.assertEqual(config.bind_host, "127.0.0.1")
        self.assertIn("127.0.0.1", config.allowed_hosts())
        self.assertIn("localhost", config.allowed_hosts())

    # -- auth / host / origin / method guards --------------

    def test_missing_token_is_401(self):
        result = self.request(
            "GET", "/api/sessions", token=None
        )
        self.assertEqual(result.status, 401)
        self.assertIn(
            "Bearer",
            result.extra_headers.get("WWW-Authenticate", ""),
        )
        self.assertEqual(
            json.loads(result.body.decode("utf-8"))["error"],
            "unauthorized",
        )

    def test_wrong_token_is_401(self):
        result = self.request(
            "GET", "/api/sessions", token="nope"
        )
        self.assertEqual(result.status, 401)

    def test_foreign_host_is_403(self):
        result = self.request(
            "GET",
            "/api/sessions",
            headers={"Host": "evil.example.com"},
        )
        self.assertEqual(result.status, 403)
        self.assertEqual(
            json.loads(result.body.decode("utf-8"))["error"],
            "forbidden_host",
        )

    def test_missing_host_is_rejected(self):
        result = self.app.handle(
            "GET",
            "/api/sessions",
            {"Authorization": f"Bearer {TOKEN}"},
        )
        self.assertEqual(result.status, 400)

    def test_cross_origin_is_403(self):
        result = self.request(
            "GET",
            "/api/sessions",
            headers={"Origin": "http://evil.example.com"},
        )
        self.assertEqual(result.status, 403)
        self.assertEqual(
            json.loads(result.body.decode("utf-8"))["error"],
            "forbidden_origin",
        )

    def test_same_origin_is_allowed(self):
        result = self.request(
            "GET",
            "/api/sessions",
            headers={"Origin": "http://127.0.0.1:9002"},
        )
        self.assertEqual(result.status, 200)

    def test_state_changing_methods_rejected(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            result = self.request(method, "/api/sessions")
            self.assertEqual(
                result.status, 405, f"{method} allowed!"
            )

    def test_head_allowed_without_body_leak(self):
        # HEAD follows the same guarded path as GET.
        result = self.request("HEAD", "/api/sessions")
        self.assertEqual(result.status, 200)
        bad = self.request(
            "HEAD", "/api/sessions", token="wrong"
        )
        self.assertEqual(bad.status, 401)

    # -- session list / telemetry -------------------------

    def test_sessions_list_shape(self):
        stub = make_stub("list-me")
        stub._process_observer = idle_observer
        stub._append_replay("hello")
        self.register(stub)
        result, data = self.get_json("/api/sessions")
        self.assertEqual(result.status, 200)
        self.assertEqual(len(data["sessions"]), 1)
        entry = data["sessions"][0]
        self.assertEqual(entry["name"], "list-me")
        self.assertEqual(
            entry["incarnation"], stub.incarnation
        )
        self.assertEqual(entry["pid"], 4242)
        self.assertEqual(entry["health"], "unknown")
        self.assertEqual(
            entry["evidence"], "no_descendants_observed"
        )
        self.assertEqual(entry["replay_head_seq"], 1)
        self.assertEqual(entry["replay_first_seq"], 1)
        # No process tree (and therefore no args) in list.
        self.assertNotIn("process_tree", entry)
        self.assertNotIn("args", json.dumps(entry))

    def test_health_never_returns_args(self):
        stub = make_stub("busy-secret")
        stub._process_observer = busy_observer
        self.register(stub)
        result, data = self.get_json(
            "/api/sessions/busy-secret/health"
        )
        self.assertEqual(result.status, 200)
        self.assertEqual(data["health"], "busy")
        children = data["process_tree"]["children"]
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0]["name"], "sleep")
        self.assertNotIn("args", children[0])
        self.assertNotIn("hunter2", json.dumps(data))

    def test_unknown_session_is_404(self):
        result, data = self.get_json(
            "/api/sessions/nope/replay"
        )
        self.assertEqual(result.status, 404)
        self.assertEqual(data["error"], "unknown_session")

    def test_no_descendants_is_unknown_not_idle(self):
        stub = make_stub("quiet-one")
        stub._process_observer = idle_observer
        self.register(stub)
        _, data = self.get_json(
            "/api/sessions/quiet-one/health"
        )
        self.assertEqual(data["health"], "unknown")
        self.assertEqual(
            data["evidence"], "no_descendants_observed"
        )

    def test_windows_observation_unsupported(self):
        stub = make_stub("win-box", system="Windows")
        stub._process_observer = unsupported_observer
        self.register(stub)
        _, data = self.get_json(
            "/api/sessions/win-box/health"
        )
        self.assertEqual(data["health"], "unknown")
        self.assertEqual(
            data["evidence"], "observation_unsupported"
        )

    # -- replay: cursors, gaps, reconnect -----------------

    def test_replay_int_cursor_and_reconnect(self):
        stub = make_stub("replay-int")
        stub._process_observer = idle_observer
        for chunk in ("aaa", "bbb", "ccc"):
            stub._append_replay(chunk)
        self.register(stub)

        _, first = self.get_json(
            "/api/sessions/replay-int/replay?cursor=0"
        )
        self.assertEqual(first["incarnation"], stub.incarnation)
        self.assertFalse(first["replay"]["gap"])
        self.assertEqual(
            "".join(
                s["text"]
                for s in first["replay"]["segments"]
            ),
            "aaabbbccc",
        )
        cursor = first["replay"]["next_cursor"]

        # Caught up: empty, no gap. Resume carries the
        # incarnation (required for nonzero cursors).
        _, caught = self.get_json(
            f"/api/sessions/replay-int/replay"
            f"?cursor={quote(str(cursor))}"
            f"&incarnation={stub.incarnation}",
        )
        self.assertEqual(caught["replay"]["segments"], [])
        self.assertFalse(caught["replay"]["gap"])

        # Reconnect resume: only new output after append.
        stub._append_replay("ddd")
        _, resumed = self.get_json(
            f"/api/sessions/replay-int/replay"
            f"?cursor={quote(str(cursor))}"
            f"&incarnation={stub.incarnation}",
        )
        self.assertFalse(resumed["replay"]["gap"])
        self.assertEqual(
            "".join(
                s["text"]
                for s in resumed["replay"]["segments"]
            ),
            "ddd",
        )

    def test_replay_opaque_string_cursor_pagination(self):
        stub = make_stub("replay-str")
        stub._process_observer = idle_observer
        stub._append_replay("X" * 100)
        self.register(stub)

        collected = ""
        cursor = "0"
        pages = 0
        while True:
            _, data = self.get_json(
                f"/api/sessions/replay-str/replay"
                f"?cursor={quote(cursor)}&max_chars=30"
                f"&incarnation={stub.incarnation}",
            )
            pages += 1
            replay = data["replay"]
            self.assertFalse(replay["gap"])
            collected += "".join(
                s["text"] for s in replay["segments"]
            )
            cursor = str(replay["next_cursor"])
            if not replay["has_more"]:
                break
            # Mid-stream cursor must be opaque "S:O".
            self.assertIn(":", cursor)
            self.assertLess(pages, 10)
        self.assertEqual(collected, "X" * 100)
        # Terminal cursor is the int boundary.
        self.assertEqual(data["replay"]["next_cursor"], 1)

    def test_replay_gap_after_eviction(self):
        stub = make_stub("replay-gap")
        stub._process_observer = idle_observer
        # Overflow the segment bound (1024) with small segs.
        for i in range(1200):
            stub._append_replay(f"seg-{i:04d};")
        self.register(stub)
        _, data = self.get_json(
            "/api/sessions/replay-gap/replay?cursor=0"
        )
        replay = data["replay"]
        self.assertTrue(replay["gap"])
        self.assertGreater(
            replay["dropped_segments"], 0
        )
        self.assertGreater(replay["first_seq"], 1)

    def test_invalid_cursor_resets_without_error(self):
        stub = make_stub("replay-bad-cursor")
        stub._process_observer = idle_observer
        stub._append_replay("kept-output")
        self.register(stub)
        for bad in ("bogus", "-5", "999:abc", "1:2:3"):
            _, data = self.get_json(
                f"/api/sessions/replay-bad-cursor/replay"
                f"?cursor={quote(bad)}",
            )
            self.assertTrue(
                data["cursor_reset"], f"cursor={bad!r}"
            )
            # Reset replays from retention start.
            self.assertIn(
                "kept-output",
                "".join(
                    s["text"]
                    for s in data["replay"]["segments"]
                ),
            )

    def test_future_cursor_clamps_empty_no_gap(self):
        stub = make_stub("replay-future")
        stub._process_observer = idle_observer
        stub._append_replay("only")
        self.register(stub)
        _, data = self.get_json(
            "/api/sessions/replay-future/replay"
            f"?cursor=99999&incarnation={stub.incarnation}",
        )
        self.assertFalse(data["cursor_reset"])
        self.assertEqual(
            data["replay"]["segments"], []
        )
        self.assertFalse(data["replay"]["gap"])

    # -- incarnation / name reuse --------------------------

    def test_incarnation_mismatch_is_409(self):
        stub = make_stub("reuse-me")
        stub._process_observer = idle_observer
        stub._append_replay("v1-output")
        self.register(stub)

        # Simulate end_session + begin_session(same name):
        # the registry entry is a NEW object incarnation.
        replacement = make_stub("reuse-me")
        replacement._process_observer = idle_observer
        replacement._append_replay("v2-output")
        with terminal_mcp._sessions_lock:
            terminal_mcp._sessions["reuse-me"] = replacement

        result, data = self.get_json(
            f"/api/sessions/reuse-me/replay?cursor=1"
            f"&incarnation={stub.incarnation}",
        )
        self.assertEqual(result.status, 409)
        self.assertEqual(
            data["error"], "incarnation_mismatch"
        )
        self.assertEqual(
            data["incarnation"], replacement.incarnation
        )
        # Old stream text is NOT served under the new object.
        self.assertNotIn("v1-output", json.dumps(data))

        # Fresh attach without incarnation gets new stream.
        _, fresh = self.get_json(
            "/api/sessions/reuse-me/replay?cursor=0"
        )
        self.assertEqual(
            fresh["incarnation"], replacement.incarnation
        )
        self.assertIn(
            "v2-output",
            "".join(
                s["text"]
                for s in fresh["replay"]["segments"]
            ),
        )

    def test_distinct_names_have_distinct_incarnations(self):
        first = self.register(make_stub("sess-a"))
        second = self.register(make_stub("sess-b"))
        self.assertNotEqual(
            first.incarnation, second.incarnation
        )

    # -- read-only guarantees -------------------------------

    def test_viewing_never_consumes_mcp_output(self):
        stub = make_stub("readonly-buffer")
        stub._process_observer = idle_observer
        # Seed the CONSUMING buffer (what read_console sees).
        stub.output.append("mcp-owned-chunk")
        stub.output_chars = len("mcp-owned-chunk")
        stub._append_replay("replay-chunk")
        self.register(stub)

        for _ in range(3):
            self.get_json(
                "/api/sessions/readonly-buffer/replay?cursor=0",
            )
            self.get_json("/api/sessions")
            self.get_json(
                "/api/sessions/readonly-buffer/health"
                "?include_processes=0",
            )

        self.assertEqual(
            list(stub.output), ["mcp-owned-chunk"]
        )
        self.assertEqual(
            stub.output_chars, len("mcp-owned-chunk")
        )
        self.assertTrue(stub.write_queue.empty())
        self.assertFalse(stub.exited.is_set())
        self.assertFalse(stub.closed)

    # -- concurrency ----------------------------------------

    def test_concurrent_viewers_are_independent(self):
        stub = make_stub("shared-view")
        stub._process_observer = idle_observer
        expected = "".join(f"line-{i:03d}\n" for i in range(50))
        for i in range(50):
            stub._append_replay(f"line-{i:03d}\n")
        self.register(stub)

        errors: list = []
        results: dict = {}

        incarnation = stub.incarnation

        def viewer(index: int):
            try:
                collected = ""
                cursor = "0"
                while True:
                    _r, data = self.get_json(
                        f"/api/sessions/shared-view/replay"
                        f"?cursor={quote(cursor)}"
                        f"&max_chars=37"
                        f"&incarnation={incarnation}",
                    )
                    replay = data["replay"]
                    collected += "".join(
                        s["text"]
                        for s in replay["segments"]
                    )
                    cursor = str(replay["next_cursor"])
                    if not replay["has_more"]:
                        break
                results[index] = collected
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=viewer, args=(i,))
            for i in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            self.assertFalse(thread.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        for collected in results.values():
            self.assertEqual(collected, expected)

    # -- health throttling ----------------------------------

    def test_health_queries_are_throttled(self):
        calls = []

        def counting(pid, timeout):
            calls.append((pid, timeout))
            return idle_observer(pid, timeout)

        stub = make_stub("throttled")
        stub._process_observer = counting
        self.register(stub)

        _, first = self.get_json(
            "/api/sessions/throttled/health"
        )
        self.assertFalse(first["throttled"])
        _, second = self.get_json(
            "/api/sessions/throttled/health"
        )
        self.assertTrue(second["throttled"])
        self.assertEqual(len(calls), 1)

    def test_health_fast_path_skips_observer(self):
        def exploding(pid, timeout):
            raise AssertionError("observer must be skipped")

        stub = make_stub("fast-health")
        stub._process_observer = exploding
        self.register(stub)
        _, data = self.get_json(
            "/api/sessions/fast-health/health"
            "?include_processes=0",
        )
        self.assertFalse(data["throttled"])
        self.assertEqual(data["health"], "unknown")

    # -- missing assets -------------------------------------

    def test_missing_assets_clear_failure(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            app = DashboardApp(
                DashboardConfig(
                    enabled=True,
                    port=0,
                    token=TOKEN,
                    static_dir=tmp,
                )
            )
            result = self.request("GET", "/", app=app)
            self.assertEqual(result.status, 503)
            self.assertIn(
                "dashboard.install_assets",
                result.body.decode("utf-8"),
            )
            # API still works without assets.
            result, data = self.get_json(
                "/api/server", app=app
            )
            self.assertEqual(result.status, 200)
            self.assertFalse(data["assets_ok"])
            self.assertTrue(data["read_only"])

    def test_server_info(self):
        _, data = self.get_json("/api/server")
        self.assertEqual(
            data["service"], "terminal-mcp-dashboard"
        )
        self.assertTrue(data["read_only"])

    # -- public UI vs authed API -------------------------

    def _stage_static(self, root):
        dash = os.path.join(root, "static", "dashboard")
        vend = os.path.join(root, "static", "vendor", "xterm")
        os.makedirs(dash, exist_ok=True)
        os.makedirs(vend, exist_ok=True)
        js_body = b"/* verified xterm fixture */"
        css_body = b"/* verified xterm css fixture */"
        files = {
            os.path.join(dash, "index.html"): b"<html>dash</html>",
            os.path.join(dash, "app.js"): b"/* app */",
            os.path.join(dash, "styles.css"): b"/* css */",
            os.path.join(vend, "xterm.js"): js_body,
            os.path.join(vend, "xterm.css"): css_body,
        }
        for path, body in files.items():
            with open(path, "wb") as handle:
                handle.write(body)
        from dashboard import server as dashboard_server

        fixture_pins = {
            "xterm.js": hashlib.sha256(js_body).hexdigest(),
            "xterm.css": hashlib.sha256(css_body).hexdigest(),
        }
        return files, mock.patch.object(
            dashboard_server, "KNOWN_SHA256", fixture_pins
        )

    def test_browser_bootstrap_public_then_authed_api(self):
        # Simulates the initial browser load: navigation +
        # subresources carry NO token, then the app calls
        # the API with the token.
        stub = make_stub("bootstrap-secret-name")
        stub._process_observer = idle_observer
        stub._append_replay("secret-terminal-bytes")
        self.register(stub)
        with tempfile.TemporaryDirectory() as tmp:
            _files, pin_patch = self._stage_static(tmp)
            pin_patch.start()
            self.addCleanup(pin_patch.stop)
            app = DashboardApp(
                DashboardConfig(
                    enabled=True,
                    port=0,
                    token=TOKEN,
                    static_dir=tmp,
                )
            )
            for path in (
                "/",
                "/index.html",
                "/assets/app.js",
                "/assets/styles.css",
                "/vendor/xterm/xterm.js",
                "/vendor/xterm/xterm.css",
            ):
                result = self.request(
                    "GET", path, token=None, app=app
                )
                self.assertEqual(result.status, 200, path)
                body = result.body.decode("utf-8")
                self.assertNotIn("bootstrap-secret-name", body)
                self.assertNotIn("secret-terminal-bytes", body)
            for path in (
                "/api/server",
                "/api/sessions",
                "/api/sessions/bootstrap-secret-name"
                "/replay?cursor=0",
                "/api/sessions/bootstrap-secret-name/health",
            ):
                result = self.request(
                    "GET", path, token=None, app=app
                )
                self.assertEqual(result.status, 401, path)
            result, data = self.get_json(
                "/api/sessions", app=app
            )
            self.assertEqual(result.status, 200)
            self.assertEqual(
                data["sessions"][0]["name"],
                "bootstrap-secret-name",
            )

    def test_vendor_bytes_are_checked_on_every_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            files, pin_patch = self._stage_static(tmp)
            pin_patch.start()
            self.addCleanup(pin_patch.stop)
            app = DashboardApp(
                DashboardConfig(
                    enabled=True, port=0, token=TOKEN,
                    static_dir=tmp,
                )
            )
            original = files[
                os.path.join(
                    tmp, "static", "vendor", "xterm", "xterm.js"
                )
            ]
            result = self.request(
                "GET", "/vendor/xterm/xterm.js",
                token=None, app=app,
            )
            self.assertEqual(result.status, 200)
            self.assertEqual(result.body, original)
            Path(
                os.path.join(
                    tmp, "static", "vendor", "xterm", "xterm.js"
                )
            ).write_bytes(original + b"tampered")
            result = self.request(
                "GET", "/vendor/xterm/xterm.js",
                token=None, app=app,
            )
            self.assertEqual(result.status, 503)
            self.assertEqual(
                json.loads(result.body)["error"],
                "asset_integrity_error",
            )
            api, data = self.get_json("/api/server", app=app)
            self.assertEqual(api.status, 200)
            self.assertFalse(data["assets_ok"])

    def test_public_routes_still_host_and_origin_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            _files, pin_patch = self._stage_static(tmp)
            pin_patch.start()
            self.addCleanup(pin_patch.stop)
            app = DashboardApp(
                DashboardConfig(
                    enabled=True,
                    port=0,
                    token=TOKEN,
                    static_dir=tmp,
                )
            )
            evil_host = self.request(
                "GET",
                "/",
                token=None,
                headers={"Host": "evil.example.com"},
                app=app,
            )
            self.assertEqual(evil_host.status, 403)
            evil_origin = self.request(
                "GET",
                "/",
                token=None,
                headers={
                    "Origin": "http://evil.example.com"
                },
                app=app,
            )
            self.assertEqual(evil_origin.status, 403)
            missing_host = app.handle("GET", "/", {})
            self.assertEqual(missing_host.status, 400)

    def test_unknown_asset_is_not_public(self):
        for path in (
            "/assets/evil.js",
            "/vendor/xterm/evil.js",
        ):
            unauth = self.request("GET", path, token=None)
            self.assertEqual(unauth.status, 401, path)
            authed = self.request("GET", path)
            self.assertEqual(authed.status, 404, path)

    def test_missing_assets_public_503_without_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = DashboardApp(
                DashboardConfig(
                    enabled=True,
                    port=0,
                    token=TOKEN,
                    static_dir=tmp,
                )
            )
            result = self.request(
                "GET", "/", token=None, app=app
            )
            self.assertEqual(result.status, 503)
            self.assertIn(
                "dashboard.install_assets",
                result.body.decode("utf-8"),
            )
            api = self.request(
                "GET", "/api/server", token=None, app=app
            )
            self.assertEqual(api.status, 401)

    # -- Host/Origin scheme/host/port ----------------------

    def _port_app(self, port=9002):
        return DashboardApp(
            DashboardConfig(
                enabled=True, port=port, token=TOKEN
            )
        )

    def test_host_port_must_match_bound_port(self):
        app = self._port_app()
        ok = self.request(
            "GET",
            "/api/server",
            headers={"Host": "127.0.0.1:9002"},
            app=app,
        )
        self.assertEqual(ok.status, 200)
        wrong = self.request(
            "GET",
            "/api/server",
            headers={"Host": "127.0.0.1:9999"},
            app=app,
        )
        self.assertEqual(wrong.status, 403)
        malformed = self.request(
            "GET",
            "/api/server",
            headers={"Host": "127.0.0.1:notaport"},
            app=app,
        )
        self.assertEqual(malformed.status, 403)
        bare_bracket = self.request(
            "GET",
            "/api/server",
            headers={"Host": "[::1]:9002"},
            app=app,
        )
        self.assertEqual(bare_bracket.status, 200)

    def test_origin_requires_scheme_host_port_match(self):
        app = self._port_app()
        host = {"Host": "127.0.0.1:9002"}
        good = dict(host)
        good["Origin"] = "http://127.0.0.1:9002"
        self.assertEqual(
            self.request(
                "GET", "/api/server", headers=good, app=app
            ).status,
            200,
        )
        for bad_origin in (
            "http://127.0.0.1:9999",
            "https://127.0.0.1",
            "ftp://127.0.0.1:9002",
            "null",
            "http://127.0.0.1:notaport",
            "http://evil.example.com:9002",
        ):
            headers = dict(host)
            headers["Origin"] = bad_origin
            result = self.request(
                "GET", "/api/server", headers=headers, app=app
            )
            self.assertEqual(
                result.status, 403, f"origin={bad_origin!r}"
            )
        bad_referer = dict(host)
        bad_referer["Referer"] = "http://evil.example.com/"
        self.assertEqual(
            self.request(
                "GET",
                "/api/server",
                headers=bad_referer,
                app=app,
            ).status,
            403,
        )
        good_referer = dict(host)
        good_referer["Referer"] = "http://127.0.0.1:9002/"
        self.assertEqual(
            self.request(
                "GET",
                "/api/server",
                headers=good_referer,
                app=app,
            ).status,
            200,
        )

    # -- LAN acknowledgement -------------------------------

    def test_lan_requires_plain_http_ack(self):
        with self.assertRaises(ValueError):
            DashboardConfig(
                enabled=True, token=TOKEN, allow_lan=True
            ).validate()
        DashboardConfig(
            enabled=True,
            token=TOKEN,
            allow_lan=True,
            allow_lan_plain_http_ack=True,
        ).validate()

    # -- incarnation-required resume -----------------------

    def test_resume_without_incarnation_is_400(self):
        stub = make_stub("resume-guard")
        stub._process_observer = idle_observer
        stub._append_replay("hello-resume")
        self.register(stub)
        fresh, _ = self.get_json(
            "/api/sessions/resume-guard/replay?cursor=0"
        )
        self.assertEqual(fresh.status, 200)
        missing, data = self.get_json(
            "/api/sessions/resume-guard/replay?cursor=1"
        )
        self.assertEqual(missing.status, 400)
        self.assertEqual(data["error"], "incarnation_required")
        self.assertEqual(data["incarnation"], stub.incarnation)
        wrong, _ = self.get_json(
            "/api/sessions/resume-guard/replay"
            "?cursor=1&incarnation=stale-incarnation",
        )
        self.assertEqual(wrong.status, 409)
        ok, _ = self.get_json(
            "/api/sessions/resume-guard/replay"
            f"?cursor=1&incarnation={stub.incarnation}",
        )
        self.assertEqual(ok.status, 200)
        mid, mid_data = self.get_json(
            "/api/sessions/resume-guard/replay?cursor=1:1"
        )
        self.assertEqual(mid.status, 400)
        self.assertEqual(
            mid_data["error"], "incarnation_required"
        )

    # -- incarnation-keyed health ---------------------------

    def test_health_cache_keyed_by_incarnation(self):
        v1_calls = []
        v2_calls = []

        def v1_observer(pid, timeout):
            v1_calls.append(pid)
            return busy_observer(pid, timeout)

        def v2_observer(pid, timeout):
            v2_calls.append(pid)
            return idle_observer(pid, timeout)

        stub = make_stub("reuse-health")
        stub._process_observer = v1_observer
        self.register(stub)
        _, first = self.get_json(
            "/api/sessions/reuse-health/health"
        )
        self.assertEqual(first["health"], "busy")
        self.assertFalse(first["throttled"])
        self.assertEqual(len(v1_calls), 1)

        # end_session + begin_session(same name).
        replacement = make_stub("reuse-health")
        replacement._process_observer = v2_observer
        with terminal_mcp._sessions_lock:
            terminal_mcp._sessions["reuse-health"] = replacement
        _, second = self.get_json(
            "/api/sessions/reuse-health/health"
        )
        self.assertEqual(second["health"], "unknown")
        self.assertEqual(
            second["evidence"], "no_descendants_observed"
        )
        self.assertFalse(second["throttled"])
        self.assertEqual(len(v2_calls), 1)
        self.assertEqual(len(v1_calls), 1)
        for key in self.app.health_cache:
            self.assertIsInstance(key, tuple)

    # -- injected registry ---------------------------------

    def test_injected_registry_source(self):
        private: dict = {}
        stub = make_stub("injected-only")
        stub._process_observer = idle_observer
        private["injected-only"] = stub
        source = DashboardSessionSource(
            get_session=private.get,
            list_sessions=lambda: sorted(private.items()),
        )
        app = DashboardApp(
            DashboardConfig(
                enabled=True, port=0, token=TOKEN
            ),
            session_source=source,
        )
        result, data = self.get_json("/api/sessions", app=app)
        self.assertEqual(result.status, 200)
        self.assertEqual(
            [entry["name"] for entry in data["sessions"]],
            ["injected-only"],
        )
        with terminal_mcp._sessions_lock:
            self.assertNotIn(
                "injected-only", terminal_mcp._sessions
            )
        _, default_data = self.get_json("/api/sessions")
        self.assertNotIn(
            "injected-only",
            [entry["name"] for entry in default_data["sessions"]],
        )

    # -- list health concurrency ----------------------------

    def test_list_health_queries_run_concurrently(self):
        import threading as thread_mod

        barrier = thread_mod.Barrier(2, timeout=10)

        def rendezvous(pid, timeout):
            barrier.wait()
            return {
                "supported": True,
                "method": "fake-ps",
                "shell_pid": pid,
                "children": [
                    {
                        "pid": pid + 1,
                        "ppid": pid,
                        "name": "sleep",
                    }
                ],
                "foreground": None,
                "foreground_note": "fake",
                "error": None,
            }

        for name in ("conc-a", "conc-b"):
            stub = make_stub(name)
            stub._process_observer = rendezvous
            self.register(stub)
        _, data = self.get_json("/api/sessions")
        by_name = {
            entry["name"]: entry
            for entry in data["sessions"]
            if entry["name"] in ("conc-a", "conc-b")
        }
        # A serial list path would deadlock the barrier
        # (timeout -> observer failure), never busy.
        self.assertEqual(by_name["conc-a"]["health"], "busy")
        self.assertEqual(by_name["conc-b"]["health"], "busy")

    # -- HTTP bounds ----------------------------------------

    def test_http_concurrency_and_timeouts_configured(self):
        self.assertEqual(
            DASHBOARD_MAX_CONCURRENT_REQUESTS, 32
        )
        self.assertEqual(
            max(64, DASHBOARD_MAX_CONCURRENT_REQUESTS), 64
        )
        self.assertGreater(DASHBOARD_SOCKET_TIMEOUT, 0)
        self.assertEqual(
            DashboardHandler.timeout, DASHBOARD_SOCKET_TIMEOUT
        )

    def test_http_listen_backlog_scales_with_concurrency(self):
        server = DashboardServer(
            DashboardConfig(enabled=True, port=0, token=TOKEN),
            max_concurrent_requests=96,
        )
        try:
            self.assertEqual(server.request_queue_size, 96)
        finally:
            server.server_close()

    # -- live HTTP wiring (optional) ------------------------

    def test_live_http_server_roundtrip(self):
        import http.client

        try:
            server, _thread = start_dashboard(
                DashboardConfig(
                    enabled=True, port=0, token=TOKEN
                )
            )
        except OSError as exc:
            self.skipTest(f"socket bind unavailable: {exc}")
        try:
            port = server.server_address[1]
            stub = make_stub("live-roundtrip")
            stub._process_observer = idle_observer
            stub._append_replay("live-bytes")
            self.register(stub)

            conn = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=10
            )
            conn.request(
                "GET",
                "/api/sessions/live-roundtrip/replay?cursor=0",
                headers={"Authorization": f"Bearer {TOKEN}"},
            )
            response = conn.getresponse()
            body = response.read()
            conn.close()
            self.assertEqual(response.status, 200)
            self.assertIsNone(
                response.getheader(
                    "Access-Control-Allow-Origin"
                )
            )
            self.assertIn("live-bytes", body.decode("utf-8"))

            # Unauthenticated live request is rejected.
            conn = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=10
            )
            conn.request("GET", "/api/sessions")
            response = conn.getresponse()
            response.read()
            conn.close()
            self.assertEqual(response.status, 401)
        finally:
            stop_dashboard(server)


class DashboardClientStaticCase(unittest.TestCase):
    """Static guards for static/dashboard/app.js.

    Live client behavior is covered by the Node harness in
    tests/test_dashboard_integration.py where Node exists;
    these guards pin the key invariants in pure-Python
    runs too.
    """

    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        with open(
            os.path.join(root, "static", "dashboard", "app.js"),
            encoding="utf-8",
        ) as handle:
            cls.js = handle.read()

    def test_fixed_terminal_geometry(self):
        self.assertIn("FIXED_COLS = 120", self.js)
        self.assertIn("FIXED_ROWS = 30", self.js)
        self.assertIn("cols: FIXED_COLS", self.js)
        self.assertIn("rows: FIXED_ROWS", self.js)

    def test_never_resizes_terminal(self):
        self.assertNotIn("term.resize(", self.js)
        self.assertNotIn("ResizeObserver", self.js)
        self.assertNotIn("fitView(", self.js)

    def test_watch_binds_incarnation(self):
        self.assertIn(
            "function openView(name, incarnation)", self.js
        )
        self.assertIn(
            "incarnation: incarnation || null", self.js
        )

    def test_empty_response_updates_cursor(self):
        start = self.js.index("if (!pending)")
        end = self.js.index("return;", start)
        region = self.js[start:end]
        self.assertIn(
            "view.cursor = replay.next_cursor", region
        )

    def test_stale_409_stops_polling(self):
        start = self.js.index("err.status === 409")
        end = self.js.index("return;", start)
        region = self.js[start:end]
        self.assertIn("view.stale = true", region)
        self.assertNotIn("scheduleView", region)

    def test_auth_failure_stops_and_resumes(self):
        self.assertIn("view.authFailed = true", self.js)
        self.assertIn("resumeAuthFailedViews", self.js)


class InstallAssetsCase(unittest.TestCase):
    """Pinned-hash verification + atomic install (offline).

    Downloads are served from a local file:// upstream so
    no network is used; pinned hashes are monkeypatched to
    the fixture digests (or to wrong values).
    """

    def _write_upstream(self, root: Path) -> dict:
        blobs = {
            "lib/xterm.js": b"fake-Terminal-bytes",
            "css/xterm.css": b"fake-.xterm-bytes",
            "LICENSE": b"fake-MIT-bytes",
        }
        for remote, blob in blobs.items():
            dest = root / remote
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
        return blobs

    def test_real_upstream_pins_are_recorded(self):
        from dashboard import install_assets

        self.assertEqual(
            install_assets.KNOWN_SHA256,
            {
                "xterm.js": "1f991ac3b4b283ebf96e60ae23a00a52765dd3a2e46fa6fdda9f1aab032f7495",
                "xterm.css": "ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6",
                "LICENSE": "b569f629d00f2626a8100df2a1798210535621e42164dfd426a6fe5aac7b0ccd",
            },
        )

    def test_install_refuses_unpinned_before_network(self):
        from dashboard import install_assets

        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(
                    install_assets, "KNOWN_SHA256", {}
                ),
                mock.patch.object(
                    install_assets,
                    "vendor_dir",
                    return_value=Path(tmp),
                ),
                mock.patch.object(
                    install_assets,
                    "_fetch",
                    side_effect=AssertionError("network used"),
                ),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    install_assets.install()
        self.assertIn("pinned SHA-256", str(ctx.exception))

    def test_pinned_roundtrip_atomic_and_verified(self):
        from dashboard import install_assets

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            upstream = tmp / "upstream"
            target = tmp / "target"
            target.mkdir()
            blobs = self._write_upstream(upstream)
            pins = {
                local: hashlib.sha256(
                    blobs[remote]
                ).hexdigest()
                for remote, (
                    local,
                    _marker,
                ) in install_assets.XTERM_FILES.items()
            }
            with (
                mock.patch.object(
                    install_assets,
                    "XTERM_BASE_URL",
                    "file://" + str(upstream),
                ),
                mock.patch.object(
                    install_assets, "KNOWN_SHA256", dict(pins)
                ),
                mock.patch.object(
                    install_assets,
                    "vendor_dir",
                    return_value=target,
                ),
            ):
                checksums = install_assets.install()
                self.assertEqual(checksums, pins)
                for remote, (local, _marker) in (
                    install_assets.XTERM_FILES.items()
                ):
                    self.assertEqual(
                        (target / local).read_bytes(),
                        blobs[remote],
                    )
                self.assertTrue(
                    (target / "SHA256SUMS").is_file()
                )
                self.assertTrue(install_assets.check())

                # Corruption is detected offline.
                with (target / "xterm.js").open("ab") as fh:
                    fh.write(b"tampered")
                self.assertFalse(install_assets.check())

                # A wrong pin aborts the reinstall and
                # leaves the previous bytes untouched
                # (verify-before-install, atomic write).
                before = (target / "xterm.css").read_bytes()
                bad_pins = dict(pins)
                bad_pins["xterm.css"] = "0" * 64
                with mock.patch.object(
                    install_assets,
                    "KNOWN_SHA256",
                    bad_pins,
                ):
                    with self.assertRaises(RuntimeError):
                        install_assets.install(force=True)
                self.assertEqual(
                    (target / "xterm.css").read_bytes(), before
                )
                leftovers = [
                    name
                    for name in os.listdir(target)
                    if name.endswith(".tmp")
                ]
                self.assertEqual(leftovers, [])

    def test_check_warns_when_unpinned(self):
        from dashboard import install_assets

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for _remote, (local, marker) in (
                install_assets.XTERM_FILES.items()
            ):
                (tmp / local).write_bytes(
                    b"prefix-" + marker + b"-suffix"
                )
            with (
                mock.patch.object(
                    install_assets,
                    "vendor_dir",
                    return_value=tmp,
                ),
                mock.patch.object(
                    install_assets, "KNOWN_SHA256", {}
                ),
            ):
                # Presence passes, but authenticity cannot
                # be verified without pins (warning).
                self.assertTrue(install_assets.check())


if __name__ == "__main__":
    unittest.main()
