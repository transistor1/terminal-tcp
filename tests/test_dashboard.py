"""Dashboard tests: polling API, security, read-only.

Hermetic: stub sessions via __new__ with an exploding PTY
(proves the dashboard never touches the live PTY), injected
process observers (no real `ps`), and the socket-free
`DashboardApp.handle()` entry point, which is the exact code
path the HTTP adapter serves. One optional live-socket test
verifies real HTTP wiring where binding is permitted and
skips otherwise.

Covers: opt-in/token gating, Host/Origin/method guards,
opaque cursor pagination (int and string), replay gaps,
reconnect resume, invalid cursors, incarnation mismatch on
name reuse, concurrent independent viewers, read-only
guarantees (consuming MCP buffer untouched), health
throttling, args redaction, no-descendants=unknown,
Windows-unsupported observation, and missing-asset failure.
"""

import json
import os
import queue
import sys
import threading
import time
import unittest
from collections import deque
from urllib.parse import quote

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
)

import terminal_mcp
from dashboard.server import (
    DashboardApp,
    DashboardConfig,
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

        # Caught up: empty, no gap.
        _, caught = self.get_json(
            f"/api/sessions/replay-int/replay"
            f"?cursor={quote(str(cursor))}",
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
                f"?cursor={quote(cursor)}&max_chars=30",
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
            "/api/sessions/replay-future/replay?cursor=99999",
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

        def viewer(index: int):
            try:
                collected = ""
                cursor = "0"
                while True:
                    _r, data = self.get_json(
                        f"/api/sessions/shared-view/replay"
                        f"?cursor={quote(cursor)}"
                        f"&max_chars=37",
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


if __name__ == "__main__":
    unittest.main()
