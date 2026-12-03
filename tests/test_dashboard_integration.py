"""Dashboard integration tests.

- CLIMainEntryCase executes the actual `terminal_mcp.py` file as
  `__main__` (source exec in a live namespace) with the real CLI
  flags, covering the true
  `__main__` vs `import terminal_mcp` registry duality: a session
  created in the `__main__` registry must be served by the
  CLI-started dashboard while the import-based registry stays
  empty. Live HTTP then replays the browser bootstrap
  (unauthenticated page + subresources, rejected unauthenticated
  API, token API) plus a request-concurrency smoke test.
- IdleTimeoutCase proves accepted sockets carry a timeout.
- DashboardClientHarnessCase drives the real
  `static/dashboard/app.js` in Node with DOM/fetch/timer stubs
  and asserts incarnation binding, empty-response cursor
  adoption, 409 stop, auth stop/resume, and fixed geometry.

Live tests skip where socket binding is unavailable; the Node
test skips where Node is unavailable.
"""

import concurrent.futures
import http.client
import json
import logging
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import deque
from unittest import mock

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
)

import terminal_mcp
from dashboard.server import (
    DashboardConfig,
    DashboardServer,
    stop_dashboard,
)

TOKEN = "cli-int-token-xyz-12345"


def _repo_root():
    return os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )


def _make_main_stub(namespace, name="cli-created"):
    """Build a stub session from a __main__-namespace's classes.

    Same shape as a real TerminalSession (observability state
    included) but without spawning a PTY.
    """
    session_cls = namespace["TerminalSession"]
    stub = session_cls.__new__(session_cls)
    stub.name = name
    stub.system = "Linux"
    stub.pid = 4242
    stub.closed = False
    stub.output = deque()
    stub.output_chars = 0
    stub.dropped_chars = 0
    stub.last_output_at = time.monotonic()
    stub.output_cv = threading.Condition()
    stub.write_queue = queue.Queue(
        maxsize=namespace["MAX_WRITE_QUEUE"]
    )
    stub.exited = threading.Event()
    stub.job_lock = threading.Lock()
    stub.active_job = None
    stub._init_observability_state()

    class _ExplodingPTY:
        def __getattribute__(self, name):
            raise AssertionError(f"PTY touched: {name}")

    stub.pty = _ExplodingPTY()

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

    stub._process_observer = idle_observer
    return stub


def _main_script_path():
    return os.path.join(_repo_root(), "terminal_mcp.py")


def _exec_main_as_name_main(namespace):
    """Execute terminal_mcp.py source as __main__ in place.

    Unlike runpy (which copies/returns globals), exec runs
    directly in the caller's dict, so a live test can reach
    the running `__main__` registry while it is blocked.
    """
    script = _main_script_path()
    with open(script, encoding="utf-8") as handle:
        code = compile(handle.read(), script, "exec")
    namespace.setdefault("__name__", "__main__")
    namespace.setdefault("__file__", script)
    script_dir = os.path.dirname(script)
    sys.path.insert(0, script_dir)
    try:
        exec(code, namespace)  # noqa: S102 (test harness)
    finally:
        try:
            sys.path.remove(script_dir)
        except ValueError:
            pass


def _run_main_entry(script_extra_argv, fake_start_dashboard):
    """Execute terminal_mcp.py as __main__ with fakes.

    Returns (namespace, errors). MCPServer.run is stubbed to
    return immediately; dashboard start/stop are stubbed by
    the caller. Never binds sockets.
    """
    import dashboard.server as dashboard_server
    from mcp.server import MCPServer

    errors: list = []
    namespace: dict = {}
    old_argv = sys.argv
    sys.argv = ["terminal_mcp.py"] + list(script_extra_argv)
    log = logging.getLogger("terminal_mcp")
    old_handlers = list(log.handlers)
    with (
        mock.patch.object(
            MCPServer, "run", lambda self, **kw: None
        ),
        mock.patch.object(
            dashboard_server,
            "start_dashboard",
            fake_start_dashboard,
        ),
        mock.patch.object(
            dashboard_server, "stop_dashboard", lambda s: None
        ),
    ):
        try:
            _exec_main_as_name_main(namespace)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            sys.argv = old_argv
            for handler in list(log.handlers):
                if handler not in old_handlers:
                    log.removeHandler(handler)
                    handler.close()
    return namespace, errors


def _http_get(port, path, token=None, headers=None):
    conn = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=10
    )
    hdrs = dict(headers or {})
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    conn.request("GET", path, headers=hdrs)
    response = conn.getresponse()
    body = response.read()
    result = (
        response.status,
        body,
        response.getheader("Content-Security-Policy"),
        response.getheader("Access-Control-Allow-Origin"),
    )
    conn.close()
    return result


class CLIMainEntryCase(unittest.TestCase):
    """Real CLI entry (`__main__`) + live HTTP bootstrap."""

    def test_cli_main_entry_serves_created_session(self):
        from mcp.server import MCPServer

        started = threading.Event()
        finish = threading.Event()
        errors: list = []
        namespace: dict = {}

        def fake_run(self, transport=None, port=None, **kwargs):
            started.set()
            if not finish.wait(timeout=60):
                raise TimeoutError(
                    "harness never released mcp.run"
                )
            return None

        old_argv = sys.argv
        sys.argv = [
            "terminal_mcp.py",
            "--dashboard",
            "--dashboard-port",
            "0",
            "--dashboard-token",
            TOKEN,
            "--port",
            "0",
            "-q",
        ]
        patcher = mock.patch.object(MCPServer, "run", fake_run)
        patcher.start()
        log = logging.getLogger("terminal_mcp")
        old_handlers = list(log.handlers)

        def _run():
            try:
                _exec_main_as_name_main(namespace)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
                started.set()

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        try:
            if not started.wait(timeout=30):
                self.fail(
                    "CLI as __main__ never reached mcp.run"
                )
            if errors:
                err = errors[0]
                if isinstance(err, OSError):
                    self.skipTest(
                        f"socket bind unavailable: {err}"
                    )
                raise err
            self.assertEqual(
                namespace.get("__name__"), "__main__"
            )
            server = namespace.get("dashboard_server")
            self.assertIsNotNone(
                server,
                "CLI did not start dashboard_server",
            )
            self.assertEqual(
                server.request_queue_size,
                64,
            )
            port = server.server_address[1]

            # The import-based registry is a SEPARATE empty
            # one: the dashboard must NOT read it.
            with terminal_mcp._sessions_lock:
                self.assertNotIn(
                    "cli-created", terminal_mcp._sessions
                )

            # Create a session object in the live __main__
            # registry (same shape as a real session, but
            # without spawning a PTY).
            stub = _make_main_stub(namespace)
            stub._append_replay("cli-live-bytes")
            with namespace["_sessions_lock"]:
                namespace["_sessions"]["cli-created"] = stub
            incarnation = stub.incarnation
            try:
                self._live_bootstrap(port, incarnation)
                self._live_concurrency_smoke(port)
            finally:
                with namespace["_sessions_lock"]:
                    namespace["_sessions"].pop(
                        "cli-created", None
                    )
        finally:
            finish.set()
            thread.join(timeout=30)
            patcher.stop()
            sys.argv = old_argv
            for handler in list(log.handlers):
                if handler not in old_handlers:
                    log.removeHandler(handler)
                    handler.close()
            self.assertFalse(
                thread.is_alive(), "CLI thread did not exit"
            )

    def _live_bootstrap(self, port, incarnation):
        # Page + subresources load WITHOUT the token and
        # leak nothing; API requires the token.
        status, body, csp, cors = _http_get(port, "/")
        self.assertIn(status, (200, 503))
        text = body.decode("utf-8", "replace")
        if status == 503:
            self.assertIn("dashboard.install_assets", text)
        self.assertNotIn("cli-created", text)
        self.assertNotIn("cli-live-bytes", text)
        self.assertIsNotNone(csp)
        self.assertIsNone(cors)

        for path in (
            "/assets/app.js",
            "/assets/styles.css",
        ):
            status, body, _c, _o = _http_get(port, path)
            self.assertEqual(status, 200, path)
            self.assertNotIn(
                "cli-live-bytes",
                body.decode("utf-8", "replace"),
            )

        for path in ("/api/server", "/api/sessions"):
            status, _b, _c, _o = _http_get(port, path)
            self.assertEqual(status, 401, path)

        status, body, csp, cors = _http_get(
            port, "/api/sessions", token=TOKEN
        )
        self.assertEqual(status, 200)
        self.assertIsNotNone(csp)
        self.assertIsNone(cors)
        data = json.loads(body.decode("utf-8"))
        names = [entry["name"] for entry in data["sessions"]]
        self.assertIn("cli-created", names)
        entry = [
            e for e in data["sessions"] if e["name"] == "cli-created"
        ][0]
        self.assertEqual(entry["incarnation"], incarnation)

        status, body, _c, _o = _http_get(
            port,
            "/api/sessions/cli-created/replay"
            f"?cursor=0&incarnation={incarnation}",
            token=TOKEN,
        )
        self.assertEqual(status, 200)
        self.assertIn(
            "cli-live-bytes", body.decode("utf-8", "replace")
        )

        # Resumed nonzero cursor without incarnation is
        # rejected over live HTTP too.
        status, body, _c, _o = _http_get(
            port,
            "/api/sessions/cli-created/replay?cursor=1",
            token=TOKEN,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            json.loads(body.decode("utf-8"))["error"],
            "incarnation_required",
        )

    def _live_concurrency_smoke(self, port):
        # Parallel authed requests all succeed under the
        # connection bound.
        def one(_index):
            status, _b, _c, _o = _http_get(
                port, "/api/server", token=TOKEN
            )
            return status

        for _round in range(5):
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=20
            ) as pool:
                statuses = list(pool.map(one, range(20)))
            self.assertEqual(statuses, [200] * 20)


class CLIRegistryInjectionCase(unittest.TestCase):
    """CLI `__main__` wiring without sockets (always runs).

    Executes the real `terminal_mcp.py` as `__main__` with
    stubbed servers and proves the injected dashboard
    session source reads the `__main__` registry (not the
    separate empty import-registry).
    """

    def test_cli_injects_main_registry(self):
        from dashboard.server import DashboardSessionSource

        captured: dict = {}

        def fake_start_dashboard(config, session_source=None):
            captured["config"] = config
            captured["source"] = session_source
            return mock.Mock(), mock.Mock()

        namespace, errors = _run_main_entry(
            [
                "--dashboard",
                "--dashboard-port",
                "0",
                "--dashboard-token",
                TOKEN,
                "--port",
                "0",
                "-q",
            ],
            fake_start_dashboard,
        )
        self.assertEqual(errors, [])
        self.assertEqual(namespace.get("__name__"), "__main__")
        config = captured.get("config")
        source = captured.get("source")
        self.assertIsNotNone(config)
        self.assertTrue(config.enabled)
        self.assertEqual(config.token, TOKEN)
        self.assertIsInstance(source, DashboardSessionSource)

        stub = _make_main_stub(namespace, name="wired-session")
        stub._append_replay("wired-bytes")
        with namespace["_sessions_lock"]:
            namespace["_sessions"]["wired-session"] = stub
        try:
            with terminal_mcp._sessions_lock:
                self.assertNotIn(
                    "wired-session", terminal_mcp._sessions
                )
            self.assertIs(
                source.get_session("wired-session"), stub
            )
            listed = dict(source.list_sessions())
            self.assertIs(listed.get("wired-session"), stub)
            self.assertIsNone(source.get_session("nope"))
        finally:
            with namespace["_sessions_lock"]:
                namespace["_sessions"].pop(
                    "wired-session", None
                )

    def test_cli_lan_requires_ack(self):
        captured: dict = {}

        def fake_start_dashboard(config, session_source=None):
            captured["started"] = True
            return mock.Mock(), mock.Mock()

        # --dashboard-allow-lan without the plain-HTTP
        # acknowledgement is a CLI usage error (no start).
        _ns, errors = _run_main_entry(
            [
                "--dashboard",
                "--dashboard-token",
                TOKEN,
                "--dashboard-allow-lan",
                "--port",
                "0",
                "-q",
            ],
            fake_start_dashboard,
        )
        self.assertNotIn("started", captured)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], SystemExit)
        self.assertNotEqual(errors[0].code, 0)


class HandlerSocketPairCase(unittest.TestCase):
    """Real HTTP bytes through the real handler, no binding."""

    def test_request_response_roundtrip(self):
        from dashboard.server import DashboardApp
        from terminal_mcp import TerminalSession

        stub = TerminalSession.__new__(TerminalSession)
        stub.name = "pair-session"
        stub.system = "Linux"
        stub.pid = 4242
        stub.closed = False
        stub.output = deque()
        stub.output_chars = 0
        stub.dropped_chars = 0
        stub.last_output_at = time.monotonic()
        stub.output_cv = threading.Condition()
        stub.write_queue = queue.Queue(
            maxsize=terminal_mcp.MAX_WRITE_QUEUE
        )
        stub.exited = threading.Event()
        stub.job_lock = threading.Lock()
        stub.active_job = None
        stub._init_observability_state()

        class _ExplodingPTY:
            def __getattribute__(self, name):
                raise AssertionError(f"PTY touched: {name}")

        stub.pty = _ExplodingPTY()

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

        stub._process_observer = idle_observer
        stub._append_replay("pair-bytes")

        app = DashboardApp(
            DashboardConfig(enabled=True, port=0, token=TOKEN)
        )
        with terminal_mcp._sessions_lock:
            terminal_mcp._sessions["pair-session"] = stub
        try:
            body = self._exchange(
                app,
                "GET /api/sessions HTTP/1.0\r\n"
                "Host: 127.0.0.1\r\n"
                f"Authorization: Bearer {TOKEN}\r\n"
                "\r\n",
            )
            head, payload = body.split(b"\r\n\r\n", 1)
            self.assertIn(b"200", head.split(b"\r\n", 1)[0])
            self.assertIn(b"pair-session", payload)
            self.assertIn(b"Content-Security-Policy:", head)
            self.assertNotIn(b"Access-Control-", head)

            unauth = self._exchange(
                app,
                "GET /api/sessions HTTP/1.0\r\n"
                "Host: 127.0.0.1\r\n"
                "\r\n",
            )
            self.assertIn(b"401", unauth.split(b"\r\n", 1)[0])
        finally:
            with terminal_mcp._sessions_lock:
                terminal_mcp._sessions.pop("pair-session", None)

    def test_idle_handler_times_out(self):
        # Mechanism behind IdleTimeoutCase, without binding:
        # a handler with a short timeout closes an idle
        # connection instead of holding its thread forever.
        from dashboard.server import (
            DashboardApp,
            DashboardHandler,
        )

        app = DashboardApp(
            DashboardConfig(enabled=True, port=0, token=TOKEN)
        )
        handler_cls = type(
            "TimeoutProbeHandler",
            (DashboardHandler,),
            {"timeout": 0.3},
        )
        client_side, server_side = socket.socketpair()
        fake_server = mock.Mock()
        fake_server.dashboard_app = app
        errors: list = []

        def serve():
            try:
                handler_cls(
                    server_side,
                    ("127.0.0.1", 1),
                    fake_server,
                )
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                try:
                    server_side.close()
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            client_side.settimeout(5)
            data = client_side.recv(1024)
        finally:
            client_side.close()
            thread.join(timeout=15)
        self.assertEqual(data, b"")
        self.assertFalse(thread.is_alive(), "handler hung")
        self.assertEqual(errors, [])

    def _exchange(self, app, request_text):
        from dashboard.server import DashboardHandler

        client_side, server_side = socket.socketpair()
        fake_server = mock.Mock()
        fake_server.dashboard_app = app
        errors: list = []

        def serve():
            try:
                DashboardHandler(
                    server_side,
                    ("127.0.0.1", 12345),
                    fake_server,
                )
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                try:
                    server_side.close()
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            client_side.settimeout(10)
            client_side.sendall(request_text.encode("utf-8"))
            chunks = []
            while True:
                chunk = client_side.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            client_side.close()
            thread.join(timeout=15)
        self.assertFalse(thread.is_alive(), "handler hung")
        self.assertEqual(errors, [])
        return b"".join(chunks)


class IdleTimeoutCase(unittest.TestCase):
    def test_idle_connection_times_out(self):
        try:
            server = DashboardServer(
                DashboardConfig(
                    enabled=True, port=0, token=TOKEN
                ),
                socket_timeout=0.3,
            )
        except OSError as exc:
            self.skipTest(f"socket bind unavailable: {exc}")
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        try:
            port = server.server_address[1]
            sock = socket.create_connection(
                ("127.0.0.1", port), timeout=5
            )
            sock.settimeout(5)
            try:
                data = sock.recv(1024)
            finally:
                sock.close()
            # EOF: the server closed the idle connection.
            self.assertEqual(data, b"")
        finally:
            stop_dashboard(server)
            thread.join(timeout=10)


_HARNESS_JS = r"""
// Node harness: drives the real dashboard app.js with DOM,
// fetch, timer, and xterm stubs. Prints one JSON line:
// {"results": [{name, pass, extra}], "fatal": ...}.
const fs = require("fs");
const APP = fs.readFileSync(process.argv[2], "utf8");
const results = [];
function check(name, cond, extra) {
  results.push({ name: name, pass: !!cond, extra: extra || "" });
}

const store = {};
global.sessionStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};

function makeClassList() {
  const s = new Set();
  return {
    toggle: (c, on) => { if (on) s.add(c); else s.delete(c); },
    contains: (c) => s.has(c),
  };
}
function makeEl(id) {
  return {
    _id: id,
    textContent: "",
    value: "",
    hidden: false,
    disabled: false,
    className: "",
    style: {},
    children: [],
    parentNode: null,
    classList: makeClassList(),
    _listeners: {},
    addEventListener: function (t, fn) {
      (this._listeners[t] = this._listeners[t] || []).push(fn);
    },
    appendChild: function (c) {
      c.parentNode = this;
      this.children.push(c);
      return c;
    },
    removeChild: function (c) {
      const i = this.children.indexOf(c);
      if (i >= 0) this.children.splice(i, 1);
      return c;
    },
  };
}
function makeContainer(id) {
  const e = makeEl(id);
  let text = "";
  Object.defineProperty(e, "textContent", {
    get: () => text,
    set: (v) => {
      text = String(v);
      if (v === "") e.children = [];
    },
  });
  return e;
}
const ELS = {
  "conn-status": makeEl("conn-status"),
  "session-list": makeContainer("session-list"),
  "sessions-hint": makeEl("sessions-hint"),
  "view-grid": makeContainer("view-grid"),
  "auth-form": makeEl("auth-form"),
  "token-input": makeEl("token-input"),
  "disconnect-btn": makeEl("disconnect-btn"),
};
global.document = {
  _els: ELS,
  getElementById: (id) => ELS[id],
  createElement: (tag) => makeEl("created:" + tag),
  createTextNode: (t) => ({ text: t, nodeType: 3 }),
  body: makeEl("body"),
};
global.window = { addEventListener: () => {} };

let now = 0;
let seq = 0;
const timers = new Map();
global.setTimeout = (fn, ms) => {
  const id = ++seq;
  timers.set(id, { fn: fn, at: now + (ms || 0), every: 0 });
  return id;
};
global.clearTimeout = (id) => { timers.delete(id); };
global.setInterval = (fn, ms) => {
  const id = ++seq;
  timers.set(id, { fn: fn, at: now + ms, every: ms });
  return id;
};
global.clearInterval = (id) => { timers.delete(id); };
function tick(ms) {
  now += ms;
  const due = [...timers.entries()]
    .filter(([, t]) => t.at <= now)
    .sort((a, b) => a[1].at - b[1].at);
  for (const [id, t] of due) {
    if (!timers.has(id)) continue;
    if (t.every) t.at = now + t.every;
    else timers.delete(id);
    t.fn();
  }
}

const termOptsList = [];
const termWrites = [];
let resizeCalls = 0;
global.Terminal = function (opts) {
  termOptsList.push(opts);
  return {
    open: () => {},
    write: (text, cb) => {
      termWrites.push(text);
      if (cb) setImmediate(cb);
    },
    dispose: () => {},
    resize: () => { resizeCalls++; },
  };
};

const fetchCalls = [];
let fetchImpl = async () => ({
  status: 404,
  ok: false,
  json: async () => ({ error: "no_impl" }),
});
global.fetch = async (path, opts) => {
  fetchCalls.push({
    path: path,
    auth: (opts && opts.headers && opts.headers.Authorization) || "",
  });
  return fetchImpl(path, opts);
};
function jsonResp(status, body) {
  return {
    status: status,
    ok: status >= 200 && status < 300,
    json: async () => body,
  };
}
function replayResp(nextCursor, segments, extra) {
  return jsonResp(200, Object.assign({
    incarnation: "INC1",
    cursor_reset: false,
    replay: {
      gap: false,
      segments: segments,
      next_cursor: nextCursor,
      has_more: false,
      dropped_segments: 0,
      dropped_chars: 0,
      first_seq: 1,
    },
  }, extra || {}));
}
function sessionListResp() {
  return jsonResp(200, { sessions: [
    {
      name: "s1",
      incarnation: "INC1",
      health: "unknown",
      pid: 111,
      replay_head_seq: 5,
      evidence: "e",
    },
  ]});
}
async function flush(n) {
  for (let i = 0; i < (n || 12); i++) {
    await new Promise((r) => setImmediate(r));
  }
}
function replayCalls() {
  return fetchCalls.filter((c) => c.path.includes("/replay"));
}

(async () => {
  eval(APP);

  // Phase 1: submit token, list sessions.
  fetchImpl = async (path) => {
    if (path === "/api/sessions") return sessionListResp();
    return jsonResp(404, { error: "not_found" });
  };
  ELS["token-input"].value = "tok123";
  for (const fn of ELS["auth-form"]._listeners.submit) {
    fn({ preventDefault: () => {} });
  }
  await flush();
  check("token stored", store["mcp-dashboard-token"] === "tok123");
  check(
    "list fetched with bearer",
    fetchCalls.some(
      (c) => c.path === "/api/sessions" && c.auth === "Bearer tok123"
    )
  );
  const li = ELS["session-list"].children[0];
  const btn = li && li.children.find((c) => c._listeners.click);
  check("watch button rendered", !!btn && btn.textContent === "Watch");

  // Phase 2: Watch binds the incarnation; cursor adoption;
  // 409 stops the stale view.
  const replayQueue = [
    replayResp(1, [{ seq: 1, text: "hi" }]),
    replayResp(5, []),
    jsonResp(409, {
      error: "incarnation_mismatch",
      incarnation: "INC2",
    }),
  ];
  fetchImpl = async (path) => {
    if (path === "/api/sessions") return sessionListResp();
    if (path.includes("/replay")) {
      return replayQueue.length ? replayQueue.shift()
        : replayResp(5, []);
    }
    return jsonResp(404, { error: "not_found" });
  };
  fetchCalls.length = 0;
  btn._listeners.click[0]();
  await flush();
  check(
    "terminal fixed geometry",
    termOptsList.length === 1 &&
      termOptsList[0].cols === 120 &&
      termOptsList[0].rows === 30,
    JSON.stringify(termOptsList[0] || null)
  );
  check("no resize calls", resizeCalls === 0);
  const firstPoll = replayCalls()[0];
  check(
    "first poll binds incarnation",
    !!firstPoll &&
      firstPoll.path.includes("cursor=0") &&
      firstPoll.path.includes("incarnation=INC1"),
    firstPoll && firstPoll.path
  );
  check("terminal wrote segment", termWrites.join("") === "hi");
  tick(1000);
  await flush();
  tick(1000);
  await flush();
  const replays = replayCalls();
  check("three polls issued", replays.length === 3, String(replays.length));
  check(
    "second poll used cursor 1",
    replays.length >= 2 && replays[1].path.includes("cursor=1"),
    replays[1] && replays[1].path
  );
  check(
    "third poll used clamped cursor 5",
    replays.length >= 3 && replays[2].path.includes("cursor=5"),
    replays[2] && replays[2].path
  );
  check(
    "third poll kept incarnation",
    replays.length >= 3 &&
      replays[2].path.includes("incarnation=INC1")
  );
  const nBefore = replays.length;
  tick(20000);
  await flush();
  check(
    "409 stopped polling",
    replayCalls().length === nBefore,
    "replays=" + replayCalls().length
  );
  const box = ELS["view-grid"].children[0];
  const gap = box &&
    box.children.find((c) => c.className === "gap-banner");
  check(
    "stale gap banner shown",
    !!gap && /replaced/.test(gap.textContent),
    gap && gap.textContent
  );
  check("still no resize calls", resizeCalls === 0);

  // Phase 3: auth failure stops the view; reconnect resumes.
  const header = box.children[0];
  const closeBtn = header.children.find(
    (c) => c.textContent === "Close"
  );
  closeBtn._listeners.click[0]();
  await flush();
  check(
    "view closed",
    ELS["view-grid"].children.length === 0
  );
  const li2 = ELS["session-list"].children[0];
  const btn2 = li2 && li2.children.find((c) => c._listeners.click);
  check("relist shows watch again", !!btn2);
  let pollCount = 0;
  fetchImpl = async (path) => {
    if (path === "/api/sessions") return sessionListResp();
    if (path.includes("/replay")) {
      pollCount++;
      return {
        status: 401,
        ok: false,
        json: async () => ({ error: "unauthorized" }),
      };
    }
    return jsonResp(404, { error: "not_found" });
  };
  const replaysBefore = replayCalls().length;
  btn2._listeners.click[0]();
  await flush();
  check("auth-failed poll attempted", pollCount === 1);
  tick(20000);
  await flush();
  check(
    "auth failure stopped polling",
    replayCalls().length === replaysBefore + 1
  );
  fetchImpl = async (path) => {
    if (path === "/api/sessions") return sessionListResp();
    if (path.includes("/replay")) {
      pollCount++;
      return replayResp(0, []);
    }
    return jsonResp(404, { error: "not_found" });
  };
  ELS["token-input"].value = "tok456";
  for (const fn of ELS["auth-form"]._listeners.submit) {
    fn({ preventDefault: () => {} });
  }
  await flush();
  check("reconnect resumed polling", pollCount === 2);
  const lastPoll = replayCalls()[replayCalls().length - 1];
  check(
    "resumed poll uses new bearer",
    lastPoll.auth === "Bearer tok456",
    lastPoll.auth
  );

  console.log(JSON.stringify({ results: results }));
})().catch((e) => {
  console.log(JSON.stringify({
    results: results,
    fatal: String((e && e.stack) || e),
  }));
});
"""


class DashboardClientHarnessCase(unittest.TestCase):
    """Node-driven behavior checks for static/dashboard/app.js."""

    def test_client_behavior_via_node(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node unavailable")
        app_js = os.path.join(
            _repo_root(), "static", "dashboard", "app.js"
        )
        syntax = subprocess.run(
            [node, "--check", app_js],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(
            syntax.returncode, 0, syntax.stderr[-2000:]
        )
        with tempfile.TemporaryDirectory() as tmp:
            harness = os.path.join(tmp, "harness.js")
            with open(harness, "w", encoding="utf-8") as fh:
                fh.write(_HARNESS_JS)
            proc = subprocess.run(
                [node, harness, app_js],
                capture_output=True,
                text=True,
                timeout=60,
                cwd=tmp,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertIsNone(payload.get("fatal"))
        failures = [
            item for item in payload["results"] if not item["pass"]
        ]
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
