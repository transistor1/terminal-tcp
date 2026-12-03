"""Read-only Terminal MCP dashboard HTTP server.

Polling-based JSON API plus a locally served xterm.js page.
Stdlib only (`http.server`); no WebSocket dependency, so the
dashboard adds no new Python packages.

Structure: `DashboardApp` holds all request logic as a pure
function of (method, path, headers) -> response, so it is
fully testable without sockets. `DashboardHandler` is a thin
`http.server` adapter over the app.

Security model:
- Disabled unless explicitly enabled (`--dashboard`).
- Binds 127.0.0.1 by default. `--dashboard-allow-lan` binds
  all interfaces but still requires the token and Host/Origin
  checks; see README for the LAN threat model.
- Token required on EVERY request (fail closed when missing):
  `Authorization: Bearer <token>`, constant-time compared.
- Host header allowlist (loopback by default; plus local
  hostname/IPs in LAN mode) defeats DNS rebinding. Missing
  or foreign Host is rejected.
- Origin/Referer, when present, must match the request Host
  (same-origin). No CORS headers are ever emitted, so a
  malicious site cannot read responses cross-origin, and the
  API has no state-changing methods for CSRF to abuse.
- Only GET and HEAD exist (read-only at the HTTP layer).
- Process args are NEVER returned (args always redacted).
- Terminal contents, tokens, and query strings are NEVER
  logged; access log records method + path + status only.

Liveness model:
- No per-client server state: each client holds its opaque
  replay cursor and polls. Concurrent viewers are fully
  independent; a slow viewer only sees explicit gaps.
- Health snapshots that query the OS are throttled per
  session (bounded cache, one entry per live session) and
  capped in concurrency, so dashboard load never blocks
  MCP/PTY work. Throttled responses carry
  `"throttled": true` with the cached payload.
"""

import hashlib
import hmac
import json
import logging
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

logger = logging.getLogger("terminal_mcp.dashboard")

DASHBOARD_DEFAULT_PORT = 9002

# Min seconds between real OS process queries per session.
HEALTH_MIN_INTERVAL = 2.0

# Max concurrent OS process queries from dashboard threads.
HEALTH_MAX_CONCURRENT = 2

# Localhost names accepted as Host (lowercase, no port).
_LOOPBACK_HOSTS = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "::1",
        "[::1]",
    }
)

# Static files served under /assets/ (name -> content type).
_ASSET_FILES = {
    "app.js": "text/javascript; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
}

# Pinned vendor files served under /vendor/xterm/.
_VENDOR_FILES = {
    "xterm.js": "text/javascript; charset=utf-8",
    "xterm.css": "text/css; charset=utf-8",
}

_API_JSON = "application/json; charset=utf-8"


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def vendor_assets_available(static_dir: Path | None = None) -> bool:
    """True when pinned local xterm.js assets are installed."""
    root = Path(static_dir) if static_dir else _repo_root()
    vend = root / "static" / "vendor" / "xterm"
    return all(
        (vend / name).is_file() for name in _VENDOR_FILES
    )


def _local_host_identities() -> set[str]:
    """Local hostname/IP strings for LAN-mode Host checks."""
    names: set[str] = set()
    try:
        hostname = socket.gethostname()
    except OSError:
        return names
    if hostname:
        names.add(hostname.lower())
        names.add(hostname.split(".")[0].lower())
    try:
        _canon, _aliases, addrs = socket.gethostbyname_ex(
            hostname
        )
    except (OSError, UnicodeError):
        return names
    for addr in addrs:
        names.add(addr.lower())
    return names


def _split_host(value: str) -> str:
    """Lowercase Host header without port/whitespace."""
    host = (value or "").strip().lower()
    if host.startswith("["):
        # [::1]:port or [::1]
        end = host.find("]")
        if end != -1:
            return host[: end + 1]
        return host
    # host:port -> host (single colon only; bare IPv6 has
    # no port form here and fails closed below).
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host


@dataclass
class DashboardConfig:
    """Dashboard startup configuration (opt-in)."""

    enabled: bool = False
    port: int = DASHBOARD_DEFAULT_PORT
    token: str = ""
    allow_lan: bool = False
    health_min_interval: float = HEALTH_MIN_INTERVAL
    static_dir: Path | None = None

    def validate(self) -> None:
        if not self.enabled:
            raise ValueError("dashboard is not enabled")
        if not self.token:
            raise ValueError(
                "dashboard token is required: pass "
                "--dashboard-token or set "
                "TERMINAL_MCP_DASHBOARD_TOKEN"
            )
        if not 0 <= int(self.port) <= 65535:
            raise ValueError("invalid dashboard port")

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.allow_lan else "127.0.0.1"

    def allowed_hosts(self) -> frozenset:
        hosts = set(_LOOPBACK_HOSTS)
        if self.allow_lan:
            hosts |= _local_host_identities()
        return frozenset(hosts)


@dataclass
class DashboardResponse:
    """Pure response from DashboardApp.handle()."""

    status: int
    content_type: str
    body: bytes
    extra_headers: dict = field(default_factory=dict)


def _sessions_registry():
    """Return the live session registry (import deferred)."""
    import terminal_mcp

    return terminal_mcp._sessions, terminal_mcp._sessions_lock


def _get_session_copy(name: str):
    """Registry lookup only; no PTY contact. None if unknown."""
    import terminal_mcp  # noqa: F401  (registry liveness)

    sessions, lock = _sessions_registry()
    with lock:
        return sessions.get(name)


def _list_sessions_copy():
    """Snapshot of (name, session) pairs sorted by name."""
    sessions, lock = _sessions_registry()
    with lock:
        items = list(sessions.items())
    items.sort(key=lambda kv: kv[0])
    return items


class DashboardApp:
    """Socket-free dashboard request logic (read-only).

    `handle()` is a pure function of (method, raw path with
    query, headers) and the live session registry. All
    security guards, routing, and throttling live here so
    tests exercise the exact production code path without
    binding sockets.
    """

    def __init__(self, config: DashboardConfig):
        config.validate()
        self.config = config
        self.allowed_hosts = config.allowed_hosts()
        # Bounded: one health entry per live session max.
        self.health_cache: dict = {}
        self.health_lock = threading.Lock()
        self.health_sem = threading.Semaphore(
            HEALTH_MAX_CONCURRENT
        )

    # -- main entry ----------------------------------------

    def handle(
        self,
        method: str,
        raw_path: str,
        headers: dict | None = None,
    ) -> DashboardResponse:
        lower = {
            str(key).lower(): str(value)
            for key, value in dict(headers or {}).items()
        }
        if method not in ("GET", "HEAD"):
            return self._json(405, {"error": "method_not_allowed"})
        try:
            split = urlsplit(raw_path)
            path, query = split.path, split.query
        except Exception:
            return self._json(400, {"error": "bad_request"})
        guarded = self._check_host(lower)
        if guarded is not None:
            return guarded
        guarded = self._check_auth(lower)
        if guarded is not None:
            return guarded
        guarded = self._check_origin(lower)
        if guarded is not None:
            return guarded
        return self._route(path, query)

    # -- guards (host -> auth -> origin) -------------------

    def _check_host(self, lower: dict) -> DashboardResponse | None:
        raw = lower.get("host", "")
        if not raw:
            return self._json(
                400, {"error": "missing_host_header"}
            )
        if _split_host(raw) not in self.allowed_hosts:
            return self._json(403, {"error": "forbidden_host"})
        return None

    def _check_auth(self, lower: dict) -> DashboardResponse | None:
        presented = ""
        auth = lower.get("authorization", "")
        if auth.startswith("Bearer "):
            presented = auth[len("Bearer ") :]
        expected = self.config.token
        if not presented or not hmac.compare_digest(
            presented.encode("utf-8"),
            expected.encode("utf-8"),
        ):
            return DashboardResponse(
                status=401,
                content_type=_API_JSON,
                body=json.dumps(
                    {"error": "unauthorized"}
                ).encode("utf-8"),
                extra_headers={
                    "WWW-Authenticate": 'Bearer realm="dashboard"'
                },
            )
        return None

    def _check_origin(
        self, lower: dict
    ) -> DashboardResponse | None:
        for header in ("origin", "referer"):
            value = lower.get(header, "")
            if not value:
                continue
            try:
                origin_host = (
                    urlsplit(value).hostname or ""
                ).lower()
            except Exception:
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
            request_host = _split_host(
                lower.get("host", "")
            ).strip("[]")
            if origin_host != request_host:
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
        return None

    # -- routing -------------------------------------------

    def _route(self, path: str, query: str) -> DashboardResponse:
        if path == "/" or path == "/index.html":
            return self._handle_index()
        if path == "/api/server":
            return self._handle_api_server()
        if path == "/api/sessions":
            return self._handle_api_sessions()
        if path.startswith("/assets/"):
            return self._handle_asset(path[len("/assets/") :])
        if path.startswith("/vendor/xterm/"):
            return self._handle_vendor(
                path[len("/vendor/xterm/") :]
            )
        if path.startswith("/api/sessions/"):
            return self._handle_api_session(
                path[len("/api/") :], query
            )
        return self._json(404, {"error": "not_found"})

    def _static_root(self) -> Path:
        if self.config.static_dir:
            return Path(self.config.static_dir)
        return _repo_root()

    # -- responses ------------------------------------------

    def _json(self, status: int, payload: dict) -> DashboardResponse:
        return DashboardResponse(
            status=status,
            content_type=_API_JSON,
            body=json.dumps(payload).encode("utf-8"),
        )

    def _file(
        self, path: Path, content_type: str
    ) -> DashboardResponse:
        try:
            body = path.read_bytes()
        except OSError:
            return self._json(
                503,
                {
                    "error": "asset_missing",
                    "detail": (
                        f"{path.name} is not installed. Run "
                        "python -m dashboard.install_assets "
                        "to install pinned local assets."
                    ),
                },
            )
        return DashboardResponse(
            status=200, content_type=content_type, body=body
        )

    def _handle_index(self) -> DashboardResponse:
        if not vendor_assets_available(self._static_root()):
            return DashboardResponse(
                status=503,
                content_type="text/html; charset=utf-8",
                body=_MISSING_ASSETS_HTML.encode("utf-8"),
            )
        return self._file(
            self._static_root()
            / "static"
            / "dashboard"
            / "index.html",
            "text/html; charset=utf-8",
        )

    def _handle_asset(self, name: str) -> DashboardResponse:
        content_type = _ASSET_FILES.get(name)
        if content_type is None:
            return self._json(404, {"error": "not_found"})
        return self._file(
            self._static_root()
            / "static"
            / "dashboard"
            / name,
            content_type,
        )

    def _handle_vendor(self, name: str) -> DashboardResponse:
        content_type = _VENDOR_FILES.get(name)
        if content_type is None:
            return self._json(404, {"error": "not_found"})
        return self._file(
            self._static_root()
            / "static"
            / "vendor"
            / "xterm"
            / name,
            content_type,
        )

    # -- API ------------------------------------------------

    def _handle_api_server(self) -> DashboardResponse:
        return self._json(
            200,
            {
                "service": "terminal-mcp-dashboard",
                "read_only": True,
                "assets_ok": vendor_assets_available(
                    self._static_root()
                ),
                "allow_lan": self.config.allow_lan,
            },
        )

    def _handle_api_sessions(self) -> DashboardResponse:
        entries = []
        for name, session in _list_sessions_copy():
            try:
                activity = session.activity_snapshot()
            except Exception:
                logger.exception(
                    "DASHBOARD activity failed"
                )
                continue
            health = self.cached_health(name, session)
            entries.append(
                {
                    "name": name,
                    "incarnation": activity.get(
                        "incarnation"
                    ),
                    "pid": activity.get("pid"),
                    "alive": activity.get("alive"),
                    "health": health.get("health"),
                    "evidence": health.get("evidence"),
                    "script_running": activity.get(
                        "script_running"
                    ),
                    "queued_writes": activity.get(
                        "queued_writes"
                    ),
                    "last_output_mono": activity.get(
                        "last_output_mono"
                    ),
                    "last_submit_mono": activity.get(
                        "last_submit_mono"
                    ),
                    "replay_head_seq": activity.get(
                        "replay_head_seq"
                    ),
                    "replay_first_seq": activity.get(
                        "replay_first_seq"
                    ),
                    "replay_dropped_segments": activity.get(
                        "replay_dropped_segments"
                    ),
                    "replay_dropped_chars": activity.get(
                        "replay_dropped_chars"
                    ),
                    "health_throttled": bool(
                        health.get("throttled")
                    ),
                }
            )
        # Prune cache entries for gone sessions (bounded).
        live = {name for name, _ in _list_sessions_copy()}
        with self.health_lock:
            stale = [
                key
                for key in self.health_cache
                if key not in live
            ]
            for key in stale:
                del self.health_cache[key]
        return self._json(200, {"sessions": entries})

    def _handle_api_session(
        self, rest: str, query: str
    ) -> DashboardResponse:
        # rest: sessions/<name>/<leaf>. Split BEFORE decoding
        # so names containing "/" (sent %2F) stay intact.
        parts = rest.split("/")
        if len(parts) != 3:
            return self._json(404, {"error": "not_found"})
        _sessions, name, leaf = parts
        name = unquote(name)
        session = _get_session_copy(name)
        if session is None:
            return self._json(
                404,
                {"error": "unknown_session", "name": name},
            )
        params = _parse_query(query)
        if leaf == "replay":
            return self._handle_replay(name, session, params)
        if leaf == "health":
            return self._handle_health(name, session, params)
        return self._json(404, {"error": "not_found"})

    def _handle_replay(
        self, name, session, params: dict
    ) -> DashboardResponse:
        current = getattr(session, "incarnation", None)
        wanted = params.get("incarnation", "")
        if wanted and current and wanted != current:
            # Name reused (or client stale): never mix the
            # old stream with the new incarnation.
            return self._json(
                409,
                {
                    "error": "incarnation_mismatch",
                    "name": name,
                    "incarnation": current,
                    "detail": (
                        "session name was reused; discard "
                        "buffered output and re-attach with "
                        "the current incarnation"
                    ),
                },
            )
        cursor = params.get("cursor", "0")
        max_chars = _parse_int(
            params.get("max_chars", ""), None
        )
        max_segments = _parse_int(
            params.get("max_segments", ""), None
        )
        kwargs: dict = {}
        if max_chars is not None:
            kwargs["max_chars"] = max_chars
        if max_segments is not None:
            kwargs["max_segments"] = max_segments
        try:
            replay = session.read_replay_since(
                cursor, **kwargs
            )
        except Exception:
            logger.exception("DASHBOARD replay failed")
            return self._json(
                500, {"error": "replay_failed"}
            )
        return self._json(
            200,
            {
                "name": name,
                "incarnation": current,
                "cursor_reset": _cursor_was_reset(cursor),
                "replay": replay,
            },
        )

    def _handle_health(
        self, name, session, params: dict
    ) -> DashboardResponse:
        want_processes = params.get(
            "include_processes", "1"
        ) not in ("0", "false", "False")
        if want_processes:
            payload = self.cached_health(name, session)
            snapshot = {
                key: value
                for key, value in payload.items()
                if key != "throttled"
            }
            snapshot["throttled"] = bool(
                payload.get("throttled")
            )
        else:
            try:
                snapshot = session.health_snapshot(
                    include_processes=False,
                    include_process_args=False,
                )
            except Exception:
                logger.exception(
                    "DASHBOARD health failed"
                )
                return self._json(
                    500, {"error": "health_failed"}
                )
            snapshot["throttled"] = False
        # Belt-and-braces: args must never leave the server
        # even if a future core change leaks them.
        _strip_process_args(snapshot)
        return self._json(200, snapshot)

    def cached_health(self, name, session) -> dict:
        """Throttled health with OS query (bounded cache)."""
        import terminal_mcp

        now = time.monotonic()
        with self.health_lock:
            cached = self.health_cache.get(name)
            if cached is not None:
                timestamp, payload = cached
                if (
                    now - timestamp
                    < self.config.health_min_interval
                ):
                    throttled = dict(payload)
                    throttled["throttled"] = True
                    return throttled
        # Outside the lock: at most HEALTH_MAX_CONCURRENT
        # OS queries; never blocks MCP/PTY locks beyond the
        # short snapshot sections inside health_snapshot.
        acquired = self.health_sem.acquire(
            timeout=terminal_mcp.PROCESS_OBSERVE_TIMEOUT + 1.0
        )
        if not acquired:
            with self.health_lock:
                cached = self.health_cache.get(name)
            if cached is not None:
                _ts, payload = cached
                throttled = dict(payload)
                throttled["throttled"] = True
                return throttled
            return {
                "name": name,
                "health": "unknown",
                "evidence": "observation_skipped",
                "throttled": True,
            }
        try:
            try:
                payload = session.health_snapshot(
                    include_processes=True,
                    include_process_args=False,
                )
            except Exception:
                logger.exception(
                    "DASHBOARD health query failed"
                )
                payload = {
                    "name": name,
                    "health": "unknown",
                    "evidence": "observation_failed",
                }
            _strip_process_args(payload)
            payload = dict(payload)
            payload["throttled"] = False
            with self.health_lock:
                self.health_cache[name] = (now, payload)
                return dict(payload)
        finally:
            self.health_sem.release()


def _parse_query(query: str) -> dict:
    params: dict[str, str] = {}
    for chunk in query.split("&"):
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        key = unquote(key.replace("+", " "))
        if key not in params:
            params[key] = unquote(value.replace("+", " "))
    return params


def _parse_int(text: str, default):
    try:
        return int(text.strip())
    except (AttributeError, TypeError, ValueError):
        return default


def _cursor_was_reset(cursor) -> bool:
    """True when the core would sanitize this cursor to 0."""
    try:
        import terminal_mcp

        seq, offset = terminal_mcp._parse_replay_cursor(
            cursor
        )
        if (seq, offset) != (1, 0):
            return False
        normalized = (
            cursor.strip()
            if isinstance(cursor, str)
            else cursor
        )
        return normalized not in (
            0,
            "0",
            "1:0",
            "0:0",
            "",
        )
    except Exception:
        return False


def _strip_process_args(snapshot: dict) -> None:
    """Remove process arg strings in place (never raised)."""
    try:
        tree = snapshot.get("process_tree") or {}
        children = tree.get("children") or []
        for child in children:
            if isinstance(child, dict):
                child.pop("args", None)
    except Exception:
        pass


_MISSING_ASSETS_HTML = """\
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>Terminal MCP dashboard: assets missing</title>
<style>body{font-family:system-ui,sans-serif;margin:2em;max-width:46em}code{background:#eee;padding:0 .3em}</style>
</head>
<body>
<h1>Dashboard assets are not installed</h1>
<p>The pinned xterm.js files are served locally (no CDN).
Install them once from the repository root:</p>
<pre><code>python3 -m dashboard.install_assets</code></pre>
<p>Then reload this page. The JSON API
(<code>/api/sessions</code>) works without assets.</p>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    """Thin http.server adapter over DashboardApp."""

    server_version = "TerminalMCPDashboard/1.0"

    @property
    def _app(self) -> DashboardApp:
        return self.server.dashboard_app

    def log_message(self, fmt, *args):
        # Never log query strings, headers, or bodies:
        # method + path + status only.
        try:
            path = urlsplit(self.path).path
        except Exception:
            path = "<unparseable>"
        logger.info(
            "DASHBOARD %s %s -> %s",
            self.command,
            path,
            args[1] if len(args) > 1 else "?",
        )

    def _respond(self, method: str):
        headers = {key: value for key, value in self.headers.items()}
        result = self._app.handle(method, self.path, headers)
        self.send_response(result.status)
        self.send_header("Content-Type", result.content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; "
            "frame-ancestors 'deny'; img-src 'none'; "
            "connect-src 'self'",
        )
        self.send_header("Cache-Control", "no-store")
        for key, value in result.extra_headers.items():
            self.send_header(key, value)
        # No Access-Control-* headers, ever.
        self.send_header(
            "Content-Length", str(len(result.body))
        )
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(result.body)

    def do_GET(self):
        self._respond("GET")

    def do_HEAD(self):
        self._respond("HEAD")

    def _method_not_allowed(self):
        self._respond(self.command)

    do_POST = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_TRACE = _method_not_allowed


class DashboardServer(ThreadingHTTPServer):
    """Threaded dashboard server (daemon threads)."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, config: DashboardConfig):
        app = DashboardApp(config)
        super().__init__(
            (config.bind_host, config.port), DashboardHandler
        )
        self.dashboard_app = app


def start_dashboard(
    config: DashboardConfig,
) -> tuple[DashboardServer, threading.Thread]:
    """Start the dashboard in a background thread."""
    server = DashboardServer(config)
    if not vendor_assets_available(
        config.static_dir or _repo_root()
    ):
        logger.warning(
            "DASHBOARD assets missing: run "
            "python -m dashboard.install_assets; "
            "serving API with a 503 dashboard page"
        )
    thread = threading.Thread(
        target=server.serve_forever,
        name="dashboard-http",
        kwargs={"poll_interval": 0.2},
        daemon=True,
    )
    thread.start()
    logger.info(
        "DASHBOARD_START host=%s port=%d lan=%s",
        config.bind_host,
        server.server_address[1],
        config.allow_lan,
    )
    return server, thread


def stop_dashboard(server: DashboardServer) -> None:
    """Shut the dashboard down (idempotent, no sessions)."""
    try:
        server.shutdown()
    except Exception:
        pass
    try:
        server.server_close()
    except Exception:
        pass
    logger.info("DASHBOARD_STOP")
