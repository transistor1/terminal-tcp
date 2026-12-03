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
  checks PLUS an explicit plain-HTTP acknowledgement flag;
  loopback + SSH tunnel (or a TLS reverse proxy) is the
  preferred way to reach the dashboard from other devices.
  See README for the LAN threat model.
- Browsers cannot attach an `Authorization` header to the
  initial navigation or to `<link>`/`<script>` subresources,
  so the inert top-level UI and its allowlisted static
  assets (`/`, `/index.html`, `/assets/*`, `/vendor/xterm/*`
  filenames) are public: Host- and same-origin-checked but
  served WITHOUT the token and containing NO session or
  terminal data. EVERY `/api/...` route requires the token
  (fail closed when missing):
  `Authorization: Bearer <token>`, constant-time compared.
- Host header allowlist (loopback by default; plus local
  hostname/IPs in LAN mode) defeats DNS rebinding. Missing,
  malformed, or foreign Host is rejected, as is an explicit
  Host port that does not match the bound dashboard port.
- Origin/Referer, when present, must be `http(s)` and match
  the request Host on full scheme/hostname/effective-port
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
  session incarnation (bounded cache, one entry per live
  incarnation, so a reused name never serves stale health)
  and capped in concurrency, so dashboard load never blocks
  MCP/PTY work. Throttled responses carry
  `"throttled": true` with the cached payload.
- The session list gathers per-session health concurrently
  (bounded pool), never via serial blocking OS queries.
- The HTTP server bounds concurrent connections and sets
  socket timeouts, so slow clients cannot exhaust threads.

Registry model:
- When the CLI runs `terminal_mcp.py` as `__main__`, the
  live registry lives in the `__main__` module namespace,
  while `import terminal_mcp` would create a SEPARATE empty
  registry. The CLI therefore injects its real registry via
  `DashboardSessionSource`; the import-based lookup is only
  a default for embedded/test use.
"""

import hashlib
import hmac
import json
import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from .install_assets import KNOWN_SHA256

logger = logging.getLogger("terminal_mcp.dashboard")

DASHBOARD_DEFAULT_PORT = 9002

# Min seconds between real OS process queries per session.
HEALTH_MIN_INTERVAL = 2.0

# Max concurrent OS process queries from dashboard threads.
HEALTH_MAX_CONCURRENT = 2

# Max concurrent dashboard HTTP connections served. The
# accept loop blocks for a free slot (listen-backlog
# backpressure) instead of spawning unbounded threads.
DASHBOARD_MAX_CONCURRENT_REQUESTS = 32

# Per-connection socket timeout in seconds. Bounds slow
# clients; comfortably above one throttled OS query.
DASHBOARD_SOCKET_TIMEOUT = 15.0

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
    """True only when both installed browser assets match pins."""
    root = Path(static_dir) if static_dir else _repo_root()
    vend = root / "static" / "vendor" / "xterm"
    try:
        return all(
            hashlib.sha256((vend / name).read_bytes()).hexdigest()
            == KNOWN_SHA256[name]
            for name in _VENDOR_FILES
        )
    except OSError:
        return False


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


def _normalize_host(host: str) -> str:
    """Lowercase hostname without brackets/trailing dot."""
    text = (host or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.endswith(".") and len(text) > 1:
        text = text[:-1]
    return text


def _parse_host_header(value: str) -> tuple[str, int | None] | None:
    """Parse a Host header into (hostname, port|None).

    Returns None when malformed (fail closed). The hostname
    is normalized (lowercase, brackets stripped); port is
    None when absent. Bare IPv6 without brackets carries no
    port form.
    """
    text = (value or "").strip().lower()
    if not text:
        return None
    port: int | None = None
    if text.startswith("["):
        # [::1] or [::1]:port
        end = text.find("]")
        if end == -1:
            return None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return None
            port_text = rest[1:]
            if not port_text.isdigit():
                return None
            port = int(port_text)
    elif text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        port = int(port_text)
    elif ":" in text:
        # Bare IPv6 literal: no port form.
        host = text
    else:
        host = text
    host = _normalize_host(host)
    if not host:
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    return (host, port)


def _split_host(value: str) -> str:
    """Lowercase Host header without port/whitespace.

    Compatibility wrapper: returns "" when malformed.
    Prefer _parse_host_header for new checks.
    """
    parsed = _parse_host_header(value)
    if parsed is None:
        return ""
    return parsed[0]


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


@dataclass
class DashboardConfig:
    """Dashboard startup configuration (opt-in)."""

    enabled: bool = False
    port: int = DASHBOARD_DEFAULT_PORT
    token: str = ""
    allow_lan: bool = False
    allow_lan_plain_http_ack: bool = False
    health_min_interval: float = HEALTH_MIN_INTERVAL
    static_dir: Path | None = None

    def validate(self) -> None:
        if not self.enabled:
            raise ValueError("dashboard is not enabled")
        if not self.token:
            raise ValueError(
                "dashboard token is required: set "
                "TERMINAL_MCP_DASHBOARD_TOKEN "
                "(preferred) or pass --dashboard-token"
            )
        if not 0 <= int(self.port) <= 65535:
            raise ValueError("invalid dashboard port")
        if self.allow_lan and not self.allow_lan_plain_http_ack:
            raise ValueError(
                "LAN binding requires explicit insecure "
                "plain-HTTP acknowledgement "
                "(--dashboard-allow-lan-plain-http): direct "
                "LAN HTTP exposes the token and terminal "
                "output to the network. Prefer loopback "
                "with an SSH tunnel or an authenticated "
                "TLS reverse proxy. See README."
            )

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


@dataclass
class DashboardSessionSource:
    """Injectable session-registry callbacks.

    The CLI (`terminal_mcp.py` running as `__main__`) MUST
    pass a source bound to its own live registry: a bare
    `import terminal_mcp` from the dashboard would create a
    second module instance with a separate EMPTY registry.
    The import-based default below is only for embedded or
    test use where the importer shares one module instance.
    """

    get_session: Callable[[str], Any | None]
    list_sessions: Callable[[], list]


def _default_session_source() -> DashboardSessionSource:
    return DashboardSessionSource(
        get_session=_get_session_copy,
        list_sessions=_list_sessions_copy,
    )


# Inert top-level UI paths servable without the token.
# Browsers cannot attach Authorization to the initial
# navigation or to <link>/<script> subresources, so these
# (plus the allowlisted /assets/ and /vendor/xterm/
# filenames) are public. They NEVER contain session or
# terminal data; Host and same-origin checks still apply.
_PUBLIC_INDEX_PATHS = frozenset({"/", "/index.html"})


def _is_public_path(path: str) -> bool:
    if path in _PUBLIC_INDEX_PATHS:
        return True
    if path.startswith("/assets/"):
        return path[len("/assets/") :] in _ASSET_FILES
    if path.startswith("/vendor/xterm/"):
        return path[len("/vendor/xterm/") :] in _VENDOR_FILES
    return False


class DashboardApp:
    """Socket-free dashboard request logic (read-only).

    `handle()` is a pure function of (method, raw path with
    query, headers) and the live session registry. All
    security guards, routing, and throttling live here so
    tests exercise the exact production code path without
    binding sockets.
    """

    def __init__(
        self,
        config: DashboardConfig,
        session_source: DashboardSessionSource | None = None,
    ):
        config.validate()
        self.config = config
        self.allowed_hosts = frozenset(
            _normalize_host(host)
            for host in config.allowed_hosts()
        )
        # Effective dashboard port for Host/Origin port
        # checks. Configured port until a bound server
        # overwrites it with the actual bound port (needed
        # when binding ephemeral port 0). Zero means
        # "unknown": port equality is skipped.
        try:
            self.server_port = int(config.port)
        except (TypeError, ValueError):
            self.server_port = 0
        self._source = (
            session_source or _default_session_source()
        )
        # Bounded: one health entry per live session
        # INCARNATION max (keyed (name, incarnation) so a
        # reused name never serves the previous
        # incarnation's cached health).
        self.health_cache: dict = {}
        self.health_lock = threading.Lock()
        self.health_sem = threading.Semaphore(
            HEALTH_MAX_CONCURRENT
        )

    def _get_session(self, name: str):
        return self._source.get_session(name)

    def _list_sessions(self):
        return self._source.list_sessions()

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
        guarded = self._check_origin(lower)
        if guarded is not None:
            return guarded
        # Inert public UI/assets load WITHOUT the token
        # (browsers cannot attach it pre-app); every
        # session/API route still requires the token.
        if not _is_public_path(path):
            guarded = self._check_auth(lower)
            if guarded is not None:
                return guarded
        return self._route(path, query)

    # -- guards (host -> origin -> auth-for-api) -----------

    def _check_host(self, lower: dict) -> DashboardResponse | None:
        raw = lower.get("host", "")
        if not raw or not raw.strip():
            return self._json(
                400, {"error": "missing_host_header"}
            )
        parsed = _parse_host_header(raw)
        if parsed is None:
            return self._json(403, {"error": "forbidden_host"})
        hostname, port = parsed
        if hostname not in self.allowed_hosts:
            return self._json(403, {"error": "forbidden_host"})
        if (
            port is not None
            and self.server_port
            and port != self.server_port
        ):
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
        # Full same-origin check: scheme (http/https only)
        # + hostname + effective port must match the Host
        # the request arrived on. Absent Origin/Referer
        # (bookmark navigation, curl) is allowed.
        parsed_host = _parse_host_header(
            lower.get("host", "")
        )
        if parsed_host is None:
            # _check_host already rejected this; be safe.
            return self._json(
                403, {"error": "forbidden_host"}
            )
        request_host, request_port = parsed_host
        # Effective request port: explicit Host port wins,
        # else the bound dashboard port. Zero/unknown
        # skips the port comparison (hostname still
        # enforced).
        request_effective = (
            request_port or self.server_port or None
        )
        for header in ("origin", "referer"):
            value = (lower.get(header, "") or "").strip()
            if not value:
                continue
            try:
                split = urlsplit(value)
                scheme = (split.scheme or "").lower()
                origin_host = _normalize_host(
                    split.hostname or ""
                )
            except Exception:
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
            if scheme not in ("http", "https"):
                # Includes opaque "null", file://, ftp://.
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
            if not origin_host or origin_host != request_host:
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
            try:
                origin_port = split.port
            except ValueError:
                return self._json(
                    403, {"error": "forbidden_origin"}
                )
            origin_effective = (
                origin_port or _default_port(scheme)
            )
            if (
                request_effective is not None
                and origin_effective != request_effective
            ):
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
        path = (
            self._static_root()
            / "static"
            / "vendor"
            / "xterm"
            / name
        )
        try:
            # Hash and return the same in-memory bytes, avoiding a
            # check-then-reopen race and rejecting post-startup edits.
            body = path.read_bytes()
        except OSError:
            return self._json(
                503,
                {
                    "error": "asset_missing",
                    "detail": (
                        f"{name} is missing; run "
                        "python -m dashboard.install_assets"
                    ),
                },
            )
        if hashlib.sha256(body).hexdigest() != KNOWN_SHA256[name]:
            return self._json(
                503,
                {
                    "error": "asset_integrity_error",
                    "detail": (
                        f"{name} failed pinned SHA-256 "
                        "verification"
                    ),
                },
            )
        return DashboardResponse(
            status=200, content_type=content_type, body=body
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
        items = self._list_sessions()
        # Lock-only activity first (fast, never blocks on
        # the OS), then health concurrently: a serial OS
        # query per session would stall the list behind
        # N x PROCESS_OBSERVE_TIMEOUT.
        snapshots: list = []
        for name, session in items:
            try:
                activity = session.activity_snapshot()
            except Exception:
                logger.exception(
                    "DASHBOARD activity failed"
                )
                continue
            snapshots.append((name, session, activity))
        healths = self._gather_health_concurrent(
            [(name, session) for name, session, _ in snapshots]
        )
        entries = []
        for (name, _session, activity), health in zip(
            snapshots, healths
        ):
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
        # Prune cache entries for gone incarnations
        # (bounded: one entry per live incarnation max).
        live = set()
        for name, session in self._list_sessions():
            live.add(
                (name, getattr(session, "incarnation", None))
            )
        with self.health_lock:
            stale = [
                key
                for key in self.health_cache
                if key not in live
            ]
            for key in stale:
                del self.health_cache[key]
        return self._json(200, {"sessions": entries})

    def _gather_health_concurrent(
        self, pairs: list
    ) -> list:
        """Bounded-parallel cached_health for list path."""
        import terminal_mcp

        if not pairs:
            return []
        timeout = (
            terminal_mcp.PROCESS_OBSERVE_TIMEOUT + 5.0
        )
        workers = min(len(pairs), HEALTH_MAX_CONCURRENT)
        with ThreadPoolExecutor(
            max_workers=workers,
            thread_name_prefix="dashboard-list-health",
        ) as pool:
            futures = [
                pool.submit(self.cached_health, name, session)
                for name, session in pairs
            ]
            results = []
            for (name, _session), future in zip(
                pairs, futures
            ):
                try:
                    results.append(
                        future.result(timeout=timeout)
                    )
                except Exception:
                    logger.exception(
                        "DASHBOARD list health failed"
                    )
                    results.append(
                        {
                            "name": name,
                            "health": "unknown",
                            "evidence": "observation_failed",
                            "throttled": False,
                        }
                    )
            return results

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
        session = self._get_session(name)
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
        if not wanted and _is_resume_cursor(cursor):
            # Resuming mid-stream without an incarnation
            # cannot prove the stream is still the same
            # session object: a reused name would silently
            # mix the new stream with the old one. Fresh
            # attaches (cursor at retention start) and
            # invalid cursors (which reset to start) do
            # not need it.
            return self._json(
                400,
                {
                    "error": "incarnation_required",
                    "name": name,
                    "incarnation": current,
                    "detail": (
                        "resuming from a nonzero cursor "
                        "requires the incarnation from "
                        "/api/sessions; re-attach with the "
                        "current incarnation"
                    ),
                },
            )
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
        """Throttled health with OS query (bounded cache).

        Cache key is (name, incarnation): after a name is
        reused, the new incarnation never inherits the old
        incarnation's cached health.
        """
        import terminal_mcp

        key = (name, getattr(session, "incarnation", None))
        now = time.monotonic()
        with self.health_lock:
            cached = self.health_cache.get(key)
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
                cached = self.health_cache.get(key)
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
                self.health_cache[key] = (now, payload)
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


def _is_resume_cursor(cursor) -> bool:
    """True when the cursor resumes past retention start.

    Fresh attaches ("0", 0, "", "0:0", "1:0") parse to the
    (1, 0) resume point, as do invalid cursors (which the
    core sanitizes to start and which get `cursor_reset`
    treatment instead). Anything else is a genuine resume
    that must carry its session incarnation.
    """
    try:
        import terminal_mcp

        seq, offset = terminal_mcp._parse_replay_cursor(
            cursor
        )
        return (seq, offset) != (1, 0)
    except Exception:
        return False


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

    # Per-connection socket timeout: applied to the
    # accepted socket in setup() so slow clients cannot
    # hold handler threads forever.
    timeout = DASHBOARD_SOCKET_TIMEOUT

    @property
    def _app(self) -> DashboardApp:
        return self.server.dashboard_app

    def log_message(self, fmt, *args):
        # Never log query strings, headers, or bodies:
        # method + path + status only. Defensive: error
        # paths (e.g. idle-timeout logging) run before
        # parse_request sets command/path.
        command = getattr(self, "command", "<none>")
        try:
            path = urlsplit(self.path).path
        except Exception:
            path = "<unparseable>"
        logger.info(
            "DASHBOARD %s %s -> %s",
            command,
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
    """Threaded dashboard server (daemon threads).

    Concurrency is bounded: at most
    DASHBOARD_MAX_CONCURRENT_REQUESTS connections are
    served at once; excess connections wait in the listen
    backlog (backpressure) instead of spawning unbounded
    threads. Accepted sockets carry a timeout.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        config: DashboardConfig,
        session_source: DashboardSessionSource | None = None,
        max_concurrent_requests: int = (
            DASHBOARD_MAX_CONCURRENT_REQUESTS
        ),
        socket_timeout: float = DASHBOARD_SOCKET_TIMEOUT,
    ):
        app = DashboardApp(config, session_source)
        self._request_sem = threading.Semaphore(
            max_concurrent_requests
        )
        # ThreadingHTTPServer's default listen backlog is only
        # 5. Keep a useful burst queue behind the bounded handler
        # pool, and scale it up if a caller configures more slots.
        self.request_queue_size = max(64, max_concurrent_requests)
        self._socket_timeout = socket_timeout
        # The handler reapplies its own timeout in setup(),
        # so a per-server subclass carries the configured
        # value (get_request's settimeout covers only the
        # pre-handler window).
        handler_cls = type(
            "BoundDashboardHandler",
            (DashboardHandler,),
            {"timeout": socket_timeout},
        )
        super().__init__(
            (config.bind_host, config.port), handler_cls
        )
        # The app's Host/Origin port checks need the real
        # bound port (matters for ephemeral port 0).
        app.server_port = self.server_address[1]
        self.dashboard_app = app

    def get_request(self):
        request, client_address = super().get_request()
        try:
            request.settimeout(self._socket_timeout)
        except OSError:
            pass
        return request, client_address

    def process_request(self, request, client_address):
        # Bound handler threads: block for a slot. This
        # pauses the accept loop under overload (listen
        # backlog absorbs the burst); handler threads never
        # depend on the accept loop, so no deadlock.
        self._request_sem.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(
                request, client_address
            )
        finally:
            self._request_sem.release()


def start_dashboard(
    config: DashboardConfig,
    session_source: DashboardSessionSource | None = None,
) -> tuple[DashboardServer, threading.Thread]:
    """Start the dashboard in a background thread.

    The CLI must pass a session_source bound to its live
    `__main__` registry (see DashboardSessionSource).
    """
    server = DashboardServer(
        config, session_source=session_source
    )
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
