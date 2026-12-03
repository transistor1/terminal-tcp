# Terminal MCP + read-only web dashboard

Cross-platform Terminal MCP server (`terminal_mcp.py`) with named
persistent terminal sessions, plus an opt-in read-only local web
dashboard with xterm.js terminal viewing.

- MCP endpoint (unchanged): `http://127.0.0.1:9001/mcp`
- Dashboard (opt-in, disabled by default): `http://127.0.0.1:9002/`

See `OPERATIONS_AND_RECOVERY.md` for the service runbook
(install, start/stop, recovery).

## Dashboard overview

- Session list with health/activity telemetry (`busy` /
  `unknown` / `exited` — never `idle` from silence; zero
  descendants is `unknown`, never GC-eligible).
- Multiple concurrent independent xterm.js terminal views,
  each with its own replay cursor, scrollback, gap banner,
  and reconnection.
- Polling API over the existing observability foundation
  (`read_replay_since` / `activity_snapshot` /
  `health_snapshot`); no new Python dependencies (stdlib
  `http.server`, no WebSocket package).
- Opaque replay cursors: `next_cursor` is an int at segment
  boundaries and `"seq:offset"` mid-segment. Clients store it
  opaquely; invalid cursors reset to retention start with an
  explicit `cursor_reset` flag instead of an error.
- Session-incarnation identity: every session object carries
  a unique `incarnation` id. If a name is reused
  (`end_session` + `begin_session`), viewers holding the old
  incarnation get HTTP 409 and never mix the old stream with
  the new one.
- Strictly read-only: only GET/HEAD exist; viewing never
  consumes MCP output, writes to the PTY, resizes terminals,
  or changes session lifecycle. No close/pin/GC in this
  phase (separate phase).

## Install dashboard assets (once, needs network once)

The dashboard serves pinned xterm.js files locally — there is
no CDN runtime dependency. The files are not committed; fetch
them once from the repository root:

```sh
python3 -m dashboard.install_assets
python3 -m dashboard.install_assets --check   # offline check
```

Pinned: `@xterm/xterm@5.5.0` (MIT, see
`static/vendor/ATTRIBUTION.md`). Downloads are verified
against pinned SHA-256 hashes before an atomic install
(see `dashboard/install_assets.py`). The pins were
cross-checked against the published npm tarball SHA-512
integrity and matching jsDelivr asset bytes. Each vendor
response rechecks and serves the same verified bytes, so a
missing or modified file fails closed with HTTP 503.
Without valid files
`/` returns HTTP 503 with install instructions while
`/api/...` keeps working.

## Launch

Dashboard and token (localhost only). Generate the token
into the environment first so you can actually paste it
into the page (a token generated inline in the start
command is never shown to you, and a token on the command
line is visible in shell history and `ps`):

```sh
export TERMINAL_MCP_DASHBOARD_TOKEN="$(openssl rand -hex 32)"
echo "$TERMINAL_MCP_DASHBOARD_TOKEN"   # paste this into the page
.venv/bin/python terminal_mcp.py -vv --log-file terminal.log \
  --dashboard
```

Then open `http://127.0.0.1:9002/`. The page and its
static assets load without a token; every `/api/...`
request needs `Authorization: Bearer <token>`, which the
page attaches after you paste the token once per tab.

### Separate test instance (does not touch production)

Run a second copy on different ports from this checkout with
its own log file. Sessions live in process memory, so the
test instance starts empty and cannot affect live sessions:

```sh
TERMINAL_MCP_DASHBOARD_TOKEN=test-token-only \
  .venv/bin/python terminal_mcp.py -vv --log-file /tmp/test-terminal.log \
  --port 9011 --dashboard --dashboard-port 9012
```

Then open `http://127.0.0.1:9012/`. Stop it with Ctrl-C;
nothing is deployed and no service is restarted.

### Reaching the dashboard from other devices

Preferred: keep the dashboard on loopback and tunnel to
it, so the token and terminal output never cross the LAN
in the clear:

```sh
# On the viewer machine (or the Mac itself for a phone
# that can SSH): forward the dashboard port.
ssh -N -L 9002:127.0.0.1:9002 mac-host
# Then open http://127.0.0.1:9002/ locally.
```

An authenticated TLS reverse proxy in front of the
loopback dashboard is the other supported option. Direct
LAN binding is retained for trusted home LANs only and
requires TWO explicit flags (binding + insecure-HTTP
acknowledgement) plus a strong token:

```sh
export TERMINAL_MCP_DASHBOARD_TOKEN="$(openssl rand -hex 32)"
echo "$TERMINAL_MCP_DASHBOARD_TOKEN"   # paste this on the device
.venv/bin/python terminal_mcp.py \
  --dashboard --dashboard-allow-lan \
  --dashboard-allow-lan-plain-http
```

1. Find the Mac's LAN IP, e.g. `ipconfig getifaddr en0`
   (say `192.168.1.20`).
2. On the iPhone/iPad (same Wi-Fi), open
   `http://192.168.1.20:9002/` and paste the token.
3. The layout is responsive; each view keeps polling with
   its own cursor and reconnects after sleep/network drops.

LAN threat notes and limitations: direct-LAN traffic is
plain HTTP — anyone on the network can sniff the token and
terminal output, so use a trusted home LAN only, with a
long random token (16+ characters). The Host allowlist
covers the Mac's own hostname/IPs plus loopback, and
cross-origin `Origin`/`Referer` requests are rejected on
full scheme/hostname/effective-port; no CORS headers are
ever emitted. There is no HTTPS mode yet (see Limitations);
without it there is no protection against an on-path
attacker even on a "trusted" LAN.

## UI and API (all GET)

The inert page and its allowlisted static assets load
without a token (a browser cannot attach `Authorization`
before the app runs); they are Host- and same-origin-
checked and carry no session data:

- `GET /`, `GET /index.html` — the dashboard page.
- `GET /assets/app.js`, `GET /assets/styles.css`.
- `GET /vendor/xterm/xterm.js`, `GET /vendor/xterm/xterm.css`.

Every `/api/...` route requires
`Authorization: Bearer <token>` (fail closed):

- `GET /api/server` — service info, `assets_ok`, `read_only`.
- `GET /api/sessions` — one entry per session: name,
  incarnation, pid, alive, health/evidence, script/queue
  state, replay head/first seq and dropped counts.
- `GET /api/sessions/{name}/replay?cursor=0&incarnation=…&max_chars=…&max_segments=…`
  — raw replay segments with `next_cursor`, `gap`,
  `has_more`, `cursor_reset`. A resumed nonzero `cursor`
  without `incarnation` → 400 (`incarnation_required`);
  stale `incarnation` → 409. `gap` means retention loss
  (show a banner, ask for redraw); `has_more` means
  pagination remainder, not loss.
- `GET /api/sessions/{name}/health?include_processes=1` —
  evidence-based health; OS queries are throttled per
  session incarnation (`"throttled": true` serves the
  cached payload). Process args are never returned.

Security properties: token on every API request (fail
closed); Host allowlist against DNS rebinding (hostname +
bound-port match); full scheme/hostname/effective-port
same-origin Origin/Referer enforcement; GET/HEAD only;
full process args never returned; terminal contents,
tokens, and query strings never logged.

## Tests

The trusted venv has no pytest; the suite is `unittest`-based:

```sh
/Users/russosv/Documents/repos/terminal-mcp/.venv/bin/python \
  -m unittest discover -s tests
```

`tests/test_dashboard.py` covers public UI/assets vs
authed-API guards, Host/Origin (scheme/host/port) checks,
method guards, incarnation-required resume, int and
`"seq:offset"` cursors, lossless pagination, gaps,
reconnect resume, invalid cursors, name-reuse 409s and
incarnation-keyed health, 8 concurrent independent
viewers, concurrent list health, injected registries,
read-only guarantees (consuming buffer untouched,
ExplodingPTY), health throttling, args redaction,
`no_descendants_observed`, Windows-unsupported,
fixed client terminal geometry, and missing-asset 503s.
All dashboard logic is exercised socket-free through
`DashboardApp`; `tests/test_dashboard_integration.py`
runs the real CLI entry as `__main__` with a created
session, a live-HTTP browser bootstrap (unauthenticated
page + subresources, then token API), request-concurrency
smoke, and a Node-driven client-behavior harness (each
live test skips where binding/Node is unavailable).

## Limitations / deferred

- xterm.js assets require one networked install
  (`python -m dashboard.install_assets`, pinned-hash
  verified); until then `/` is a 503 page (API unaffected).
- No HTTPS/TLS mode: direct LAN use is trusted-LAN-only
  with explicit acknowledgement; prefer an SSH tunnel or
  TLS reverse proxy.
- Polling only (no WebSocket push); ~800 ms default cadence.
- Replay is a bounded raw ANSI stream, not an emulator
  snapshot: late joiners after a gap may misrender
  full-screen apps until redraw (banner shown). Viewers
  use the fixed PTY geometry (120x30); oversized output
  scrolls via CSS.
- No close/pin/GC actions (separate phase); dashboard is
  view-only.
- Process observation on Windows is unsupported
  (`observation_unsupported`, health `unknown`).
- The HTTP server bounds concurrent connections (32) with
  socket timeouts; it is sized for a local dashboard, not
  for many clients.
