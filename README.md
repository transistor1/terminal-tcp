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
`static/vendor/ATTRIBUTION.md`). Without these files `/`
returns HTTP 503 with install instructions while `/api/...`
keeps working.

## Launch

Dashboard and token (localhost only):

```sh
.venv/bin/python terminal_mcp.py -vv --log-file terminal.log \
  --dashboard --dashboard-token "$(openssl rand -hex 32)"
```

Then open `http://127.0.0.1:9002/` and paste the token.
The token may also come from the environment:

```sh
export TERMINAL_MCP_DASHBOARD_TOKEN="$(openssl rand -hex 32)"
.venv/bin/python terminal_mcp.py --dashboard
```

### Separate test instance (does not touch production)

Run a second copy on different ports from this checkout with
its own log file. Sessions live in process memory, so the
test instance starts empty and cannot affect live sessions:

```sh
.venv/bin/python terminal_mcp.py -vv --log-file /tmp/test-terminal.log \
  --port 9011 --dashboard --dashboard-port 9012 \
  --dashboard-token test-token-only
```

Then open `http://127.0.0.1:9012/`. Stop it with Ctrl-C;
nothing is deployed and no service is restarted.

### Mac / iPhone / iPad on the same LAN

1. Start the server with authenticated LAN binding (still
   token-required, still Host/Origin-checked):
   ```sh
   .venv/bin/python terminal_mcp.py \
     --dashboard --dashboard-allow-lan \
     --dashboard-token "$(openssl rand -hex 32)"
   ```
2. Find the Mac's LAN IP, e.g. `ipconfig getifaddr en0`
   (say `192.168.1.20`).
3. On the iPhone/iPad (same Wi-Fi), open
   `http://192.168.1.20:9002/` and paste the token.
4. The layout is responsive; each view keeps polling with
   its own cursor and reconnects after sleep/network drops.

LAN threat notes: traffic is plain HTTP on your LAN —
anyone on the network can sniff the token and terminal
output, so use a trusted home LAN only. The Host allowlist
covers the Mac's own hostname/IPs plus loopback, and
cross-origin `Origin`/`Referer` requests are rejected; no
CORS headers are ever emitted. There is no HTTPS mode yet
(see Limitations).

## API (all GET, all require `Authorization: Bearer <token>`)

- `GET /api/server` — service info, `assets_ok`, `read_only`.
- `GET /api/sessions` — one entry per session: name,
  incarnation, pid, alive, health/evidence, script/queue
  state, replay head/first seq and dropped counts.
- `GET /api/sessions/{name}/replay?cursor=0&incarnation=…&max_chars=…&max_segments=…`
  — raw replay segments with `next_cursor`, `gap`,
  `has_more`, `cursor_reset`. Stale `incarnation` → 409.
  `gap` means retention loss (show a banner, ask for
  redraw); `has_more` means pagination remainder, not loss.
- `GET /api/sessions/{name}/health?include_processes=1` —
  evidence-based health; OS queries are throttled per
  session (`"throttled": true` serves the cached payload).
  Process args are never returned.

Security properties: token on every request (fail closed);
Host allowlist against DNS rebinding; same-origin
Origin/Referer enforcement; GET/HEAD only; full process
args never returned; terminal contents, tokens, and query
strings never logged.

## Tests

The trusted venv has no pytest; the suite is `unittest`-based:

```sh
/Users/russosv/Documents/repos/terminal-mcp/.venv/bin/python \
  -m unittest discover -s tests
```

`tests/test_dashboard.py` covers auth/Host/Origin/method
guards, int and `"seq:offset"` cursors, lossless pagination,
gaps, reconnect resume, invalid cursors, name-reuse 409s,
8 concurrent independent viewers, read-only guarantees
(consuming buffer untouched, ExplodingPTY), health
throttling, args redaction, `no_descendants_observed`,
Windows-unsupported, and missing-asset 503s. All dashboard
logic is exercised socket-free through `DashboardApp`;
one live-HTTP test runs where binding is permitted.

## Limitations / deferred

- xterm.js assets require one networked install
  (`python -m dashboard.install_assets`); until then `/`
  is a 503 page (API unaffected).
- No HTTPS/TLS mode: LAN use is trusted-LAN-only.
- Polling only (no WebSocket push); ~800 ms default cadence.
- Replay is a bounded raw ANSI stream, not an emulator
  snapshot: late joiners after a gap may misrender
  full-screen apps until redraw (banner shown).
- No close/pin/GC actions (separate phase); dashboard is
  view-only.
- Process observation on Windows is unsupported
  (`observation_unsupported`, health `unknown`).
- `ThreadingHTTPServer` spawns one thread per connection;
  fine for a local dashboard, not hardened for many clients.
