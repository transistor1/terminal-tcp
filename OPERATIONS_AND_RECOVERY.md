# Terminal MCP — independent setup, runtime operations and recovery

**Verified:** 2026-11-22 (Mac host). This service is **not part of Sunnyroll**. It is an independent cross-platform MCP terminal server and separate ChatGPT connection. Do not reuse Sunnyroll's `mcp==1.27.2` environment: Terminal MCP currently runs **`mcp==2.3.0`**. The Windows VM has its own copy of `terminal_mcp.py` under `C:\Users\russosv\Documents\_MCP`, with independent tunnel and process lifecycle. Windows-specific setup is documented there separately.

## Install from scratch on macOS

1. Restore or clone the **Terminal MCP** source into `~/Documents/repos/terminal-mcp`. Minimum checked-in files: `terminal_mcp.py`, `start_mcp.sh`, `requirements.txt`, this guide and any tests. Do not restore old logs/virtual environments into a new Python installation.
2. Install Python 3.12 (verified interpreter: Python **3.12.2**), git, and the separately installed authenticated `tunnel-client` binary. The tunnel-client is an external transport component, **not a Python package** and not supplied by `pip`.
3. Create an isolated Python environment:

   ```sh
   cd "$HOME/Documents/repos/terminal-mcp"
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   .venv/bin/python -c 'from mcp.server import MCPServer; import pexpect; print("Terminal MCP imports OK")'
   ```

4. Separately configure the tunnel profile **`terminal-mac-mcp`** in your authenticated tunnel-client installation. This host has an ignored local `terminal_mcp.yaml` containing transport settings (not committed: it may include secrets). Its MCP channel forwards to `http://127.0.0.1:9001/mcp`. The optional tunnel-client health/admin listener is `127.0.0.1:8081`. **Do not commit `terminal_mcp.yaml`, tokens, or a tunneled admin key.** Restore its values from trusted configuration, and verify them before enabling remote access.
5. The server itself is `terminal_mcp.py` and listens on `http://127.0.0.1:9001/mcp` (streamable HTTP). It supports named persistent terminal sessions and Python script execution, and does **not** create a default session.

## Start, stop, restart

Run from the repository root:

```sh
cd "$HOME/Documents/repos/terminal-mcp"
./start_mcp.sh
```

The **current working copy** of `start_mcp.sh` runs `.venv/bin/python terminal_mcp.py -vv --log-file terminal.log` in the background and starts `tunnel-client run --profile terminal-mac-mcp`. Its shell traps attempt to stop **both** children when the launcher exits. This `.venv/bin/python` change was **already locally modified before this document**; keep it, but review/commit it separately rather than accidentally bundling unrelated changes. If restoring an older commit, inspect the script: an older version called unqualified `python` instead.

On Windows, launch start_mcp_windows.cmd from the repository. It starts the Python MCP server, waits for its local listener, then starts the tunnel client; Ctrl+C or either process exiting stops the paired processes. Set CONTROL_PLANE_TUNNEL_ID and CONTROL_PLANE_API_KEY in the Windows environment before launch. Optional overrides are TERMINAL_MCP_PYTHON and TERMINAL_MCP_TUNNEL_EXE. The script checks required dependencies and port conflicts and writes process logs under logs/. It never stores tunnel credentials in the repository.

For an independent local-only test (no cloud tunnel), run the server in a terminal:

```sh
.venv/bin/python terminal_mcp.py -vv --log-file terminal.log --port 9001
```

Do **not** run both the independent local command and `./start_mcp.sh` on port 9001 at the same time. Do not start a second `terminal-mac-mcp` tunnel when an old one is still active.

## Health and service discovery

```sh
lsof -nP -iTCP:9001 -sTCP:LISTEN
lsof -nP -iTCP:8081 -sTCP:LISTEN
ps -axo pid,ppid,command -ww | grep -E 'terminal_mcp.py|tunnel-client run --profile terminal-mac-mcp' | grep -v grep
```

The local MCP endpoint should be available on 9001; the tunnel should forward through the separate client profile. `curl http://127.0.0.1:9001/mcp` may return a protocol-related 4xx for plain GET instead of HTTP 200. Check MCP readiness with a real ChatGPT or SDK session, including `get_system_type`, `list_sessions`, `begin_session`, `run_python_script`, `read_console` and `end_session`.

**Minimum real command test via ChatGPT:** call `get_system_type()` (expects `Darwin`), then `begin_session(name="terminal-smoke")`, then `run_python_script` with a short `print("ok")`, then `end_session(name="terminal-smoke")`. This proves tool invocation and persistent session capability. `list_sessions` alone only verifies cached metadata, and may succeed when the PTY worker is unhealthy.

## Failure modes encountered during the migration

- **`Bad Request: sending "tools/call": Bad Request` / `UNAVAILABLE`**: a stale or broken Terminal MCP tunnel session may still allow a metadata query or cached list but reject new terminal sessions. Refresh/reconnect the Terminal MCP plugin; if still broken, restart the **Terminal MCP server/tunnel pair**. An unavailable Terminal MCP does not prove the Sunnyroll server is down.
- **`Session terminated`** on a different connected plugin may follow its own tunnel/server restart. Diagnose each tunnel separately.
- **No sessions after restart** is normal: Terminal MCP's sessions live in process memory. Recreate them through `begin_session`, not from old PID/session names.
- **Port 9001 already in use**: find the existing server process before launching another; a second terminal process sharing a port creates confusing failures.
- **A tunnel is active but terminal calls fail**: verify localhost 9001 MCP readiness, tunnel profile pointing at that exact URL, and the tunnel's current remote connectivity. Restart the pair rather than only one half when necessary.
- **Mac host reboot**: check whether `start_mcp.sh` or its own process manager is running. No standard `launchd` autostart was verified; manually restart if necessary.

## Configuration, logging and security

- `terminal_mcp.py`: cross-platform server, default port 9001, verbose flags `-v`/`-vv`, `--log-file`. Uses **`pexpect`** on Mac/Linux and **`pywinpty`** on Windows. Logging can capture commands/output; keep `terminal.log` private and untracked.
- `start_mcp.sh`: local process launcher for server and tunnel. It is a separate service lifecycle from Sunnyroll's supervisor.
- `terminal_mcp.yaml`: locally ignored tunnel-client configuration, not in Git. Never copy public examples' credentials blindly; authentication comes from the separately provisioned tunnel.
- `requirements.txt`: pinned MCP SDK v2, Mac/Linux PTY support and Windows PTY support using platform markers. Do not install the Windows PTY package on macOS.
- `.venv/`, logs, caches and local YAML remain Git-ignored; back up any machine-specific tunnel configuration **separately and securely**, along with instructions for renewing credentials.

## Backup and restore

For source recovery, preserve the repo history plus `requirements.txt`, `terminal_mcp.py`, this guide, and the current `start_mcp.sh` (including the pending local change). Save `terminal_mcp.yaml` and the tunnel profile credentials **outside Git** in an access-controlled backup. On a replacement host, install Python and tunnel-client again, recreate `.venv` from `requirements.txt`, restore the local tunnel profile, validate `9001`/`8081` and perform a **real terminal tool invocation**. Terminal MCP's named shell sessions are ephemeral; no database restoration is required to get a new terminal session. The server does not need Sunnyroll's code, SQLite databases or worker queues.

## Other platforms

The Windows VM has its **own** terminal service and launcher under `C:\Users\russosv\Documents\_MCP`; do not use the Mac tunnel profile for it. Refer to that directory's `SETUP_AND_RECOVERY.md`. Windows debugger MCP servers are also independent and documented in their debugger installation, not managed by this Mac Terminal MCP instance.
