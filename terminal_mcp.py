
#!/usr/bin/env python3
"""
Cross-platform Terminal MCP with named sessions.

Windows: pywinpty + cmd.exe
macOS:   pexpect + zsh
Linux:   pexpect + default shell

Dependencies:
    pip install "mcp[cli]"
    pip install pywinpty  # Windows
    pip install pexpect   # macOS/Linux

Launch:
    python terminal_mcp.py
    python terminal_mcp.py -v
    python terminal_mcp.py -vv --log-file terminal.log
    python terminal_mcp.py -q

Environment:
    TERMINAL_MCP_VERBOSE=0
    TERMINAL_MCP_LOG_FILE=terminal.log

Logging levels:
    -1  Quiet
     0  Tool lifecycle, commands, output sizes
     1  Full returned output
     2  Raw PTY output as well

Endpoint:
    http://127.0.0.1:9001/mcp
"""

import argparse
import base64
import logging
import os
import platform
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from mcp.server import MCPServer
from mcp.types import ImageContent


# ============================================================
# CONFIGURATION
# ============================================================

MCP_PORT = 9001

TERMINAL_COLS = 120
TERMINAL_ROWS = 30

# Bound all normal command submissions.
# Large/multiline Python scripts use run_python_script().
MAX_COMMAND_CHARS = 768

# Caller-input bounds for run_python_script().
# Violations are rejected with ToolRejectedError.
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 120
MIN_SCRIPT_OUTPUT_CHARS = 1
MAX_SCRIPT_OUTPUT_CHARS = 65536

# Limits for output retained in memory.
MAX_BUFFER_CHARS = 262144
MAX_READ_CHARS = 32768

# Maximum outstanding PTY writes per session.
MAX_WRITE_QUEUE = 8
WRITE_TIMEOUT = 2.0
SHUTDOWN_TIMEOUT = 3.0

# ============================================================
# SESSION OBSERVABILITY (phase 1 foundation)
# ============================================================
#
# Independent raw-output replay plus activity/health
# snapshots for a future native xterm.js dashboard.
#
# Design constraints:
# - Replay preserves raw PTY text verbatim, including
#   ANSI escape sequences and control codes. It never
#   strips, filters, or interprets output.
# - Replay is INDEPENDENT of the existing consuming
#   MCP buffer (`read_console` / `clear_console_output`).
#   Consuming reads and flushes never affect replay,
#   and replay overflow never affects consuming reads.
# - Replay is bounded by both characters and segments.
# - Readers poll by monotonic sequence cursor. There
#   are no subscriber queues and no wakeup events to
#   lose: a slow poller simply sees an explicit gap.
# - Snapshot/read-since primitives are thread-safe and
#   nonblocking (single short lock, copy under lock).
# - Health never infers idle from silence. Idle requires
#   positive evidence (no child processes and no script
#   running). If process observation is unsupported or
#   fails, health is "unknown".
# - OS process queries run OUTSIDE all session locks and
#   never touch the live PTY object.
#
# Late-join limitation: replay is a bounded raw byte
# stream, not a terminal emulator snapshot. A late
# joiner replays from the retention window and must
# interpret control codes from a gap point. Full-screen
# apps (vim, htop, alternate screen, cursor addressing)
# may misrender until the app redraws. Scrollback beyond
# retention, cursor position, and alternate-screen state
# are not reconstructed. The dashboard must show gap
# banners and request a redraw (e.g. Ctrl-L) after gaps.
#
# Recommended next-phase interfaces (not implemented):
# - GET /sessions -> list of activity_snapshot() dicts.
# - GET /sessions/{name}/replay?cursor=N ->
#   read_replay_since(cursor) dict with gap banner.
# - WS /sessions/{name}/stream -> server polls
#   read_replay_since() per client cursor and pushes
#   segments; client stores next_cursor; reconnect
#   resumes from last cursor with explicit gap.
# - GET /sessions/{name}/health -> health_snapshot().

REPLAY_MAX_CHARS = 262144
REPLAY_MAX_SEGMENTS = 1024
REPLAY_MAX_READ_CHARS = 32768
REPLAY_MAX_READ_SEGMENTS = 256

# Best-effort OS process observation timeout.
PROCESS_OBSERVE_TIMEOUT = 2.0

LATE_JOIN_LIMITATIONS = (
    "Replay is a bounded raw ANSI stream, not an emulator "
    "snapshot. Late joiners see only the retention window; "
    "control codes replay verbatim from a gap point. "
    "Full-screen/alternate-screen apps may misrender until "
    "redraw. Cursor position and pre-gap scrollback are not "
    "reconstructed. Show a gap banner and request redraw."
)

mcp = MCPServer("Cross-Platform Terminal MCP")

logger = logging.getLogger("terminal_mcp")

LOG_VERBOSITY = int(
    os.environ.get("TERMINAL_MCP_VERBOSE", "0")
)


# ============================================================
# LOGGING
# ============================================================

def configure_logging(
    verbosity: int,
    log_file: str | None = None,
):
    global LOG_VERBOSITY

    if verbosity not in (-1, 0, 1, 2):
        raise ValueError("Invalid logging level")

    LOG_VERBOSITY = verbosity

    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] "
        "%(threadName)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    stderr = logging.StreamHandler(sys.stderr)
    stderr.setFormatter(formatter)
    logger.addHandler(stderr)

    if log_file:
        handler = logging.FileHandler(
            log_file,
            encoding="utf-8",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)


class ToolRejectedError(ValueError):
    """
    Known caller-input validation failure.

    Raised only for explicit input checks (empty or
    overlong command, multiline write, unknown session,
    out-of-range timeout/output, oversized source).

    Logged as a concise TOOL_REJECTED line at INFO and
    re-raised so the client still sees the error.
    Arbitrary unexpected ValueError/Exception keeps
    the ERROR traceback path.
    """


def traced(
    operation: str,
    name: str | None,
    fn: Callable,
):
    """
    Log tool entry BEFORE doing work.

    This is important: if a tool stalls, the last
    TOOL_ENTER entry identifies the stalled operation.
    """
    started = time.monotonic()

    if LOG_VERBOSITY >= 0:
        logger.info(
            "TOOL_ENTER op=%s session=%r",
            operation,
            name,
        )

    try:
        result = fn()

        if LOG_VERBOSITY >= 0:
            logger.info(
                "TOOL_EXIT op=%s session=%r elapsed=%.3fs",
                operation,
                name,
                time.monotonic() - started,
            )

        return result

    except ToolRejectedError as exc:
        logger.info(
            "TOOL_REJECTED op=%s session=%r "
            "elapsed=%.3fs error=%s",
            operation,
            name,
            time.monotonic() - started,
            exc,
        )
        raise

    except Exception:
        logger.exception(
            "TOOL_ERROR op=%s session=%r elapsed=%.3fs",
            operation,
            name,
            time.monotonic() - started,
        )
        raise


# ============================================================
# ANSI OUTPUT FILTER
# ============================================================

ANSI_ESCAPE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
)


def strip_ansi(text: str) -> str:
    """Remove common ANSI escape sequences."""
    return ANSI_ESCAPE.sub("", text)


# ============================================================
# PROCESS OBSERVATION (best-effort, no PTY, no locks)
# ============================================================
#
# Helpers never touch any TerminalSession lock or PTY
# object. Callers must copy the shell PID under lock,
# release all locks, then call these functions.
#
# Return shape (never raises):
# {
#   "supported": bool,
#   "method": str | None,
#   "shell_pid": int,
#   "children": [{"pid": int, "ppid": int,
#                 "name": str, "args": str}],
#   "foreground": None,  # phase 1: informational only
#   "foreground_note": str,
#   "error": str | None,
# }

_FOREGROUND_NOTE_PHASE1 = (
    "Foreground PID is not queried in phase 1: determining "
    "it would require touching the live PTY or fragile "
    "tty/tpgid mapping. Children list is authoritative for "
    "busy/idle; foreground stays None."
)


def _observe_process_tree_unix(
    shell_pid: int,
    timeout: float,
) -> dict:
    """Observe Unix children via `ps` without touching PTY."""
    try:
        completed = subprocess.run(
            [
                "ps",
                "-eo",
                "pid=,ppid=,comm=,args=",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {
            "supported": False,
            "method": None,
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": "ps executable not available",
        }
    except subprocess.TimeoutExpired:
        return {
            "supported": True,
            "method": "ps",
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": f"ps timed out after {timeout}s",
        }
    except Exception as exc:
        return {
            "supported": True,
            "method": "ps",
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": f"ps failed: {exc}",
        }

    if completed.returncode != 0:
        return {
            "supported": True,
            "method": "ps",
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": (
                "ps exited "
                f"{completed.returncode}: "
                f"{(completed.stderr or '').strip()[:200]}"
            ),
        }

    try:
        by_ppid: dict[int, list[dict]] = {}
        for line in (completed.stdout or "").splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) < 3:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
            except ValueError:
                continue
            name = parts[2]
            args = parts[3] if len(parts) > 3 else ""
            by_ppid.setdefault(ppid, []).append(
                {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "args": args,
                }
            )

        children: list[dict] = []
        stack = list(by_ppid.get(shell_pid, []))
        seen = {shell_pid}
        while stack:
            proc = stack.pop()
            if proc["pid"] in seen:
                continue
            seen.add(proc["pid"])
            children.append(proc)
            stack.extend(by_ppid.get(proc["pid"], []))

        children.sort(key=lambda p: p["pid"])
        return {
            "supported": True,
            "method": "ps",
            "shell_pid": shell_pid,
            "children": children,
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": None,
        }
    except Exception as exc:
        return {
            "supported": True,
            "method": "ps",
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": f"ps parse failed: {exc}",
        }


def _observe_process_tree(
    shell_pid: int,
    system: str,
    timeout: float = PROCESS_OBSERVE_TIMEOUT,
) -> dict:
    """Dispatch best-effort observation. Never raises."""
    try:
        if system in ("Darwin", "Linux"):
            return _observe_process_tree_unix(
                shell_pid,
                timeout,
            )
        return {
            "supported": False,
            "method": None,
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": (
                f"process observation unsupported on {system} "
                "in phase 1 (no extra dependencies); "
                "consider psutil or native API next phase"
            ),
        }
    except Exception as exc:
        return {
            "supported": False,
            "method": None,
            "shell_pid": shell_pid,
            "children": [],
            "foreground": None,
            "foreground_note": _FOREGROUND_NOTE_PHASE1,
            "error": f"observation failed: {exc}",
        }


# ============================================================
# WRITE REQUEST
# ============================================================

@dataclass
class WriteRequest:
    text: str
    completed: threading.Event = field(
        default_factory=threading.Event
    )
    written: int = 0
    error: Exception | None = None


# ============================================================
# SCRIPT JOB
# ============================================================

@dataclass
class ScriptJob:
    marker: str
    max_chars: int

    completed: threading.Event = field(
        default_factory=threading.Event
    )

    output: str = ""
    dropped: int = 0
    scan_tail: str = ""
    status: str | None = None
    exit_code: int | None = None

    def feed(self, chunk: str):
        """Called only by the session's reader thread."""
        self.output += chunk

        if len(self.output) > self.max_chars:
            excess = len(self.output) - self.max_chars
            self.output = self.output[excess:]
            self.dropped += excess

        self.scan_tail = (
            self.scan_tail + chunk
        )[-512:]

        pattern = (
            re.escape(self.marker)
            + r":(EXIT|TIMEOUT|ERROR):(-?\d+)"
        )

        match = re.search(pattern, self.scan_tail)

        if match:
            self.status = match.group(1)
            self.exit_code = int(match.group(2))
            self.completed.set()


# ============================================================
# SCRIPT RUNNER
# ============================================================

# This runner executes inside the named terminal shell.
#
# It inherits that shell's current directory and
# environment. The actual script is a subprocess.
#
# A timeout terminates the script process/group and
# prints a completion marker for the MCP reader.

SCRIPT_RUNNER = r'''
import os
import signal
import subprocess
import sys
import traceback

script, timeout, marker = sys.argv[1:]
timeout = float(timeout)

status = "ERROR"
code = 125

try:
    proc = subprocess.Popen(
        [sys.executable, "-u", script],
        start_new_session=(os.name != "nt"),
    )

    try:
        code = proc.wait(timeout=timeout)
        status = "EXIT"

    except subprocess.TimeoutExpired:
        status = "TIMEOUT"
        code = 124

        if os.name == "nt":
            subprocess.run(
                [
                    "taskkill",
                    "/PID", str(proc.pid),
                    "/T", "/F",
                ],
                capture_output=True,
                timeout=5,
            )
        else:
            os.killpg(proc.pid, signal.SIGKILL)

        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

except Exception:
    traceback.print_exc()

finally:
    print(
        f"\n{marker}:{status}:{code}",
        flush=True,
    )

    try:
        os.unlink(script)
    except OSError:
        pass
'''


# ============================================================
# TERMINAL SESSION
# ============================================================

class TerminalSession:
    """
    One named, persistent shell.

    Architecture:

      MCP tool
         |
         +--> bounded write queue
         |        |
         |        +--> dedicated writer thread
         |
         +<-- bounded output buffer (consuming MCP reads)
                  ^
                  |
             reader thread --+--> bounded replay buffer
                  ^          |    (independent raw ANSI,
                  |          |     cursor-based polling)
                 PTY         |
                             +--> script-job feed

    No MCP tool performs direct PTY reads or writes.

    Observability (phase 1): `read_replay_since()` and
    `activity_snapshot()` / `health_snapshot()` are the
    polling/WebSocket foundation. They never touch the
    live PTY and never block. See module header for
    late-join limitations.
    """

    def __init__(self, name: str):
        self.name = name
        self.system = platform.system()
        self.closed = False

        # Terminal output buffer (consuming MCP semantics).
        self.output = deque()
        self.output_chars = 0
        self.dropped_chars = 0
        self.last_output_at = time.monotonic()

        self.output_cv = threading.Condition()

        # Independent observability state (replay +
        # activity timestamps). Initialized before PTY
        # spawn so reader/writer threads observe it.
        self._init_observability_state()

        # Bounded write queue.
        self.write_queue = queue.Queue(
            maxsize=MAX_WRITE_QUEUE
        )

        # Signal observed process exit.
        self.exited = threading.Event()

        # Script execution state.
        self.job_lock = threading.Lock()
        self.active_job: ScriptJob | None = None

        # Temporary scripts and runner.
        self.temp_dir = Path(
            tempfile.mkdtemp(prefix="terminal_mcp_")
        )

        self.runner_path = (
            self.temp_dir / "script_runner.py"
        )

        self.runner_path.write_text(
            SCRIPT_RUNNER,
            encoding="utf-8",
        )

        if self.system == "Windows":
            self._start_windows()
        elif self.system in ("Darwin", "Linux"):
            self._start_unix()
        else:
            raise RuntimeError(
                f"Unsupported OS: {self.system}"
            )

        # Reader and writer run independently.
        # Both are daemon threads so a stuck native PTY
        # call cannot keep the Python interpreter alive
        # indefinitely during shutdown.
        self.reader_thread = threading.Thread(
            target=self._reader_loop,
            name=f"PTY-reader-{name}",
            daemon=True,
        )

        self.writer_thread = threading.Thread(
            target=self._writer_loop,
            name=f"PTY-writer-{name}",
            daemon=True,
        )

        self.reader_thread.start()
        self.writer_thread.start()

        logger.info(
            "SESSION_CREATED name=%r pid=%d os=%s",
            name,
            self.pid,
            self.system,
        )

    # --------------------------------------------------------
    # PLATFORM INITIALIZATION
    # --------------------------------------------------------

    def _start_windows(self):
        from winpty import PTY

        self.pty = PTY(
            TERMINAL_COLS,
            TERMINAL_ROWS,
        )

        self.pty.spawn(
            os.environ.get("COMSPEC", "cmd.exe")
        )

        self.pid = int(self.pty.pid)

    def _start_unix(self):
        import pexpect

        shell = (
            "/bin/zsh"
            if self.system == "Darwin"
            else os.environ.get("SHELL", "/bin/bash")
        )

        self.pty = pexpect.spawn(
            shell,
            ["-i"],
            encoding="utf-8",
            codec_errors="replace",
            echo=False,
            dimensions=(
                TERMINAL_ROWS,
                TERMINAL_COLS,
            ),
        )

        self.pid = int(self.pty.pid)

    # --------------------------------------------------------
    # OBSERVABILITY STATE
    # --------------------------------------------------------

    def _init_observability_state(self):
        """Initialize replay + activity state (no PTY)."""
        now_wall = time.time()
        now_mono = time.monotonic()

        # Activity timestamps. Wall clock is for display;
        # monotonic is for durations. Submit/output start
        # as None (no event yet); creation is always set.
        self.created_wall = now_wall
        self.created_mono = now_mono
        self.last_submit_wall: float | None = None
        self.last_submit_mono: float | None = None
        self.last_output_wall: float | None = None
        self.last_output_mono: float | None = None
        self._activity_lock = threading.Lock()

        # Independent raw ANSI replay. One segment per
        # reader chunk, verbatim (control codes kept).
        # Bounded by chars AND segment count. Sequence
        # starts at 1; cursor 0 means "nothing seen".
        self._replay_segments: deque = deque()
        self._replay_chars = 0
        self._replay_next_seq = 1
        self._replay_dropped_segments = 0
        self._replay_dropped_chars = 0
        self._replay_lock = threading.Lock()

        # Injectable process observer for hermetic tests:
        # callable(shell_pid, timeout) -> dict shaped like
        # _observe_process_tree(). None means real OS query.
        # Always invoked OUTSIDE all session locks.
        self._process_observer = None

    def _ensure_observability_state(self):
        """Lazily init state for stubs bypassing __init__.

        Real sessions initialize in __init__ before
        threads start, so this is a no-op there. Hermetic
        stubs built via __new__ get state on first use.
        Single-threaded init is sufficient for stubs.
        """
        if not hasattr(self, "_replay_lock"):
            self._replay_lock = threading.Lock()
        if not hasattr(self, "_replay_segments"):
            self._replay_segments = deque()
        if not hasattr(self, "_replay_chars"):
            self._replay_chars = 0
        if not hasattr(self, "_replay_next_seq"):
            self._replay_next_seq = 1
        if not hasattr(self, "_replay_dropped_segments"):
            self._replay_dropped_segments = 0
        if not hasattr(self, "_replay_dropped_chars"):
            self._replay_dropped_chars = 0
        if not hasattr(self, "_activity_lock"):
            self._activity_lock = threading.Lock()
        if not hasattr(self, "created_wall"):
            self.created_wall = time.time()
        if not hasattr(self, "created_mono"):
            self.created_mono = time.monotonic()
        if not hasattr(self, "last_submit_wall"):
            self.last_submit_wall = None
        if not hasattr(self, "last_submit_mono"):
            self.last_submit_mono = None
        if not hasattr(self, "last_output_wall"):
            self.last_output_wall = None
        if not hasattr(self, "last_output_mono"):
            self.last_output_mono = None
        if not hasattr(self, "_process_observer"):
            self._process_observer = None

    def _record_submit(self):
        """Record last submitted-command time. Never raises."""
        try:
            self._ensure_observability_state()
            now_wall = time.time()
            now_mono = time.monotonic()
            with self._activity_lock:
                self.last_submit_wall = now_wall
                self.last_submit_mono = now_mono
        except Exception:
            logger.exception(
                "OBSERVABILITY submit timestamp failed",
            )

    def _record_output_time(self, wall: float, mono: float):
        """Record last actual-output time. Never raises."""
        try:
            self._ensure_observability_state()
            with self._activity_lock:
                self.last_output_wall = wall
                self.last_output_mono = mono
        except Exception:
            logger.exception(
                "OBSERVABILITY output timestamp failed",
            )

    def _append_replay(self, chunk: str):
        """Append verbatim chunk to replay. Never raises.

        Bounded by REPLAY_MAX_CHARS and
        REPLAY_MAX_SEGMENTS. Oldest segments evict first;
        evicted counts feed explicit gap reporting.
        Single short lock; no waits; no PTY.
        """
        try:
            self._ensure_observability_state()
            if not chunk:
                return
            with self._replay_lock:
                seq = self._replay_next_seq
                self._replay_next_seq += 1
                self._replay_segments.append((seq, chunk))
                self._replay_chars += len(chunk)

                while (
                    self._replay_chars > REPLAY_MAX_CHARS
                    or len(self._replay_segments)
                    > REPLAY_MAX_SEGMENTS
                ):
                    if not self._replay_segments:
                        break
                    old_seq, old_text = self._replay_segments.popleft()
                    # If a single chunk exceeds the char
                    # bound, retain its tail as the same
                    # sequence so the buffer stays bounded
                    # while keeping monotonic seq.
                    if (
                        not self._replay_segments
                        and len(old_text) > REPLAY_MAX_CHARS
                    ):
                        kept = old_text[-REPLAY_MAX_CHARS:]
                        dropped = len(old_text) - len(kept)
                        self._replay_segments.appendleft(
                            (old_seq, kept)
                        )
                        self._replay_chars = len(kept)
                        self._replay_dropped_chars += dropped
                        # Segment retained (truncated), so
                        # do not count it as dropped.
                        break
                    self._replay_chars -= len(old_text)
                    self._replay_dropped_segments += 1
                    self._replay_dropped_chars += len(old_text)
        except Exception:
            logger.exception(
                "OBSERVABILITY replay append failed",
            )

    # --------------------------------------------------------
    # OUTPUT BUFFER
    # --------------------------------------------------------

    def _append_output(self, chunk: str):
        # Capture times once so consuming buffer, replay,
        # and activity snapshot agree. Replay/activity
        # update OUTSIDE output_cv to avoid nested locks.
        wall_now = time.time()
        mono_now = time.monotonic()

        with self.output_cv:
            self.output.append(chunk)
            self.output_chars += len(chunk)
            self.last_output_at = mono_now

            # Retain only the most recent output.
            while self.output_chars > MAX_BUFFER_CHARS:
                excess = (
                    self.output_chars - MAX_BUFFER_CHARS
                )

                first = self.output.popleft()

                if len(first) <= excess:
                    self.output_chars -= len(first)
                    self.dropped_chars += len(first)
                else:
                    self.output.appendleft(first[excess:])
                    self.output_chars -= excess
                    self.dropped_chars += excess

            self.output_cv.notify_all()

        # Independent fork: failures here must never break
        # the consuming buffer path above. Both helpers
        # are infallible (log on error), single-lock, and
        # never touch the PTY.
        self._append_replay(chunk)
        self._record_output_time(wall_now, mono_now)

    def _take_output(self, max_chars: int) -> str:
        """Caller must hold output_cv."""
        parts = []
        remaining = max_chars

        while self.output and remaining:
            first = self.output[0]

            if len(first) <= remaining:
                parts.append(self.output.popleft())
                self.output_chars -= len(first)
                remaining -= len(first)
            else:
                parts.append(first[:remaining])
                self.output[0] = first[remaining:]
                self.output_chars -= remaining
                remaining = 0

        result = "".join(parts)

        if self.dropped_chars:
            result = (
                f"[OUTPUT OVERFLOW: "
                f"{self.dropped_chars} characters dropped]\n"
                + result
            )
            self.dropped_chars = 0

        return result

    # --------------------------------------------------------
    # BACKGROUND READER
    # --------------------------------------------------------

    def _reader_loop(self):
        """
        Continuously drain the PTY.

        The reader NEVER acquires the global session
        registry lock.

        On Unix, EOF indicates shell termination.
        On Windows, check process status when idle.
        """
        logger.info(
            "PTY_READER_START session=%r",
            self.name,
        )

        try:
            while not self.exited.is_set():

                if self.system == "Windows":
                    chunk = self.pty.read(
                        blocking=False
                    ) or ""

                    if not chunk:
                        if not self.pty.isalive():
                            break

                        time.sleep(0.02)
                        continue

                else:
                    import pexpect

                    try:
                        chunk = self.pty.read_nonblocking(
                            size=4096,
                            timeout=0.1,
                        )
                    except pexpect.TIMEOUT:
                        continue
                    except pexpect.EOF:
                        break

                if not chunk:
                    continue

                self._append_output(chunk)

                # Script-job collection is independent
                # of the normal output buffer.
                with self.job_lock:
                    job = self.active_job
                    if job is not None:
                        job.feed(chunk)

        except Exception:
            logger.exception(
                "PTY_READER_FAILED session=%r",
                self.name,
            )

        finally:
            self.exited.set()

            with self.output_cv:
                self.output_cv.notify_all()

            logger.info(
                "PTY_READER_EXIT session=%r",
                self.name,
            )

    # --------------------------------------------------------
    # BACKGROUND WRITER
    # --------------------------------------------------------

    def _writer_loop(self):
        logger.info(
            "PTY_WRITER_START session=%r",
            self.name,
        )

        while not self.exited.is_set():
            try:
                request = self.write_queue.get(
                    timeout=0.1
                )
            except queue.Empty:
                continue

            try:
                if self.system == "Windows":
                    result = self.pty.write(
                        request.text + "\r"
                    )
                else:
                    result = self.pty.sendline(
                        request.text
                    )

                request.written = int(result)

            except Exception as exc:
                request.error = exc

                logger.exception(
                    "PTY_WRITE_FAILED session=%r",
                    self.name,
                )

            finally:
                request.completed.set()

        logger.info(
            "PTY_WRITER_EXIT session=%r",
            self.name,
        )

    # --------------------------------------------------------
    # WRITE SUBMISSION
    # --------------------------------------------------------

    def _submit_write(self, text: str) -> int:
        """
        Queue input and wait for writer acknowledgement.

        A PTY write can stall its writer thread, but the
        MCP request will time out instead of waiting forever.

        IMPORTANT: On timeout, the write might still
        complete later. Do not blindly retry it.
        """
        if self.closed or self.exited.is_set():
            raise RuntimeError(
                f"Session {self.name!r} is not running"
            )

        request = WriteRequest(text)

        try:
            self.write_queue.put_nowait(request)
        except queue.Full:
            raise TimeoutError(
                "Terminal write queue is full"
            )

        # Submission accepted: record time outside all
        # other locks. Never affects write semantics;
        # helper never raises. Counts both write_console
        # and run_python_script submissions.
        self._record_submit()

        if not request.completed.wait(WRITE_TIMEOUT):
            raise TimeoutError(
                "PTY write did not finish within "
                f"{WRITE_TIMEOUT}s. "
                "The command may still be delivered later."
            )

        if request.error:
            raise request.error

        return request.written

    def write(self, command: str) -> int:
        """
        Send one short command.

        Multiline scripts must use run_python_script().
        """
        if not command.strip():
            raise ToolRejectedError("Command cannot be empty")

        if "\n" in command or "\r" in command:
            raise ToolRejectedError(
                "Multiline input is not supported by "
                "write_console. Use run_python_script "
                "for Python programs."
            )

        if len(command) > MAX_COMMAND_CHARS:
            raise ToolRejectedError(
                f"Command exceeds {MAX_COMMAND_CHARS} "
                "characters. Use a script instead."
            )

        with self.job_lock:
            if (
                self.active_job is not None
                and not self.active_job.completed.is_set()
            ):
                raise RuntimeError(
                    "Session is executing a Python script"
                )

        if LOG_VERBOSITY >= 0:
            logger.info(
                "SESSION=%r COMMAND=%r",
                self.name,
                command,
            )

        return self._submit_write(command)

    # --------------------------------------------------------
    # READ BUFFERED OUTPUT
    # --------------------------------------------------------

    def read(self, max_chars: int = MAX_READ_CHARS) -> str:
        """
        Read buffered output, not the PTY.

        Wait briefly for output to arrive and settle.
        Never blocks indefinitely.
        """
        max_chars = max(1, min(max_chars, MAX_READ_CHARS))

        deadline = time.monotonic() + 0.5

        with self.output_cv:

            # Wait for initial output if buffer is empty.
            while (
                not self.output
                and not self.exited.is_set()
                and time.monotonic() < deadline
            ):
                self.output_cv.wait(
                    timeout=max(
                        0,
                        deadline - time.monotonic(),
                    )
                )

            # Allow a short inactivity period.
            settle_deadline = time.monotonic() + 0.25

            while self.output and not self.exited.is_set():
                now = time.monotonic()

                quiet = now - self.last_output_at

                if quiet >= 0.05:
                    break

                if now >= settle_deadline:
                    break

                self.output_cv.wait(
                    timeout=min(
                        0.05,
                        settle_deadline - now,
                    )
                )

            return self._take_output(max_chars)

    def flush(self) -> int:
        """Discard buffered output without touching PTY.

        Consuming buffer only. Independent replay history
        is intentionally NOT cleared.
        """
        with self.output_cv:
            discarded = (
                self.output_chars + self.dropped_chars
            )

            self.output.clear()
            self.output_chars = 0
            self.dropped_chars = 0

            return discarded

    # --------------------------------------------------------
    # RAW REPLAY (independent, cursor-based, nonblocking)
    # --------------------------------------------------------
    #
    # Polling model (no lost wakeups, no subscriber queues):
    # - Client keeps `cursor` (last seen seq, 0 = none).
    # - Server keeps ONE bounded shared history; all
    #   clients poll the same `read_replay_since(cursor)`.
    # - Slow clients see `gap: True` with first_seq and
    #   dropped counts instead of silently missing data.
    # - There are no per-client queues to overflow and
    #   no wakeup events to miss between polls.
    #
    # Late-join limits: see LATE_JOIN_LIMITATIONS. Replay
    # preserves raw text including control codes; it does
    # not reconstruct emulator screen state.

    def replay_cursor(self) -> int:
        """Current replay head seq (0 if empty). Nonblocking."""
        self._ensure_observability_state()
        with self._replay_lock:
            return self._replay_next_seq - 1

    def read_replay_since(
        self,
        cursor: int = 0,
        max_chars: int = REPLAY_MAX_READ_CHARS,
        max_segments: int = REPLAY_MAX_READ_SEGMENTS,
    ) -> dict:
        """Read raw replay segments after `cursor`. Nonblocking.

        Args:
            cursor: last seen seq (0 = from start).
            max_chars: cap on returned text chars.
            max_segments: cap on returned segment count.

        Returns dict:
        {
          "segments": [{"seq": int, "text": str}],
          "next_cursor": int,
          "gap": bool,  # True if (cursor, first_seq) evicted
          "truncated": bool,  # True if caps cut results
          "first_seq": int,  # first retained seq
          "head_seq": int,   # current head seq
          "dropped_segments": int,  # total evicted
          "dropped_chars": int,      # total evicted
          "late_join_note": str,
        }

        Thread-safe: single short lock, copy under lock.
        Never touches PTY or OS. Raw text verbatim.
        """
        self._ensure_observability_state()
        try:
            cursor = int(cursor)
        except (TypeError, ValueError):
            cursor = 0
        if cursor < 0:
            cursor = 0
        max_chars = max(1, min(int(max_chars), REPLAY_MAX_READ_CHARS))
        max_segments = max(
            1, min(int(max_segments), REPLAY_MAX_READ_SEGMENTS)
        )

        with self._replay_lock:
            next_seq = self._replay_next_seq
            head_seq = next_seq - 1
            if self._replay_segments:
                first_seq = self._replay_segments[0][0]
            else:
                first_seq = next_seq
            dropped_segments = self._replay_dropped_segments
            dropped_chars = self._replay_dropped_chars

            # Future cursor: nothing new; clamp to head.
            if cursor >= head_seq:
                return {
                    "segments": [],
                    "next_cursor": head_seq
                    if cursor >= next_seq
                    else cursor,
                    "gap": False,
                    "truncated": False,
                    "first_seq": first_seq,
                    "head_seq": head_seq,
                    "dropped_segments": dropped_segments,
                    "dropped_chars": dropped_chars,
                    "late_join_note": LATE_JOIN_LIMITATIONS,
                }

            gap = cursor < (first_seq - 1)

            collected: list[dict] = []
            used_chars = 0
            truncated = False
            for seq, text in self._replay_segments:
                if seq <= cursor:
                    continue
                if len(collected) >= max_segments:
                    truncated = True
                    break
                if used_chars + len(text) > max_chars:
                    # Segment would exceed char cap. If
                    # nothing collected yet and the single
                    # segment itself exceeds the cap, return
                    # its tail so the cursor still advances
                    # (explicit partial, still monotonic).
                    if not collected:
                        tail = text[-max_chars:]
                        collected.append(
                            {"seq": seq, "text": tail}
                        )
                        used_chars += len(tail)
                    truncated = True
                    break
                collected.append({"seq": seq, "text": text})
                used_chars += len(text)

            # If caps cut the stream, more remains: the
            # next poll resumes after last returned seq.
            # Detect remaining without extra scan: compare
            # last returned seq to head.
            if collected:
                next_cursor = collected[-1]["seq"]
                if next_cursor < head_seq:
                    truncated = True
            else:
                # No segments matched but cursor < head:
                # can happen only if history evicted between
                # first_seq computation and scan (another
                # thread appended+evicted). Report gap and
                # advance to head so the client never spins.
                next_cursor = head_seq
                gap = True

            return {
                "segments": collected,
                "next_cursor": next_cursor,
                "gap": gap,
                "truncated": truncated,
                "first_seq": first_seq,
                "head_seq": head_seq,
                "dropped_segments": dropped_segments,
                "dropped_chars": dropped_chars,
                "late_join_note": LATE_JOIN_LIMITATIONS,
            }

    # --------------------------------------------------------
    # ACTIVITY SNAPSHOT (fast, no OS query, no PTY)
    # --------------------------------------------------------

    def activity_snapshot(self) -> dict:
        """Cached activity+replay cursors. Nonblocking.

        Copies each field under its own short lock; locks
        are never nested. Never touches PTY or OS.
        Suitable for high-frequency polling.
        """
        self._ensure_observability_state()

        # Each lock section is separate (no nesting).
        with self._activity_lock:
            created_wall = getattr(
                self, "created_wall", None
            )
            created_mono = getattr(
                self, "created_mono", None
            )
            last_submit_wall = getattr(
                self, "last_submit_wall", None
            )
            last_submit_mono = getattr(
                self, "last_submit_mono", None
            )
            last_output_wall = getattr(
                self, "last_output_wall", None
            )
            last_output_mono = getattr(
                self, "last_output_mono", None
            )

        output_cv = getattr(self, "output_cv", None)
        if output_cv is not None:
            with output_cv:
                buffered = getattr(
                    self, "output_chars", 0
                )
                dropped = getattr(
                    self, "dropped_chars", 0
                )
        else:
            buffered = getattr(self, "output_chars", 0)
            dropped = getattr(self, "dropped_chars", 0)

        with self._replay_lock:
            if self._replay_segments:
                replay_first = self._replay_segments[0][0]
            else:
                replay_first = self._replay_next_seq
            replay_head = self._replay_next_seq - 1
            replay_dropped_segments = (
                self._replay_dropped_segments
            )
            replay_dropped_chars = (
                self._replay_dropped_chars
            )
            replay_retained_chars = self._replay_chars
            replay_retained_segments = len(
                self._replay_segments
            )

        job_lock = getattr(self, "job_lock", None)
        if job_lock is not None:
            with job_lock:
                job = getattr(self, "active_job", None)
                script_running = (
                    job is not None
                    and not job.completed.is_set()
                )
        else:
            job = getattr(self, "active_job", None)
            script_running = (
                job is not None
                and not job.completed.is_set()
            )

        exited = getattr(self, "exited", None)
        alive = (
            not exited.is_set()
            if exited is not None
            else None
        )

        write_queue = getattr(self, "write_queue", None)
        try:
            queued = (
                write_queue.qsize()
                if write_queue is not None
                else 0
            )
        except Exception:
            queued = 0

        return {
            "name": getattr(self, "name", None),
            "pid": getattr(self, "pid", None),
            "alive": alive,
            "created_wall": created_wall,
            "created_mono": created_mono,
            "last_submit_wall": last_submit_wall,
            "last_submit_mono": last_submit_mono,
            "last_output_wall": last_output_wall,
            "last_output_mono": last_output_mono,
            "script_running": script_running,
            "queued_writes": queued,
            "buffered_chars": buffered,
            "dropped_chars": dropped,
            "replay_head_seq": replay_head,
            "replay_first_seq": replay_first,
            "replay_dropped_segments": (
                replay_dropped_segments
            ),
            "replay_dropped_chars": replay_dropped_chars,
            "replay_retained_chars": replay_retained_chars,
            "replay_retained_segments": (
                replay_retained_segments
            ),
            "late_join_note": LATE_JOIN_LIMITATIONS,
        }

    # --------------------------------------------------------
    # HEALTH SNAPSHOT (evidence-based, OS outside locks)
    # --------------------------------------------------------

    def health_snapshot(
        self,
        include_processes: bool = True,
        process_timeout: float = PROCESS_OBSERVE_TIMEOUT,
    ) -> dict:
        """Evidence-based busy/idle/unknown/exited. No PTY.

        Health rules (never idle-from-silence):
        - "exited" if reader observed exit or closed.
        - "busy" if a Python script is running (positive
          evidence) or queued writes are pending, or OS
          shows child processes of the shell.
        - "idle" ONLY if OS positively shows zero child
          processes AND no script/queued work.
        - "unknown" if process observation is skipped,
          unsupported, or failed (and no busy evidence).

        OS queries run AFTER all locks are released and
        never touch `self.pty`. Pass
        include_processes=False for a fast lock-only path
        (busy only via script/queue, else unknown).
        """
        self._ensure_observability_state()

        # Copy state under short locks, then release
        # BEFORE any OS query. Never nest locks.
        with self._activity_lock:
            created_wall = getattr(
                self, "created_wall", None
            )
            last_submit_mono = getattr(
                self, "last_submit_mono", None
            )
            last_output_mono = getattr(
                self, "last_output_mono", None
            )

        job_lock = getattr(self, "job_lock", None)
        if job_lock is not None:
            with job_lock:
                job = getattr(self, "active_job", None)
                script_running = (
                    job is not None
                    and not job.completed.is_set()
                )
        else:
            job = getattr(self, "active_job", None)
            script_running = (
                job is not None
                and not job.completed.is_set()
            )

        write_queue = getattr(self, "write_queue", None)
        try:
            queued = (
                write_queue.qsize()
                if write_queue is not None
                else 0
            )
        except Exception:
            queued = 0

        exited = getattr(self, "exited", None)
        alive = (
            not exited.is_set()
            if exited is not None
            else True
        )
        closed = bool(getattr(self, "closed", False))
        name = getattr(self, "name", None)
        pid = getattr(self, "pid", None)
        system = getattr(
            self, "system", platform.system()
        )
        observer = getattr(
            self, "_process_observer", None
        )

        # Exited short-circuit: no OS query needed.
        if not alive or closed:
            return {
                "name": name,
                "pid": pid,
                "alive": False,
                "health": "exited",
                "evidence": "session_exited",
                "evidence_detail": (
                    "reader observed shell exit or "
                    "session disposed"
                ),
                "script_running": script_running,
                "queued_writes": queued,
                "created_wall": created_wall,
                "last_submit_mono": last_submit_mono,
                "last_output_mono": last_output_mono,
                "process_tree": {
                    "supported": False,
                    "method": None,
                    "shell_pid": pid,
                    "children": [],
                    "foreground": None,
                    "foreground_note": (
                        _FOREGROUND_NOTE_PHASE1
                    ),
                    "error": (
                        "session exited; no observation "
                        "attempted"
                    ),
                },
            }

        # Positive busy evidence without OS query.
        if script_running:
            busy_evidence = "script_running"
            busy_detail = (
                "a Python script job is registered and "
                "its completion marker is unobserved"
            )
        elif queued > 0:
            busy_evidence = "queued_writes"
            busy_detail = (
                f"{queued} write(s) queued for delivery"
            )
        else:
            busy_evidence = None
            busy_detail = ""

        process_tree: dict | None = None
        if include_processes and pid is not None:
            # OUTSIDE LOCKS: safe to block up to timeout.
            try:
                if callable(observer):
                    observed = observer(pid, process_timeout)
                    if not isinstance(observed, dict):
                        raise TypeError(
                            "observer must return dict"
                        )
                    process_tree = observed
                else:
                    process_tree = _observe_process_tree(
                        pid,
                        system,
                        process_timeout,
                    )
            except Exception as exc:
                process_tree = {
                    "supported": False,
                    "method": None,
                    "shell_pid": pid,
                    "children": [],
                    "foreground": None,
                    "foreground_note": (
                        _FOREGROUND_NOTE_PHASE1
                    ),
                    "error": f"observer failed: {exc}",
                }
        elif pid is None:
            process_tree = {
                "supported": False,
                "method": None,
                "shell_pid": pid,
                "children": [],
                "foreground": None,
                "foreground_note": _FOREGROUND_NOTE_PHASE1,
                "error": "shell PID unknown",
            }
        else:
            process_tree = {
                "supported": False,
                "method": None,
                "shell_pid": pid,
                "children": [],
                "foreground": None,
                "foreground_note": _FOREGROUND_NOTE_PHASE1,
                "error": "process observation skipped",
            }

        assert process_tree is not None

        # Decide health from evidence (never silence).
        if busy_evidence is not None:
            health = "busy"
            evidence = busy_evidence
            detail = busy_detail
        elif process_tree.get("error") is not None:
            health = "unknown"
            if not process_tree.get("supported"):
                if (
                    process_tree.get("error")
                    == "process observation skipped"
                ):
                    evidence = "observation_skipped"
                else:
                    evidence = "observation_unsupported"
            else:
                evidence = "observation_failed"
            detail = str(process_tree.get("error"))
        elif process_tree.get("children"):
            health = "busy"
            evidence = "child_processes"
            detail = (
                f"{len(process_tree['children'])} child "
                "process(es) of shell observed via "
                f"{process_tree.get('method')}"
            )
        elif process_tree.get("supported"):
            health = "idle"
            evidence = "no_child_processes"
            detail = (
                "OS positively shows zero child processes "
                f"via {process_tree.get('method')} and no "
                "script/queued work"
            )
        else:
            health = "unknown"
            evidence = "observation_unsupported"
            detail = str(
                process_tree.get("error")
                or "unsupported"
            )

        return {
            "name": name,
            "pid": pid,
            "alive": True,
            "health": health,
            "evidence": evidence,
            "evidence_detail": detail,
            "script_running": script_running,
            "queued_writes": queued,
            "created_wall": created_wall,
            "last_submit_mono": last_submit_mono,
            "last_output_mono": last_output_mono,
            "process_tree": process_tree,
        }

    def observability_snapshot(
        self,
        include_processes: bool = True,
        process_timeout: float = PROCESS_OBSERVE_TIMEOUT,
    ) -> dict:
        """Combined activity + health + replay cursors.

        Convenience for dashboard polling: fast cached
        activity plus evidence-based health. OS query (if
        any) runs outside locks; PTY never touched.
        """
        activity = self.activity_snapshot()
        health = self.health_snapshot(
            include_processes=include_processes,
            process_timeout=process_timeout,
        )
        return {
            "activity": activity,
            "health": health,
            "replay": {
                "head_seq": activity["replay_head_seq"],
                "first_seq": activity["replay_first_seq"],
                "dropped_segments": activity[
                    "replay_dropped_segments"
                ],
                "dropped_chars": activity[
                    "replay_dropped_chars"
                ],
            },
            "late_join_note": LATE_JOIN_LIMITATIONS,
        }

    # --------------------------------------------------------
    # SCRIPT EXECUTION
    # --------------------------------------------------------

    def run_python_script(
        self,
        source: str,
        timeout_seconds: int,
        max_output_chars: int,
    ) -> dict:
        """
        Run a Python script within this session's
        current directory and environment.

        Source is written to a temporary file.
        Only a short runner command enters the PTY.

        The runner enforces the script timeout.
        """
        if not MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ToolRejectedError(
                "timeout_seconds must be 1..120"
            )

        if not MIN_SCRIPT_OUTPUT_CHARS <= max_output_chars <= MAX_SCRIPT_OUTPUT_CHARS:
            raise ToolRejectedError(
                "max_output_chars must be 1..65536"
            )

        if len(source) > 131072:
            raise ToolRejectedError(
                "Python source exceeds 128 KiB "
                "of characters"
            )

        if self.exited.is_set() or self.closed:
            raise RuntimeError("Session is not running")

        marker = (
            "__MCP_SCRIPT_DONE_"
            + uuid.uuid4().hex
            + "__"
        )

        job = ScriptJob(
            marker=marker,
            max_chars=max_output_chars,
        )

        with self.job_lock:
            if (
                self.active_job is not None
                and not self.active_job.completed.is_set()
            ):
                raise RuntimeError(
                    "Another Python script is running"
                )

            self.active_job = job

        script_path = (
            self.temp_dir
            / f"script_{uuid.uuid4().hex}.py"
        )

        try:
            script_path.write_text(
                source,
                encoding="utf-8",
            )

            argv = [
                sys.executable,
                "-u",
                str(self.runner_path),
                str(script_path),
                str(timeout_seconds),
                marker,
            ]

            if self.system == "Windows":
                command = subprocess.list2cmdline(argv)
            else:
                command = shlex.join(argv)

            # Send only a short command through the PTY.
            self._submit_write(command)

            # The runner enforces the actual timeout.
            # Allow a few extra seconds for its marker.
            completed = job.completed.wait(
                timeout_seconds + 6
            )

            if not completed:
                status = "UNKNOWN"
                code = None
            else:
                status = job.status
                code = job.exit_code

            # Omit the internal completion marker.
            output = re.sub(
                re.escape(marker)
                + r":(?:EXIT|TIMEOUT|ERROR):-?\d+",
                "",
                job.output,
            )

            output = strip_ansi(output)

            if job.dropped:
                output = (
                    f"[TRUNCATED: {job.dropped} "
                    "earlier characters omitted]\n"
                    + output
                )

            return {
                "status": status,
                "exit_code": code,
                "timed_out": (
                    status == "TIMEOUT"
                    or not completed
                ),
                "output": output,
            }

        finally:
            # If completion was not observed, leave the
            # job registered until the reader observes
            # its completion marker.
            #
            # A new script must not be submitted while
            # an old one might still be running.
            if job.completed.is_set():
                with self.job_lock:
                    if self.active_job is job:
                        self.active_job = None

    # --------------------------------------------------------
    # STATUS / SHUTDOWN
    # --------------------------------------------------------

    def status(self) -> dict:
        """
        Return cached status without PTY calls.

        Safe even if a PTY read/write thread is stuck.
        """
        with self.output_cv:
            buffered = self.output_chars
            dropped = self.dropped_chars

        return {
            "name": self.name,
            "pid": self.pid,
            "alive": not self.exited.is_set(),
            "reader_thread_alive": (
                self.reader_thread.is_alive()
            ),
            "writer_thread_alive": (
                self.writer_thread.is_alive()
            ),
            "queued_writes": self.write_queue.qsize(),
            "buffered_chars": buffered,
            "dropped_chars": dropped,
            "script_running": (
                self.active_job is not None
                and not self.active_job.completed.is_set()
            ),
        }

    def stop(
        self,
        force: bool = False,
        timeout: float = SHUTDOWN_TIMEOUT,
    ) -> bool:
        """
        Stop a session.

        Graceful: queue 'exit' and wait for reader EOF.
        Forced: terminate the OS shell process.

        No registry lock is held here.
        """
        if self.closed:
            return True

        if self.exited.is_set():
            self._dispose()
            return True

        logger.info(
            "SESSION_STOP name=%r force=%s pid=%d",
            self.name,
            force,
            self.pid,
        )

        if force:
            if self.system == "Windows":
                subprocess.run(
                    [
                        "taskkill",
                        "/PID", str(self.pid),
                        "/T", "/F",
                    ],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            else:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        else:
            try:
                self._submit_write("exit")
            except TimeoutError:
                return False

        if not self.exited.wait(timeout):
            logger.warning(
                "SESSION_STOP_TIMEOUT name=%r pid=%d",
                self.name,
                self.pid,
            )
            return False

        self._dispose()
        return True

    def _dispose(self):
        if self.closed:
            return

        self.closed = True

        if self.system != "Windows":
            try:
                self.pty.close(force=False)
            except Exception:
                logger.exception(
                    "PTY close failed for %r",
                    self.name,
                )

        shutil.rmtree(
            self.temp_dir,
            ignore_errors=True,
        )

        logger.info(
            "SESSION_CLOSED name=%r pid=%d",
            self.name,
            self.pid,
        )


# ============================================================
# SESSION REGISTRY
# ============================================================

_sessions: dict[str, TerminalSession] = {}
_sessions_lock = threading.Lock()
_creating: set[str] = set()


def validate_name(name: str):
    if not name or not name.strip():
        raise ToolRejectedError("Session name cannot be empty")


def get_session(name: str) -> TerminalSession:
    validate_name(name)

    # Only a dictionary lookup while holding this lock.
    with _sessions_lock:
        session = _sessions.get(name)

    if session is None:
        raise ToolRejectedError(
            f"Unknown session {name!r}. "
            "Call begin_session(name) first."
        )

    return session


# ============================================================
# MCP SESSION MANAGEMENT
# ============================================================

@mcp.tool(
    description=(
        "Create a new named persistent terminal. "
        "Returns the shell PID. No default session exists. "
        "Each name must be unique."
    )
)
def begin_session(name: str) -> int:
    def operation():
        validate_name(name)

        with _sessions_lock:
            if name in _sessions or name in _creating:
                raise ToolRejectedError(
                    f"Session {name!r} already exists"
                )

            _creating.add(name)

        try:
            # Spawn outside the global registry lock.
            session = TerminalSession(name)

            with _sessions_lock:
                _sessions[name] = session

            return session.pid

        finally:
            with _sessions_lock:
                _creating.discard(name)

    return traced("begin_session", name, operation)


@mcp.tool(
    description=(
        "Close an existing named terminal. "
        "force=False requests graceful exit. "
        "force=True forcibly terminates the shell. "
        "Returns True if the shell exited. "
        "If False, session remains registered."
    )
)
def end_session(
    name: str,
    force: bool = False,
) -> bool:
    def operation():
        session = get_session(name)
        stopped = session.stop(force=force)

        if stopped:
            with _sessions_lock:
                if _sessions.get(name) is session:
                    del _sessions[name]

        return stopped

    return traced("end_session", name, operation)


@mcp.tool(
    description=(
        "List registered terminal session names. "
        "Does not query or acquire locks on any PTY. "
        "Use session_status(name) for detailed health."
    )
)
def list_sessions() -> list[str]:
    def operation():
        with _sessions_lock:
            return sorted(_sessions)

    return traced("list_sessions", None, operation)


@mcp.tool(
    description=(
        "Return cached diagnostic status for a named "
        "session, including PID, thread health, queued "
        "writes, buffered output, and script activity. "
        "Does not communicate with the PTY."
    )
)
def session_status(name: str) -> dict:
    return traced(
        "session_status",
        name,
        lambda: get_session(name).status(),
    )


# ============================================================
# MCP TERMINAL I/O
# ============================================================

@mcp.tool(
    description=(
        "Submit ONE short single-line command of at most "
        "768 characters to an existing named terminal. "
        "Longer or multiline input is rejected. "
        "Does not wait for execution to finish. "
        "Returns number of characters written. "
        "Command submissions are bounded and may time out. "
        "If a write times out, it might still complete; "
        "do not blindly retry it. "
        "Use run_python_script for multiline Python."
    )
)
def write_console(name: str, command: str) -> int:
    return traced(
        "write_console",
        name,
        lambda: get_session(name).write(command),
    )


@mcp.tool(
    description=(
        "Read buffered output from an existing named "
        "terminal. Does not read the PTY directly. "
        "Returns up to 32768 characters per call. "
        "Call repeatedly to retrieve additional output. "
        "Removes common ANSI sequences by default."
    )
)
def read_console(
    name: str,
    strip_ansi_output: bool = True,
) -> str:
    def operation():
        raw = get_session(name).read()

        result = (
            strip_ansi(raw)
            if strip_ansi_output
            else raw
        )

        if LOG_VERBOSITY >= 0:
            logger.info(
                "READ session=%r chars=%d",
                name,
                len(result),
            )

        if LOG_VERBOSITY >= 1:
            logger.info(
                "READ output=%r",
                result,
            )

        if LOG_VERBOSITY >= 2:
            logger.info(
                "READ raw=%r",
                raw,
            )

        return result

    return traced("read_console", name, operation)


@mcp.tool(
    description=(
        "Discard currently buffered terminal output "
        "from an existing named session. Does not touch "
        "the PTY or terminate running commands. "
        "Returns the number of discarded characters."
    )
)
def clear_console_output(name: str) -> int:
    return traced(
        "clear_console_output",
        name,
        lambda: get_session(name).flush(),
    )


@mcp.tool(
    description=(
        "Execute a multiline Python script in an existing "
        "named session. The script inherits that shell's "
        "current directory and environment. "
        "The source is staged in a temporary file instead "
        "of being typed into the PTY. "
        "timeout_seconds must be 1-120. max_output_chars "
        "must be 1-65536; excess output is truncated with "
        "a notice. Returns status and exit code. "
        "Only one Python script may run per session."
    )
)
def run_python_script(
    name: str,
    source: str,
    timeout_seconds: int = 60,
    max_output_chars: int = 32768,
) -> dict:
    return traced(
        "run_python_script",
        name,
        lambda: get_session(name).run_python_script(
            source,
            timeout_seconds,
            max_output_chars,
        ),
    )



@mcp.tool(
    description=(
        "Return an image file on this Mac as native MCP image content, "
        "not Base64 text. Supports PNG, JPEG, and WebP up to 8 MiB. "
        "The file must be under the current user's home directory. "
        "Useful for attaching generated Git graph images directly to ChatGPT."
    ),
    structured_output=False,
)
def read_image_file(path: str) -> ImageContent:
    """Transfer an image losslessly via the MCP image-content channel."""
    if not path or not path.strip():
        raise ToolRejectedError("Image path cannot be empty")
    candidate = Path(path).expanduser().resolve(strict=True)
    home = Path.home().resolve()
    if not candidate.is_relative_to(home) or not candidate.is_file():
        raise ToolRejectedError("Image must be a file under the user's home directory")
    types = {".png": "image/png", ".jpg": "image/jpeg",
             ".jpeg": "image/jpeg", ".webp": "image/webp"}
    mime = types.get(candidate.suffix.lower())
    if not mime:
        raise ToolRejectedError("Only PNG, JPEG, and WebP images are supported")
    if candidate.stat().st_size > 8 * 1024 * 1024:
        raise ToolRejectedError("Image exceeds 8 MiB limit")
    data = candidate.read_bytes()
    signatures = {
        "image/png": data.startswith(bytes.fromhex("89504e470d0a1a0a")),
        "image/jpeg": data.startswith(bytes.fromhex("ffd8ff")),
        "image/webp": data.startswith(b"RIFF") and data[8:12] == b"WEBP",
    }
    if not signatures[mime]:
        raise ToolRejectedError("File content does not match image format")
    return ImageContent(data=base64.b64encode(data).decode("ascii"), mimeType=mime)


# ============================================================
# HOST INFORMATION
# ============================================================

@mcp.tool(
    description="Return the host operating system."
)
def get_system_type() -> str:
    return platform.system()


@mcp.tool(
    description="Return OS version and architecture."
)
def get_platform() -> str:
    return platform.platform()


# ============================================================
# SERVER SHUTDOWN
# ============================================================

def close_all_sessions():
    with _sessions_lock:
        sessions = list(_sessions.items())

    for name, session in sessions:
        try:
            session.stop(force=True)
        except Exception:
            logger.exception(
                "Shutdown failed for session %r",
                name,
            )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Cross-platform Terminal MCP"
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=None,
    )

    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
    )

    parser.add_argument(
        "--log-file",
        default=os.environ.get(
            "TERMINAL_MCP_LOG_FILE"
        ),
    )

    parser.add_argument(
        "--port",
        type=int,
        default=MCP_PORT,
    )

    args = parser.parse_args()

    verbosity = (
        LOG_VERBOSITY
        if args.verbose is None
        else min(args.verbose, 2)
    )

    if args.quiet:
        verbosity = -1

    configure_logging(
        verbosity,
        args.log_file,
    )

    logger.info(
        "Starting Terminal MCP "
        "OS=%s verbosity=%d",
        platform.system(),
        verbosity,
    )

    # No default sessions are created.

    try:
        mcp.run(
            transport="streamable-http",
            port=args.port,
        )
    finally:
        close_all_sessions()
