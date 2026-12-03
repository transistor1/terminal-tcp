"""Adversarial correction tests (coordinator needs_work).

Hermetic: no PTY spawned, no server started, no network,
no real `ps` (subprocess.run mocked or observers
injected). Stubs via __new__ with ExplodingPTY prove
snapshots never touch live PTY.

Covers blocking defects:
- Missing shell PID / empty / malformed `ps` output is
  observation FAILURE (unknown), never zero-children
  success.
- Zero descendants is NOT idle: shell builtins/functions,
  dequeued/in-flight writes, jobs forked during query are
  invisible. Health is unknown/`no_descendants_observed`,
  never GC eligible; idle requires future positive
  prompt/completion evidence (not returned in phase 1).
- Post-query revalidation: script/queue/exit/timestamps
  sampled again after the blocking OS query; fresh wins.
- Timestamp monotonicity under concurrent submissions
  (max-merge).
- Lossless replay pagination with intra-segment cursor
  ("S:O"), even for max_chars=1; explicit gap for
  retention loss (including oversized append); has_more
  (truncated alias) for pagination remainder, never
  conflated with loss; no cursor silently skips retained
  data. Windows chunks may exceed read cap.
- Dashboard telemetry redacts full arg strings by
  default (executable name only); opt-in for trusted
  contexts.
"""

import os
import queue
import sys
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
from terminal_mcp import TerminalSession


class ExplodingPTY:
    def __getattribute__(self, name):
        raise AssertionError(f"PTY touched: {name}")


def make_stub(name="adv-stub", system="Linux", pid=4242):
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


def zero_observer(pid, timeout):
    return {
        "supported": True,
        "method": "fake-ps",
        "shell_pid": pid,
        "children": [],
        "foreground": None,
        "foreground_note": "fake",
        "error": None,
    }


class MissingShellTests(unittest.TestCase):
    def test_pid_none_is_failed_not_idle(self):
        stub = make_stub(pid=None)
        called = []

        def spy(pid, timeout):
            called.append(pid)
            return zero_observer(pid, timeout)

        stub._process_observer = spy
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "observation_failed"
        )
        detail_lower = str(
            health["evidence_detail"]
        ).lower()
        self.assertIn("shell pid", detail_lower)
        # Observer must not be invoked without a PID to
        # attribute; missing PID short-circuits to failure.
        self.assertEqual(called, [])
        self.assertNotEqual(health["health"], "idle")

    def test_invalid_pid_types_are_failed(self):
        for bad_pid in (None, 0, -1, "4242", 3.5):
            with self.subTest(pid=bad_pid):
                result = terminal_mcp._observe_process_tree(
                    bad_pid, "Linux", timeout=1
                )
                self.assertIsNotNone(result["error"])
                self.assertEqual(result["children"], [])
                # supported=True (method exists) so health
                # maps to observation_failed, not
                # unsupported. For non-Unix invalid PID the
                # method is None but still an error.
                stub = make_stub(pid=bad_pid)
                stub._process_observer = zero_observer
                health = stub.health_snapshot()
                self.assertEqual(
                    health["health"], "unknown"
                )
                self.assertNotEqual(
                    health["health"], "idle"
                )

    def test_invalid_pid_never_runs_subprocess(self):
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            side_effect=AssertionError("must not run"),
        ):
            for bad in (None, 0, -5):
                result = terminal_mcp._observe_process_tree(
                    bad, "Linux", timeout=1
                )
                self.assertIsNotNone(result["error"])


class EmptyMalformedPsTests(unittest.TestCase):
    def _completed(self, stdout, returncode=0, stderr=""):
        m = mock.Mock()
        m.returncode = returncode
        m.stdout = stdout
        m.stderr = stderr
        return m

    def test_empty_stdout_is_failure(self):
        for empty in ("", "   \n  \n"):
            with self.subTest(stdout=repr(empty)):
                with mock.patch.object(
                    terminal_mcp.subprocess, "run",
                    return_value=self._completed(empty),
                ):
                    result = (
                        terminal_mcp._observe_process_tree(
                            100, "Linux", timeout=1
                        )
                    )
                self.assertTrue(result["supported"])
                self.assertIsNotNone(result["error"])
                self.assertIn("empty", result["error"])
                self.assertEqual(result["children"], [])

    def test_no_parseable_rows_is_failure(self):
        bad = "garbage line\n?? ??\n   \nno-numbers here xx\n"
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=self._completed(bad),
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertIsNotNone(result["error"])
        self.assertIn("no parseable", result["error"])
        self.assertEqual(result["children"], [])

    def test_shell_absent_is_failure_not_zero(self):
        # Listing is well-formed but omits the shell PID:
        # shell may have exited or output truncated. Must
        # NOT be reported as successful zero children.
        stdout = (
            "     1       0 init init\n"
            "   200       1 other other\n"
        )
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=self._completed(stdout),
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertIsNotNone(result["error"])
        self.assertIn("absent", result["error"])
        self.assertIn("100", result["error"])
        self.assertEqual(result["children"], [])

    def test_malformed_lines_skipped_when_shell_present(self):
        # Best-effort: malformed rows are skipped, valid
        # rows (including shell + descendants) still
        # succeed.
        stdout = (
            "garbage line\n"
            "   100       1 zsh -zsh\n"
            "not numbers here\n"
            "   101     100 sleep sleep 100\n"
            "   \n"
        )
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=self._completed(stdout),
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertIsNone(result["error"])
        self.assertEqual(
            [c["pid"] for c in result["children"]], [101]
        )

    def test_empty_ps_means_unknown_health(self):
        stub = make_stub()
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=self._completed(""),
        ):
            stub._process_observer = None
            health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "observation_failed"
        )


class BuiltinNoDescendantsTests(unittest.TestCase):
    def test_zero_descendants_is_unknown_never_idle(self):
        stub = make_stub()
        stub._process_observer = zero_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "no_descendants_observed"
        )
        detail = health["evidence_detail"]
        # Must explain WHY: builtins, in-flight writes,
        # fork-during-query invisibility.
        self.assertIn("builtin", detail)
        self.assertIn("in-flight", detail)
        self.assertIn("during the query", detail)
        self.assertIn("Not proof of idle", detail)
        self.assertIn("not GC eligible", detail)
        # Never GC eligibility: evidence is not idle and
        # health is not idle.
        self.assertNotEqual(health["health"], "idle")
        self.assertNotIn("idle", health["evidence"])

    def test_shell_builtin_scenario_stays_unknown(self):
        # Simulate `while read x; do ...; done < file`
        # running as a shell builtin/function: no child
        # process exists, yet the shell is busy. Observer
        # sees zero descendants; health must NOT claim
        # idle.
        stub = make_stub()
        stub._process_observer = zero_observer
        # Even with recent output (shell producing text
        # from a builtin loop), no idle.
        stub._append_output("builtin loop tick\n")
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "no_descendants_observed"
        )

    def test_idle_never_returned_phase1(self):
        stub = make_stub()
        # Zero descendants, unsupported, failed, skipped:
        # none may yield idle.
        observers = [
            zero_observer,
            lambda p, t: {
                "supported": False, "method": None,
                "shell_pid": p, "children": [],
                "foreground": None,
                "foreground_note": "f",
                "error": "unsupported",
            },
            lambda p, t: {
                "supported": True, "method": "ps",
                "shell_pid": p, "children": [],
                "foreground": None,
                "foreground_note": "f",
                "error": "boom",
            },
        ]
        for obs in observers:
            stub._process_observer = obs
            health = stub.health_snapshot()
            self.assertNotEqual(
                health["health"], "idle",
                f"observer {obs} yielded idle",
            )
        health = stub.health_snapshot(
            include_processes=False
        )
        self.assertNotEqual(health["health"], "idle")


class RaceDuringObserverTests(unittest.TestCase):
    def test_script_starts_during_observer_is_busy(self):
        stub = make_stub()

        def racing(pid, timeout):
            job = terminal_mcp.ScriptJob(
                marker="RACE", max_chars=100
            )
            with stub.job_lock:
                stub.active_job = job
            return zero_observer(pid, timeout)

        stub._process_observer = racing
        health = stub.health_snapshot()
        # Post-query revalidation must see the new job.
        self.assertEqual(health["health"], "busy")
        self.assertEqual(
            health["evidence"], "script_running"
        )
        self.assertTrue(health["script_running"])

    def test_write_queued_during_observer_is_busy(self):
        stub = make_stub()

        def racing(pid, timeout):
            stub.write_queue.put_nowait(
                terminal_mcp.WriteRequest("echo race")
            )
            return zero_observer(pid, timeout)

        stub._process_observer = racing
        try:
            health = stub.health_snapshot()
            self.assertEqual(health["health"], "busy")
            self.assertEqual(
                health["evidence"], "queued_writes"
            )
            self.assertGreaterEqual(
                health["queued_writes"], 1
            )
        finally:
            try:
                stub.write_queue.get_nowait()
            except queue.Empty:
                pass

    def test_write_dequeued_during_observer_wins(self):
        # Pre-query snapshot sees queued=1, but the writer
        # delivers (dequeues) during the blocking query.
        # Post-query (queued=0, zero descendants) must win:
        # unknown, NOT stale busy.
        stub = make_stub()
        stub.write_queue.put_nowait(
            terminal_mcp.WriteRequest("echo hi")
        )

        def racing(pid, timeout):
            try:
                stub.write_queue.get_nowait()
            except queue.Empty:
                pass
            return zero_observer(pid, timeout)

        stub._process_observer = racing
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "no_descendants_observed"
        )
        self.assertEqual(health["queued_writes"], 0)

    def test_exit_during_observer_is_exited(self):
        stub = make_stub()

        def racing(pid, timeout):
            stub.exited.set()
            return zero_observer(pid, timeout)

        stub._process_observer = racing
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "exited")
        self.assertFalse(health["alive"])
        self.assertEqual(
            health["evidence"], "session_exited"
        )

    def test_timestamps_revalidated_after_query(self):
        stub = make_stub()
        self.assertIsNone(
            stub.activity_snapshot()["last_submit_mono"]
        )

        def racing(pid, timeout):
            stub._record_submit()
            return zero_observer(pid, timeout)

        stub._process_observer = racing
        health = stub.health_snapshot()
        # Post-query submit must be visible, not stale None.
        self.assertIsNotNone(
            health["last_submit_mono"]
        )

    def test_no_locks_held_during_observer_still(self):
        # Revalidation must not reintroduce lock-holding
        # during the query: re-entrant observer exercises
        # all snapshot locks.
        stub = make_stub()

        def reentrant(pid, timeout):
            stub.activity_snapshot()
            stub.read_replay_since(0)
            stub.replay_cursor()
            return zero_observer(pid, timeout)

        stub._process_observer = reentrant
        done = []
        thread = threading.Thread(
            target=lambda: done.append(
                stub.health_snapshot()
            )
        )
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "deadlock")
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0]["health"], "unknown")


class TimestampMonotonicTests(unittest.TestCase):
    def test_output_time_ignores_regressing_sample(self):
        stub = make_stub()
        stub._record_output_time(1000.0, 100.0)
        # Out-of-order late sample (smaller mono) must not
        # move the clock backwards.
        stub._record_output_time(999.0, 90.0)
        snap = stub.activity_snapshot()
        self.assertEqual(snap["last_output_mono"], 100.0)
        self.assertEqual(snap["last_output_wall"], 1000.0)
        # Advancing sample still applies.
        stub._record_output_time(1001.0, 101.0)
        snap2 = stub.activity_snapshot()
        self.assertEqual(snap2["last_output_mono"], 101.0)

    def test_submit_time_ignores_regressing_sample(self):
        stub = make_stub()
        with mock.patch.object(
            terminal_mcp.time, "monotonic",
            return_value=200.0,
        ), mock.patch.object(
            terminal_mcp.time, "time",
            return_value=2000.0,
        ):
            stub._record_submit()
        with mock.patch.object(
            terminal_mcp.time, "monotonic",
            return_value=190.0,
        ), mock.patch.object(
            terminal_mcp.time, "time",
            return_value=1990.0,
        ):
            stub._record_submit()
        snap = stub.activity_snapshot()
        self.assertEqual(snap["last_submit_mono"], 200.0)
        self.assertEqual(snap["last_submit_wall"], 2000.0)

    def test_concurrent_submits_never_regress(self):
        stub = make_stub()
        errors = []
        seen = []
        lock = threading.Lock()

        def hammer():
            try:
                for _ in range(100):
                    stub._record_submit()
                    snap = stub.activity_snapshot()
                    with lock:
                        seen.append(
                            snap["last_submit_mono"]
                        )
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=hammer)
            for _ in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        # Every observed value is non-None after the first
        # record; final equals max (never regressed below
        # an earlier observed max... strictly, stored value
        # is the max of all samples).
        vals = [v for v in seen if v is not None]
        self.assertTrue(vals)
        final = stub.activity_snapshot()[
            "last_submit_mono"
        ]
        self.assertGreaterEqual(final, max(vals))


class ReplayPaginationTests(unittest.TestCase):
    def _drain(self, stub, cursor=0, **kwargs):
        """Follow next_cursor until has_more False."""
        out = []
        gap_seen = False
        cur = cursor
        steps = 0
        while True:
            result = stub.read_replay_since(
                cur, **kwargs
            )
            gap_seen = gap_seen or result["gap"]
            for seg in result["segments"]:
                out.append(seg["text"])
            cur = result["next_cursor"]
            steps += 1
            # has_more/truncated alias must agree.
            self.assertEqual(
                result["has_more"], result["truncated"]
            )
            if not result["has_more"]:
                return "".join(out), gap_seen, cur, steps

    def test_independent_repro_40000_default_read(self):
        # Task repro: append 40000 chars, default read.
        # OLD BUG: returns 32768 tail, gap=false,
        # cursor=1, next read empty (7232 prefix lost).
        # FIXED: head-first lossless pagination.
        stub = make_stub()
        payload = "A" * 40000
        stub._append_replay(payload)
        first = stub.read_replay_since(0)
        self.assertFalse(first["gap"])
        self.assertTrue(first["has_more"])
        self.assertTrue(first["truncated"])
        self.assertEqual(len(first["segments"]), 1)
        self.assertEqual(first["segments"][0]["seq"], 1)
        self.assertEqual(first["segments"][0]["offset"], 0)
        self.assertEqual(
            len(first["segments"][0]["text"]), 32768
        )
        # Head, not tail: prefix preserved.
        self.assertEqual(
            first["segments"][0]["text"], payload[:32768]
        )
        self.assertEqual(first["next_cursor"], "1:32768")
        second = stub.read_replay_since(
            first["next_cursor"]
        )
        self.assertFalse(second["gap"])
        self.assertFalse(second["has_more"])
        self.assertEqual(len(second["segments"]), 1)
        self.assertEqual(
            second["segments"][0]["text"], payload[32768:]
        )
        self.assertEqual(second["next_cursor"], 1)
        # Lossless: concatenation reproduces original.
        self.assertEqual(
            first["segments"][0]["text"]
            + second["segments"][0]["text"],
            payload,
        )
        # Caught-up read is empty.
        third = stub.read_replay_since(
            second["next_cursor"]
        )
        self.assertEqual(third["segments"], [])
        self.assertFalse(third["gap"])
        self.assertFalse(third["has_more"])

    def test_tiny_read_cap_one_char_lossless(self):
        stub = make_stub()
        stub._append_replay("hello")
        text, gap, final_cursor, steps = self._drain(
            stub, 0, max_chars=1
        )
        self.assertEqual(text, "hello")
        self.assertFalse(gap)
        self.assertEqual(final_cursor, 1)
        self.assertEqual(steps, 5)
        # Each step returns exactly 1 char with explicit
        # intra-segment offset.
        cur = 0
        for i, ch in enumerate("hello"):
            result = stub.read_replay_since(
                cur, max_chars=1
            )
            self.assertEqual(len(result["segments"]), 1)
            self.assertEqual(
                result["segments"][0]["text"], ch
            )
            self.assertEqual(
                result["segments"][0]["offset"], i
            )
            self.assertFalse(result["gap"])
            cur = result["next_cursor"]
        self.assertEqual(cur, 1)

    def test_large_single_chunk_windows_style(self):
        # Windows PTY may deliver chunks larger than the
        # read cap; paginate a 50000-char chunk losslessly.
        stub = make_stub()
        payload = "W" * 50000
        stub._append_replay(payload)
        text, gap, final, _ = self._drain(stub, 0)
        self.assertEqual(text, payload)
        self.assertFalse(gap)
        self.assertEqual(final, 1)

    def test_multi_segment_tiny_cap_lossless(self):
        stub = make_stub()
        parts = ["ab\n", "cde\n", "f\n"]
        for p in parts:
            stub._append_replay(p)
        text, gap, final, _ = self._drain(
            stub, 0, max_chars=2
        )
        self.assertEqual(text, "".join(parts))
        self.assertFalse(gap)
        self.assertEqual(final, 3)

    def test_string_cursor_equivalence_and_clamp(self):
        stub = make_stub()
        stub._append_replay("aa\n")
        stub._append_replay("bb\n")
        # "1:0" (before seq 1) == int 0.
        a = stub.read_replay_since(0)
        b = stub.read_replay_since("1:0")
        self.assertEqual(a["segments"], b["segments"])
        self.assertEqual(
            a["next_cursor"], b["next_cursor"]
        )
        # Offset == len clamps to next seq boundary.
        c = stub.read_replay_since("1:3")  # len("aa\n")==3
        d = stub.read_replay_since(1)
        self.assertEqual(c["segments"], d["segments"])
        # Offset beyond len also clamps (no stall, no dup).
        e = stub.read_replay_since("1:999")
        self.assertEqual(e["segments"], d["segments"])

    def test_has_more_vs_gap_separation(self):
        stub = make_stub()
        stub._append_replay("x" * 100)
        # Pagination remainder: has_more True, gap False.
        first = stub.read_replay_since(0, max_chars=10)
        self.assertFalse(first["gap"])
        self.assertTrue(first["has_more"])
        # Final page: both False (no loss, no remainder).
        _, gap, _, _ = self._drain(
            stub, first["next_cursor"], max_chars=10
        )
        self.assertFalse(gap)

    def test_oversized_append_reports_gap(self):
        saved = terminal_mcp.REPLAY_MAX_CHARS
        terminal_mcp.REPLAY_MAX_CHARS = 10
        try:
            stub = make_stub()
            stub._append_replay("x" * 100)
            result = stub.read_replay_since(0)
            # Retention loss: 90-char prefix dropped at
            # append time, even though seq 1 is retained.
            self.assertTrue(result["gap"])
            self.assertEqual(len(result["segments"]), 1)
            self.assertEqual(
                len(result["segments"][0]["text"]), 10
            )
            self.assertEqual(result["dropped_chars"], 90)
            self.assertFalse(result["has_more"])
        finally:
            terminal_mcp.REPLAY_MAX_CHARS = saved

    def test_truncated_segment_pagination_gap_once(self):
        saved = terminal_mcp.REPLAY_MAX_CHARS
        terminal_mcp.REPLAY_MAX_CHARS = 10
        try:
            stub = make_stub()
            stub._append_replay("y" * 100)
            # Retained tail is 10 chars; paginate 4/4/2.
            r1 = stub.read_replay_since(0, max_chars=4)
            self.assertTrue(r1["gap"])
            self.assertTrue(r1["has_more"])
            self.assertEqual(r1["next_cursor"], "1:4")
            r2 = stub.read_replay_since(
                r1["next_cursor"], max_chars=4
            )
            # Continuation within the same retained seq:
            # no NEW loss.
            self.assertFalse(r2["gap"])
            self.assertTrue(r2["has_more"])
            r3 = stub.read_replay_since(
                r2["next_cursor"], max_chars=4
            )
            self.assertFalse(r3["gap"])
            self.assertFalse(r3["has_more"])
            self.assertEqual(
                r1["segments"][0]["text"]
                + r2["segments"][0]["text"]
                + r3["segments"][0]["text"],
                "y" * 10,
            )
        finally:
            terminal_mcp.REPLAY_MAX_CHARS = saved

    def test_eviction_gap_with_pagination(self):
        saved = terminal_mcp.REPLAY_MAX_SEGMENTS
        terminal_mcp.REPLAY_MAX_SEGMENTS = 2
        try:
            stub = make_stub()
            stub._append_replay("s1\n")
            stub._append_replay("s2\n")
            stub._append_replay("s3\n")  # evicts s1
            # Small cap forces pagination AND gap.
            r1 = stub.read_replay_since(
                0, max_chars=2, max_segments=10
            )
            self.assertTrue(r1["gap"])
            self.assertTrue(r1["has_more"])
            text, gap, final, _ = self._drain(
                stub, r1["next_cursor"],
                max_chars=2, max_segments=10,
            )
            full = (
                r1["segments"][0]["text"] + text
            )
            # Retained suffix is s2+s3 losslessly.
            self.assertEqual(full, "s2\ns3\n")
            self.assertTrue(gap or r1["gap"])
            self.assertEqual(final, 3)
        finally:
            terminal_mcp.REPLAY_MAX_SEGMENTS = saved

    def test_no_cursor_skips_retained_data(self):
        stub = make_stub()
        for i in range(5):
            stub._append_replay(f"L{i}\n")
        # Every int boundary cursor returns exactly the
        # suffix after it, concatenated losslessly.
        for cursor in range(5):
            text, gap, _, _ = self._drain(stub, cursor)
            expected = "".join(
                f"L{i}\n" for i in range(cursor, 5)
            )
            self.assertEqual(text, expected)
            self.assertFalse(gap)
        # Every mid-segment cursor returns the exact
        # suffix from its offset.
        stub2 = make_stub()
        stub2._append_replay("abcdef")
        for off in range(6):
            result = stub2.read_replay_since(f"1:{off}")
            self.assertEqual(
                result["segments"][0]["text"],
                "abcdef"[off:],
            )
            self.assertEqual(
                result["segments"][0]["offset"], off
            )


class ArgsRedactionTests(unittest.TestCase):
    def _secret_observer(self, pid, timeout):
        return {
            "supported": True,
            "method": "fake-ps",
            "shell_pid": pid,
            "children": [
                {
                    "pid": pid + 1, "ppid": pid,
                    "name": "curl",
                    "args": (
                        "curl -H 'Authorization: Bearer "
                        "SECRET123' https://x"
                    ),
                },
            ],
            "foreground": None,
            "foreground_note": "fake",
            "error": None,
        }

    def test_default_redacts_args(self):
        stub = make_stub()
        stub._process_observer = self._secret_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "busy")
        children = health["process_tree"]["children"]
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0]["name"], "curl")
        self.assertNotIn("args", children[0])
        # Full secret must not appear anywhere in the
        # default dashboard payload.
        blob = repr(health)
        self.assertNotIn("SECRET123", blob)
        self.assertNotIn("Authorization", blob)
        self.assertTrue(
            health["process_tree"].get("args_redacted")
        )
        self.assertIn(
            "process_name_note", health["process_tree"]
        )
        self.assertIn(
            "truncated",
            health["process_tree"]["process_name_note"],
        )

    def test_opt_in_includes_args(self):
        stub = make_stub()
        stub._process_observer = self._secret_observer
        health = stub.health_snapshot(
            include_process_args=True
        )
        children = health["process_tree"]["children"]
        self.assertIn("args", children[0])
        self.assertIn("SECRET123", children[0]["args"])
        self.assertFalse(
            health["process_tree"].get("args_redacted")
        )

    def test_observability_snapshot_default_redacted(self):
        stub = make_stub()
        stub._process_observer = self._secret_observer
        snap = stub.observability_snapshot()
        blob = repr(snap)
        self.assertNotIn("SECRET123", blob)
        snap2 = stub.observability_snapshot(
            include_process_args=True
        )
        self.assertIn(
            "SECRET123",
            repr(snap2["health"]["process_tree"]),
        )

    def test_exited_path_redacted(self):
        stub = make_stub()
        stub.exited.set()
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "exited")
        self.assertTrue(
            health["process_tree"].get("args_redacted")
        )

    def test_sanitize_never_raises(self):
        bad = {"children": [{"pid": 1}], "supported": True}
        out = terminal_mcp._sanitize_process_tree_for_dashboard(
            bad
        )
        self.assertEqual(len(out["children"]), 1)
        out2 = (
            terminal_mcp._sanitize_process_tree_for_dashboard(
                {"supported": True}, include_args=True
            )
        )
        self.assertEqual(out2["children"], [])


if __name__ == "__main__":
    unittest.main()
