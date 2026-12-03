"""Hermetic observability tests (phase 1 foundation).

No PTY is spawned, no server started, no network used, and
no real `ps` subprocess is executed (observers are injected
or `subprocess.run` is mocked). Sessions are stubbed via
__new__ with an exploding PTY to prove snapshots never
touch the live PTY.

Covers: bounded replay with monotonic seq/cursor and
explicit gaps, raw preservation, clear/read independence,
concurrency (no lost wakeups, no deadlock), timestamps,
and busy/idle/unknown health (never idle from silence).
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
    """Any attribute access fails: proves no PTY touch."""

    def __getattribute__(self, name):
        raise AssertionError(f"PTY touched: {name}")


def make_stub(name="obs-stub", system="Linux", pid=4242):
    """Hermetic session stub with full observability state."""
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
            {"pid": pid + 1, "ppid": pid,
             "name": "sleep", "args": "sleep 100"},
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
        "error": "unsupported on FakeOS in phase 1",
    }


def failed_observer(pid, timeout):
    return {
        "supported": True,
        "method": "fake-ps",
        "shell_pid": pid,
        "children": [],
        "foreground": None,
        "foreground_note": "fake",
        "error": "fake ps timed out",
    }


class ReplayBasicTests(unittest.TestCase):
    def test_empty_replay_has_no_gap(self):
        stub = make_stub()
        result = stub.read_replay_since(0)
        self.assertEqual(result["segments"], [])
        self.assertFalse(result["gap"])
        self.assertFalse(result["truncated"])
        self.assertEqual(result["next_cursor"], 0)
        self.assertEqual(result["head_seq"], 0)
        self.assertEqual(result["first_seq"], 1)
        self.assertEqual(stub.replay_cursor(), 0)

    def test_monotonic_seq_and_incremental_poll(self):
        stub = make_stub()
        stub._append_output("one\n")
        stub._append_output("two\n")
        stub._append_output("three\n")
        full = stub.read_replay_since(0)
        seqs = [s["seq"] for s in full["segments"]]
        self.assertEqual(seqs, [1, 2, 3])
        self.assertFalse(full["gap"])
        self.assertEqual(full["next_cursor"], 3)

        tail = stub.read_replay_since(1)
        self.assertEqual(
            [s["seq"] for s in tail["segments"]], [2, 3]
        )
        self.assertFalse(tail["gap"])
        self.assertEqual(tail["next_cursor"], 3)

        empty = stub.read_replay_since(3)
        self.assertEqual(empty["segments"], [])
        self.assertFalse(empty["gap"])
        self.assertEqual(empty["next_cursor"], 3)

    def test_future_cursor_clamps_without_gap(self):
        stub = make_stub()
        stub._append_output("hi\n")
        result = stub.read_replay_since(999)
        self.assertEqual(result["segments"], [])
        self.assertFalse(result["gap"])
        self.assertEqual(result["next_cursor"], 1)
        self.assertEqual(result["head_seq"], 1)

    def test_invalid_cursor_sanitized(self):
        stub = make_stub()
        stub._append_output("a\n")
        for bad in (-5, None, "bogus"):
            with self.subTest(cursor=bad):
                result = stub.read_replay_since(bad)
                self.assertEqual(
                    [s["seq"] for s in result["segments"]],
                    [1],
                )
                self.assertFalse(result["gap"])

    def test_raw_control_codes_preserved_verbatim(self):
        stub = make_stub()
        raw = "\x1b[2J\x1b[Hhello\x07\r\n\x1b]0;title\x07"
        stub._append_output(raw)
        result = stub.read_replay_since(0)
        self.assertEqual(len(result["segments"]), 1)
        self.assertEqual(result["segments"][0]["text"], raw)
        # Sanity: stripping would differ, replay must not.
        self.assertNotEqual(
            terminal_mcp.strip_ansi(raw), raw
        )

    def test_truncation_by_segments_then_resume(self):
        stub = make_stub()
        for i in range(5):
            stub._append_output(f"line-{i}\n")
        first = stub.read_replay_since(0, max_segments=2)
        self.assertTrue(first["truncated"])
        self.assertEqual(
            [s["seq"] for s in first["segments"]], [1, 2]
        )
        self.assertEqual(first["next_cursor"], 2)
        second = stub.read_replay_since(
            first["next_cursor"], max_segments=2
        )
        self.assertTrue(second["truncated"])
        self.assertEqual(
            [s["seq"] for s in second["segments"]], [3, 4]
        )
        third = stub.read_replay_since(
            second["next_cursor"]
        )
        self.assertFalse(third["truncated"])
        self.assertEqual(
            [s["seq"] for s in third["segments"]], [5]
        )

    def test_truncation_by_chars(self):
        stub = make_stub()
        stub._append_output("aaaa\n")
        stub._append_output("bbbb\n")
        result = stub.read_replay_since(0, max_chars=5)
        self.assertTrue(result["truncated"])
        self.assertEqual(
            [s["seq"] for s in result["segments"]], [1]
        )
        rest = stub.read_replay_since(
            result["next_cursor"]
        )
        self.assertEqual(
            [s["seq"] for s in rest["segments"]], [2]
        )


class ReplayOverflowTests(unittest.TestCase):
    def setUp(self):
        self.saved_chars = terminal_mcp.REPLAY_MAX_CHARS
        self.saved_segs = terminal_mcp.REPLAY_MAX_SEGMENTS

    def tearDown(self):
        terminal_mcp.REPLAY_MAX_CHARS = self.saved_chars
        terminal_mcp.REPLAY_MAX_SEGMENTS = self.saved_segs

    def test_segment_count_bound_with_explicit_gap(self):
        terminal_mcp.REPLAY_MAX_SEGMENTS = 3
        stub = make_stub()
        for text in ("a\n", "b\n", "c\n", "d\n", "e\n"):
            stub._append_replay(text)
        result = stub.read_replay_since(0)
        self.assertTrue(result["gap"])
        self.assertEqual(result["first_seq"], 3)
        self.assertEqual(result["head_seq"], 5)
        self.assertEqual(
            [s["seq"] for s in result["segments"]],
            [3, 4, 5],
        )
        self.assertEqual(result["dropped_segments"], 2)
        self.assertEqual(stub.replay_cursor(), 5)
        # Cursor 1 missed evicted seq 2 -> gap. Cursor 2
        # already saw through eviction -> no gap.
        missed = stub.read_replay_since(1)
        self.assertTrue(missed["gap"])
        fresh = stub.read_replay_since(2)
        self.assertFalse(fresh["gap"])
        current = stub.read_replay_since(3)
        self.assertFalse(current["gap"])
        self.assertEqual(
            [s["seq"] for s in current["segments"]],
            [4, 5],
        )

    def test_char_bound_evicts_oldest_first(self):
        terminal_mcp.REPLAY_MAX_CHARS = 10
        terminal_mcp.REPLAY_MAX_SEGMENTS = 1024
        stub = make_stub()
        stub._append_replay("123456")  # seq 1, 6 chars
        stub._append_replay("abcdef")  # seq 2, total 12
        result = stub.read_replay_since(0)
        self.assertTrue(result["gap"])
        self.assertEqual(result["first_seq"], 2)
        self.assertEqual(
            [s["seq"] for s in result["segments"]], [2]
        )
        self.assertEqual(result["dropped_segments"], 1)
        self.assertEqual(result["dropped_chars"], 6)
        snap = stub.activity_snapshot()
        self.assertEqual(
            snap["replay_retained_chars"], 6
        )

    def test_single_huge_chunk_stays_bounded(self):
        terminal_mcp.REPLAY_MAX_CHARS = 10
        stub = make_stub()
        stub._append_replay("x" * 100)
        result = stub.read_replay_since(0)
        # Same seq retained (truncated tail), still bounded.
        self.assertEqual(len(result["segments"]), 1)
        self.assertEqual(result["segments"][0]["seq"], 1)
        self.assertEqual(
            len(result["segments"][0]["text"]), 10
        )
        self.assertEqual(result["dropped_chars"], 90)
        snap = stub.activity_snapshot()
        self.assertLessEqual(
            snap["replay_retained_chars"], 10
        )

    def test_seq_stays_monotonic_across_overflow(self):
        terminal_mcp.REPLAY_MAX_SEGMENTS = 2
        stub = make_stub()
        for i in range(6):
            stub._append_replay(f"m{i}\n")
        result = stub.read_replay_since(0)
        seqs = [s["seq"] for s in result["segments"]]
        self.assertEqual(seqs, [5, 6])
        self.assertEqual(result["head_seq"], 6)
        stub._append_replay("m6\n")
        result2 = stub.read_replay_since(
            result["next_cursor"]
        )
        self.assertEqual(
            [s["seq"] for s in result2["segments"]], [7]
        )


class ClearReadIndependenceTests(unittest.TestCase):
    def test_flush_does_not_clear_replay(self):
        stub = make_stub()
        stub._append_output("hello\n")
        stub._append_output("world\n")
        discarded = stub.flush()
        self.assertGreater(discarded, 0)
        # Consuming buffer is empty now.
        with stub.output_cv:
            self.assertEqual(stub.output_chars, 0)
        # Replay is intact.
        result = stub.read_replay_since(0)
        self.assertFalse(result["gap"])
        self.assertEqual(
            [s["text"] for s in result["segments"]],
            ["hello\n", "world\n"],
        )

    def test_consuming_take_does_not_consume_replay(self):
        stub = make_stub()
        stub._append_output("one\n")
        stub._append_output("two\n")
        with stub.output_cv:
            taken = stub._take_output(100)
        self.assertIn("one", taken)
        self.assertIn("two", taken)
        # Replay still has both.
        result = stub.read_replay_since(0)
        self.assertEqual(len(result["segments"]), 2)
        # Second consuming take is empty; replay unaffected.
        with stub.output_cv:
            taken2 = stub._take_output(100)
        self.assertEqual(taken2, "")
        result2 = stub.read_replay_since(0)
        self.assertEqual(len(result2["segments"]), 2)

    def test_read_does_not_consume_replay(self):
        stub = make_stub()
        stub._append_output("prompt$ ")
        text = stub.read(max_chars=100)
        self.assertIn("prompt$", text)
        result = stub.read_replay_since(0)
        self.assertEqual(len(result["segments"]), 1)
        self.assertEqual(
            result["segments"][0]["text"], "prompt$ "
        )

    def test_replay_overflow_never_pollutes_consuming_read(self):
        saved = terminal_mcp.REPLAY_MAX_SEGMENTS
        terminal_mcp.REPLAY_MAX_SEGMENTS = 2
        try:
            stub = make_stub()
            # Overflow replay directly (not via consuming).
            for i in range(5):
                stub._append_replay(f"r{i}\n")
            gap = stub.read_replay_since(0)
            self.assertTrue(gap["gap"])
            # Consuming buffer has nothing and no overflow.
            with stub.output_cv:
                taken = stub._take_output(1000)
            self.assertEqual(taken, "")
            self.assertEqual(stub.dropped_chars, 0)
        finally:
            terminal_mcp.REPLAY_MAX_SEGMENTS = saved

    def test_consuming_overflow_does_not_touch_replay_counts(self):
        saved_buf = terminal_mcp.MAX_BUFFER_CHARS
        terminal_mcp.MAX_BUFFER_CHARS = 10
        try:
            stub = make_stub()
            stub._append_replay("keep\n")  # seq 1, replay-only
            before = stub.read_replay_since(0)
            # Overflow consuming buffer via direct deque ops
            # (not _append_output, to isolate the path).
            with stub.output_cv:
                stub.output.append("x" * 100)
                stub.output_chars += 100
                while stub.output_chars > 10:
                    first = stub.output.popleft()
                    if len(first) <= stub.output_chars - 10:
                        stub.output_chars -= len(first)
                        stub.dropped_chars += len(first)
                    else:
                        excess = stub.output_chars - 10
                        stub.output.appendleft(first[excess:])
                        stub.output_chars -= excess
                        stub.dropped_chars += excess
            self.assertGreater(stub.dropped_chars, 0)
            after = stub.read_replay_since(0)
            self.assertEqual(
                before["segments"], after["segments"]
            )
            self.assertEqual(
                before["dropped_segments"],
                after["dropped_segments"],
            )
        finally:
            terminal_mcp.MAX_BUFFER_CHARS = saved_buf


class ConcurrencyTests(unittest.TestCase):
    def test_concurrent_appends_all_visible_no_gap(self):
        stub = make_stub()
        writers = 4
        per_writer = 50
        errors: list = []

        def make_writer(wid):
            def run():
                try:
                    for i in range(per_writer):
                        stub._append_output(f"w{wid}-{i}\n")
                except Exception as exc:
                    errors.append(exc)
            return run

        threads = [
            threading.Thread(target=make_writer(w))
            for w in range(writers)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive(), "writer hung")
        self.assertEqual(errors, [])

        total = writers * per_writer
        result = stub.read_replay_since(0)
        self.assertFalse(result["gap"])
        self.assertEqual(len(result["segments"]), total)
        seqs = [s["seq"] for s in result["segments"]]
        self.assertEqual(seqs, list(range(1, total + 1)))
        self.assertEqual(result["head_seq"], total)

    def test_concurrent_pollers_see_monotonic_cursors(self):
        stub = make_stub()
        for i in range(100):
            stub._append_output(f"line-{i}\n")
        errors: list = []

        def poller():
            try:
                cursor = 0
                seen: list = []
                for _ in range(20):
                    result = stub.read_replay_since(
                        cursor, max_segments=7
                    )
                    for seg in result["segments"]:
                        self.assertGreater(
                            seg["seq"], cursor
                        )
                        cursor = seg["seq"]
                        seen.append(cursor)
                    if result["next_cursor"] == 100:
                        break
                    cursor = result["next_cursor"]
                # No duplicates, strictly increasing.
                self.assertEqual(seen, sorted(seen))
                self.assertEqual(len(seen), len(set(seen)))
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=poller) for _ in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive(), "poller hung")
        self.assertEqual(errors, [])

    def test_snapshots_concurrent_with_appends(self):
        stub = make_stub()
        stub._process_observer = idle_observer
        stop = threading.Event()
        errors: list = []

        def appender():
            i = 0
            try:
                while not stop.is_set():
                    stub._append_output(f"tick-{i}\n")
                    i += 1
                    if i % 10 == 0:
                        stub._record_submit()
            except Exception as exc:
                errors.append(exc)

        def snapshooter():
            try:
                for _ in range(200):
                    activity = stub.activity_snapshot()
                    self.assertIn("replay_head_seq", activity)
                    health = stub.health_snapshot()
                    # CORRECTION: idle is not returned in
                    # phase 1; zero descendants is unknown.
                    self.assertIn(
                        health["health"],
                        ("busy", "unknown", "exited"),
                    )
                    self.assertNotEqual(
                        health["health"], "idle"
                    )
                    replay = stub.read_replay_since(
                        max(0, activity["replay_head_seq"] - 5)
                    )
                    self.assertIn("segments", replay)
            except Exception as exc:
                errors.append(exc)

        app = threading.Thread(target=appender)
        snaps = [
            threading.Thread(target=snapshooter)
            for _ in range(4)
        ]
        app.start()
        for t in snaps:
            t.start()
        for t in snaps:
            t.join(timeout=15)
            self.assertFalse(t.is_alive(), "snapshot hung")
        stop.set()
        app.join(timeout=10)
        self.assertEqual(errors, [])

    def test_slow_poller_never_loses_wakeup_only_gap(self):
        # Cursor polling has no events to miss: spaced polls
        # observe every retained seq in order; overflow shows
        # as an explicit gap, never silent loss.
        saved = terminal_mcp.REPLAY_MAX_SEGMENTS
        terminal_mcp.REPLAY_MAX_SEGMENTS = 5
        try:
            stub = make_stub()
            cursor = 0
            seen: list = []
            for batch in range(4):
                for i in range(3):
                    stub._append_output(f"b{batch}-{i}\n")
                result = stub.read_replay_since(cursor)
                for seg in result["segments"]:
                    self.assertGreater(seg["seq"], cursor)
                    cursor = seg["seq"]
                    seen.append(cursor)
                cursor = result["next_cursor"]
            # Strictly increasing, no duplicates.
            self.assertEqual(seen, sorted(seen))
            self.assertEqual(len(seen), len(set(seen)))
            # With 12 appends and capacity 5, some gap must
            # have appeared OR all polls kept up; either way
            # the final state is consistent.
            final = stub.read_replay_since(0)
            self.assertEqual(final["head_seq"], 12)
        finally:
            terminal_mcp.REPLAY_MAX_SEGMENTS = saved


class TimestampTests(unittest.TestCase):
    def test_creation_set_submit_output_initially_none(self):
        before_wall = time.time()
        before_mono = time.monotonic()
        stub = make_stub()
        snap = stub.activity_snapshot()
        self.assertGreaterEqual(
            snap["created_wall"], before_wall - 1
        )
        self.assertGreaterEqual(
            snap["created_mono"], before_mono - 1
        )
        self.assertIsNone(snap["last_submit_wall"])
        self.assertIsNone(snap["last_submit_mono"])
        self.assertIsNone(snap["last_output_wall"])
        self.assertIsNone(snap["last_output_mono"])

    def test_submit_and_output_times_advance(self):
        stub = make_stub()
        created = stub.activity_snapshot()["created_mono"]
        time.sleep(0.01)
        stub._record_submit()
        snap1 = stub.activity_snapshot()
        self.assertIsNotNone(snap1["last_submit_wall"])
        self.assertIsNotNone(snap1["last_submit_mono"])
        self.assertGreaterEqual(
            snap1["last_submit_mono"], created
        )
        time.sleep(0.01)
        stub._append_output("out\n")
        snap2 = stub.activity_snapshot()
        self.assertIsNotNone(snap2["last_output_wall"])
        self.assertIsNotNone(snap2["last_output_mono"])
        self.assertGreaterEqual(
            snap2["last_output_mono"], created
        )
        # Consuming settle clock agrees with activity clock.
        self.assertEqual(
            stub.last_output_at, stub.last_output_mono
        )

    def test_submit_time_monotonic_across_calls(self):
        stub = make_stub()
        stub._record_submit()
        first = stub.activity_snapshot()["last_submit_mono"]
        time.sleep(0.005)
        stub._record_submit()
        second = stub.activity_snapshot()["last_submit_mono"]
        self.assertGreaterEqual(second, first)

    def test_real_submit_write_records_submit_time(self):
        # Hermetic writer ack: fake writer thread completes
        # requests without any PTY.
        stub = make_stub()
        stop = threading.Event()

        def fake_writer():
            while not stop.is_set():
                try:
                    req = stub.write_queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                req.written = len(req.text)
                req.completed.set()

        thread = threading.Thread(target=fake_writer)
        thread.start()
        try:
            self.assertIsNone(
                stub.activity_snapshot()["last_submit_mono"]
            )
            stub._submit_write("echo hi")
            snap = stub.activity_snapshot()
            self.assertIsNotNone(snap["last_submit_mono"])
            self.assertIsNotNone(snap["last_submit_wall"])
        finally:
            stop.set()
            thread.join(timeout=5)


class HealthUnknownTests(unittest.TestCase):
    def test_exited_health_without_observer_call(self):
        stub = make_stub()
        stub.exited.set()
        called: list = []

        def spy(pid, timeout):
            called.append(pid)
            return idle_observer(pid, timeout)

        stub._process_observer = spy
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "exited")
        self.assertEqual(health["evidence"], "session_exited")
        self.assertFalse(health["alive"])
        self.assertEqual(called, [])

    def test_script_running_is_busy_despite_unsupported(self):
        stub = make_stub()
        job = terminal_mcp.ScriptJob(
            marker="M", max_chars=100
        )
        with stub.job_lock:
            stub.active_job = job
        stub._process_observer = unsupported_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "busy")
        self.assertEqual(health["evidence"], "script_running")
        self.assertTrue(health["script_running"])

    def test_queued_writes_is_busy(self):
        stub = make_stub()
        stub._process_observer = idle_observer
        req = terminal_mcp.WriteRequest("echo hi")
        stub.write_queue.put_nowait(req)
        try:
            health = stub.health_snapshot()
            self.assertEqual(health["health"], "busy")
            self.assertEqual(health["evidence"], "queued_writes")
        finally:
            stub.write_queue.get_nowait()

    def test_children_means_busy(self):
        stub = make_stub()
        stub._process_observer = busy_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "busy")
        self.assertEqual(health["evidence"], "child_processes")
        self.assertEqual(
            len(health["process_tree"]["children"]), 1
        )

    def test_no_children_means_idle_with_evidence(self):
        # CORRECTION (coordinator needs_work): zero
        # descendants is NOT proof of idle (shell
        # builtins/functions, in-flight writes, jobs
        # forked during query are invisible). Phase 1 has
        # no positive safe prompt/completion evidence, so
        # this state is unknown with explicit
        # no-descendants evidence, never GC eligible.
        # Test name preserved for lineage.
        stub = make_stub()
        stub._process_observer = idle_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "no_descendants_observed"
        )
        self.assertIn(
            "zero descendants", health["evidence_detail"]
        )
        self.assertIn(
            "Not proof of idle", health["evidence_detail"]
        )
        self.assertIn(
            "not GC eligible", health["evidence_detail"]
        )

    def test_unsupported_means_unknown_never_idle(self):
        stub = make_stub()
        stub._process_observer = unsupported_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "observation_unsupported"
        )

    def test_failed_observation_means_unknown(self):
        stub = make_stub()
        stub._process_observer = failed_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "observation_failed"
        )

    def test_skipped_observation_means_unknown(self):
        stub = make_stub()
        stub._process_observer = idle_observer
        health = stub.health_snapshot(include_processes=False)
        self.assertEqual(health["health"], "unknown")
        self.assertEqual(
            health["evidence"], "observation_skipped"
        )

    def test_never_idle_from_silence(self):
        # Ancient output + no submit + unsupported observer:
        # silence must NOT produce idle.
        stub = make_stub()
        with stub._activity_lock:
            stub.last_output_mono = stub.created_mono - 1000
            stub.last_output_wall = stub.created_wall - 1000
        stub._process_observer = unsupported_observer
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")
        self.assertNotEqual(health["health"], "idle")

    def test_observer_exception_means_unknown(self):
        stub = make_stub()

        def boom(pid, timeout):
            raise RuntimeError("fake boom")

        stub._process_observer = boom
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")

    def test_observer_non_dict_means_unknown(self):
        stub = make_stub()
        stub._process_observer = (
            lambda pid, timeout: ["not", "a", "dict"]
        )
        health = stub.health_snapshot()
        self.assertEqual(health["health"], "unknown")

    def test_no_locks_held_during_observer(self):
        # If health_snapshot held any session lock during
        # the OS query, this re-entrant observer would
        # deadlock (locks are non-reentrant).
        stub = make_stub()

        def reentrant(pid, timeout):
            stub.activity_snapshot()
            stub.read_replay_since(0)
            stub.replay_cursor()
            return idle_observer(pid, timeout)

        stub._process_observer = reentrant
        done: list = []
        errors: list = []

        def run():
            try:
                done.append(stub.health_snapshot())
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=run)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "deadlock: lock held")
        self.assertEqual(errors, [])
        self.assertEqual(len(done), 1)
        # CORRECTION: zero descendants is unknown, not
        # idle (see test_no_children...). Lock-freedom is
        # what this test proves; health value follows the
        # corrected rule.
        self.assertEqual(done[0]["health"], "unknown")
        self.assertEqual(
            done[0]["evidence"], "no_descendants_observed"
        )


class ProcessObserverTests(unittest.TestCase):
    def test_windows_is_unsupported_without_subprocess(self):
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            side_effect=AssertionError("must not run"),
        ):
            result = terminal_mcp._observe_process_tree(
                1234, "Windows", timeout=1
            )
        self.assertFalse(result["supported"])
        self.assertIsNone(result["method"])
        self.assertEqual(result["children"], [])
        self.assertIsNone(result["foreground"])
        self.assertIn("unsupported", result["error"])

    def test_unix_parses_children_transitively(self):
        fake_stdout = (
            "   100       1 zsh -zsh\n"
            "   101     100 sleep sleep 100\n"
            "   102     101 tee tee out\n"
            "   200       1 other other\n"
        )
        completed = mock.Mock()
        completed.returncode = 0
        completed.stdout = fake_stdout
        completed.stderr = ""
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=completed,
        ) as mocked:
            result = terminal_mcp._observe_process_tree(
                100, "Darwin", timeout=1
            )
        mocked.assert_called_once()
        args, kwargs = mocked.call_args
        self.assertEqual(kwargs.get("timeout"), 1)
        self.assertFalse(kwargs.get("shell", False))
        self.assertTrue(result["supported"])
        self.assertEqual(result["method"], "ps")
        self.assertIsNone(result["error"])
        pids = sorted(p["pid"] for p in result["children"])
        self.assertEqual(pids, [101, 102])

    def test_unix_timeout_is_error_not_raise(self):
        import subprocess as sp

        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            side_effect=sp.TimeoutExpired("ps", 1),
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertTrue(result["supported"])
        self.assertIn("timed out", result["error"])

    def test_unix_missing_ps_is_unsupported(self):
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            side_effect=FileNotFoundError("no ps"),
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertFalse(result["supported"])
        self.assertIn("not available", result["error"])

    def test_unix_nonzero_exit_is_error(self):
        completed = mock.Mock()
        completed.returncode = 1
        completed.stdout = ""
        completed.stderr = "ps: bad option"
        with mock.patch.object(
            terminal_mcp.subprocess, "run",
            return_value=completed,
        ):
            result = terminal_mcp._observe_process_tree(
                100, "Linux", timeout=1
            )
        self.assertTrue(result["supported"])
        self.assertIn("ps exited 1", result["error"])


class ObservabilitySnapshotTests(unittest.TestCase):
    def test_combined_snapshot_shape(self):
        stub = make_stub()
        stub._append_output("hi\n")
        stub._process_observer = idle_observer
        snap = stub.observability_snapshot()
        self.assertIn("activity", snap)
        self.assertIn("health", snap)
        self.assertIn("replay", snap)
        self.assertIn("late_join_note", snap)
        self.assertEqual(
            snap["replay"]["head_seq"],
            snap["activity"]["replay_head_seq"],
        )
        # CORRECTION: zero descendants is unknown, not
        # idle (see HealthUnknownTests).
        self.assertEqual(
            snap["health"]["health"], "unknown"
        )
        self.assertEqual(
            snap["health"]["evidence"],
            "no_descendants_observed",
        )
        # Late-join note is non-empty and mentions gaps.
        self.assertIn("gap", snap["late_join_note"].lower())

    def test_snapshots_never_touch_pty(self):
        # make_stub installs ExplodingPTY; any PTY access
        # raises AssertionError and fails the test.
        stub = make_stub()
        stub._append_output("\x1b[31mred\x1b[0m\n")
        stub._process_observer = busy_observer
        stub.activity_snapshot()
        stub.health_snapshot()
        stub.observability_snapshot(
            include_processes=False
        )
        stub.read_replay_since(0)
        stub.replay_cursor()


class PublicBehaviorPreservationTests(unittest.TestCase):
    def test_status_keys_unchanged(self):
        stub = make_stub()
        stub.reader_thread = mock.Mock()
        stub.reader_thread.is_alive.return_value = True
        stub.writer_thread = mock.Mock()
        stub.writer_thread.is_alive.return_value = True
        keys = set(stub.status().keys())
        self.assertEqual(
            keys,
            {
                "name", "pid", "alive",
                "reader_thread_alive",
                "writer_thread_alive",
                "queued_writes", "buffered_chars",
                "dropped_chars", "script_running",
            },
        )

    def test_no_new_mcp_tools_added(self):
        import asyncio

        tools = asyncio.run(terminal_mcp.mcp.list_tools())
        names = sorted(t.name for t in tools)
        self.assertEqual(
            names,
            sorted([
                "begin_session", "end_session",
                "list_sessions", "session_status",
                "write_console", "read_console",
                "clear_console_output", "run_python_script",
                "read_image_file", "get_system_type",
                "get_platform",
            ]),
        )

    def test_consuming_overflow_notice_unchanged(self):
        stub = make_stub()
        with stub.output_cv:
            stub.output.append("kept")
            stub.output_chars += 4
            stub.dropped_chars = 42
            taken = stub._take_output(100)
        self.assertTrue(taken.startswith("[OUTPUT OVERFLOW"))
        self.assertIn("42", taken)
        self.assertIn("kept", taken)


if __name__ == "__main__":
    unittest.main()
