"""Hermetic validation tests for terminal_mcp.py.

No PTY is spawned, no server is started, and no network is
used. Sessions are stubbed via __new__ so only the
validation, logging, and truncation paths execute.
"""

import asyncio
import logging
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
)

import terminal_mcp

_SAVED_PROPAGATE = None


def setUpModule():
    global _SAVED_PROPAGATE
    _SAVED_PROPAGATE = terminal_mcp.logger.propagate
    terminal_mcp.logger.propagate = False


def tearDownModule():
    terminal_mcp.logger.propagate = _SAVED_PROPAGATE


from terminal_mcp import (
    MAX_COMMAND_CHARS,
    ScriptJob,
    TerminalSession,
    ToolRejectedError,
    get_session,
    traced,
    validate_name,
)


def dead_stub():
    """Stub that passes validation, then fails liveness."""
    session = TerminalSession.__new__(TerminalSession)
    session.exited = threading.Event()
    session.exited.set()
    session.closed = False
    return session


def writable_stub():
    """Stub that accepts valid writes without a PTY."""
    session = TerminalSession.__new__(TerminalSession)
    session.name = "stub"
    session.job_lock = threading.Lock()
    session.active_job = None
    submitted = []
    session._submit_write = lambda text: submitted.append(text)
    session.submitted = submitted
    return session


class CaptureHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


class CaptureLogs:
    """Attach a recording handler to terminal_mcp.logger."""

    def __enter__(self):
        self.handler = CaptureHandler()
        terminal_mcp.logger.addHandler(self.handler)
        return self.handler

    def __exit__(self, *exc):
        terminal_mcp.logger.removeHandler(self.handler)
        return False


class ToolRejectedTypeTests(unittest.TestCase):
    def test_is_valueerror_subclass(self):
        self.assertTrue(
            issubclass(ToolRejectedError, ValueError)
        )

    def test_plain_valueerror_is_not_rejected(self):
        self.assertNotIsInstance(
            ValueError("boom"),
            ToolRejectedError,
        )


class MaxOutputCharsTests(unittest.TestCase):
    def test_small_max_output_accepted(self):
        # 100 must pass validation; the dead stub then
        # raises RuntimeError at the liveness check.
        with self.assertRaises(RuntimeError):
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=100,
            )

    def test_minimum_one_accepted(self):
        with self.assertRaises(RuntimeError):
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=1,
            )

    def test_maximum_accepted(self):
        with self.assertRaises(RuntimeError):
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=65536,
            )

    def test_zero_rejected(self):
        with self.assertRaises(ToolRejectedError) as ctx:
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=0,
            )
        self.assertIn("1..65536", str(ctx.exception))

    def test_negative_rejected(self):
        with self.assertRaises(ToolRejectedError):
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=-5,
            )

    def test_above_max_rejected(self):
        with self.assertRaises(ToolRejectedError) as ctx:
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=65537,
            )
        self.assertIn("1..65536", str(ctx.exception))

    def test_rejection_is_client_valueerror(self):
        with self.assertRaises(ValueError):
            dead_stub().run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=0,
            )


class TimeoutValidationTests(unittest.TestCase):
    def test_boundaries_accepted(self):
        for timeout in (1, 60, 120):
            with self.subTest(timeout=timeout):
                with self.assertRaises(RuntimeError):
                    dead_stub().run_python_script(
                        "print('hi')",
                        timeout_seconds=timeout,
                        max_output_chars=100,
                    )

    def test_out_of_range_rejected(self):
        for timeout in (0, -1, 121, 999):
            with self.subTest(timeout=timeout):
                with self.assertRaises(
                    ToolRejectedError
                ) as ctx:
                    dead_stub().run_python_script(
                        "print('hi')",
                        timeout_seconds=timeout,
                        max_output_chars=100,
                    )
                self.assertIn("1..120", str(ctx.exception))

    def test_oversized_source_rejected(self):
        with self.assertRaises(ToolRejectedError):
            dead_stub().run_python_script(
                "x" * 131073,
                timeout_seconds=60,
                max_output_chars=100,
            )


class WritePolicyTests(unittest.TestCase):
    def test_empty_command_rejected(self):
        for command in ("", "   ", "\t"):
            with self.subTest(command=repr(command)):
                with self.assertRaises(
                    ToolRejectedError
                ):
                    writable_stub().write(command)

    def test_multiline_rejected(self):
        for command in ("echo a\n echo b", "echo a\recho b"):
            with self.subTest(command=repr(command)):
                with self.assertRaises(
                    ToolRejectedError
                ):
                    writable_stub().write(command)

    def test_overlong_rejected(self):
        with self.assertRaises(ToolRejectedError):
            writable_stub().write("x" * (MAX_COMMAND_CHARS + 1))

    def test_boundary_768_accepted(self):
        stub = writable_stub()
        stub.write("x" * MAX_COMMAND_CHARS)
        self.assertEqual(len(stub.submitted), 1)

    def test_short_command_submitted_once(self):
        stub = writable_stub()
        stub.write("echo hi")
        self.assertEqual(stub.submitted, ["echo hi"])

    def test_write_denial_is_client_valueerror(self):
        with self.assertRaises(ValueError):
            writable_stub().write("")


class SessionValidationTests(unittest.TestCase):
    def test_unknown_session_rejected(self):
        name = "no-such-session-xyz-12345"
        with self.assertRaises(ToolRejectedError) as ctx:
            get_session(name)
        self.assertIn("Unknown session", str(ctx.exception))

    def test_unknown_session_is_client_valueerror(self):
        with self.assertRaises(ValueError):
            get_session("no-such-session-xyz-12345")

    def test_empty_name_rejected(self):
        for name in ("", "   "):
            with self.subTest(name=repr(name)):
                with self.assertRaises(ToolRejectedError):
                    validate_name(name)

    def test_duplicate_session_rejected(self):
        name = "duplicate-stub-session"
        terminal_mcp._sessions[name] = object()
        try:
            with self.assertRaises(ToolRejectedError):
                terminal_mcp.begin_session(name)
        finally:
            del terminal_mcp._sessions[name]


class TracedLoggingTests(unittest.TestCase):
    def test_rejected_logs_info_without_traceback(self):
        with CaptureLogs() as handler:
            with self.assertRaises(ToolRejectedError):
                traced(
                    "unit_op",
                    "unit_session",
                    lambda: (_ for _ in ()).throw(
                        ToolRejectedError("bad input")
                    ),
                )

        rejected = [
            r
            for r in handler.records
            if "TOOL_REJECTED" in r.getMessage()
        ]
        errors = [
            r
            for r in handler.records
            if r.levelno >= logging.ERROR
        ]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(errors, [])
        self.assertEqual(rejected[0].levelno, logging.INFO)
        self.assertIsNone(rejected[0].exc_info)
        self.assertIn("unit_op", rejected[0].getMessage())
        self.assertIn("bad input", rejected[0].getMessage())

    def test_unexpected_valueerror_keeps_error_traceback(self):
        with CaptureLogs() as handler:
            with self.assertRaises(ValueError):
                traced(
                    "unit_op",
                    "unit_session",
                    lambda: (_ for _ in ()).throw(
                        ValueError("unexpected boom")
                    ),
                )

        errors = [
            r
            for r in handler.records
            if "TOOL_ERROR" in r.getMessage()
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].levelno, logging.ERROR)
        self.assertIsNotNone(errors[0].exc_info)

    def test_unexpected_exception_keeps_error_traceback(self):
        with CaptureLogs() as handler:
            with self.assertRaises(RuntimeError):
                traced(
                    "unit_op",
                    "unit_session",
                    lambda: (_ for _ in ()).throw(
                        RuntimeError("unexpected failure")
                    ),
                )

        errors = [
            r
            for r in handler.records
            if "TOOL_ERROR" in r.getMessage()
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].levelno, logging.ERROR)
        self.assertIsNotNone(errors[0].exc_info)

    def test_success_logs_enter_and_exit(self):
        with CaptureLogs() as handler:
            result = traced(
                "unit_op", "unit_session", lambda: 42
            )

        self.assertEqual(result, 42)
        messages = [r.getMessage() for r in handler.records]
        self.assertTrue(
            any("TOOL_ENTER" in m for m in messages)
        )
        self.assertTrue(
            any("TOOL_EXIT" in m for m in messages)
        )
        self.assertFalse(
            any("TOOL_ERROR" in m for m in messages)
        )


class TruncationSafetyTests(unittest.TestCase):
    def test_small_job_buffer_truncates(self):
        job = ScriptJob(marker="MARKER", max_chars=100)
        job.feed("A" * 500)
        self.assertLessEqual(len(job.output), 100)
        self.assertEqual(job.dropped, 400)

    def test_marker_detected_with_small_buffer(self):
        marker = "__MCP_SCRIPT_DONE_test__"
        job = ScriptJob(marker=marker, max_chars=100)
        job.feed("A" * 500)
        job.feed(f"\n{marker}:EXIT:0")
        self.assertTrue(job.completed.is_set())
        self.assertEqual(job.status, "EXIT")
        self.assertEqual(job.exit_code, 0)

    def test_script_run_truncates_small_output(self):
        session = TerminalSession.__new__(TerminalSession)
        session.system = "Linux"
        session.exited = threading.Event()
        session.closed = False
        session.job_lock = threading.Lock()
        session.active_job = None

        with tempfile.TemporaryDirectory() as tmp:
            from pathlib import Path

            session.temp_dir = Path(tmp)
            session.runner_path = (
                session.temp_dir / "script_runner.py"
            )
            session.runner_path.write_text("stub")

            def fake_submit(command):
                job = session.active_job
                job.feed("B" * 500)
                job.feed(f"\n{job.marker}:EXIT:0")
                return len(command)

            session._submit_write = fake_submit

            result = session.run_python_script(
                "print('hi')",
                timeout_seconds=60,
                max_output_chars=100,
            )

        self.assertEqual(result["status"], "EXIT")
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertIn("[TRUNCATED", result["output"])
        self.assertNotIn("__MCP_SCRIPT_DONE_", result["output"])


class ToolDescriptionTests(unittest.TestCase):
    @staticmethod
    def descriptions():
        tools = asyncio.run(terminal_mcp.mcp.list_tools())
        return {t.name: t.description or "" for t in tools}

    def test_write_console_states_boundary(self):
        desc = self.descriptions()["write_console"]
        lowered = desc.lower()
        self.assertIn("768", desc)
        self.assertIn("single-line", lowered)
        self.assertIn("retry", lowered)

    def test_script_states_timeout_and_output(self):
        desc = self.descriptions()["run_python_script"]
        self.assertIn("1-120", desc)
        self.assertIn("1-65536", desc)


if __name__ == "__main__":
    unittest.main()
