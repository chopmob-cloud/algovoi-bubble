# SPDX-License-Identifier: Apache-2.0
"""Gate for gate_run: a transcript must prove the gate ran, and say when it said nothing.

    run_gate(cmd, log_path, *, cwd=None, timeout=None) -> {"cmd","cwd","rc","timed_out",
                                                           "started","ended","quiet","bytes",
                                                           "sha256","log_path"}
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest

import gate_run as G


def tmp_log() -> str:
    return os.path.join(tempfile.mkdtemp(), "logs", "gate.log")


class RecordTests(unittest.TestCase):
    def test_the_exit_code_is_carried(self) -> None:
        self.assertEqual(G.run_gate([sys.executable, "-c", "raise SystemExit(3)"], tmp_log())["rc"], 3)

    def test_the_command_is_recorded_verbatim(self) -> None:
        cmd = [sys.executable, "-c", "print('hello')"]
        r = G.run_gate(cmd, tmp_log())
        self.assertEqual(r["cmd"], " ".join(cmd))
        self.assertIn(cmd[0], r["cmd"])
        self.assertIn("print('hello')", r["cmd"])

    def test_start_and_end_are_recorded(self) -> None:
        r = G.run_gate([sys.executable, "-c", "print(1)"], tmp_log())
        self.assertIn("started", r)
        self.assertTrue(r["started"].endswith("Z"))
        self.assertTrue(r["ended"].endswith("Z"))

    def test_the_hash_matches_the_file_bytes(self) -> None:
        log = tmp_log()
        r = G.run_gate([sys.executable, "-c", "print('x')"], log)
        self.assertEqual(hashlib.sha256(open(log, "rb").read()).hexdigest(), r["sha256"])

    def test_the_transcript_is_never_empty(self) -> None:
        log = tmp_log()
        r = G.run_gate([sys.executable, "-c", "pass"], log)
        self.assertGreater(os.path.getsize(log), 0, "an empty log is what passed a dead stage")
        self.assertGreater(r["bytes"], 0)


class QuietTests(unittest.TestCase):
    def test_a_silent_gate_is_flagged(self) -> None:
        r = G.run_gate([sys.executable, "-c", "pass"], tmp_log())
        self.assertTrue(r["quiet"], "a gate that prints nothing must say so in the record")

    def test_a_talkative_gate_is_not_flagged(self) -> None:
        self.assertFalse(G.run_gate([sys.executable, "-c", "print('checked 12 files')"], tmp_log())["quiet"])

    def test_the_flag_is_written_into_the_transcript(self) -> None:
        log = tmp_log()
        G.run_gate([sys.executable, "-c", "pass"], log)
        self.assertIn("quiet: true", open(log, encoding="utf-8").read())


class ContentTests(unittest.TestCase):
    def test_stdout_reaches_the_transcript(self) -> None:
        log = tmp_log()
        code = "import sys; sys.stdout.write(''.join(['verdict', '-stdout-', 'marker']))"
        G.run_gate([sys.executable, "-c", code], log)
        self.assertIn("verdict-stdout-marker", open(log, encoding="utf-8").read())

    def test_stderr_reaches_the_transcript(self) -> None:
        log = tmp_log()
        code = "import sys; sys.stderr.write(''.join(['stderr', '-', 'marker']))"
        G.run_gate([sys.executable, "-c", code], log)
        self.assertIn("stderr-marker", open(log, encoding="utf-8").read())

    def test_the_header_precedes_the_output(self) -> None:
        log = tmp_log()
        code = "import sys; sys.stdout.write(''.join(['body', '-', 'marker']))"
        G.run_gate([sys.executable, "-c", code], log)
        text = open(log, encoding="utf-8").read()
        self.assertLess(text.index("# cmd:"), text.index("body-marker"))

    def test_a_string_command_is_accepted(self) -> None:
        r = G.run_gate('"%s" -c "print(\'ok\')"' % sys.executable, tmp_log())
        self.assertEqual(r["rc"], 0)

    def test_a_string_command_is_not_silently_skipped(self) -> None:
        """shlex eats the quotes of a -c body; a mis-split argv exits 0 having run nothing."""
        cmd = '"%s" -c "print(\'shell-ok\')"' % sys.executable
        log = tmp_log()
        r = G.run_gate(cmd, log)
        self.assertFalse(r["quiet"], "a string command that prints must not be recorded as silent")
        self.assertIn("shell-ok", open(log, encoding="utf-8").read())
        self.assertEqual(r["rc"], 0)

    def test_the_working_directory_is_honoured(self) -> None:
        d = tempfile.mkdtemp()
        log = tmp_log()
        r = G.run_gate([sys.executable, "-c", "import os; print('CHILD_CWD=' + os.getcwd())"], log, cwd=d)
        self.assertEqual(os.path.normcase(r["cwd"]), os.path.normcase(d))
        child_lines = [ln for ln in open(log, encoding="utf-8").read().splitlines()
                       if ln.startswith("CHILD_CWD=")]
        self.assertEqual(len(child_lines), 1, "the child printed no working directory")
        printed = child_lines[0].split("=", 1)[1]
        self.assertEqual(os.path.normcase(os.path.realpath(printed)),
                         os.path.normcase(os.path.realpath(d)),
                         "the child did not actually run in the requested directory")

    def test_the_log_directory_is_created(self) -> None:
        log = tmp_log()
        G.run_gate([sys.executable, "-c", "pass"], log)
        self.assertTrue(os.path.isfile(log))


class InterpreterTests(unittest.TestCase):
    def test_a_bare_python_is_resolved_to_this_interpreter(self) -> None:
        argv = G._split_command('python -c "print(1)"')
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(argv[1], "-c")

    def test_python3_is_resolved_too(self) -> None:
        self.assertEqual(G._split_command("python3 -m unittest")[0], sys.executable)

    def test_other_commands_are_left_alone(self) -> None:
        self.assertEqual(G._split_command("pytest -q"), ["pytest", "-q"])

    def test_strip_quotes_strips_only_double_quotes(self) -> None:
        self.assertEqual(G._strip_quotes('"quoted"'), "quoted")
        self.assertEqual(G._strip_quotes("'single'"), "'single'")

    def test_apostrophes_are_preserved_on_windows(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows quoting semantics only")
        self.assertEqual(G._split_command("echo 'foo'"), ["echo", "'foo'"])

    def test_batch_launchers_are_refused_on_windows(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows batch launcher semantics only")
        with self.assertRaises(ValueError):
            G._split_command("evil.cmd /c calc")
        with self.assertRaises(ValueError):
            G._split_command(["evil.BAT"])


class CliTests(unittest.TestCase):
    def test_the_cli_returns_the_gate_rc(self) -> None:
        log = tmp_log()
        self.assertEqual(G.main([log, sys.executable, "-c", "raise SystemExit(4)"]), 4)

    def test_the_cli_writes_the_log(self) -> None:
        log = tmp_log()
        code = "import sys; sys.stdout.write(''.join(['cli', '-', 'marker']))"
        G.main([log, sys.executable, "-c", code])
        self.assertIn("cli-marker", open(log, encoding="utf-8").read())


class SecurityTests(unittest.TestCase):
    def test_shell_metacharacters_are_not_interpreted(self) -> None:
        marker = os.path.join(tempfile.mkdtemp(), "injected.txt")
        cmd = '"%s" -c "print(\'safe\')" & echo INJECTED > "%s"' % (sys.executable, marker)
        G.run_gate(cmd, tmp_log())
        self.assertFalse(os.path.exists(marker), "a shell metacharacter created a file")

    def test_empty_command_is_recorded_not_raised(self) -> None:
        log = tmp_log()
        r = G.run_gate("   ", log)
        self.assertEqual(r["rc"], 127)
        self.assertTrue(os.path.isfile(log))
        self.assertIn("# rc: 127", open(log, encoding="utf-8").read())

    def test_unmatched_apostrophe_is_recorded_not_raised(self) -> None:
        log = tmp_log()
        r = G.run_gate("O'Brien", log)
        self.assertEqual(r["rc"], 127)
        self.assertTrue(os.path.isfile(log))
        self.assertIn("# rc: 127", open(log, encoding="utf-8").read())

    def test_timeout_kills_descendants(self) -> None:
        if os.name != "posix":
            self.skipTest("process-group kill test runs on POSIX")
        import time
        marker = os.path.join(tempfile.mkdtemp(), "grandchild.txt")
        grand = "import time; time.sleep(1.5); open(%r, 'w').write('x')" % marker
        code = ("import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', %r]); "
                "time.sleep(3)") % grand
        r = G.run_gate([sys.executable, "-c", code], tmp_log(), timeout=0.5)
        self.assertTrue(r["timed_out"])
        self.assertEqual(r["rc"], 124)
        time.sleep(1.8)
        self.assertFalse(os.path.exists(marker), "a timed-out gate left a descendant running")

    def test_normal_exit_with_a_stalled_descendant_kills_the_tree(self) -> None:
        if os.name != "posix":
            self.skipTest("process-group kill test runs on POSIX")
        from unittest import mock
        import time
        marker = os.path.join(tempfile.mkdtemp(), "normal-grandchild.txt")
        grand = "import time; time.sleep(1.5); open(%r, 'w').write('x')" % marker
        code = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', %r]); sys.exit(0)"
                % grand)
        with mock.patch.object(G, "READER_JOIN_SECONDS", 0.2):
            r = G.run_gate([sys.executable, "-c", code], tmp_log())
        self.assertFalse(r["timed_out"])
        self.assertEqual(r["rc"], 0)
        time.sleep(1.8)
        self.assertFalse(os.path.exists(marker), "a normal exit left a pipe-holding descendant running")

    def test_timeout_is_recorded_not_raised(self) -> None:
        log = tmp_log()
        r = G.run_gate([sys.executable, "-c", "import time; time.sleep(2)"], log, timeout=0.2)
        self.assertTrue(r["timed_out"])
        self.assertEqual(r["rc"], 124)
        self.assertTrue(os.path.isfile(log))
        self.assertIn("# rc: 124", open(log, encoding="utf-8").read())

    def test_missing_executable_is_recorded_not_raised(self) -> None:
        r = G.run_gate(["definitely-not-a-real-command-xyz"], tmp_log())
        self.assertEqual(r["rc"], 127)

    def test_embedded_nul_command_is_recorded_not_raised(self) -> None:
        log = tmp_log()
        r = G.run_gate([sys.executable, "a\0b"], log)
        self.assertEqual(r["rc"], 127)
        text = open(log, encoding="utf-8").read()
        self.assertIn("# rc: 127", text)
        self.assertIn("could not execute", text)

    def test_empty_list_command_is_recorded_not_raised(self) -> None:
        log = tmp_log()
        r = G.run_gate([], log)
        self.assertEqual(r["rc"], 127)
        self.assertIn("# rc: 127", open(log, encoding="utf-8").read())

    def test_partial_output_survives_a_stalled_reader(self) -> None:
        import threading
        from unittest import mock

        class BlockingStream:
            def __init__(self, first: bytes) -> None:
                self.first = first
                self.sent = False
                self.closed = False
                self.release = threading.Event()

            def read(self, n: int = -1) -> bytes:
                if not self.sent:
                    self.sent = True
                    return self.first
                self.release.wait(5)
                raise OSError("pipe closed")

            def close(self) -> None:
                self.closed = True
                self.release.set()

        class FakeProc:
            def __init__(self) -> None:
                self.stdout = BlockingStream(b"PARTIAL-OUT")
                self.stderr = BlockingStream(b"PARTIAL-ERR")
                self.pid = 123456

            def wait(self, timeout=None) -> int:
                return 0

            def kill(self) -> None:
                pass

        proc = FakeProc()
        log = tmp_log()
        with mock.patch.object(G, "READER_JOIN_SECONDS", 0.05), \
                mock.patch.object(G, "_kill_process_tree") as killer, \
                mock.patch.object(G.subprocess, "Popen", return_value=proc):
            r = G.run_gate(["fake-gate"], log)
        killer.assert_called_once_with(proc)
        text = open(log, encoding="utf-8").read()
        self.assertIn("PARTIAL-OUT", text)
        self.assertIn("PARTIAL-ERR", text)
        self.assertTrue(proc.stdout.closed and proc.stderr.closed)
        self.assertFalse(r["quiet"])

    def test_output_is_capped(self) -> None:
        code = "print('x' * %d)" % (G.MAX_OUTPUT_BYTES + 100)
        r = G.run_gate([sys.executable, "-c", code], tmp_log())
        self.assertLessEqual(r["bytes"], G.MAX_OUTPUT_BYTES + 4096)
        self.assertIn("[output truncated", open(r["log_path"], encoding="utf-8").read())

    def test_capped_reader_discards_excess_and_drains(self) -> None:
        import io
        data = b"abcdefghij" * 10

        class Tracked:
            def __init__(self) -> None:
                self.buf = io.BytesIO(data)
                self.bytes_read = 0
                self.closed = False

            def read(self, n: int = -1) -> bytes:
                chunk = self.buf.read(n)
                self.bytes_read += len(chunk)
                return chunk

            def close(self) -> None:
                self.closed = True

        stream = Tracked()
        capture = G._Capture()
        G._read_capped(stream, 7, capture)
        self.assertEqual(capture.snapshot(), data[:7])
        self.assertEqual(stream.bytes_read, len(data), "excess output was not drained")
        self.assertTrue(stream.closed)

    def test_run_gate_does_not_create_an_unbounded_temp_file(self) -> None:
        import contextlib
        import tempfile
        from unittest import mock
        log = tmp_log()
        with contextlib.ExitStack() as stack:
            for name in ("TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile",
                         "mkstemp", "mkdtemp"):
                stack.enter_context(mock.patch(
                    "tempfile." + name,
                    side_effect=AssertionError("temp file was created: " + name)))
            r = G.run_gate([sys.executable, "-c", "print('x' * 10000)"], log)
        self.assertEqual(r["rc"], 0)

    def test_an_output_flood_is_capped_while_running(self) -> None:
        code = ("import sys\nchunk = 'x' * 65536\n"
                "for _ in range(64):\n    sys.stdout.write(chunk)\n    sys.stdout.flush()\n")
        log = tmp_log()
        r = G.run_gate([sys.executable, "-c", code], log, timeout=30)
        self.assertEqual(r["rc"], 0)
        self.assertLessEqual(r["bytes"], G.MAX_OUTPUT_BYTES + 4096)
        self.assertIn("[output truncated", open(log, encoding="utf-8").read())

    def test_combined_stdout_and_stderr_share_one_cap(self) -> None:
        code = ("import sys; sys.stdout.write('o' * %d); sys.stderr.write('e' * %d)"
                % (G.MAX_OUTPUT_BYTES, G.MAX_OUTPUT_BYTES))
        r = G.run_gate([sys.executable, "-c", code], tmp_log())
        self.assertEqual(r["rc"], 0)
        self.assertFalse(r["timed_out"])
        self.assertLessEqual(r["bytes"], G.MAX_OUTPUT_BYTES + 4096)
        self.assertIn("[output truncated", open(r["log_path"], encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()
