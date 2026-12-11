"""experiment.jobs.Job with tiny real scripts: line capture (ring + timestamped log), stdin input, terminate."""
import json
import os
import re
import signal
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from backend.experiment.jobs import Job

TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z ")


class JobTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def script(self, body):
        path = self.dir / "actor.py"
        path.write_text(textwrap.dedent(body))
        return path

    def job(self, body, **kw):
        job = Job("a1", self.script(body), dict(os.environ), self.dir / "a1.log", **kw)
        self.addCleanup(job.terminate, 1)
        return job.start()

    def test_lines_captured_with_cursor_and_timestamped_log(self):
        job = self.job("""
            print("[start]")
            print("one")
            print("two")
        """)
        self.assertTrue(job.wait(20))
        first = job.lines(0)
        self.assertEqual(first["lines"], ["[start]", "one", "two"])
        self.assertEqual((first["cursor"], first["done"], first["returncode"]), (3, True, 0))
        self.assertEqual(job.lines(2)["lines"], ["two"])
        self.assertEqual(job.lines(3), {"lines": [], "cursor": 3, "done": True, "returncode": 0})
        log = (self.dir / "a1.log").read_text().splitlines()
        self.assertEqual(len(log), 3)
        for line, text in zip(log, ["[start]", "one", "two"]):
            self.assertRegex(line, TS)
            self.assertTrue(line.endswith(" " + text))
        st = job.status()
        self.assertEqual((st["actor_id"], st["running"], st["returncode"], st["terminated"]), ("a1", False, 0, False))
        self.assertTrue(st["started_at"] and st["ended_at"])

    def test_ring_keeps_the_newest_lines_and_cursor_skips_dropped_ones(self):
        job = self.job("""
            for i in range(10):
                print(i)
        """, ring_size=4)
        self.assertTrue(job.wait(20))
        out = job.lines(0)
        self.assertEqual((out["lines"], out["cursor"]), (["6", "7", "8", "9"], 10))
        self.assertEqual(len((self.dir / "a1.log").read_text().splitlines()), 10)   # the log keeps everything

    def test_send_input_reaches_stdin_as_one_json_line(self):
        job = self.job("""
            import sys
            print("ready")
            print("got " + sys.stdin.readline().strip())
        """)
        job.send_input({"decision": "override", "text": "use ls -la"})
        self.assertTrue(job.wait(20))
        got = job.lines(0)["lines"][1]
        self.assertEqual(json.loads(got[len("got "):]), {"decision": "override", "text": "use ls -la"})

    def test_send_input_after_exit_raises(self):
        job = self.job("print('bye')")
        self.assertTrue(job.wait(20))
        with self.assertRaises(RuntimeError):
            job.send_input({"decision": "continue"})

    def test_terminate_sends_sigterm_first(self):
        job = self.job("""
            import signal, sys, time
            def bye(*_):
                print("sigterm")
                sys.exit(3)
            signal.signal(signal.SIGTERM, bye)
            print("up")
            time.sleep(60)
        """)
        self._wait_for_line(job, "up")
        job.terminate(grace=10)
        st = job.status()
        self.assertEqual((st["running"], st["returncode"], st["terminated"]), (False, 3, True))
        self.assertIn("sigterm", job.lines(0)["lines"])

    def test_terminate_kills_after_grace_including_children(self):
        job = self.job("""
            import signal, subprocess, sys, time
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            child = subprocess.Popen([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"])
            print(child.pid)
            time.sleep(60)
        """)
        self._wait_for_line(job)
        child = int(job.lines(0)["lines"][0])
        t0 = time.monotonic()
        job.terminate(grace=0.5)
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(job.status()["returncode"], -9)
        for _ in range(50):                                    # the killed child is reaped by init
            if not _alive(child):
                break
            time.sleep(0.1)
        self.assertFalse(_alive(child), "child of the actor survived terminate()")

    def test_terminate_is_idempotent_and_safe_before_start(self):
        job = Job("a2", self.script("print(1)"), dict(os.environ), self.dir / "a2.log")
        job.terminate()                                        # never started: no-op
        self.assertEqual(job.status()["running"], False)
        job.start()
        self.assertTrue(job.wait(20))
        job.terminate()
        job.terminate()
        self.assertEqual(job.status()["returncode"], 0)

    def test_invalid_utf8_does_not_hang_the_job(self):
        job = self.job("""
            import sys
            sys.stdout.buffer.write(b"bad \\xff\\xfe bytes\\n")
            sys.stdout.flush()
            print("after")
        """)
        self.assertTrue(job.wait(20), "job hung on invalid UTF-8 output")
        lines = job.lines(0)["lines"]
        self.assertEqual(lines[1], "after")
        self.assertTrue(lines[0].startswith("bad ") and "\ufffd" in lines[0], lines)
        self.assertEqual(job.status()["returncode"], 0)

    def test_reader_failure_still_finishes_the_job(self):
        job = Job("a3", self.script("print('x')"), dict(os.environ), self.dir / "missing" / "a3.log")
        self.addCleanup(job.terminate, 1)
        job.start()
        self.assertTrue(job.wait(20))
        st = job.status()
        self.assertEqual((st["returncode"], st["running"]), (0, False))
        self.assertIn("FileNotFoundError", st["error"])
        self.assertEqual(job.lines(0)["lines"], ["x"])           # drained into the ring anyway

    def test_terminate_on_a_finished_job_never_signals_its_old_group(self):
        job = self.job("print(1)")
        self.assertTrue(job.wait(20))
        with mock.patch("backend.experiment.jobs.os.killpg") as killpg:
            job.terminate()
        killpg.assert_not_called()
        self.assertFalse(job.terminated)

    def test_terminate_of_a_live_job_kills_leftovers_of_its_group(self):
        job = self.job("""
            import time
            print("up")
            time.sleep(60)
        """)
        self._wait_for_line(job, "up")
        with mock.patch("backend.experiment.jobs.os.killpg", wraps=os.killpg) as killpg:
            job.terminate(grace=10)
        sigs = [c.args[1] for c in killpg.call_args_list]
        self.assertEqual(sigs[0], signal.SIGTERM)
        self.assertEqual(sigs[-1], signal.SIGKILL)               # leftover sweep right after the stop
        self.assertTrue(job.terminated)

    def _wait_for_line(self, job, text=None):
        for _ in range(200):
            lines = job.lines(0)["lines"]
            if lines and (text is None or text in lines):
                return
            time.sleep(0.05)
        self.fail(f"no line {text!r} from the job: {job.lines(0)}")


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:                                                       # a zombie is not alive
        out = os.popen(f"ps -o stat= -p {pid}").read().strip()
        return bool(out) and not out.startswith("Z")
    except Exception:
        return True


if __name__ == "__main__":
    unittest.main()
