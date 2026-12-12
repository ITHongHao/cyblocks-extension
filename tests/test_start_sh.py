"""start.sh must not start the IDE (or print a token URL) when its API did not come up. `uv`, `npm` and
`python3` are stubbed, so nothing listens and nothing is installed."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend import common

UV = """#!/bin/sh
case "$*" in
  *backend.session_token*) echo stub-token ;;
  *backend.api*) %s ;;
esac
"""


class StartScriptTest(unittest.TestCase):
    def run_start(self, api_stub, ready_exit):
        with tempfile.TemporaryDirectory() as d:
            stubs = {"uv": UV % api_stub, "npm": f"#!/bin/sh\ntouch {d}/ui-started\n",
                     "python3": f"#!/bin/sh\nexit {ready_exit}\n"}
            for name, body in stubs.items():
                (Path(d) / name).write_text(body)
                (Path(d) / name).chmod(0o755)
            proc = subprocess.run(["bash", str(common.REPO_ROOT / "start.sh")], capture_output=True, text=True,
                                  timeout=60, env=dict(os.environ, PATH=f"{d}:{os.environ['PATH']}"))
            return proc, (Path(d) / "ui-started").exists()

    def test_api_that_dies_stops_the_script(self):
        proc, ui = self.run_start("exit 1", ready_exit=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(ui)
        self.assertNotIn("#token=", proc.stdout)

    def test_ui_starts_once_the_api_answers(self):
        proc, ui = self.run_start("exec sleep 30", ready_exit=0)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(ui)
        self.assertIn("#token=stub-token", proc.stdout)


if __name__ == "__main__":
    unittest.main()
