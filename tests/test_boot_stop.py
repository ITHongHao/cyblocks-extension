"""'End' must not stop a shared Docker daemon on Linux unless the developer opted in: the system
daemon runs every other container on the machine, not just this project's."""
import unittest
from unittest import mock

from backend import common
from backend.deploy import boot


class LinuxStopTest(unittest.TestCase):
    def run_stop(self, env):
        calls = []
        with mock.patch("platform.system", return_value="Linux"), \
                mock.patch.object(boot, "_systemctl", return_value="/bin/systemctl"), \
                mock.patch.object(common, "run", side_effect=lambda argv, **kw: calls.append(list(argv))), \
                mock.patch.dict("os.environ", env, clear=False):
            boot.stop_docker_backend()
        return calls

    def test_not_stopped_by_default(self):
        self.assertEqual(self.run_stop({"CYBLOCKS_STOP_DOCKER": ""}), [])

    def test_stopped_when_opted_in(self):
        calls = self.run_stop({"CYBLOCKS_STOP_DOCKER": "1"})
        self.assertIn(["/bin/systemctl", "stop", "docker"], calls)

    def test_reports_whether_it_stopped_anything(self):
        with mock.patch("platform.system", return_value="Linux"), \
                mock.patch.object(boot, "_systemctl", return_value="/bin/systemctl"), \
                mock.patch.object(common, "run"):
            with mock.patch.dict("os.environ", {"CYBLOCKS_STOP_DOCKER": ""}):
                self.assertIs(boot.stop_docker_backend(), False)
            with mock.patch.dict("os.environ", {"CYBLOCKS_STOP_DOCKER": "1"}):
                self.assertIs(boot.stop_docker_backend(), True)


if __name__ == "__main__":
    unittest.main()
