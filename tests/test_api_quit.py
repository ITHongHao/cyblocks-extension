"""End Environment / quit must also remove the project's attacker container, or it stays up
(and keeps the project network alive) after the environment is 'ended'."""
import subprocess
import unittest
from unittest import mock

from backend import api, common


class QuitRemovesAttackerTest(unittest.TestCase):
    def run_quit(self, payload):
        calls = []
        def fake(argv, **kw):
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(common, "run", side_effect=fake), \
                mock.patch.object(common, "configure_docker_cli_environment"), \
                mock.patch.object(common, "docker_bin", return_value="docker"):
            result = api.do_quit(payload)
        return result, calls

    def test_attacker_is_removed_before_the_stack_comes_down(self):
        result, calls = self.run_quit({"project": "stage-demo"})
        rm = [c for c in calls if c[:3] == ["docker", "rm", "-f"]]
        down = [c for c in calls if "compose" in c and "down" in c]
        self.assertEqual(rm, [["docker", "rm", "-f", "cyblocks_stage-demo_attacker"]])
        self.assertEqual(len(down), 1)
        self.assertLess(calls.index(rm[0]), calls.index(down[0]))     # the network can only go once it is empty
        self.assertEqual(result["status"], "down")

    def test_full_env_payload_uses_the_slugged_project_name(self):
        _, calls = self.run_quit({"name": "Stage Demo", "nodes": [], "edges": []})
        self.assertIn(["docker", "rm", "-f", "cyblocks_stage-demo_attacker"], calls)

class QuitReportsWhatItRemovedTest(unittest.TestCase):
    """The IDE must not claim a removal that did not happen (e.g. End from an empty tab)."""

    def run_quit(self, project, before, after, ps_returncode=0):
        listings = [before, after]

        def fake(argv, **kw):
            if "ps" in argv:
                return subprocess.CompletedProcess(argv, ps_returncode, "".join(n + "\n" for n in listings.pop(0)), "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(common, "run", side_effect=fake), \
                mock.patch.object(common, "configure_docker_cli_environment"), \
                mock.patch.object(common, "docker_bin", return_value="docker"):
            return api.do_quit({"project": project})

    def test_removed_containers_of_this_project_are_listed(self):
        result = self.run_quit("stage-demo", ["cyblocks_stage-demo_web", "cyblocks_stage-demo_attacker"], [])
        self.assertEqual(result["removed"], ["cyblocks_stage-demo_attacker", "cyblocks_stage-demo_web"])
        self.assertEqual(result["remaining"], [])

    def test_ending_the_wrong_environment_removes_nothing_and_names_what_still_runs(self):
        running = ["cyblocks_stage-demo_web"]
        result = self.run_quit("env-1", running, running)
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["remaining"], running)

    def test_unknown_when_docker_cannot_list_containers(self):
        result = self.run_quit("env-1", [], [], ps_returncode=1)
        self.assertIsNone(result["removed"])
        self.assertIsNone(result["remaining"])


if __name__ == "__main__":
    unittest.main()
