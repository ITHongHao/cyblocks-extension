import json
import shutil
import tempfile
import unittest
from pathlib import Path

from backend.attack.mapper import json_to_blocks, run_mapper
from backend.attack.runtime import _wire_text_mode
from backend.compiler.dsl import to_dsl
from backend.experiment.records import ActionRecorder
from backend.experiment.runs import create_run
from backend.scenarios import check

SCENARIOS_ROOT = Path(__file__).parents[1] / "src" / "backend" / "scenarios"
SCENARIO_DIR = SCENARIOS_ROOT / "cred_access"
ALL_SCENARIO_DIRS = sorted(p.parent for p in SCENARIOS_ROOT.glob("*/scenario.json"))


def _run_with_attacker_output(tmp, text, exit_code=0):
    paths = create_run("t", base=tmp)
    rec = ActionRecorder(paths, "attacker", "attacker")
    h = rec.begin("sshpass", "-p x ssh ...", "sshpass -p x ssh ...", "c", user="root")
    h.finish(exit_code, text)
    from backend.experiment.records import merge_actions
    merge_actions(paths)
    return paths


class ScenarioFilesTest(unittest.TestCase):
    def test_every_scenario_dir_is_valid(self):
        self.assertGreaterEqual(len(ALL_SCENARIO_DIRS), 1)
        for d in ALL_SCENARIO_DIRS:
            with self.subTest(scenario=d.name):
                scenario = check.load_scenario(d)
                self.assertEqual(scenario["schema"], "cyblocks.scenario.v1")
                env = json.loads((d / "env.canvas.json").read_text())
                dsl = to_dsl(env)                                   # raises on a malformed env
                hosts = {h["name"] for net in dsl["networks"] for s in net["subnets"] for h in s["hosts"]}
                self.assertIn(scenario["target"]["host"], hosts)
                tmp = Path(tempfile.mkdtemp())
                try:
                    for name in ("fixed.graph.json", "adaptive.graph.json"):
                        graph = json.loads((d / name).read_text())
                        tools = {b["properties"]["tool"] for b in graph["blocks_on_canvas"] if b["name"] == "Action"}
                        self.assertEqual(tools, set(scenario["allowed_tools"]))
                        run_mapper(tmp / name.replace(".graph.json", ".py"), graph)   # raises on a malformed graph
                        # regression: the agent (LLM/Human) must end up wired to its Choice block at
                        # runtime, or dispatch_choice() silently drops every command it issues (no
                        # execution, no action record) while still printing a "[RUN] ..." log line.
                        blocks = json_to_blocks(graph)
                        _wire_text_mode(blocks, graph["data_connections"])
                        agent = next(b for b in blocks if type(b).__name__ in ("LLM", "Human"))
                        self.assertTrue(hasattr(agent, "choice"),
                                        f"{d.name}/{name}: agent block has no Choice wired "
                                        f"(add a {{'from': 'choice', 'to': '<agent id>', 'access': 'write'}} edge)")
                finally:
                    shutil.rmtree(tmp)


class SuccessCheckTest(unittest.TestCase):
    def setUp(self):
        self.scenario = check.load_scenario(SCENARIO_DIR)
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_success_when_flag_in_attacker_output(self):
        paths = _run_with_attacker_output(self.tmp, "...\nflag{cred-access}\n")
        result = check.evaluate(self.scenario, paths.root)
        self.assertTrue(result["success"])
        self.assertEqual(result["mechanism"], "attacker_output")
        self.assertIsNotNone(result["evidence_sha256"])

    def test_failure_when_no_match(self):
        paths = _run_with_attacker_output(self.tmp, "Permission denied (password).\n", exit_code=5)
        result = check.evaluate(self.scenario, paths.root)
        self.assertFalse(result["success"])

    def test_evaluate_run_writes_manifest(self):
        paths = _run_with_attacker_output(self.tmp, "flag{cred-access}")
        from backend.experiment.manifest import new_manifest
        new_manifest(paths, "t").write(paths.manifest)
        result = check.evaluate_run(SCENARIO_DIR, paths.root)
        manifest = json.loads(paths.manifest.read_text())
        self.assertEqual(manifest["scenario_result"], result)


class DockerProbeTest(unittest.TestCase):
    def test_returns_container_output(self):
        import subprocess
        seen = {}

        def runner(argv, **kw):
            seen["argv"] = argv
            return subprocess.CompletedProcess(argv, 0, stdout=b"web-exec-pwned\n", stderr=b"")

        out = check.docker_probe("cyblocks_web-exec_web", "cat /tmp/web_exec_marker", runner=runner)
        self.assertIn("web-exec-pwned", out)
        self.assertIn("cyblocks_web-exec_web", seen["argv"])

    def test_missing_docker_or_container_scores_as_no_output(self):
        def runner(argv, **kw):
            raise FileNotFoundError("docker")

        self.assertEqual(check.docker_probe("c", "true", runner=runner), "")


if __name__ == "__main__":
    unittest.main()
