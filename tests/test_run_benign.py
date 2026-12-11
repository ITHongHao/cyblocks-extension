"""run_benign CLI core without Docker: run dir + manifest + compiled script + actor log, deploy skipped."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.experiment import run_benign
from backend.experiment.manifest import Manifest
from tests.support import load_fixture


def start_stop(name="g", generator=None):
    g = {"name": name, "start": "s", "blocks_on_canvas": [
        {"id": "s", "name": "Start", "properties": {}}, {"id": "e", "name": "Stop", "properties": {}}],
        "control_connections": [{"from": "s", "to": "e", "label": "next"}], "data_connections": []}
    if generator:
        g["generator"] = generator
    return g


class RunBenignTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.env = load_fixture("envs/benign_demo.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_deploy_run_writes_run_dir(self):
        gen = {"version": "1", "level": "limited", "seed": 42, "actor_id": "benign-alice", "user": "alice"}
        with mock.patch.object(run_benign.api, "do_deploy") as deploy:
            paths = run_benign.run(self.env, start_stop("benign-alice", gen), deploy=False, base=self.base)
        deploy.assert_not_called()
        self.assertEqual(paths.root.parent.parent.name, "office-demo")
        self.assertTrue(paths.script("benign-alice").exists())
        self.assertEqual(json.loads(paths.env_json.read_text())["networks"][0]["subnets"][0]["cidr"],
                         "172.30.0.0/24")
        self.assertEqual(json.loads(paths.graph("benign-alice").read_text())["generator"], gen)
        log = paths.actor_log("benign-alice").read_text()
        self.assertIn("[start]", log)
        self.assertRegex(log.splitlines()[0], r"^\d{4}-\d\d-\d\dT\S+Z ")
        m = Manifest.load(paths.manifest)
        self.assertEqual((m.status, m.state, m.project), ("completed", "COMPLETED", "office-demo"))
        actor = m.actor("benign-alice")
        self.assertEqual((actor["kind"], actor["origin"], actor["exit_code"]), ("benign", "generated", 0))
        self.assertEqual(actor["generator"], {"version": "1", "level": "limited", "seed": 42})
        self.assertEqual(actor["graph"], "inputs/benign-alice.graph.json")
        self.assertTrue(paths.actions.exists())

    def test_deploy_called_and_failure_recorded(self):
        with mock.patch.object(run_benign.api, "do_deploy", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                run_benign.run(self.env, start_stop(), actor_id="custom-1", base=self.base)
        manifests = list(self.base.glob("office-demo/experiments/*/manifest.json"))
        self.assertEqual(len(manifests), 1)
        m = Manifest.load(manifests[0])
        self.assertEqual(m.status, "failed")
        self.assertIn("boom", m.error)
        self.assertEqual(m.actor("custom-1")["origin"], "custom")

    def test_deploy_warnings_are_printed(self):
        import io
        state = {"project": "office-demo", "warnings": ["cyblocks_office-demo_db: container is not running"]}
        err = io.StringIO()
        with mock.patch.object(run_benign.api, "do_deploy", return_value=state), mock.patch("sys.stderr", err):
            paths = run_benign.run(self.env, start_stop(), actor_id="b2", base=self.base)
        self.assertIn("WARNING deploy: cyblocks_office-demo_db: container is not running", err.getvalue())
        self.assertEqual(Manifest.load(paths.manifest).status, "completed")     # a warning, not a failure

    def test_cli_prints_run_dir(self):
        envf, graphf = self.base / "env.json", self.base / "g.json"
        envf.write_text(json.dumps(self.env))
        graphf.write_text(json.dumps(start_stop("x")))
        with mock.patch("sys.stdout") as out, mock.patch("sys.stderr"), \
                mock.patch.object(run_benign.common, "DEFAULT_RUNS_DIR", self.base):
            code = run_benign.main(["--env", str(envf), "--graph", str(graphf), "--actor-id", "b1",
                                    "--no-deploy", "--step-cap", "5"])
        self.assertEqual(code, 0)
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        run_dir = Path(printed.strip().splitlines()[-1])
        self.assertTrue((run_dir / "manifest.json").exists())
        self.assertIn("step_cap=5", (run_dir / "compiled" / "b1.py").read_text())


if __name__ == "__main__":
    unittest.main()
