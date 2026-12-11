"""Live check: deploy on the machine's own Docker backend, a scripted actor writes action
records, and routed environments keep internal source IPs. Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s1 -v
"""
import subprocess
import time
import unittest

from backend import common
from backend.attack import mapper
from backend.experiment import context, records, runs
from tests.live.util import deploy, docker, prefix, requires_docker, run_script, teardown
from tests.support import scripted_graph


@requires_docker
class SingleSubnetRecordsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = deploy("envs/single_subnet.json", attacker=True)

    @classmethod
    def tearDownClass(cls):
        teardown(cls.env)

    def test_scripted_actor_writes_action_records(self):
        target = prefix(self.env, "A") + ".11"
        steps = [{"tool": "curl", "args": f"-s --retry 5 --retry-connrefused ftp://{target}/", "delay_s": 0},
                 {"tool": "curl", "args": f"-s ftp://{target}/secret.txt", "delay_s": 1}]
        paths = runs.create_run("env-1")
        script = paths.script("attacker")
        mapper.run_mapper(script, scripted_graph(steps, ["curl"], name="scripted-attacker"))
        out = run_script(script, context.actor_env(paths.root, "attacker", "attacker", "env-1"))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

        recs = records.read_jsonl(paths.actor_actions("attacker"))
        self.assertEqual(len(recs), len(steps), out.stdout)
        for rec, step in zip(recs, steps):
            self.assertEqual(rec["container"], "cyblocks_env-1_attacker")
            self.assertEqual(rec["command"], f"curl {step['args']}")
            self.assertEqual((rec["exit_code"], rec["outcome"], rec["decided_by"]), (0, "success", "script"))
            self.assertLess(rec["started_at"], rec["ended_at"])
        self.assertIn("flag{single-subnet-ftp}", recs[1]["output_excerpt"])
        merged = records.merge_actions(paths)
        self.assertEqual([r["action_id"] for r in merged], [r["action_id"] for r in recs])
        self.assertTrue(paths.actions.exists())


@requires_docker
class RoutedSourceIpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = deploy("envs/three_subnet.json")

    @classmethod
    def tearDownClass(cls):
        teardown(cls.env)

    def test_server_sees_client_ip_not_router(self):
        dmz, app = "cyblocks_env-1_dmz-host", "cyblocks_env-1_app-server"
        # a listener on B we control (independent of the app's own start-up time)
        docker("exec", "-d", app, "bash", "-c", "exec -a probe-listener sh -c 'while true; do sleep 1; done' & "
               "(command -v python3 >/dev/null && python3 -m http.server 9099 >/dev/null 2>&1) || true")
        port = 9099 if docker("exec", app, "sh", "-c", "command -v python3", check=False).returncode == 0 else 8080
        a_client, b_server, b_router = prefix(self.env, "A") + ".10", prefix(self.env, "B") + ".10", prefix(self.env, "B") + ".254"
        deadline, peers = time.time() + 180, ""
        while time.time() < deadline:
            client = subprocess.Popen([common.docker_bin(), "exec", dmz, "bash", "-c",
                                       f"exec 3<>/dev/tcp/{b_server}/{port}; sleep 5"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            peers = docker("exec", app, "ss", "-tn", check=False).stdout
            client.wait()
            if a_client in peers or b_router in peers:
                break
            time.sleep(3)
        self.assertIn(a_client + ":", peers, f"B host does not see the A client's address:\n{peers}")
        self.assertNotIn(b_router + ":", peers, peers)


if __name__ == "__main__":
    unittest.main()
