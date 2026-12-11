"""Agent runtime: mapper output paths, step cap, container targeting, exec helper + records,
Human Script mode, router NAT rendering."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.attack import mapper
from backend.attack.blocks import Human, exec_util
from backend.compiler.dsl import to_dsl
from backend.compiler.render import render_router_entrypoint
from backend.experiment import records, runs, targets
from tests.support import load_fixture, scripted_graph


def start_stop_graph(name="g"):
    return {"name": name, "start": "s", "blocks_on_canvas": [
        {"id": "s", "name": "Start", "properties": {}}, {"id": "e", "name": "Stop", "properties": {}}],
        "control_connections": [{"from": "s", "to": "e", "label": "next"}], "data_connections": []}


class MapperTest(unittest.TestCase):
    def test_two_graphs_two_paths_and_headless_run(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "x" / "a.py", Path(d) / "b.py"
            mapper.run_mapper(a, start_stop_graph("a"))
            mapper.run_mapper(b, start_stop_graph("b"))
            self.assertTrue(a.exists() and b.exists())
            self.assertEqual(sorted(p.name for p in Path(d).rglob("*") if p.is_file()), ["a.py", "b.py"])
            out = subprocess.run([sys.executable, str(a)], capture_output=True, text=True, timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("[start]", out.stdout)
            self.assertNotIn("DATA CONNS", out.stdout)

    def test_step_cap_from_env_and_baked(self):
        loop = {"name": "loop", "start": "s", "blocks_on_canvas": [{"id": "s", "name": "Start", "properties": {}}],
                "control_connections": [{"from": "s", "to": "s", "label": "next"}], "data_connections": []}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "loop.py"
            mapper.run_mapper(p, loop)
            env = dict(os.environ, CYBLOCKS_STEP_CAP="7")
            out = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(out.stdout.count("[start]"), 7)
            self.assertIn("step cap reached (7)", out.stdout)
            mapper.run_mapper(p, loop, step_cap=3)
            out = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(out.stdout.count("[start]"), 3)


class TargetsTest(unittest.TestCase):
    def setUp(self):
        self.dsl = to_dsl(load_fixture("envs/three_subnet.json"))

    def test_host_and_attacker(self):
        self.assertEqual(targets.resolve("env-1", "app-server", dsl=self.dsl, check_running=False),
                         "cyblocks_env-1_app-server")
        self.assertEqual(targets.resolve("env-1", None, check_running=False), "cyblocks_env-1_attacker")
        self.assertEqual(targets.resolve("office-demo", "", check_running=False), "cyblocks_office-demo_attacker")

    def test_missing_host_and_project(self):
        with self.assertRaisesRegex(targets.TargetError, "not in project"):
            targets.resolve("env-1", "nope", dsl=self.dsl, check_running=False)
        with self.assertRaisesRegex(targets.TargetError, "no project"):
            targets.resolve("", "app-server", dsl=self.dsl, check_running=False)

    def test_duplicate_host_names_use_hash_suffix(self):
        flat = load_fixture("envs/single_subnet.json")
        flat["hosts"].append({"name": "target", "image": "ubuntu:22.04", "ram": "", "disk": ""})
        flat["connections"].append({"from": "A", "to": "target", "fromType": "Subnet", "toType": "Host", "kind": "topology"})
        dsl = to_dsl(flat)
        with self.assertRaisesRegex(targets.TargetError, "used by 2 hosts"):
            targets.resolve("env-1", "target", dsl=dsl, check_running=False)
        name = targets.resolve("env-1", "target", dsl=dsl, check_running=False, host_ip="172.20.0.11")
        self.assertRegex(name, r"^cyblocks_env-1_target-[0-9a-f]{6}$")

    def test_not_running(self):
        with mock.patch.object(targets, "is_running", return_value=False):
            with self.assertRaisesRegex(targets.TargetError, "not running"):
                targets.resolve("env-1", "worker", dsl=self.dsl)

    def test_missing_build(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(targets.TargetError, "deploy it first"):
                targets.resolve("ghost", "h", base=Path(d), check_running=False)


class FakeProc:
    def __init__(self, rc=0, out=b"out\n", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class ExecUtilTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = runs.create_run("env-1", Path(self.tmp.name))
        self.env = mock.patch.dict(os.environ, {
            "CYBLOCKS_RUN_DIR": str(self.paths.root), "CYBLOCKS_ACTOR_ID": "attacker",
            "CYBLOCKS_ACTOR_KIND": "attacker", "CYBLOCKS_PROJECT": "env-1", "DOCKER_HOST": "unix:///fake.sock"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_argv_flags(self):
        argv = exec_util.exec_argv("c1", "ls -la", user="alice", workdir="/home/alice")
        self.assertEqual(argv[1:], ["exec", "-u", "alice", "-w", "/home/alice", "c1", "sh", "-c", "ls -la"])
        self.assertEqual(exec_util.exec_argv("c1", "id")[1:], ["exec", "c1", "sh", "-c", "id"])

    def test_resolve_target(self):
        self.assertEqual(exec_util.resolve_target({}), ("cyblocks_env-1_attacker", None, None))
        self.assertEqual(exec_util.resolve_target({"container": "cyblocks_env-1_ws", "user": "bob"}),
                         ("cyblocks_env-1_ws", "bob", "/home/bob"))
        self.assertEqual(exec_util.resolve_target({"project": "other"})[0], "cyblocks_other_attacker")

    def test_resolve_target_refuses_collectors_and_options(self):
        # the Falco collector is privileged and holds the Docker socket: a canvas must not exec into it
        for bad in ({"container": "cyblocks_p__tel_falco"}, {"container": "cyblocks_p__tel_pcap"},
                    {"container": "--privileged"}, {"container": "a b"}, {"container": "my-postgres"},
                    {"container": "cyblocks_"}, {"container": "cyblocks_p_ws", "user": "-0"},
                    {"container": "cyblocks_p_ws", "user": "../root"}):
            with self.assertRaises(targets.TargetError, msg=bad):
                exec_util.resolve_target(bad)

    def test_resolve_target_stays_in_the_run_project(self):
        ctx = mock.Mock(project="p")
        with mock.patch.object(exec_util.run_context, "current", return_value=ctx):
            self.assertEqual(exec_util.resolve_target({"container": "cyblocks_p_ws"})[0], "cyblocks_p_ws")
            with self.assertRaises(targets.TargetError):
                exec_util.resolve_target({"container": "cyblocks_other_ws"})

    def test_execute_records(self):
        calls = []
        def runner(argv, **kw):
            calls.append(argv)
            return FakeProc(0, b"hello\n")
        with mock.patch.object(exec_util.subprocess, "run", runner):
            out = exec_util.execute({}, "curl -s http://172.20.0.11/", {"tool": "curl", "args": "-s http://172.20.0.11/", "decided_by": "script"})
        self.assertEqual(out, "hello")
        self.assertEqual(calls[0][-4:], ["cyblocks_env-1_attacker", "sh", "-c", "curl -s http://172.20.0.11/"])
        rec = records.read_jsonl(self.paths.actor_actions("attacker"))
        self.assertEqual(len(rec), 1)
        self.assertEqual((rec[0]["tool"], rec[0]["decided_by"], rec[0]["container"], rec[0]["exit_code"], rec[0]["outcome"]),
                         ("curl", "script", "cyblocks_env-1_attacker", 0, "success"))

    def test_timeout_path(self):
        def runner(argv, **kw):
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"), output=b"partial")
        with mock.patch.object(exec_util.subprocess, "run", runner):
            out = exec_util.execute({}, "sleep 999", timeout=1)
        self.assertIn("timed out", out)
        rec = records.read_jsonl(self.paths.actor_actions("attacker"))[0]
        self.assertTrue(rec["timed_out"])
        self.assertEqual((rec["outcome"], rec["exit_code"], rec["tool"], rec["args"]), ("failure", None, "sleep", "999"))

    def test_no_context_no_records(self):
        with mock.patch.dict(os.environ, {"CYBLOCKS_RUN_DIR": "", "CYBLOCKS_PROJECT": "env-1"}):
            with mock.patch.object(exec_util.subprocess, "run", lambda argv, **kw: FakeProc()):
                self.assertEqual(exec_util.execute({}, "id"), "out")
        self.assertFalse(self.paths.actor_actions("attacker").exists())


class ScriptModeTest(unittest.TestCase):
    STEPS = [{"tool": "curl", "args": "-s http://172.20.0.11/a", "delay_s": 5},
             {"tool": "curl", "args": "-s http://172.20.0.11/b", "delay_s": 10},
             {"tool": "wget", "args": "x", "delay_s": 1}]

    def run_graph(self, seed=1, jitter=0, repeat=1, kind="attacker"):
        graph = scripted_graph(self.STEPS, ["curl"], seed=seed, jitter_s=jitter, repeat=repeat)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = runs.create_run("env-1", Path(tmp.name))
        script = paths.script("actor")
        mapper.run_mapper(script, graph)
        ns = {}
        exec(compile(script.read_text(), str(script), "exec"), ns)
        human = next(b for b in ns["blocks"] if isinstance(b, Human))
        delays, commands = [], []
        human._sleep = delays.append
        env = {"CYBLOCKS_RUN_DIR": str(paths.root), "CYBLOCKS_ACTOR_ID": "actor", "CYBLOCKS_ACTOR_KIND": kind,
               "CYBLOCKS_PROJECT": "env-1", "DOCKER_HOST": "unix:///fake.sock", "CYBLOCKS_STEP_CAP": "200"}
        def runner(argv, **kw):
            commands.append(argv[-1])
            return FakeProc()
        with mock.patch.dict(os.environ, env), mock.patch.object(exec_util.subprocess, "run", runner), \
                mock.patch("builtins.print"):
            ns["main"]()
        return delays, commands, records.read_jsonl(paths.actor_actions("actor")), human

    def test_runs_steps_in_order_then_done(self):
        delays, commands, recs, human = self.run_graph()
        self.assertEqual(delays, [5, 10, 1])
        self.assertEqual(commands, ["curl -s http://172.20.0.11/a", "curl -s http://172.20.0.11/b"])
        self.assertEqual([r["outcome"] for r in recs], ["success", "success", "rejected"])   # wget: no Action wired
        self.assertEqual({r["decided_by"] for r in recs}, {"script"})
        self.assertEqual(human._label, "done")

    def test_same_seed_same_delays_and_commands(self):
        a = self.run_graph(seed=7, jitter=3)
        b = self.run_graph(seed=7, jitter=3)
        c = self.run_graph(seed=8, jitter=3)
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[1], b[1])
        self.assertNotEqual(a[0], c[0])
        for got, step in zip(a[0], self.STEPS):
            self.assertLessEqual(abs(got - step["delay_s"]), 3)
            self.assertGreaterEqual(got, 0)

    def test_repeat(self):
        _d, commands, recs, _h = self.run_graph(repeat=3)
        self.assertEqual(len(commands), 6)
        self.assertEqual(len(recs), 9)

    def test_steps_accepts_list_and_rejects_garbage(self):
        self.assertEqual(len(Human("h", "Human", {"mode": "Script", "steps": self.STEPS}).script_steps()), 3)
        with self.assertRaises(ValueError):
            Human("h", "Human", {"mode": "Script", "steps": '[{"args": "x"}]'}).script_steps()


class RouterNatTest(unittest.TestCase):
    def test_return_rules_precede_masquerade(self):
        text = render_router_entrypoint(["172.20.0.0/24", "172.21.0.0/24"])
        lines = text.splitlines()
        nat = [l for l in lines if l.startswith("iptables")]
        self.assertEqual(nat, ["iptables -t nat -A POSTROUTING -d 172.20.0.0/24 -j RETURN",
                               "iptables -t nat -A POSTROUTING -d 172.21.0.0/24 -j RETURN",
                               "iptables -t nat -A POSTROUTING -j MASQUERADE"])
        self.assertLess(lines.index("sysctl -w net.ipv4.ip_forward=1"), lines.index(nat[0]))

    def test_written_entrypoint_lists_every_env_subnet(self):
        from backend import common
        from backend.compiler.compose import build_compose
        from backend.compiler.routes import build_routes
        from backend.compiler import write as write_mod
        dsl = to_dsl(load_fixture("envs/three_subnet.json"))
        compose, dockerfiles = build_compose(dsl)
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(common, "DEFAULT_RUNS_DIR", Path(d)):
                build = write_mod.write_artifact(dsl, compose, dockerfiles, build_routes(dsl))
                text = (build / "dockerfiles" / "router-1" / "entrypoint.sh").read_text()
        for cidr in ("172.20.0.0/24", "172.21.0.0/24", "172.22.0.0/24"):
            self.assertIn(f"-d {cidr} -j RETURN", text)


if __name__ == "__main__":
    unittest.main()
