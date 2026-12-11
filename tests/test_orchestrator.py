"""experiment.orchestrator with fakes (no Docker, no network): transition order, benign-only, attacker hang ->
max duration, stop in every state, deploy failure, one experiment at a time, canaries and the CLI."""
import io
import json
import random
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from backend.experiment import canary, orchestrator, records, runs
from backend.experiment.manifest import Manifest
from backend.quality import report
from tests.support import load_fixture, scripted_graph

FAST = {"benign_warmup_s": 0.05, "cooldown_s": 0.05, "max_duration_s": 5}
MIXED = ["CREATED", "DEPLOYING", "STARTING_TELEMETRY", "BENIGN_WARMUP", "ATTACK", "COOLDOWN", "STOPPING",
         "POSTPROCESSING", "COMPLETED"]


def benign(user, host, generator=True):
    g = scripted_graph([{"tool": "list-dir", "args": f"/home/{user}", "delay_s": 0}], ["list-dir"],
                       name=f"benign-{user}", host=host, user=user)
    if generator:
        g["generator"] = {"version": "1", "level": "limited", "seed": 42, "actor_id": f"benign-{user}", "user": user}
    return g


def attacker():
    return scripted_graph([{"tool": "curl", "args": "-s ftp://172.30.0.13/", "delay_s": 0}], ["curl"], name="atk")


class FakeJob:
    def __init__(self, deps, actor_id, run_s):
        self.deps, self.actor_id, self.run_s = deps, actor_id, run_s
        self.started_at = self.ended_at = ""
        self.returncode, self.terminated, self.started = None, False, False
        self._done = threading.Event()

    def start(self):
        self.started, self.started_at = True, "2026-01-01T00:00:00.000000Z"
        self.deps.calls.append(f"job:{self.actor_id}")
        if self.run_s is not None:
            threading.Timer(self.run_s, self._exit, (self.deps.exit_codes.get(self.actor_id, 0),)).start()
        return self

    def _exit(self, code):
        if not self._done.is_set():
            self.returncode, self.ended_at = code, "2026-01-01T00:00:01.000000Z"
            self._done.set()

    @property
    def done(self):
        return self._done.is_set()

    def wait(self, timeout=None):
        return self._done.wait(timeout)

    def terminate(self, grace=10):
        if self.started and not self.done:
            self.terminated = True
            self._exit(-15)

    def lines(self, cursor=0):
        return {"lines": [], "cursor": 0, "done": self.done, "returncode": self.returncode}

    def status(self):
        return {"actor_id": self.actor_id, "running": self.started and not self.done}


class FakeTelemetry:
    def __init__(self, deps):
        self.deps, self.started, self.stops = deps, False, 0

    def start(self):
        self.started = True
        self.deps.calls.append("telemetry:start")

    def stop(self):
        self.stops += 1
        self.deps.calls.append("telemetry:stop")


class FakeDeps:
    poll_s = 0.01

    def __init__(self, base, run_s=None, fail=None, warnings=()):
        self.base, self.calls, self.jobs, self.execs = base, [], {}, []
        self.run_s = run_s or {}               # actor_id -> seconds until exit (None = hangs)
        self.exit_codes, self.fail, self.warnings = {}, fail or {}, list(warnings)
        self.telemetry_mgr = None
        self.rng = random.Random(7)
        self.clock = time.monotonic

    def _maybe_fail(self, step):
        self.calls.append(step)
        if step in self.fail:
            raise RuntimeError(self.fail[step])

    def create_run(self, project):
        return runs.create_run(project, self.base)

    def reset_env(self, raw_env):
        self._maybe_fail("reset_env")

    def deploy_env(self, raw_env):
        self._maybe_fail("deploy_env")
        return {"project": "office-demo", "warnings": self.warnings}

    def deploy_attacker(self, raw_env):
        self._maybe_fail("deploy_attacker")
        return {}

    def load_dsl(self, project):
        from backend.compiler.dsl import to_dsl
        return to_dsl(load_fixture("envs/benign_demo.json"))

    def compile(self, script_path, graph):
        self._maybe_fail("compile")
        Path(script_path).write_text("# compiled\n")

    def telemetry(self, paths, project, dsl, manifest):
        self.telemetry_mgr = FakeTelemetry(self)
        return self.telemetry_mgr

    def job(self, actor_id, script, env, log_path):
        assert env["CYBLOCKS_ACTOR_ID"] == actor_id and env["CYBLOCKS_RUN_DIR"]
        self.jobs[actor_id] = FakeJob(self, actor_id, self.run_s.get(actor_id, 0.01))
        return self.jobs[actor_id]

    def exec(self, container, command, user, workdir):
        self.execs.append((container, command, user, workdir))
        if "exec" in self.fail:
            raise RuntimeError(self.fail["exec"])
        return 0, "", False

    def quality(self, paths):
        self.calls.append("quality")
        return {"status": "pass", "summary": {"pass": 6, "fail": 0, "na": 0}}

    def wait(self, event, timeout):
        return event.wait(timeout)


class OrchestratorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.env = load_fixture("envs/benign_demo.json")

    def tearDown(self):
        orchestrator._reset_registry()
        self.tmp.cleanup()

    def experiment(self, deps, attack=True, benigns=None, schedule=FAST, **kw):
        benigns = [benign("alice", "workstation-1"), benign("carol", "workstation-2")] if benigns is None else benigns
        return orchestrator.Experiment(self.env, attacker=attacker() if attack else None, benign=benigns,
                                       schedule=schedule, deps=deps, **kw)

    def run_to_end(self, exp, timeout=20):
        exp.start()
        self.assertTrue(exp.wait(timeout), f"experiment stuck in {exp.state}")
        return Manifest.load(exp.paths.manifest)

    def states(self, m):
        return [h["state"] for h in m.state_history]

    def assert_nothing_running(self, deps):
        for job in deps.jobs.values():
            self.assertFalse(job.status()["running"], job.actor_id)
        if deps.telemetry_mgr and deps.telemetry_mgr.started:
            self.assertGreaterEqual(deps.telemetry_mgr.stops, 1)

    # ------------------------------------------------------------------ happy paths
    def test_mixed_run_transition_order_inputs_and_actors(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.05, "benign-alice": None, "benign-carol": None},
                        warnings=["db: container is not running"])
        exp = self.experiment(deps)
        m = self.run_to_end(exp)
        self.assertEqual(self.states(m), MIXED)
        self.assertEqual((m.status, m.state, m.error), ("completed", "COMPLETED", ""))
        self.assertTrue(m.ended_at)
        calls = [c for c in deps.calls if c != "compile"]
        self.assertEqual(calls[:3], ["deploy_env", "deploy_attacker", "telemetry:start"])
        self.assertLess(calls.index("job:benign-carol"), calls.index("job:attacker"))
        self.assertEqual(calls[-2:], ["telemetry:stop", "quality"])
        self.assertIn("deploy: db: container is not running", m.warnings)
        # inputs + compiled scripts
        p = exp.paths
        self.assertEqual(json.loads(p.env_json.read_text())["name"], "Office Demo")
        for actor in ("benign-alice", "benign-carol", "attacker"):
            self.assertTrue(p.graph(actor).exists() and p.script(actor).exists(), actor)
        a = m.actor("benign-alice")
        self.assertEqual((a["kind"], a["mode"], a["origin"], a["exit_code"]), ("benign", "scripted", "generated", -15))
        self.assertEqual(a["generator"], {"version": "1", "level": "limited", "seed": 42})
        self.assertTrue(a["started_at"] and a["ended_at"])
        at = m.actor("attacker")
        self.assertEqual((at["kind"], at["origin"], at["exit_code"]), ("attacker", "custom", 0))
        self.assertEqual(m.schedule["attack_start_offset_s"], FAST["benign_warmup_s"])
        self.assert_nothing_running(deps)

    def test_canaries_run_on_the_benign_workstation_and_satisfy_the_a6_contract(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.05})
        exp = self.experiment(deps)
        m = self.run_to_end(exp)
        recs = records.read_jsonl(exp.paths.actions)
        canaries = [r for r in recs if r["actor_id"] == "canary"]
        self.assertEqual([r["activity"] for r in canaries], ["canary-file", "canary-net"] * 2)  # warmup + cooldown
        for r in canaries:
            self.assertEqual((r["actor_kind"], r["container"], r["user"], r["outcome"]),
                             ("benign", "cyblocks_office-demo_workstation-1", "alice", "success"))
        self.assertTrue(report._TMP_PATH.search(canaries[0]["args"]))
        ip, port = report._IP_PORT.search(canaries[1]["args"]).groups()
        self.assertTrue(ip.startswith("172.30.0.") and ip != "172.30.0.10", ip)
        self.assertTrue(canary.PORT_RANGE[0] <= int(port) <= canary.PORT_RANGE[1])
        self.assertEqual({e[3] for e in deps.execs}, {"/home/alice"})
        self.assertEqual(m.canaries["container"], "cyblocks_office-demo_workstation-1")

    def test_canaries_disabled_or_failing_do_not_break_the_run(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.05})
        m = self.run_to_end(self.experiment(deps, canaries=False))
        self.assertEqual((m.status, deps.execs), ("completed", []))
        deps = FakeDeps(self.base, run_s={"attacker": 0.05}, fail={"exec": "docker gone"})
        exp = self.experiment(deps)
        m = self.run_to_end(exp)
        self.assertEqual(m.status, "completed")
        recs = [r for r in records.read_jsonl(exp.paths.actions) if r["actor_id"] == "canary"]
        self.assertTrue(recs and all(r["outcome"] == "failure" for r in recs))

    def test_no_canaries_without_a_benign_workstation(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.05})
        m = self.run_to_end(self.experiment(deps, benigns=[]))
        self.assertEqual((m.status, deps.execs), ("completed", []))
        self.assertTrue([w for w in m.warnings if w.startswith("canaries skipped")], m.warnings)

    def test_benign_only_run_ends_when_benign_actors_exit(self):
        deps = FakeDeps(self.base)
        t0 = time.monotonic()
        m = self.run_to_end(self.experiment(deps, attack=False, schedule={**FAST, "max_duration_s": 30}))
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(self.states(m), [s for s in MIXED if s != "ATTACK"])
        self.assertNotIn("deploy_attacker", deps.calls)
        self.assertEqual([a["exit_code"] for a in m.actors], [0, 0])
        self.assertNotIn("attack_start_offset_s", m.schedule)

    def test_benign_only_run_capped_by_max_duration(self):
        deps = FakeDeps(self.base, run_s={"benign-alice": None, "benign-carol": None})
        m = self.run_to_end(self.experiment(deps, attack=False, schedule={**FAST, "max_duration_s": 0.2}))
        self.assertEqual(m.status, "completed")
        warning = next(w for w in m.warnings if "max_duration_s" in w)
        self.assertIn("continuing to cooldown", warning)
        self.assertIn("COOLDOWN", self.states(m))
        self.assertTrue(all(j.terminated for j in deps.jobs.values()))      # stopped in STOPPING

    def test_attacker_hang_hits_max_duration_then_cooldown(self):
        deps = FakeDeps(self.base, run_s={"attacker": None})
        t0 = time.monotonic()
        m = self.run_to_end(self.experiment(deps, schedule={**FAST, "max_duration_s": 0.2}))
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(self.states(m), MIXED)
        self.assertTrue(deps.jobs["attacker"].terminated)
        self.assertEqual(m.actor("attacker")["exit_code"], -15)
        self.assertTrue([w for w in m.warnings if "attacker" in w and "max_duration_s" in w], m.warnings)

    def test_actor_failing_on_its_own_is_a_warning(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02})
        deps.exit_codes["attacker"] = 2
        m = self.run_to_end(self.experiment(deps))
        self.assertEqual(m.status, "completed")
        self.assertIn("actor attacker exited with 2", m.warnings)

    def test_reset_env_runs_before_deploy(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02})
        self.run_to_end(self.experiment(deps, reset_env=True))
        self.assertEqual([c for c in deps.calls if c != "compile"][:2], ["reset_env", "deploy_env"])

    # ------------------------------------------------------------------ failures and stop
    def test_deploy_failure_ends_failed(self):
        deps = FakeDeps(self.base, fail={"deploy_env": "compose up failed"})
        exp = self.experiment(deps)
        m = self.run_to_end(exp)
        self.assertEqual((m.status, m.state), ("failed", "FAILED"))
        self.assertIn("compose up failed", m.error)
        self.assertNotIn("telemetry:start", deps.calls)
        self.assertEqual(deps.jobs, {})
        self.assertNotIn("quality", deps.calls)

    def test_compile_failure_ends_failed_before_deploy(self):
        deps = FakeDeps(self.base, fail={"compile": "bad graph"})
        m = self.run_to_end(self.experiment(deps))
        self.assertEqual(m.status, "failed")
        self.assertNotIn("deploy_env", deps.calls)

    def test_stop_in_every_state(self):
        for target in MIXED[:-1]:
            with self.subTest(state=target):
                deps = FakeDeps(self.base, run_s={"attacker": 0.05, "benign-alice": None, "benign-carol": None})
                holder = {}

                def on_event(kind, value, target=target):
                    if kind == "state" and value == target:
                        holder["exp"].stop()

                exp = self.experiment(deps, schedule={**FAST, "max_duration_s": 30}, on_event=on_event)
                holder["exp"] = exp
                if target == "CREATED":
                    exp.stop()
                t0 = time.monotonic()
                m = self.run_to_end(exp)
                self.assertLess(time.monotonic() - t0, 10)
                self.assertEqual((m.status, m.state), ("stopped", "STOPPED"), self.states(m))
                hist = self.states(m)
                self.assertEqual(hist[-3:], ["STOPPING", "POSTPROCESSING", "STOPPED"])
                self.assertEqual(hist.count("STOPPING"), 1)
                self.assert_nothing_running(deps)
                if deps.telemetry_mgr:
                    self.assertIn("quality", deps.calls)

    def test_stop_from_another_thread_during_a_blocking_deploy(self):
        deps = FakeDeps(self.base)
        release = threading.Event()
        real = deps.deploy_env
        deps.deploy_env = lambda raw: (release.wait(10), real(raw))[1]
        exp = self.experiment(deps)
        exp.start()
        time.sleep(0.05)
        self.assertEqual(exp.state, "DEPLOYING")
        exp.stop()
        release.set()
        self.assertTrue(exp.wait(10))
        self.assertEqual(exp.status, "stopped")
        self.assertNotIn("telemetry:start", deps.calls)

    def test_stop_during_env_deploy_skips_the_attacker_deploy(self):
        deps = FakeDeps(self.base)
        holder = {}
        real = deps.deploy_env
        deps.deploy_env = lambda raw: (holder["exp"].stop(), real(raw))[1]
        exp = holder["exp"] = self.experiment(deps)
        m = self.run_to_end(exp)
        self.assertEqual(m.status, "stopped")
        self.assertIn("deploy_env", deps.calls)
        self.assertNotIn("deploy_attacker", deps.calls)

    def test_canary_planning_error_is_a_warning(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02})
        with mock.patch.object(orchestrator.canary, "plan", side_effect=RuntimeError("no dsl ips")):
            m = self.run_to_end(self.experiment(deps))
        self.assertEqual(m.status, "completed")
        self.assertIn("canary planning failed: RuntimeError: no dsl ips", m.warnings)
        self.assertEqual(deps.execs, [])

    def test_stop_after_the_end_is_a_no_op(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02})
        exp = self.experiment(deps)
        self.run_to_end(exp)
        exp.stop()
        self.assertEqual(Manifest.load(exp.paths.manifest).status, "completed")

    # ------------------------------------------------------------------ validation, status, registry
    def test_actor_ids_validated_before_a_run_dir_exists(self):
        with self.assertRaises(ValueError):
            orchestrator.Experiment(self.env, benign=[benign("alice", "workstation-1")] * 2, deps=FakeDeps(self.base))
        with self.assertRaises(ValueError):
            orchestrator.Experiment(self.env, benign=[], deps=FakeDeps(self.base))
        with self.assertRaises(ValueError):
            orchestrator.Experiment(self.env, benign=[{"actor_id": "canary", "graph": benign("a", "w")}],
                                    deps=FakeDeps(self.base))
        self.assertEqual(list(self.base.rglob("manifest.json")), [])

    def test_benign_spec_with_explicit_actor_id(self):
        deps = FakeDeps(self.base)
        exp = orchestrator.Experiment(self.env, benign=[{"actor_id": "u1", "graph": benign("alice", "workstation-1")}],
                                      schedule=FAST, deps=deps)
        m = self.run_to_end(exp)
        self.assertEqual([a["actor_id"] for a in m.actors], ["u1"])

    def test_summary_and_job_access(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02})
        exp = self.experiment(deps)
        self.run_to_end(exp)
        s = exp.summary()
        self.assertEqual((s["run_id"], s["state"], s["status"], s["run_dir"]),
                         (exp.run_id, "COMPLETED", "completed", str(exp.paths.root)))
        self.assertEqual([a["actor_id"] for a in s["actors"]], ["benign-alice", "benign-carol", "attacker"])
        self.assertEqual(exp.lines("attacker", 0)["done"], True)
        with self.assertRaises(KeyError):
            exp.lines("nobody", 0)

    def test_one_experiment_at_a_time(self):
        deps = FakeDeps(self.base, run_s={"attacker": None})
        exp = orchestrator.start_experiment(self.env, attacker=attacker(), benign=[benign("alice", "workstation-1")],
                                            schedule={**FAST, "max_duration_s": 30}, deps=deps)
        self.assertIs(orchestrator.get(exp.run_id), exp)
        with self.assertRaises(RuntimeError):
            orchestrator.start_experiment(self.env, benign=[benign("alice", "workstation-1")], schedule=FAST,
                                          deps=FakeDeps(self.base))
        orchestrator.stop(exp.run_id, wait=True, timeout=10)
        self.assertEqual(exp.status, "stopped")
        second = orchestrator.start_experiment(self.env, benign=[benign("alice", "workstation-1")], schedule=FAST,
                                               deps=FakeDeps(self.base))
        self.assertTrue(second.wait(10))
        self.assertIsNone(orchestrator.get("nope"))
        with self.assertRaises(KeyError):
            orchestrator.stop("nope")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.envf = self.base / "env.json"
        self.envf.write_text(json.dumps(load_fixture("envs/benign_demo.json")))
        self.alice = self.base / "alice.json"
        self.alice.write_text(json.dumps(benign("alice", "workstation-1")))
        self.atk = self.base / "atk.json"
        self.atk.write_text(json.dumps(attacker()))

    def tearDown(self):
        orchestrator._reset_registry()
        self.tmp.cleanup()

    def main(self, deps, *extra):
        from backend.experiment import run
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = run.main(["--env", str(self.envf), "--benign", str(self.alice), "--warmup", "0.05",
                             "--cooldown", "0.05", *extra], deps=deps)
        return code, out.getvalue(), err.getvalue()

    def test_completed_run_exits_0_and_prints_states_and_run_dir(self):
        deps = FakeDeps(self.base, run_s={"attacker": 0.02}, warnings=["db: not running"])
        code, out, err = self.main(deps, "--attacker", str(self.atk), "--no-canaries")
        self.assertEqual(code, 0, out + err)
        lines = out.strip().splitlines()
        self.assertIn("[experiment] ATTACK", lines)
        self.assertEqual(lines[-2], "[experiment] COMPLETED")
        run_dir = Path(lines[-1])
        self.assertEqual(Manifest.load(run_dir / "manifest.json").status, "completed")
        self.assertIn("db: not running", err)
        self.assertEqual(deps.execs, [])

    def test_failed_run_exits_1(self):
        code, out, _err = self.main(FakeDeps(self.base, fail={"deploy_env": "boom"}))
        self.assertEqual(code, 1)
        self.assertIn("[experiment] FAILED", out)

    def test_interrupt_stops_the_run(self):
        from backend.experiment import run
        deps = FakeDeps(self.base, run_s={"benign-alice": None})
        handlers = {}
        with mock.patch.object(run.signal, "signal", side_effect=lambda sig, fn: handlers.setdefault(sig, fn)):
            timer = threading.Timer(0.3, lambda: handlers[run.signal.SIGINT](run.signal.SIGINT, None))
            timer.start()
            code, out, _err = self.main(deps, "--max-duration", "30")
        self.assertEqual(code, 1)
        self.assertIn("[experiment] STOPPED", out)


if __name__ == "__main__":
    unittest.main()
