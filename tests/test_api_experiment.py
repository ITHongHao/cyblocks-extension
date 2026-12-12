"""API routes for experiments and benign generation: handlers called directly with the orchestrator's
fake deps, plus one real HTTP round trip on an ephemeral localhost port. No Docker."""
import json
import os
import signal
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from backend import api
from backend.experiment import orchestrator
from tests.support import load_fixture
from tests.test_benign_generator import unbind
from tests.test_orchestrator import FAST, FakeDeps, attacker, benign


class ApiExperimentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.env = load_fixture("envs/benign_demo.json")
        self.deps = FakeDeps(self.base, run_s={"attacker": 0.05, "benign-alice": None, "benign-carol": None})
        patch = mock.patch.object(api, "_experiment_deps", self.deps)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(orchestrator._reset_registry)

    def start(self, **extra):
        body = {"env": self.env, "attacker": attacker(), "schedule": FAST,
                "benign": [{"graph": benign("alice", "workstation-1")},
                           {"actor_id": "benign-carol", "graph": benign("carol", "workstation-2", False)}]}
        body.update(extra)
        return api.do_experiment_start(body)

    def finish(self, run_id):
        orchestrator.stop(run_id, wait=True, timeout=20)

    def test_start_returns_run_id_and_dir(self):
        res = self.start()
        self.addCleanup(self.finish, res["run_id"])
        self.assertEqual(set(res), {"run_id", "run_dir"})
        self.assertTrue(Path(res["run_dir"]).is_dir())
        self.assertTrue(res["run_dir"].endswith(res["run_id"]))

    def test_second_start_is_a_clear_error(self):
        res = self.start()
        self.addCleanup(self.finish, res["run_id"])
        with self.assertRaisesRegex(RuntimeError, "still running"):
            self.start()

    def test_start_without_env_or_actors_errors(self):
        with self.assertRaises(ValueError):
            api.do_experiment_start({"benign": []})
        with self.assertRaises(ValueError):
            api.do_experiment_start({"env": self.env})

    def test_status_shape_and_cursor_contract(self):
        res = self.start()
        self.addCleanup(self.finish, res["run_id"])
        st = api.do_experiment_status({"run_id": res["run_id"], "cursors": {"benign-alice": 3}})
        self.assertEqual(set(st), {"run_id", "state", "status", "actors", "manifest_summary", "run_dir"})
        self.assertEqual(set(st["actors"]), {"benign-alice", "benign-carol", "attacker"})
        for actor in st["actors"].values():
            self.assertEqual(set(actor), {"lines", "cursor", "done", "returncode"})
        self.assertEqual(st["manifest_summary"]["run_id"], res["run_id"])
        self.assertEqual(st["run_dir"], res["run_dir"])

    def test_status_before_actor_starts_echoes_cursor(self):
        res = self.start(schedule={"benign_warmup_s": 30, "cooldown_s": 0.05, "max_duration_s": 5})
        self.addCleanup(self.finish, res["run_id"])
        st = api.do_experiment_status({"run_id": res["run_id"], "cursors": {"attacker": 7}})
        self.assertEqual(st["actors"]["attacker"],
                         {"lines": [], "cursor": 7, "done": False, "returncode": None})

    def test_status_unknown_run(self):
        with self.assertRaisesRegex(KeyError, "unknown experiment"):
            api.do_experiment_status({"run_id": "nope"})

    def test_stop_ends_stopped(self):
        res = self.start()
        out = api.do_experiment_stop({"run_id": res["run_id"]})
        self.assertEqual(out["run_id"], res["run_id"])
        orchestrator.get(res["run_id"]).wait(20)
        st = api.do_experiment_status({"run_id": res["run_id"]})
        self.assertEqual((st["state"], st["status"]), ("STOPPED", "stopped"))
        with self.assertRaises(KeyError):
            api.do_experiment_stop({"run_id": "nope"})

    def start_live(self):
        """Start a run and wait until its collectors and actors are up (the state a graceful API stop meets)."""
        res = self.start()
        exp = orchestrator.get(res["run_id"])
        deadline = time.monotonic() + 10
        while exp.state not in ("BENIGN_WARMUP", "ATTACK") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIsNotNone(self.deps.telemetry_mgr)
        return exp

    def test_stop_live_experiment_cleans_up_the_running_run(self):
        self.assertIsNone(api.stop_live_experiment(timeout=5))          # nothing running: no-op
        live = self.start_live()
        with mock.patch("builtins.print"):
            exp = api.stop_live_experiment(timeout=20)
        self.assertIs(exp, live)
        self.assertTrue(exp.done)
        self.assertEqual((exp.state, exp.status), ("STOPPED", "stopped"))
        self.assertGreaterEqual(self.deps.telemetry_mgr.stops, 1)      # collectors torn down
        self.assertTrue(all(j.done for j in self.deps.jobs.values()))   # no actor left running
        self.assertIsNone(api.stop_live_experiment(timeout=5))          # already ended: left as it is

    def main_interrupted(self, interrupt):
        """Run api.main with a fake server whose serve_forever calls `interrupt(handlers)`."""
        exp = self.start_live()
        handlers = {}
        server = mock.MagicMock()
        server.serve_forever.side_effect = lambda: interrupt(handlers)
        with mock.patch.object(api, "ThreadingHTTPServer", return_value=server), \
                mock.patch("backend.experiment.manifest.mark_abandoned"), \
                mock.patch.object(api, "sweep_leftover_collectors"), \
                mock.patch.object(api, "API_TOKEN", None), \
                mock.patch("signal.signal", side_effect=lambda sig, fn: handlers.setdefault(sig, fn)), \
                mock.patch("builtins.print"):
            api.main(["--port", "0"])
        server.server_close.assert_called_once()
        self.assertTrue(exp.done)
        self.assertEqual(exp.status, "stopped")
        self.assertGreaterEqual(self.deps.telemetry_mgr.stops, 1)
        return handlers

    def test_main_ctrl_c_stops_the_live_experiment(self):
        def ctrl_c(_handlers):
            raise KeyboardInterrupt
        self.main_interrupted(ctrl_c)

    def test_main_sigterm_takes_the_same_clean_path(self):
        def sigterm(handlers):                                   # what the installed handler does on SIGTERM
            handlers[signal.SIGTERM](signal.SIGTERM, None)
        handlers = self.main_interrupted(sigterm)
        self.assertIs(handlers[signal.SIGTERM], api._sigterm_to_interrupt)

    def test_input_goes_to_the_actor_as_json(self):
        res = self.start()
        self.addCleanup(self.finish, res["run_id"])
        exp = orchestrator.get(res["run_id"])
        sent = []
        with mock.patch.object(type(exp), "send_input", lambda s, a, o: sent.append((a, o))):
            self.assertEqual(api.do_experiment_input(
                {"run_id": res["run_id"], "actor_id": "benign-alice", "value": " override ", "text": " go "}),
                {"ok": True})
        self.assertEqual(sent, [("benign-alice", {"decision": "override", "text": "go"})])
        with self.assertRaises(KeyError):
            api.do_experiment_input({"run_id": "nope", "actor_id": "x", "value": "continue"})

    def test_runs_listing(self):
        res = self.start()
        self.addCleanup(self.finish, res["run_id"])
        with mock.patch.object(api, "_runs_base", self.base):
            runs = api.do_experiment_runs()
        self.assertEqual([r["run_id"] for r in runs], [res["run_id"]])
        self.assertEqual(set(runs[0]), {"run_id", "project", "state", "status", "started_at", "ended_at", "run_dir"})
        self.assertEqual(runs[0]["project"], "office-demo")

    def test_generate_benign_does_not_edit_env_by_default(self):
        env = load_fixture("envs/benign_demo.json")
        res = api.do_generate_benign({"env": env, "level": "limited", "seed": 42})
        self.assertEqual(set(res), {"graphs", "needs_workstation", "env", "generator_version"})
        self.assertTrue(res["graphs"])
        self.assertEqual(res["env"], env)

    def test_generate_benign_workstation_proposal_and_add(self):
        env = unbind(load_fixture("envs/benign_demo.json"), "carol", "workstation-2")
        res = api.do_generate_benign({"env": env, "level": "limited", "seed": 1})
        self.assertTrue(res["needs_workstation"])
        self.assertEqual(res["env"], env)                       # untouched without the flag
        added = api.do_generate_benign({"env": env, "level": "limited", "seed": 1, "add_workstation": True})
        self.assertIsNone(added["needs_workstation"])
        self.assertNotEqual(added["env"], env)
        self.assertTrue(added["graphs"])

    def test_generate_benign_bad_level(self):
        with self.assertRaises(ValueError):
            api.do_generate_benign({"env": self.env, "level": "wild"})


class QuietHandler(api.Handler):
    def log_message(self, *args):
        pass


class HttpRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def call(self, path, body=None, headers=None, content_type="application/json"):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data,
                                     method="GET" if body is None else "POST")
        if body is not None and content_type:
            req.add_header("Content-Type", content_type)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_runs_route_is_a_get_and_old_routes_still_work(self):
        code, body = self.call("/experiment/runs")
        self.assertEqual(code, 200)
        self.assertIsInstance(body, list)
        self.assertEqual(self.call("/health"), (200, {"status": "ok"}))

    def test_error_shape(self):
        code, body = self.call("/experiment/status", {"run_id": "nope"})
        self.assertEqual(code, 500)
        self.assertIn("unknown experiment", body["error"])
        self.assertNotIn("traceback", body)          # stays in the API's terminal

    def test_generate_over_http(self):
        code, body = self.call("/generate-benign", {"env": load_fixture("envs/benign_demo.json")})
        self.assertEqual(code, 200)
        self.assertTrue(body["graphs"])

    def test_local_ide_origin_is_allowed_and_echoed(self):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/health",
                                     headers={"Origin": "http://localhost:5173"})
        with urllib.request.urlopen(req, timeout=10) as r:
            self.assertEqual(r.headers["Access-Control-Allow-Origin"], "http://localhost:5173")

    def test_foreign_origin_is_refused(self):
        for origin in ("https://evil.example", "http://localhost.evil.example:5173", "null"):
            code, _ = self.call("/generate-benign", {"env": {}}, headers={"Origin": origin})
            self.assertEqual(code, 403, origin)
            code, _ = self.call("/experiment/runs", headers={"Origin": origin})
            self.assertEqual(code, 403, origin)

    def test_rebound_host_is_refused(self):
        code, _ = self.call("/experiment/runs", headers={"Host": f"evil.example:{self.port}"})
        self.assertEqual(code, 403)

    def test_non_json_post_is_refused(self):
        # a cross-site form or text/plain fetch is a "simple" request that skips the CORS preflight
        code, _ = self.call("/experiment/stop", {"run_id": "x"}, content_type="text/plain")
        self.assertEqual(code, 415)

    def test_origin_and_host_parsing(self):
        for ok in (None, "http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173"):
            self.assertTrue(api.origin_allowed(ok), ok)
        for bad in ("null", "http://evil.example", "http://127.0.0.1.evil.example", "file://", "",
                    "http://localhost:3000", "http://localhost"):      # other local pages are not the IDE
            self.assertFalse(api.origin_allowed(bad), bad)
        with mock.patch.dict(os.environ, {"CYBLOCKS_UI_PORTS": "3000"}):
            self.assertTrue(api.origin_allowed("http://localhost:3000"))
            self.assertFalse(api.origin_allowed("http://localhost:5173"))
        self.assertTrue(api.host_allowed("127.0.0.1:8000"))
        self.assertTrue(api.host_allowed("[::1]:8000"))
        self.assertFalse(api.host_allowed("attacker.example:8000"))
        self.assertFalse(api.host_allowed(None))


if __name__ == "__main__":
    unittest.main()
