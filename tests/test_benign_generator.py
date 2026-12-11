"""Benign-user generator on the office demo env. No Docker, no network.

Golden files (the `attack` shape, seed 42) are regenerated ONLY with these one-liners, from the repo root:
    uv run python -m backend.benign.generator --env tests/fixtures/envs/benign_demo.json --level limited --user alice --attack > tests/fixtures/graphs/benign_scripted_alice.json
    uv run python -m backend.benign.generator --env tests/fixtures/envs/benign_demo.json --level realistic --user bob --attack > tests/fixtures/graphs/benign_llm_bob.json
"""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from backend.attack import mapper
from backend.benign import generator
from backend.compiler.dsl import to_dsl
from backend.tools import registry
from backend.tools.registry import ToolContext
from tests.support import FIXTURES, load_fixture

ALL_BENIGN = set(registry.names("benign"))
LOCAL = {"edit-file", "read-file", "list-dir", "run-script", "archive"}


def blocks(graph, name):
    return [b for b in graph["attack"]["blocks_on_canvas"] if b["name"] == name]


def one(graph, name):
    found = blocks(graph, name)
    assert len(found) == 1, (name, found)
    return found[0]


def by_user(result):
    return {g["user"]: g for g in result["graphs"]}


def script_steps(graph):
    return json.loads(one(graph, "Human")["properties"]["steps"])


def tools_of(graph):
    return {b["properties"]["tool"] for b in blocks(graph, "Action")}


def unbind(env, user, host):
    env = copy.deepcopy(env)
    env["connections"] = [c for c in env["connections"]
                          if not (c["from"] == user and c["to"] == host and c["fromType"] == "User")]
    return env


class GoldenTest(unittest.TestCase):
    def setUp(self):
        self.env = load_fixture("envs/benign_demo.json")

    def test_scripted_alice_golden_byte_identical(self):
        g = by_user(generator.generate(self.env, "limited", 42, users=["alice"]))["alice"]
        golden = (FIXTURES / "graphs" / "benign_scripted_alice.json").read_text()
        self.assertEqual(generator.dumps(g["attack"]), golden)

    def test_llm_bob_golden_byte_identical(self):
        g = by_user(generator.generate(self.env, "realistic", 42, users=["bob"]))["bob"]
        golden = (FIXTURES / "graphs" / "benign_llm_bob.json").read_text()
        self.assertEqual(generator.dumps(g["attack"]), golden)


class DeterminismTest(unittest.TestCase):
    def setUp(self):
        self.env = load_fixture("envs/benign_demo.json")

    def test_equal_inputs_byte_identical(self):
        for level in ("limited", "realistic"):
            a = generator.dumps(generator.generate(self.env, level, 7))
            b = generator.dumps(generator.generate(copy.deepcopy(self.env), level, 7))
            self.assertEqual(a, b)

    def test_flat_and_dsl_input_give_same_graphs(self):
        flat = generator.generate(self.env, "limited", 42)["graphs"]
        dsl = generator.generate(to_dsl(self.env), "limited", 42)["graphs"]
        self.assertEqual(generator.dumps(flat), generator.dumps(dsl))

    def test_different_seeds_differ(self):
        a = by_user(generator.generate(self.env, "limited", 42))["alice"]
        b = by_user(generator.generate(self.env, "limited", 43))["alice"]
        self.assertNotEqual(script_steps(a), script_steps(b))
        self.assertNotEqual(one(a, "Human")["id"], one(b, "Human")["id"])

    def test_user_filter_does_not_change_other_graphs(self):
        full = by_user(generator.generate(self.env, "realistic", 42))
        only = by_user(generator.generate(self.env, "realistic", 42, users=["bob"]))
        self.assertEqual(list(only), ["bob"])
        self.assertEqual(generator.dumps(full["bob"]), generator.dumps(only["bob"]))

    def test_unknown_level_or_user_rejected(self):
        with self.assertRaises(ValueError):
            generator.generate(self.env, "chaotic")
        with self.assertRaises(ValueError):
            generator.generate(self.env, users=["mallory"])


class GraphShapeTest(unittest.TestCase):
    def setUp(self):
        self.env = load_fixture("envs/benign_demo.json")
        self.limited = by_user(generator.generate(self.env, "limited", 42))
        self.realistic = by_user(generator.generate(self.env, "realistic", 42))

    def test_one_graph_per_user_with_home_host(self):
        self.assertEqual(list(self.limited), ["alice", "bob", "carol"])
        res = generator.generate(self.env)
        self.assertIsNone(res["needs_workstation"])
        self.assertEqual(res["generator_version"], "1")
        self.assertIs(res["env"], self.env)
        homes = {u: g["host"] for u, g in self.limited.items()}
        self.assertEqual(homes, {"alice": "workstation-1", "bob": "workstation-1", "carol": "workstation-2"})
        for user, g in self.limited.items():
            self.assertEqual((g["actor_id"], g["level"]), (f"benign-{user}", "limited"))
            self.assertEqual(g["attack"]["generator"]["version"], "1")

    def test_executor_and_actions_carry_host_and_user(self):
        for graphs in (self.limited, self.realistic):
            for user, g in graphs.items():
                ex = one(g, "Executor")["properties"]
                self.assertEqual((ex["host"], ex["user"]), (g["host"], user))
                for action in blocks(g, "Action"):
                    self.assertEqual(action["properties"]["user"], user)

    def test_limited_is_script_mode(self):
        g = self.limited["alice"]
        human = one(g, "Human")["properties"]
        self.assertEqual(human["mode"], "Script")
        steps = script_steps(g)
        self.assertEqual(len(steps), 20)
        self.assertEqual(steps[0]["tool"], "list-dir")
        self.assertEqual(steps[0]["args"], "/home/alice")
        self.assertTrue(all(s["delay_s"] > 0 for s in steps))
        self.assertFalse(blocks(g, "LLM"))
        # every allowed tool is exercised at least once
        self.assertEqual({s["tool"] for s in steps}, tools_of(g))

    def test_realistic_is_llm_with_persona_and_blank_endpoint(self):
        g = self.realistic["bob"]
        llm = one(g, "LLM")["properties"]
        for key in ("provider", "baseUrl", "model", "apiKey"):
            self.assertEqual(llm[key], "")
        self.assertFalse(blocks(g, "Human"))
        prompt = one(g, "Parameter")["properties"]["instruction"]
        self.assertIn("Your name is bob", prompt)
        self.assertIn("bob / bob-Pass1", prompt)          # credentials of his own accounts
        self.assertIn("172.30.0.13", prompt)               # fileserver
        self.assertIn("tables company.employees, company.orders", prompt)   # names as the queries need them
        self.assertNotIn("carol-Pass1", prompt)
        self.assertNotIn("alice-Pass1", prompt)
        self.assertNotIn("ftp", prompt.lower())

    def test_admin_gets_admin_persona(self):
        self.assertEqual(one(self.realistic["carol"], "Parameter")["properties"]["role"], "Admin")
        for u in ("alice", "bob"):
            self.assertIn(one(self.realistic[u], "Parameter")["properties"]["role"],
                          ("Developer", "Analyst", "BenignUser"))

    def test_attack_matches_canvas_and_compiles(self):
        for g in (self.limited["alice"], self.realistic["bob"]):
            attack, canvas = g["attack"], g["canvas"]
            self.assertEqual(generator.build_attack_from(canvas, attack["name"], attack["generator"]), attack)
            self.assertEqual({n["id"] for n in canvas["nodes"]}, {b["id"] for b in attack["blocks_on_canvas"]})
            agent = next(b for b in attack["blocks_on_canvas"] if b["name"] in ("Human", "LLM"))
            choice = one(g, "Choice")
            self.assertIn({"from": choice["id"], "to": agent["id"], "access": "write"}, attack["data_connections"])
            labels = {(c["from"], c["label"]) for c in attack["control_connections"]}
            self.assertIn((agent["id"], "done"), labels)
            with tempfile.TemporaryDirectory() as tmp:
                out = mapper.run_mapper(Path(tmp) / "a.py", attack)
                compile(Path(out).read_text(), out, "exec")


class ToolFilteringTest(unittest.TestCase):
    def setUp(self):
        self.env = load_fixture("envs/benign_demo.json")

    def test_tools_follow_reachable_services_and_accounts(self):
        graphs = by_user(generator.generate(self.env, "limited", 42))
        self.assertEqual(tools_of(graphs["alice"]), ALL_BENIGN)
        # carol has no account on db -> no db-query; nobody gets an FTP tool
        self.assertEqual(tools_of(graphs["carol"]), ALL_BENIGN - {"db-query"})

    def test_no_web_server_no_browse(self):
        env = copy.deepcopy(self.env)
        env["connections"] = [c for c in env["connections"] if c["from"] != "intranet-web"]
        alice = by_user(generator.generate(env, "limited", 42))["alice"]
        self.assertEqual(tools_of(alice), ALL_BENIGN - {"browse", "download"})

    def test_browse_on_a_non_80_port_carries_the_port(self):
        env = copy.deepcopy(self.env)
        for svc in env["services"]:
            if svc["name"] == "intranet-web":
                svc["port"] = "8080"
        dsl = to_dsl(env)
        seen = 0
        for seed in (1, 42, 99):
            for g in generator.generate(env, "limited", seed)["graphs"]:
                ctx = ToolContext(dsl=dsl, user=g["user"])
                for step in script_steps(g):
                    if step["tool"] != "browse":
                        continue
                    seen += 1
                    self.assertTrue(step["args"].split()[0].endswith(":8080"), step)
                    out = registry.construct("browse", step["args"], ctx)
                    self.assertTrue(out["ok"], out)
                    self.assertIn(":8080/", out["command"])
        self.assertTrue(seen)

    def test_download_on_a_non_80_port_carries_the_port(self):
        env = copy.deepcopy(self.env)
        for svc in env["services"]:
            if svc["name"] == "intranet-web":
                svc["port"] = "8080"
        dsl = to_dsl(env)
        seen = 0
        for seed in range(1, 40):
            for g in generator.generate(env, "limited", seed)["graphs"]:
                ctx = ToolContext(dsl=dsl, user=g["user"])
                for step in script_steps(g):
                    if step["tool"] != "download":
                        continue
                    seen += 1
                    self.assertRegex(step["args"], r"^http://[0-9.]+:8080/", step)
                    out = registry.construct("download", step["args"], ctx)
                    self.assertTrue(out["ok"], out)
        self.assertTrue(seen)

    def test_browse_on_port_80_stays_bare(self):
        for g in generator.generate(self.env, "limited", 42)["graphs"]:
            for step in script_steps(g):
                if step["tool"] == "browse":
                    self.assertNotIn(":", step["args"].split()[0], step)

    def test_server_on_unrouted_subnet_unreachable(self):
        env = copy.deepcopy(self.env)
        env["subnets"].append({"name": "vault", "cidr": "172.31.0.0/24"})
        for c in env["connections"]:
            if c["fromType"] == "Subnet" and c["to"] == "db":
                c["from"] = "vault"
        alice = by_user(generator.generate(env, "limited", 42))["alice"]
        self.assertNotIn("db-query", tools_of(alice))
        # one router hop makes it reachable again
        env["routers"].append({"name": "r1", "image": "ubuntu:22.04"})
        env["connections"] += [
            {"from": "r1", "to": "office", "fromType": "Router", "toType": "Subnet", "kind": "topology"},
            {"from": "r1", "to": "vault", "fromType": "Router", "toType": "Subnet", "kind": "topology"}]
        alice = by_user(generator.generate(env, "limited", 42))["alice"]
        self.assertIn("db-query", tools_of(alice))

    def test_every_scripted_step_constructs(self):
        for seed in (1, 42, 99):
            res = generator.generate(self.env, "limited", seed)
            dsl = to_dsl(self.env)
            for g in res["graphs"]:
                ctx = ToolContext(dsl=dsl, user=g["user"])
                for step in script_steps(g):
                    out = registry.construct(step["tool"], step["args"], ctx)
                    self.assertTrue(out["ok"], (g["user"], seed, step, out))
                    self.assertNotIn("secret", step["args"])
                    self.assertNotIn("ftp", step["args"])


class WorkstationProposalTest(unittest.TestCase):
    def setUp(self):
        self.env = unbind(load_fixture("envs/benign_demo.json"), "carol", "workstation-2")

    def test_proposal_without_editing_env(self):
        before = copy.deepcopy(self.env)
        res = generator.generate(self.env, "limited", 42)
        self.assertEqual(res["env"], before)
        self.assertEqual(sorted(by_user(res)), ["alice", "bob"])
        self.assertEqual(len(res["needs_workstation"]), 1)
        prop = res["needs_workstation"][0]
        self.assertEqual((prop["user"], prop["subnet"], prop["services"]), ("carol", "office", ["user-tools"]))
        self.assertTrue(prop["host"])

    def test_add_workstation_edits_returned_env(self):
        before = copy.deepcopy(self.env)
        res = generator.generate(self.env, "limited", 42, add_workstation=True)
        self.assertEqual(self.env, before)                 # the caller's env is not mutated
        self.assertIsNone(res["needs_workstation"])
        carol = by_user(res)["carol"]
        host = carol["host"]
        env = res["env"]
        self.assertIn(host, [h["name"] for h in env["hosts"]])
        conns = {(c["from"], c["to"]) for c in env["connections"]}
        self.assertTrue({("office", host), ("user-tools", host), ("carol", host)} <= conns)
        again = generator.generate(env, "limited", 42)
        self.assertIsNone(again["needs_workstation"])
        self.assertEqual(by_user(again)["carol"]["host"], host)

    def test_add_workstation_on_dsl_input(self):
        res = generator.generate(to_dsl(self.env), "limited", 42, add_workstation=True)
        self.assertIsNone(res["needs_workstation"])
        host = by_user(res)["carol"]["host"]
        office = res["env"]["networks"][0]["subnets"][0]
        added = next(h for h in office["hosts"] if h["name"] == host)
        self.assertEqual(added["ip"], "172.30.0.15")


if __name__ == "__main__":
    unittest.main()
