"""Optional network isolation: with CYBLOCKS_ISOLATE_NETWORKS=1 every environment network is `internal`,
so containers have no route to the internet and none to the host (host.docker.internal). Off by
default so existing experiments keep their conditions."""
import json
import unittest
from pathlib import Path
from unittest import mock

from backend.compiler.compose import build_compose
from backend.compiler.dsl import to_dsl

ENV = json.loads((Path(__file__).parents[1] / "src/backend/scenarios/web_exec/env.canvas.json").read_text())


class IsolationTest(unittest.TestCase):
    def networks(self, env_vars):
        with mock.patch.dict("os.environ", env_vars, clear=False):
            compose, _ = build_compose(to_dsl(ENV))
        return compose["networks"]

    def test_default_networks_are_not_internal(self):
        nets = self.networks({"CYBLOCKS_ISOLATE_NETWORKS": ""})
        self.assertTrue(nets)
        self.assertFalse(any(n.get("internal") for n in nets.values()))

    def test_isolation_makes_every_network_internal(self):
        nets = self.networks({"CYBLOCKS_ISOLATE_NETWORKS": "1"})
        self.assertTrue(all(n.get("internal") is True for n in nets.values()))
        self.assertTrue(all("ipam" in n for n in nets.values()))     # addressing is unchanged


if __name__ == "__main__":
    unittest.main()
