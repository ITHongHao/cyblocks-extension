"""API smoke: see tests/live/api_smoke.py. DOCKER_LIVE=1 uv run python -m unittest tests.live.test_api_smoke -v"""
import copy
import sys
import unittest

from backend import api as backend_api
from tests.live import api_smoke
from tests.live.util import remap_cidrs, requires_docker
from tests.support import load_fixture


@requires_docker
class ApiSmokeTest(unittest.TestCase):
    def test_generate_start_status_stop(self):
        if remap_cidrs(copy.deepcopy(load_fixture("envs/benign_demo.json"))):
            self.skipTest("172.30.0.0/24 is taken on this machine; the goldens use its addresses")
        env = load_fixture("envs/benign_demo.json")
        proc, api = api_smoke.start_server()
        try:
            st = api_smoke.run_smoke(api, log=lambda m: print(m, file=sys.stderr))
        finally:
            api_smoke.stop_server(proc)
            try:
                backend_api.do_quit_attacker(env)
            finally:
                backend_api.do_quit(env)
        self.assertEqual(st["status"], "stopped")
