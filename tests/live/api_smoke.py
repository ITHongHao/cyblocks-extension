"""API smoke: drive the experiment routes over real HTTP on the office demo.
Starts the API on a free port, POST /generate-benign (limited), /experiment/start (scripted attacker + 2 benign,
short schedule), polls /experiment/status until actor lines arrive, /experiment/stop, asserts the final status
is `stopped` and nothing is left running. Always stops the API server it started.
Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_api_smoke -v
    uv run python -m tests.live.api_smoke          # as a script (deploys real containers)
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

from backend import common
from tests.live.test_s5_experiment import ATTACKER_STEPS, leftovers
from tests.support import FIXTURES, load_fixture, scripted_graph

TOKEN = "api-smoke-token"
SCHEDULE = {"benign_warmup_s": 20, "cooldown_s": 8, "max_duration_s": 180}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Api:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"

    def call(self, path, body=None, timeout=300):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method="GET" if body is None else "POST",
                                     headers={"Authorization": f"Bearer {TOKEN}",
                                              **({} if body is None else {"Content-Type": "application/json"})})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())


def start_server():
    port = free_port()
    env = dict(os.environ, CYBLOCKS_DELAY_SCALE="0.02", PYTHONUNBUFFERED="1", CYBLOCKS_API_TOKEN=TOKEN)
    proc = subprocess.Popen([sys.executable, "-m", "backend.api", "--port", str(port)], cwd=common.REPO_ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    api = Api(port)
    for _ in range(60):
        try:
            if api.call("/health", timeout=2) == {"status": "ok"}:
                return proc, api
        except Exception:
            time.sleep(0.5)
    proc.kill()
    raise RuntimeError("API server did not come up")


def stop_server(proc):
    proc.terminate()
    try:
        proc.wait(15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_smoke(api: Api, log=print) -> dict:
    env = load_fixture("envs/benign_demo.json")
    unchanged = json.dumps(env, sort_keys=True)
    gen = api.call("/generate-benign", {"env": env, "level": "limited", "seed": 42, "steps": 10})
    assert gen["graphs"] and json.dumps(gen["env"], sort_keys=True) == unchanged, "generate-benign edited the env"
    by_user = {g["attack"]["generator"]["user"]: g["attack"] for g in gen["graphs"]}
    log(f"[smoke] generated graphs for {sorted(by_user)}")
    started = api.call("/experiment/start", {
        "env": env, "schedule": SCHEDULE,
        "attacker": scripted_graph(ATTACKER_STEPS, ["curl"], name="scripted-attacker"),
        "benign": [{"graph": json.loads((FIXTURES / "graphs" / "benign_scripted_alice.json").read_text())},
                   {"graph": by_user["carol"]}]})
    run_id = started["run_id"]
    log(f"[smoke] started {run_id}")
    try:
        try:
            api.call("/experiment/start", {"env": env, "benign": [by_user["carol"]]})
            raise AssertionError("a second experiment was accepted")
        except urllib.error.HTTPError as e:
            assert e.code == 409 and "still running" in json.loads(e.read())["error"]
        cursors, seen, deadline, st = {}, {}, time.time() + 600, None
        while time.time() < deadline:
            st = api.call("/experiment/status", {"run_id": run_id, "cursors": cursors})
            for actor, info in st["actors"].items():
                cursors[actor] = info["cursor"]
                seen.setdefault(actor, []).extend(info["lines"])
            if any(seen.values()) or st["status"] != "running":
                break
            time.sleep(1)
        assert any(seen.values()), f"no actor lines arrived (state {st['state']})"
        log(f"[smoke] lines from {[a for a, l in seen.items() if l]} while {st['state']}")
        assert api.call("/experiment/stop", {"run_id": run_id})["run_id"] == run_id
    except BaseException:
        try:
            api.call("/experiment/stop", {"run_id": run_id})
        except Exception:
            pass
        raise
    deadline = time.time() + 600
    while time.time() < deadline:
        st = api.call("/experiment/status", {"run_id": run_id, "cursors": cursors})
        if st["status"] != "running":
            break
        time.sleep(1)
    assert (st["state"], st["status"]) == ("STOPPED", "stopped"), (st["state"], st["status"])
    runs = api.call("/experiment/runs")
    assert any(r["run_id"] == run_id and r["status"] == "stopped" for r in runs)
    left = leftovers(st["run_dir"])
    assert left == {"collectors": [], "volumes": [], "actor_processes": []}, left
    log(f"[smoke] final {st['state']}/{st['status']}, nothing left running")
    return st


def main() -> int:
    proc, api = start_server()
    try:
        run_smoke(api)
    finally:
        stop_server(proc)
        from backend import api as backend_api
        try:
            backend_api.do_quit_attacker(load_fixture("envs/benign_demo.json"))
        finally:
            backend_api.do_quit(load_fixture("envs/benign_demo.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
