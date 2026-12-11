# Canary actions (quality check A6): known, innocent-looking actions the orchestrator runs itself at known
# times, so the quality report can check that each one shows up exactly once in the telemetry, in the right
# container, as the right user, attributed to its action. They run like any benign action: `docker exec -u
# <user> -w /home/<user>` on the workstation of a benign actor, recorded as actor `canary` (kind benign):
#   canary-file  touch /tmp/tmp.<random>                      -> one file_write of that path
#   canary-net   curl -s -m 3 http://<peer ip>:<random port>/  -> one net_connect to a closed port
# No marker text: the only distinctive token is the random file name / port.
import secrets
import string

from . import targets
from .records import ActionRecorder

ACTOR_ID = "canary"
ACTOR_KIND = "benign"
PORT_RANGE = (20000, 60999)          # no CyBlocks service listens up here, so the port is closed
_NAME_CHARS = string.ascii_letters + string.digits


def plan(dsl: dict, project: str, graphs) -> dict | None:
    """Where the canaries run: the home workstation and user of the first benign actor whose Executor names
    both, plus the other hosts (same subnet first) a network canary may connect to. None when no benign
    actor has a workstation (canaries never run on server hosts)."""
    by_name = {h["name"]: (s, h) for s, h in targets.hosts(dsl)}
    for graph in graphs:
        for block in graph.get("blocks_on_canvas", []):
            props = block.get("properties") or {}
            host, user = (props.get("host") or "").strip(), (props.get("user") or "").strip()
            if block.get("name") != "Executor" or not host or not user or host not in by_name:
                continue
            subnet, _h = by_name[host]
            same = [h["ip"] for s, h in by_name.values() if s is subnet and h["name"] != host and h.get("ip")]
            other = [h["ip"] for s, h in by_name.values() if s is not subnet and h.get("ip")]
            return {"host": host, "user": user, "workdir": f"/home/{user}",
                    "container": targets.resolve(project, host, dsl=dsl, check_running=False),
                    "peers": same or other}
    return None


def file_action(rng) -> dict:
    path = "/tmp/tmp." + "".join(rng.choice(_NAME_CHARS) for _ in range(10))
    return {"activity": "canary-file", "tool": "touch", "args": path, "command": f"touch {path}"}


def net_action(rng, peers) -> dict | None:
    if not peers:
        return None
    args = f"-s -m 3 http://{rng.choice(peers)}:{rng.randint(*PORT_RANGE)}/"
    return {"activity": "canary-net", "tool": "curl", "args": args, "command": f"curl {args}"}


class Canaries:
    def __init__(self, run_paths, target: dict, exec_fn, rng=None):
        self.target, self.exec_fn = target, exec_fn
        self.rng = rng or secrets.SystemRandom()
        self.recorder = ActionRecorder(run_paths, ACTOR_ID, ACTOR_KIND)

    def run_round(self) -> list[dict]:
        """One file canary and one network canary; returns their action records."""
        out = []
        for action in (file_action(self.rng), net_action(self.rng, self.target["peers"])):
            if action:
                out.append(self._run(action))
        return out

    def _run(self, action) -> dict:
        t = self.target
        handle = self.recorder.begin(action["tool"], action["args"], action["command"], t["container"], t["user"],
                                     decided_by="script", activity=action["activity"])
        try:
            exit_code, output, timed_out = self.exec_fn(t["container"], action["command"], t["user"], t["workdir"])
        except Exception as exc:
            return handle.finish(None, f"executor error: {exc}", False)
        return handle.finish(exit_code, output, timed_out)
