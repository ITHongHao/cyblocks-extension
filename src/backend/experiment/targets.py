# Container targeting: never guess container names. A host name is resolved through the DSL
# that was actually compiled for the project (runs/<project>/build/dsl.json).
import subprocess
from pathlib import Path

from backend import common
from backend.compiler.helpers import host_container_name

ATTACKER_ID = "attacker"


class TargetError(RuntimeError):
    pass


def load_dsl(project: str, base: Path | None = None) -> dict:
    path = common.build_dir(project, base) / "dsl.json"
    if not path.exists():
        raise TargetError(f"project {project!r} has no compiled environment ({path} missing); deploy it first")
    return common.load_json(path)


def hosts(dsl: dict) -> list[tuple[dict, dict]]:
    return [(subnet, host) for net in dsl.get("networks", []) for subnet in net.get("subnets", [])
            for host in subnet.get("hosts", [])]


def attacker_container(project: str) -> str:
    return f"cyblocks_{project}_{ATTACKER_ID}"


def is_running(container: str) -> bool:
    try:
        common.configure_docker_cli_environment()
        out = subprocess.run([common.docker_bin(), "inspect", "-f", "{{.State.Running}}", container],
                             capture_output=True, text=True, timeout=20)
    except Exception:
        return False
    return out.returncode == 0 and out.stdout.strip() == "true"


def resolve(project: str, host_name: str | None = None, *, base: Path | None = None,
            dsl: dict | None = None, check_running: bool = True, host_ip: str | None = None) -> str:
    if not project:
        raise TargetError("no project given: set the Executor's project/container property or run "
                          "inside an experiment (CYBLOCKS_PROJECT)")
    if not host_name:
        name = attacker_container(project)
    else:
        dsl = dsl or load_dsl(project, base)
        matches = [h for _s, h in hosts(dsl) if h["name"] == host_name]
        if host_ip:
            matches = [h for h in matches if h.get("ip") == host_ip]
        if not matches:
            known = sorted({h["name"] for _s, h in hosts(dsl)})
            raise TargetError(f"host {host_name!r} is not in project {project!r} (hosts: {known})")
        if len(matches) > 1:
            raise TargetError(f"host name {host_name!r} is used by {len(matches)} hosts in project "
                              f"{project!r}; give the Executor an explicit container")
        name = host_container_name(dsl, matches[0])
    if check_running and not is_running(name):
        raise TargetError(f"container {name} is not running (is the environment deployed?)")
    return name
