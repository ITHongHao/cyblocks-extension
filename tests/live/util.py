"""Helpers for the opt-in live tests (DOCKER_LIVE=1). They deploy real containers, so every
test class tears down what it created: compose down, attacker rm -f."""
import os
import subprocess
import sys
import unittest

from backend import api, common
from tests.support import load_fixture

LIVE = os.environ.get("DOCKER_LIVE") == "1"
LLM_LIVE = os.environ.get("LLM_LIVE") == "1"
requires_docker = unittest.skipUnless(LIVE, "set DOCKER_LIVE=1 to run tests that deploy containers")


def docker(*args, check=True, timeout=120):
    common.configure_docker_cli_environment()
    out = subprocess.run([common.docker_bin(), *args], capture_output=True, text=True, timeout=timeout)
    if check and out.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {out.stdout}{out.stderr}")
    return out


def _used_networks():
    import ipaddress
    used = []
    for nid in docker("network", "ls", "-q").stdout.split():
        info = docker("network", "inspect", nid, "--format",
                      "{{.Name}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}", check=False).stdout.strip()
        name, _, subnets = info.partition("|")
        if name.startswith("cyblocks_"):
            continue                      # our own leftovers are replaced by the deploy
        used += [ipaddress.ip_network(c, strict=False) for c in subnets.split() if "." in c]
    return used


def remap_cidrs(env: dict) -> dict:
    """Docker refuses a network whose range overlaps an existing one. A developer machine often
    has unrelated compose networks on 172.x, so move any colliding fixture subnet to a free
    10.210+.0.0/24 (host IPs are derived from the CIDR at compile time). Returns {old: new}."""
    import ipaddress
    used, mapping, nxt = _used_networks(), {}, 210
    for subnet in env.get("subnets", []):
        net = ipaddress.ip_network(subnet["cidr"], strict=False)
        if not any(net.overlaps(u) for u in used):
            continue
        while any(ipaddress.ip_network(f"10.{nxt}.0.0/24").overlaps(u) for u in used):
            nxt += 1
        mapping[subnet["cidr"]] = subnet["cidr"] = f"10.{nxt}.0.0/24"
        nxt += 1
    return mapping


def prefix(env: dict, subnet_name: str) -> str:
    cidr = next(s["cidr"] for s in env["subnets"] if s["name"] == subnet_name)
    return ".".join(cidr.split("/")[0].split(".")[:3])


def deploy(fixture: str, attacker: bool = False) -> dict:
    env = load_fixture(fixture)
    remap_cidrs(env)
    try:
        api.do_deploy(env)
        if attacker:
            api.do_deploy_attacker(env)
    except Exception:
        teardown(env)
        raise
    return env


def teardown(env: dict) -> None:
    try:
        api.do_quit_attacker(env)
    finally:
        api.do_quit(env)


def run_script(script, env, timeout=600):
    return subprocess.run([sys.executable, "-u", str(script)], capture_output=True, text=True,
                          timeout=timeout, env=env, cwd=common.REPO_ROOT)
