"""Pre-deploy checks that turn a late, noisy `compose up` failure into one clear message."""
import ipaddress
import json
import subprocess

from backend import common


def parse_networks(inspect_json: str) -> list[tuple[str, str]]:
    """`docker network inspect` JSON -> [(network name, IPv4 subnet)]."""
    out = []
    for net in json.loads(inspect_json or "[]"):
        for cfg in (net.get("IPAM") or {}).get("Config") or []:
            subnet = cfg.get("Subnet")
            if subnet and ipaddress.ip_network(subnet, strict=False).version == 4:
                out.append((net.get("Name", "?"), subnet))
    return out


def existing_networks(docker: str) -> list[tuple[str, str]]:
    ids = subprocess.run([docker, "network", "ls", "-q"], capture_output=True, text=True, timeout=30).stdout.split()
    if not ids:
        return []
    raw = subprocess.run([docker, "network", "inspect", *ids], capture_output=True, text=True, timeout=60).stdout
    return parse_networks(raw)


def subnet_conflicts(environment: dict, existing: list[tuple[str, str]], project: str) -> list[tuple[str, str, str]]:
    """[(wanted cidr, blocking network, its subnet)] for every wanted subnet that overlaps a network
    this project does not own."""
    own_prefix = f"cyblocks_{project}_"
    others = [(n, ipaddress.ip_network(c, strict=False)) for n, c in existing if not n.startswith(own_prefix)]
    conflicts = []
    for net in environment.get("networks", []):
        for subnet in net.get("subnets", []):
            cidr = subnet.get("cidr")
            if not cidr:
                continue
            wanted = ipaddress.ip_network(cidr, strict=False)
            for name, other in others:
                if wanted.version == other.version and wanted.overlaps(other):
                    conflicts.append((cidr, name, str(other)))
    return conflicts


def conflict_message(conflicts) -> str:
    lines = [f"  {cidr} overlaps Docker network {name} ({theirs})" for cidr, name, theirs in conflicts]
    names = " ".join(sorted({name for _, name, _ in conflicts}))
    return ("Cannot deploy: a subnet in this environment overlaps an existing Docker network.\n"
            + "\n".join(lines)
            + f"\nFix: change the Subnet block's CIDR, or remove the other network if it is unused "
              f"(docker network rm {names}).")


def check_subnets(environment: dict, docker: str, project: str) -> None:
    conflicts = subnet_conflicts(environment, existing_networks(docker), project)
    if conflicts:
        raise RuntimeError(conflict_message(conflicts))
