# Telemetry: collectors that record what happens inside a run's own lab containers (packets on
# the lab bridges, docker events, kernel events). Every collector runs as a container or a
# `docker events` subprocess and writes into the run's telemetry volume. Shared helpers live here.
import json
import re
from pathlib import Path

from backend import common

PACKAGE_DIR = Path(__file__).resolve().parent
IMAGE_DIR = PACKAGE_DIR / "image"


def images() -> dict:
    return json.loads((PACKAGE_DIR / "images.json").read_text())


def docker_runner():
    """The default runner: docker args in (no binary), CompletedProcess out, never raises on failure."""
    common.configure_docker_cli_environment()
    docker = common.docker_bin()
    return lambda args: common.run([docker, *args], check=False)


def volume_name(project: str, run_id: str) -> str:
    return f"cyblocks_{project}_tel_{run_id}"


# Collector names: cyblocks_<project>__tel_<role>. Project slugs are [a-z0-9-] (common.slugify).
_COLLECTOR_RE = re.compile(r"^cyblocks_([a-z0-9-]+)__tel_[A-Za-z0-9_.-]+$")


def sweep_orphan_collectors(live_projects, runner=None) -> list[str]:
    """Remove collector containers left by a process that died without cleaning up (hard kill, a
    crash), except those of projects with an experiment still running. Returns the names removed.
    Only `cyblocks_*__tel_*` containers are touched; run volumes are kept (they hold the raw data)."""
    runner = runner or docker_runner()
    out = runner(["ps", "-a", "--filter", "name=__tel_", "--format", "{{.Names}}"])
    if getattr(out, "returncode", 1) != 0:
        return []
    removed = []
    for name in (out.stdout or "").split():
        m = _COLLECTOR_RE.match(name)
        if not m or m.group(1) in live_projects:
            continue
        if runner(["rm", "-f", name]).returncode == 0:
            removed.append(name)
    return removed


def collector_container(project: str, role: str) -> str:
    # Host containers are cyblocks_<project>_<slug>, and slugs (common.slugify, plus an optional "-<hash>")
    # never contain "_"; the "__tel_" infix keeps collector names out of that namespace, so no environment
    # host (even one named "pcap" or "falco") can ever share a name with a collector and be removed with it.
    return f"cyblocks_{project}__tel_{role}"


def failure(result) -> str:
    return ((result.stderr or "") + (result.stdout or "")).strip()[-500:]


def ensure_helper_image(runner) -> str:
    """Build the tcpdump/tshark helper image once (tag from images.json); returns the tag."""
    pinned = images()
    tag = pinned["helper"]
    if runner(["image", "inspect", tag]).returncode == 0:
        return tag
    out = runner(["build", "-t", tag, "--build-arg", f"BASE={pinned['helper_base']}", str(IMAGE_DIR)])
    if out.returncode != 0:
        raise RuntimeError(f"building {tag} failed: {failure(out)}")
    return tag


class Collector:
    """status() -> {"name", "status": "ok|unavailable|degraded", "reason", ...counters}."""
    name = ""

    def __init__(self, runner=None):
        self.runner = runner or docker_runner()
        self._status = {"name": self.name, "status": "unavailable", "reason": "not started"}

    def status(self) -> dict:
        return dict(self._status)

    def _mark(self, status: str, reason: str = "", **counters) -> None:
        self._status.update(status=status, reason=reason, **counters)

    def _degrade(self, reason: str) -> None:
        if self._status["status"] == "ok":
            self._mark("degraded", reason)
