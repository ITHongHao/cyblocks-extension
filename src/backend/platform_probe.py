# Platform probe: what Docker backend and Linux kernel this machine's containers run on, and
# what it allows. Every collector runs as a container, so this is read from inside the Docker
# host (the VM on macOS/Windows), never from the laptop OS. The result is manifest.platform.
import json
import platform as py_platform
import subprocess

from backend import common
from backend.telemetry import images

PROBE_IMAGE = images()["probe"]          # pinned with the other telemetry images in telemetry/images.json
_PROBE_SCRIPT = (
    "echo kernel=$(uname -r); "
    "echo arch=$(uname -m); "
    "[ -e /sys/kernel/btf/vmlinux ] && echo btf=1 || echo btf=0; "
    "[ -d /sys/kernel/tracing ] || [ -d /sys/kernel/debug/tracing ] && echo tracefs=1 || echo tracefs=0; "
    "echo cpus=$(nproc); "
    "echo mem_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo); "
    "echo hostpid1=$(cat /proc/1/comm 2>/dev/null)"
)


def parse_probe_output(text: str) -> dict:
    kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    def as_int(key):
        try:
            return int(kv.get(key, ""))
        except ValueError:
            return 0
    return {"kernel": kv.get("kernel", ""), "arch": kv.get("arch", ""), "btf": kv.get("btf") == "1",
            "tracefs": kv.get("tracefs") == "1", "cpus": as_int("cpus"), "mem_bytes": as_int("mem_kb") * 1024}


def probe(run=None) -> dict:
    run = run or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=180))
    common.configure_docker_cli_environment()
    docker = common.docker_bin()
    resolved = common.docker_resolution()
    info = {
        "os": py_platform.system().lower(),
        "docker_backend": common.docker_backend_name(resolved.get("host", ""), resolved.get("context", "")),
        "context": resolved.get("context", ""),
        "kernel": "", "arch": "", "btf": False, "tracefs": False, "privileged": False,
        "cpus": 0, "mem_bytes": 0, "docker_version": "",
    }
    try:
        version = run([docker, "version", "--format", "{{json .Server.Version}}"])
        if version.returncode == 0:
            info["docker_version"] = json.loads(version.stdout.strip() or '""')
    except Exception as exc:
        info["error"] = f"docker version failed: {exc}"
    try:
        out = run([docker, "run", "--rm", "--privileged", "--pid=host", PROBE_IMAGE, "sh", "-c", _PROBE_SCRIPT])
    except Exception as exc:
        info["error"] = f"probe container failed: {exc}"
        return info
    if out.returncode == 0:
        info.update(parse_probe_output(out.stdout))
        info["privileged"] = True
        return info
    # privileged refused (e.g. rootless docker): retry unprivileged for the basic facts
    info["privileged_error"] = (out.stderr or out.stdout).strip()[-300:]
    try:
        plain = run([docker, "run", "--rm", PROBE_IMAGE, "sh", "-c", _PROBE_SCRIPT])
        if plain.returncode == 0:
            info.update(parse_probe_output(plain.stdout))
    except Exception:
        pass
    return info


if __name__ == "__main__":
    print(json.dumps(probe(), indent=2))
