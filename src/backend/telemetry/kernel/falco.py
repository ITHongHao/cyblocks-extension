# Kernel collector: Falco (modern eBPF) in a privileged container.
# Falco sees every container on the Docker host, so the rules are generated per run and list only
# the run's own container ids.
import re
import time
from pathlib import Path

from .. import collector_container, failure, images
from .base import RAW_PATH, KernelCollector

RULES_TEMPLATE = Path(__file__).resolve().parent / "falco_rules.yaml"
RULES_IN_CONTAINER = "/etc/cyblocks_rules.yaml"
READY_MARKER = "Opening 'syscall' source"
READY_GRACE_S = 2.0          # the probe attaches its programs right after the marker


def render_rules(container_ids) -> str:
    short = sorted({cid[:12] for cid in container_ids if cid})
    if not short:
        raise ValueError("no container ids to watch")
    # quoted: an all-digit id would otherwise be read as a YAML number
    return RULES_TEMPLATE.read_text().replace("__CY_CONTAINER_IDS__", ", ".join(f'"{c}"' for c in short))


def create_args(name: str, volume: str, image: str) -> list:
    return ["create", "--name", name, "--privileged",
            "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/var/run/docker.sock:/host/var/run/docker.sock",
            "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{volume}:/out",
            image, "falco", "-r", RULES_IN_CONTAINER,
            "-o", "json_output=true", "-o", "json_include_output_property=false", "-o", "stdout_output.enabled=false",
            "-o", "file_output.enabled=true", "-o", "file_output.keep_alive=true",
            "-o", f"file_output.filename={RAW_PATH}", "-o", "buffered_outputs=false"]


def parse_counters(text: str) -> dict:
    """Falco's shutdown summary: `Events detected: N` and `event drop detected: N occurrences`."""
    events = re.search(r"Events detected: (\d+)", text)
    drops = re.search(r"event drop detected: (\d+) occurrences", text)
    return {"events_detected": int(events.group(1)) if events else None,
            "drop_occurrences": int(drops.group(1)) if drops else None}


class FalcoCollector(KernelCollector):
    tool = "falco"

    def __init__(self, project: str, *, work_dir: Path, platform: dict | None = None, runner=None,
                 image: str | None = None, ready_timeout_s: float = 30.0, sleep=time.sleep):
        super().__init__(runner)
        self.container = collector_container(project, "falco")
        self.work_dir, self.platform = Path(work_dir), platform or {}
        self.image = image or images()["falco"]
        self.ready_timeout_s, self.sleep = ready_timeout_s, sleep
        self.started = False

    def _state(self) -> tuple[bool, str]:
        out = self.runner(["inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", self.container])
        running, _, code = out.stdout.strip().partition(" ")
        return out.returncode == 0 and running == "true", code

    def _logs(self) -> str:
        out = self.runner(["logs", self.container])
        return (out.stdout or "") + (out.stderr or "")

    def _fail(self, reason: str) -> None:
        self.runner(["rm", "-f", self.container])
        self.started = False
        self._mark("unavailable", reason)

    def start(self, out_volume: str, container_ids: list) -> None:
        if self.platform.get("privileged") is False:
            self._mark("unavailable", "privileged containers are refused by this Docker host")
            return
        rules = render_rules(container_ids)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        rules_path = self.work_dir / "falco_rules.yaml"         # kept in the run dir as provenance
        rules_path.write_text(rules)
        self.runner(["rm", "-f", self.container])
        for args in (create_args(self.container, out_volume, self.image),
                     ["cp", str(rules_path), f"{self.container}:{RULES_IN_CONTAINER}"],
                     ["start", self.container]):
            out = self.runner(args)
            if out.returncode != 0:
                self._fail(f"docker {args[0]} failed: {failure(out)}")
                return
        self.started = True
        for _ in range(max(1, int(self.ready_timeout_s / 0.5))):
            running, code = self._state()
            logs = self._logs()
            if not running:
                self._fail(f"falco exited at start (code {code or '?'}): {logs.strip()[-500:]}")
                return
            if READY_MARKER in logs:
                self.sleep(READY_GRACE_S)
                self._mark("ok")
                return
            self.sleep(0.5)
        self._fail(f"falco not ready after {self.ready_timeout_s:.0f} s: {self._logs().strip()[-500:]}")

    def stop(self) -> None:
        if not self.started:
            self.runner(["rm", "-f", self.container])
            return
        self.started = False
        running, code = self._state()
        if not running:
            self._degrade(f"falco exited early (code {code or '?'})")
        self.runner(["stop", "-t", "10", self.container])
        self._status.update(parse_counters(self._logs()))
        self.runner(["rm", "-f", self.container])
