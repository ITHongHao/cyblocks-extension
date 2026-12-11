# manifest.json (schema cyblocks.manifest.v1): the self-describing record of one run. Filled
# progressively by the orchestrator; every write is atomic (tmp file + os.replace).
import json
import os
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from backend import common
from .context import parse_iso, utc_now_iso
from .runs import RunPaths, list_runs

SCHEMA = "cyblocks.manifest.v1"
FINAL_STATUSES = ("completed", "failed", "stopped", "abandoned")


@dataclass
class Manifest:
    run_id: str
    project: str
    schema: str = SCHEMA
    started_at: str = ""
    ended_at: str = ""
    status: str = "running"
    state: str = "CREATED"
    error: str = ""
    platform: dict[str, Any] = field(default_factory=dict)
    clock: dict[str, Any] = field(default_factory=dict)
    containers: list[dict[str, Any]] = field(default_factory=list)
    networks: list[dict[str, Any]] = field(default_factory=list)
    actors: list[dict[str, Any]] = field(default_factory=list)
    schedule: dict[str, Any] = field(default_factory=dict)
    collectors: list[dict[str, Any]] = field(default_factory=list)
    telemetry: dict[str, Any] = field(default_factory=dict)       # telemetry cleanup warnings
    attribution: dict[str, Any] = field(default_factory=dict)
    canaries: dict[str, Any] = field(default_factory=dict)        # where A6 canaries ran
    warnings: list[str] = field(default_factory=list)             # deploy/actor/postprocess warnings
    state_history: list[dict[str, Any]] = field(default_factory=list)
    labels: dict[str, Any] = field(default_factory=dict)          # label counts (labels.jsonl)
    scenario: str = ""
    condition: dict[str, Any] = field(default_factory=dict)       # {attacker: fixed|adaptive|none, workload}
    scenario_result: dict[str, Any] = field(default_factory=dict) # {success, mechanism, evidence_sha256}
    replay_of: str = ""
    code_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return {"schema": data.pop("schema"), **data}

    def write(self, path: Path) -> None:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2) + "\n")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path) -> "Manifest":
        data = json.loads(path.read_text())
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def set_state(self, state: str) -> None:
        self.state = state
        self.state_history.append({"state": state, "at": utc_now_iso()})

    def actor(self, actor_id: str) -> dict[str, Any] | None:
        return next((a for a in self.actors if a.get("actor_id") == actor_id), None)

    def container_by_id(self, container_id: str) -> dict[str, Any] | None:
        if not container_id:
            return None
        for c in self.containers:
            cid = c.get("id") or ""
            if cid and (cid.startswith(container_id) or container_id.startswith(cid)):
                return c
        return None


def code_version() -> str:
    try:
        out = subprocess.run(["git", "describe", "--always", "--dirty"], cwd=common.REPO_ROOT,
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        return ""


def new_manifest(paths: RunPaths, project: str) -> Manifest:
    m = Manifest(run_id=paths.run_id, project=project, started_at=utc_now_iso(),
                 code_version=code_version())
    m.set_state("CREATED")
    return m


def mark_abandoned(base: Path | None = None, now_iso: str | None = None) -> list[str]:
    # On API startup: a manifest still "running" belongs to a process that no longer exists
    # (one experiment per API process), unless it is younger than its own max duration --
    # that one may belong to a headless CLI run that is still going.
    now = parse_iso(now_iso or utc_now_iso())
    marked = []
    for paths in list_runs(base):
        try:
            m = Manifest.load(paths.manifest)
        except Exception:
            continue
        if m.status != "running":
            continue
        sched = m.schedule or {}
        budget = (float(sched.get("max_duration_s") or 0) + float(sched.get("benign_warmup_s") or 0)
                  + float(sched.get("cooldown_s") or 0) + 600)
        try:
            age = (now - parse_iso(m.started_at)).total_seconds()
        except Exception:
            age = budget + 1
        if age > budget:
            m.status, m.ended_at = "abandoned", utc_now_iso()
            m.write(paths.manifest)
            marked.append(m.run_id)
    return marked
