# Run ids and the run-directory layout. Every path of a run comes from
# RunPaths so nobody builds paths by hand.
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from backend import common

RUN_ID_RE = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")
_ACTOR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


def safe_actor_id(actor_id: str) -> str:
    if not _ACTOR_RE.fullmatch(actor_id or ""):
        raise ValueError(f"invalid actor id {actor_id!r} (letters, digits, _ . - only)")
    return actor_id


@dataclass(frozen=True)
class RunPaths:
    root: Path

    @property
    def run_id(self) -> str: return self.root.name
    @property
    def manifest(self) -> Path: return self.root / "manifest.json"
    @property
    def inputs(self) -> Path: return self.root / "inputs"
    @property
    def env_json(self) -> Path: return self.inputs / "env.json"
    @property
    def compiled(self) -> Path: return self.root / "compiled"
    @property
    def actors(self) -> Path: return self.root / "actors"
    @property
    def actions_dir(self) -> Path: return self.root / "actions"
    @property
    def actions(self) -> Path: return self.root / "actions.jsonl"
    @property
    def telemetry(self) -> Path: return self.root / "telemetry"
    @property
    def net(self) -> Path: return self.telemetry / "net"
    @property
    def kernel(self) -> Path: return self.telemetry / "kernel"
    @property
    def docker_events(self) -> Path: return self.telemetry / "docker_events.jsonl"
    @property
    def events(self) -> Path: return self.telemetry / "events.jsonl"
    @property
    def attacker_events(self) -> Path: return self.telemetry / "attacker_events.jsonl"
    @property
    def quality_json(self) -> Path: return self.root / "quality.json"
    @property
    def quality_md(self) -> Path: return self.root / "quality.md"

    def graph(self, actor_id: str) -> Path: return self.inputs / f"{safe_actor_id(actor_id)}.graph.json"
    def script(self, actor_id: str) -> Path: return self.compiled / f"{safe_actor_id(actor_id)}.py"
    def actor_log(self, actor_id: str) -> Path: return self.actors / f"{safe_actor_id(actor_id)}.log"
    def actor_actions(self, actor_id: str) -> Path: return self.actions_dir / f"{safe_actor_id(actor_id)}.jsonl"

    def subdirs(self) -> list[Path]:
        return [self.inputs, self.compiled, self.actors, self.actions_dir, self.telemetry]


def experiments_dir(project: str, base: Path | None = None) -> Path:
    return common.run_dir(project, base) / "experiments"


def create_run(project: str, base: Path | None = None, run_id: str | None = None) -> RunPaths:
    paths = RunPaths(experiments_dir(project, base) / (run_id or new_run_id()))
    paths.root.mkdir(parents=True, exist_ok=False)     # an existing run dir is a bug -> raise
    for d in paths.subdirs():
        d.mkdir()
    return paths


def list_runs(base: Path | None = None) -> list[RunPaths]:
    root = base or common.DEFAULT_RUNS_DIR
    found = [RunPaths(p.parent) for p in root.glob("*/experiments/*/manifest.json")]
    return sorted(found, key=lambda r: r.run_id, reverse=True)
