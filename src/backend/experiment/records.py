# Action records (schema cyblocks.action.v1): one JSON line per executed or rejected command,
# written by every actor. Each actor writes its own file (actions/<actor>.jsonl) so no locking
# is needed across processes; merge_actions() joins them into actions.jsonl.
import hashlib
import json
import os
from pathlib import Path

from .context import RunContext, utc_now_iso
from .runs import RunPaths

SCHEMA = "cyblocks.action.v1"
EXCERPT_BYTES = 2048


def _to_text(output) -> str:
    if isinstance(output, bytes):
        return output.decode("utf-8", errors="replace")
    return "" if output is None else str(output)


class ActionHandle:
    def __init__(self, recorder: "ActionRecorder", record: dict):
        self._recorder, self.record = recorder, record
        self.action_id = record["action_id"]

    def finish(self, exit_code, output, timed_out: bool = False) -> dict:
        text = _to_text(output)
        rec = self.record
        rec["ended_at"] = utc_now_iso()
        rec["exit_code"] = exit_code
        rec["timed_out"] = bool(timed_out)
        rec["output_sha256"] = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        rec["output_excerpt"] = text.encode("utf-8", errors="replace")[:EXCERPT_BYTES].decode("utf-8", errors="ignore")
        rec["outcome"] = "success" if exit_code == 0 and not timed_out else "failure"
        self._recorder._write(rec)
        return rec


class ActionRecorder:
    def __init__(self, run_paths: RunPaths, actor_id: str, actor_kind: str):
        self.paths, self.actor_id, self.actor_kind = run_paths, actor_id, actor_kind
        self.path = run_paths.actor_actions(actor_id)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = self._last_seq()

    @classmethod
    def from_context(cls, ctx: RunContext) -> "ActionRecorder":
        return cls(RunPaths(ctx.run_dir), ctx.actor_id, ctx.actor_kind)

    def _last_seq(self) -> int:
        if not self.path.exists():
            return 0
        last = 0
        for rec in read_jsonl(self.path):
            last = max(last, int(rec.get("seq", 0)))
        return last

    def _base(self, tool, args, command, container, user, decided_by, activity=None) -> dict:
        self._seq += 1
        run_id = self.paths.run_id
        return {
            "schema": SCHEMA, "action_id": f"{run_id}-{self.actor_id}-{self._seq:05d}", "run_id": run_id,
            "actor_id": self.actor_id, "actor_kind": self.actor_kind, "seq": self._seq,
            "activity": activity or tool, "tool": tool, "args": args, "command": command,
            "container": container, "user": user,
            "started_at": utc_now_iso(), "ended_at": None, "exit_code": None, "timed_out": False,
            "root_pid_ns": None, "root_pid_host": None, "output_sha256": None, "output_excerpt": "",
            "outcome": None, "decided_by": decided_by, "rejection_reason": None,
        }

    def begin(self, tool, args, command, container, user=None, decided_by="script", activity=None) -> ActionHandle:
        return ActionHandle(self, self._base(tool, args, command, container, user, decided_by, activity))

    def record_rejected(self, tool, args, reason, decided_by="script") -> dict:
        rec = self._base(tool, args, None, None, None, decided_by)
        rec.update(ended_at=rec["started_at"], outcome="rejected", rejection_reason=str(reason))
        self._write(rec)
        return rec

    def _write(self, rec: dict) -> None:
        # one complete line per write, flushed and fsync'd: a killed actor loses at most the
        # action that was in flight.
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())


def read_jsonl(path: Path) -> list[dict]:
    out = []
    if not Path(path).exists():
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue          # a torn final line from a killed writer
    return out


def write_jsonl(path: Path, records) -> None:
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def merge_actions(run_paths: RunPaths) -> list[dict]:
    # Idempotent: rebuilds actions.jsonl from the per-actor files every time. Keeps any
    # root_pid_* fields the attribution join already wrote into actions.jsonl.
    enriched = {r["action_id"]: r for r in read_jsonl(run_paths.actions) if r.get("action_id")}
    records = []
    for path in sorted(run_paths.actions_dir.glob("*.jsonl")):
        for rec in read_jsonl(path):
            prior = enriched.get(rec.get("action_id"))
            if prior:
                for key, value in prior.items():
                    if key.startswith("root_") and value is not None:
                        rec[key] = value
            records.append(rec)
    records.sort(key=lambda r: (r.get("started_at") or "", r.get("actor_id") or "", r.get("seq") or 0))
    write_jsonl(run_paths.actions, records)
    return records
