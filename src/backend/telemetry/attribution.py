# Root-PID attribution: join each recorded action to the process that executed it. No marker is
# placed in command lines; the match uses only the container, the exact command
# (`sh -c <command>`, or `bash -lc <command>` for the Human Executor), the time window and the parent (the runtime's exec session).
from collections import defaultdict
from pathlib import Path

from backend.attack.blocks.exec_util import EXEC_SHELLS
from backend.experiment.context import ns_from_iso
from backend.experiment.records import merge_actions, read_jsonl, write_jsonl

WINDOW_BEFORE_NS = 1_000_000_000          # started_at - 1 s
WINDOW_AFTER_NS = 5_000_000_000           # started_at + 5 s
GRACE_NS = 2_000_000_000                  # descendants: until ended_at + 2 s
TIE_MARGIN_NS = 50_000_000                # candidates this close to the best one tie -> ambiguous
RUNTIME_PARENTS = ("runc", "docker-runc")           # exact names; plus anything starting with containerd-shim
_FLAGS = ("root_pid_unresolved", "root_pid_ambiguous", "root_pid_candidates", "root_exec_ref")


def _kernel_events(run_paths) -> list:
    events = []
    for path in (run_paths.events, run_paths.attacker_events):
        events += [e for e in read_jsonl(path) if e.get("source") == "kernel" and e.get("ts")]
    for e in events:
        e["_ns"] = ns_from_iso(e["ts"])
    events.sort(key=lambda e: e["_ns"])
    return events


def _is_session_root(event: dict, known_pids: set) -> bool:
    """The exec was started by the container runtime (`docker exec`), not by a process in the container."""
    pname = event.get("pname")
    if pname:
        return pname in RUNTIME_PARENTS or pname.startswith("containerd-shim")
    return event.get("ppid_host") not in known_pids


def _runs_command(event: dict, command: str) -> bool:
    argv = event.get("argv") or []
    return len(argv) == 3 and tuple(argv[:2]) in EXEC_SHELLS and argv[2].strip() == command.strip()


def _candidates(execs: list, known_pids: set, command: str, started: int, claimed: set) -> list:
    """Matching root execs inside the window, nearest first, one per pid; execs already claimed are skipped."""
    found = {}
    for e in execs:
        if not (started - WINDOW_BEFORE_NS <= e["_ns"] <= started + WINDOW_AFTER_NS):
            continue
        if e["raw_ref"] in claimed:
            continue
        if _runs_command(e, command) and _is_session_root(e, known_pids) and e["pid_host"] not in found:
            found[e["pid_host"]] = e
    return sorted(found.values(), key=lambda e: abs(e["_ns"] - started))


def _descendants(events: list, root: dict, lo: int, hi: int) -> list:
    tree = {root["pid_host"]}
    for e in events:                                  # time order: a child is seen after its parent
        if e["_ns"] < lo or e["_ns"] > hi:
            continue
        if e.get("ppid_host") in tree and e.get("pid_host") is not None:
            tree.add(e["pid_host"])
    return sorted(tree)


def attribute_run(run_paths, manifest) -> dict:
    """Fill root_pid_host / root_pid_ns / root_exec_ref on actions.jsonl, write actions/<id>.pids, and store
    {resolved, ambiguous, unresolved} in manifest.attribution."""
    records = merge_actions(run_paths)
    events = _kernel_events(run_paths)
    by_container = defaultdict(list)
    for e in events:
        by_container[e["container"]].append(e)
    known = {c: {e["pid_host"] for e in evs} for c, evs in by_container.items()}
    stats = {"resolved": 0, "ambiguous": 0, "unresolved": 0}
    claimed = set()                                   # an exec is the root of at most one action
    for rec in sorted(records, key=lambda r: (r.get("started_at") or "", r.get("actor_id") or "", r.get("seq") or 0)):
        if rec.get("outcome") == "rejected" or not rec.get("container") or not rec.get("command") or not rec.get("started_at"):
            continue
        for key in _FLAGS:
            rec.pop(key, None)
        rec["root_pid_host"] = rec["root_pid_ns"] = None
        pids_file = Path(run_paths.actions_dir) / f"{rec['action_id']}.pids"
        pids_file.unlink(missing_ok=True)
        started = ns_from_iso(rec["started_at"])
        container = rec["container"]
        execs = [e for e in by_container.get(container, []) if e["type"] == "process_exec"]
        cands = _candidates(execs, known.get(container, set()), rec["command"], started, claimed)
        if not cands:
            rec["root_pid_unresolved"] = True
            stats["unresolved"] += 1
        elif len(cands) > 1 and abs(cands[1]["_ns"] - started) - abs(cands[0]["_ns"] - started) < TIE_MARGIN_NS:
            rec["root_pid_ambiguous"] = True
            rec["root_pid_candidates"] = sorted(c["pid_host"] for c in cands)
            stats["ambiguous"] += 1
        else:
            best = cands[0]
            claimed.add(best["raw_ref"])
            rec.update(root_pid_host=best["pid_host"], root_pid_ns=best["pid_ns"], root_exec_ref=best["raw_ref"])
            ended = ns_from_iso(rec["ended_at"]) if rec.get("ended_at") else started
            pids = _descendants(by_container[container], best, min(started, best["_ns"]), ended + GRACE_NS)
            pids_file.write_text("".join(f"{p}\n" for p in pids))
            stats["resolved"] += 1
    write_jsonl(run_paths.actions, records)
    manifest.attribution = dict(stats)
    return stats
