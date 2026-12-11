# Event labeler: writes labels.jsonl (schema cyblocks.label.v1), one record per telemetry/events.jsonl event.
# Rules, first match wins:
#   1. the event's (container, pid) is in an action's descendant pid set (actions/<id>.pids) -> that actor's kind
#   2. a server-side net_accept / net_flow whose 5-tuple matches an already labeled net_connect -> inherit
#      (and the handler processes the accept spawned, a short grace window after it)
#   3. otherwise uncertain
# Never uses "happened during the attack window" as a reason. Run: python -m backend.labels.labeler <run_dir>
import json
import sys
from collections import Counter
from pathlib import Path

from backend.experiment.context import ns_from_iso
from backend.experiment.records import read_jsonl, write_jsonl
from backend.experiment.runs import RunPaths

SCHEMA = "cyblocks.label.v1"
JOIN_NS = 5_000_000_000      # a connect and its accept/flow are this close in time
HANDLER_NS = 2_000_000_000   # processes spawned by an accepting server, this long after the accept


def _label(label, action, basis):
    rec = {"label": label, "action_id": None, "actor_id": None, "actor_kind": None,
           "attack_outcome": None, "basis": basis}
    if action:
        rec.update(action_id=action["action_id"], actor_id=action["actor_id"], actor_kind=action["actor_kind"])
        if action["actor_kind"] == "attacker":
            rec["attack_outcome"] = action.get("outcome")
    return rec


def _pid_map(paths: RunPaths, actions: list) -> dict:
    out = {}
    for a in actions:
        f = paths.actions_dir / f"{a['action_id']}.pids"
        if f.exists() and a.get("container"):
            for pid in f.read_text().split():
                out[(a["container"], int(pid))] = a
    return out


def _tuple(e):
    n = e.get("net") or {}
    return (n.get("proto"), n.get("src"), n.get("dst"))


def _rule1(e, pids):
    a = pids.get((e.get("container"), e.get("pid_host")))
    if not a:
        return None
    basis = "canary" if a["actor_id"] == "canary" else "process_ancestry"
    return _label("attack" if a["actor_kind"] == "attacker" else "benign", a, basis)


def label_events(paths: RunPaths) -> list:
    pids = _pid_map(paths, read_jsonl(paths.actions))
    events = read_jsonl(paths.events)
    seeds = [e for e in read_jsonl(paths.attacker_events) if e["type"] == "net_connect"]
    for e in events + seeds:
        e["_ns"] = ns_from_iso(e["ts"])
    labels = {e["event_id"]: _rule1(e, pids) for e in events}
    # labeled net_connects: those of the attacker container (attacker_events.jsonl) and of labeled events
    connects = [(_tuple(e), e["_ns"], _rule1(e, pids)) for e in seeds]
    connects += [(_tuple(e), e["_ns"], labels[e["event_id"]]) for e in events
                 if e["type"] == "net_connect" and labels[e["event_id"]]]
    connects = [c for c in connects if c[2]]

    handlers = {}                                       # (container, pid) -> (accept ns, label) for accepting servers
    for e in events:                                    # events are time ordered
        if labels[e["event_id"]] or e["type"] not in ("net_accept", "net_flow"):
            continue
        for t, ns, rec in connects:
            if t == _tuple(e) and abs(ns - e["_ns"]) <= JOIN_NS:
                labels[e["event_id"]] = {**rec, "basis": "network_join"}
                if e["type"] == "net_accept":
                    handlers[(e["container"], e["pid_host"])] = (e["_ns"], labels[e["event_id"]])
                break
    for e in events:                                    # processes spawned by an accepting server
        if labels[e["event_id"]] or e["type"] == "net_flow" or e.get("pid_host") is None:
            continue
        parent = handlers.get((e["container"], e.get("ppid_host")))
        if parent and 0 <= e["_ns"] - parent[0] <= HANDLER_NS:
            labels[e["event_id"]] = parent[1]
            handlers[(e["container"], e["pid_host"])] = parent
    out = []
    for e in events:
        rec = labels[e["event_id"]] or _label("uncertain", None, "unresolved")
        out.append({"schema": SCHEMA, "event_id": e["event_id"], **rec})
    return out


def summarize(paths: RunPaths, labels: list) -> dict:
    events = {e["event_id"]: e for e in read_jsonl(paths.events)}
    count = Counter(r["label"] for r in labels)
    by_type = {}
    for r in labels:
        by_type.setdefault(events[r["event_id"]]["type"], Counter())[r["label"]] += 1
    attacks = [a for a in read_jsonl(paths.actions) if a.get("actor_kind") == "attacker" and a.get("started_at")]
    share = None
    if attacks:
        lo = min(ns_from_iso(a["started_at"]) for a in attacks)
        hi = max(ns_from_iso(a.get("ended_at") or a["started_at"]) for a in attacks)
        inside = [r for r in labels if lo <= ns_from_iso(events[r["event_id"]]["ts"]) <= hi]
        share = round(sum(r["label"] == "uncertain" for r in inside) / len(inside), 4) if inside else None
    return {"attack": count["attack"], "benign": count["benign"], "uncertain": count["uncertain"],
            "by_type": {t: dict(c) for t, c in by_type.items()}, "in_window_uncertain_share": share}


def label_run(run_dir) -> dict:
    """Write labels.jsonl and return the summary (the caller stores it in the manifest)."""
    paths = RunPaths(Path(run_dir))
    labels = label_events(paths)
    write_jsonl(paths.root / "labels.jsonl", labels)
    return summarize(paths, labels)


if __name__ == "__main__":                              # relabel an existing run and update its manifest
    summary = label_run(sys.argv[1])
    manifest = Path(sys.argv[1]) / "manifest.json"
    if manifest.exists():
        m = json.loads(manifest.read_text())
        m["labels"] = summary
        manifest.write_text(json.dumps(m, indent=2) + "\n")
    print(json.dumps(summary, indent=1))
