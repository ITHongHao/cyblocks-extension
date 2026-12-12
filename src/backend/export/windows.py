"""Export per-host fixed-width windows of telemetry events as a feature CSV."""
import argparse
import csv
import json
import math
from collections import Counter
from datetime import datetime
from pathlib import Path

FEATURES = (
    "n_process_exec", "n_file_open", "n_file_write", "n_file_unlink",
    "n_net_connect", "n_net_accept", "n_net_flow", "distinct_exe",
    "distinct_dst_ip", "distinct_dst_port", "writes_outside_home",
    "bytes", "packets",
)
META = ("run_id", "scenario", "attacker", "workload", "host", "window", "label")
NET_TYPES = ("net_connect", "net_accept", "net_flow")


def read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def event_host(ev):
    if ev["type"] == "net_flow":
        return (ev.get("net") or {}).get("src_container")
    return ev.get("container")


def window_label(labels):
    if "attack" in labels:
        return "attack"
    if labels.count("uncertain") * 2 > len(labels):
        return "uncertain"
    return "benign"


def split_addr(addr):
    ip, _, port = (addr or "").rpartition(":")
    return ip, port


def window_features(events):
    count = Counter(e["type"] for e in events)
    dsts = [split_addr(e["net"].get("dst")) for e in events
            if e["type"] in NET_TYPES and e.get("net")]
    flows = [e["net"] for e in events if e["type"] == "net_flow" and e.get("net")]
    writes = [e for e in events if e["type"] == "file_write"]
    return {
        "n_process_exec": count["process_exec"],
        "n_file_open": count["file_open"],
        "n_file_write": count["file_write"],
        "n_file_unlink": count["file_unlink"],
        "n_net_connect": count["net_connect"],
        "n_net_accept": count["net_accept"],
        "n_net_flow": count["net_flow"],
        "distinct_exe": len({e.get("exe") for e in events if e["type"] == "process_exec"}),
        "distinct_dst_ip": len({ip for ip, _ in dsts}),
        "distinct_dst_port": len({port for _, port in dsts}),
        "writes_outside_home": sum(1 for e in writes if not (e.get("path") or "").startswith("/home/")),
        "bytes": sum(n.get("bytes") or 0 for n in flows),
        "packets": sum(n.get("packets") or 0 for n in flows),
    }


def windows_for_run(run_dir, window_s=10.0):
    run_dir = Path(run_dir)
    events = read_jsonl(run_dir / "telemetry" / "events.jsonl")
    labels = {r["event_id"]: r["label"] for r in read_jsonl(run_dir / "labels.jsonl")}
    manifest = json.loads((run_dir / "manifest.json").read_text()) if (run_dir / "manifest.json").exists() else {}
    cond = manifest.get("condition") or {}
    meta = {
        "run_id": manifest.get("run_id") or run_dir.name,
        "scenario": manifest.get("scenario") or "",
        "attacker": cond.get("attacker") or "",
        "workload": cond.get("workload") or "",
    }
    if not events:
        return []
    t0 = min(parse_ts(e["ts"]) for e in events)
    groups = {}
    for e in events:
        host = event_host(e)
        if host:
            idx = math.floor((parse_ts(e["ts"]) - t0) / window_s)
            groups.setdefault((host, idx), []).append(e)
    rows = []
    for (host, idx), evs in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        lab = window_label([labels.get(e["event_id"], "benign") for e in evs])
        rows.append({**meta, "host": host, "window": idx, "label": lab, **window_features(evs)})
    return rows


def write_csv(rows, path):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(META) + list(FEATURES))
        w.writeheader()
        w.writerows(rows)


def find_runs(paths):
    runs = []
    for p in map(Path, paths):
        if (p / "manifest.json").exists():
            runs.append(p)
        else:
            runs += [d for d in sorted(p.glob("*/experiments/*"))
                     if (d / "labels.jsonl").exists() and _is_campaign_run(d)]
    return runs


def _is_campaign_run(run_dir):
    """Scanning a runs/ tree must not pull in hand-started runs: they carry no scenario/condition,
    so their windows would land in an unnamed condition of the dataset."""
    try:
        m = json.loads((run_dir / "manifest.json").read_text())
    except (OSError, ValueError):
        return False
    cond = m.get("condition") or {}
    return bool(m.get("scenario") and cond.get("attacker") and cond.get("workload"))


def dataset_card(rows):
    return {
        "windows": len(rows),
        "per_label": dict(Counter(r["label"] for r in rows)),
        "per_condition": dict(Counter(f"{r['attacker']}_{r['workload']}" for r in rows)),
        "per_scenario": dict(Counter(r["scenario"] for r in rows)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--out", default="windows.csv")
    ap.add_argument("--window-s", type=float, default=10.0)
    a = ap.parse_args(argv)
    rows = []
    for run in find_runs(a.paths):
        rows += windows_for_run(run, a.window_s)
    write_csv(rows, a.out)
    card = Path(a.out).with_name("dataset_card.json")
    card.write_text(json.dumps(dataset_card(rows), indent=2))
    print(f"wrote {len(rows)} windows to {a.out} and {card}")


if __name__ == "__main__":
    main()
