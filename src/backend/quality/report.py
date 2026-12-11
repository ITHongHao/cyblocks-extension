# Quality report, faithfulness checks A1-A6:
#   uv run python -m backend.quality.report <run_dir>
# writes quality.json + quality.md into the run dir. Every check is
# {"id","name","status":"pass|fail|na","value","target","detail"}. When the kernel collector is
# `unavailable`, the checks fall back as follows: A1 and A5 are N/A, A2 uses pcap
# flows only, A3 tcpdump drops only, A4 clock drift only, and A6 network canaries via pcap only.
import argparse
import bisect
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from backend.attack.blocks.Action import ALLOWED_TOOLS as LEGACY_ATTACK_TOOLS
from backend.experiment.context import ns_from_iso, utc_now_iso
from backend.experiment.manifest import Manifest
from backend.experiment.records import read_jsonl
from backend.experiment.runs import RunPaths
from backend.telemetry.attribution import GRACE_NS, WINDOW_BEFORE_NS
from backend.telemetry.normalize import _ip_of

SCHEMA = "cyblocks.quality.v1"
NETWORK_TOOLS = {"browse", "download", "ssh-command", "db-query", *LEGACY_ATTACK_TOOLS}
RESOLVED_MIN, AMBIGUOUS_MAX, NETWORK_MIN = 0.95, 0.02, 0.95
GAP_NS = 5_000_000_000
DRIFT_FLOOR_NS = 50_000_000
RESIDUAL_MAX_NS = 200_000_000
NO_KERNEL = "N/A (no kernel collector on this backend)"
_TOKEN = re.compile(r"[A-Za-z0-9_.-]+")
_IP_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})[:/ ]+(\d{1,5})\b")
_TMP_PATH = re.compile(r"/tmp/[A-Za-z0-9._-]+")
SAMPLE = 5                                    # offending records named in a detail


def _check(id_, name, status, value, target, detail="") -> dict:
    return {"id": id_, "name": name, "status": status, "value": value, "target": target, "detail": detail}


def _share(n, d):
    return round(n / d, 4) if d else None


def _names(recs) -> str:
    ids = [r["action_id"] for r in recs]
    return ", ".join(ids[:SAMPLE]) + (f" (+{len(ids) - SAMPLE} more)" if len(ids) > SAMPLE else "")


class RunData:
    """Everything a check reads from one run dir, loaded once."""

    def __init__(self, paths: RunPaths):
        self.paths = paths
        self.manifest = Manifest.load(paths.manifest)
        self.actions = read_jsonl(paths.actions)
        self.executed = [a for a in self.actions if a.get("outcome") != "rejected" and a.get("container")
                         and a.get("command") and a.get("started_at")]
        self.kernel_status = next((c.get("status") for c in self.manifest.collectors if c.get("name") == "kernel"),
                                  "unavailable")
        self.kernel_ok = self.kernel_status != "unavailable"
        events = read_jsonl(paths.events) + read_jsonl(paths.attacker_events)
        for e in events:
            e["_ns"] = ns_from_iso(e["ts"])
        events.sort(key=lambda e: e["_ns"])
        self.kernel = [e for e in events if e.get("source") == "kernel"]
        self.flows = [e for e in events if e.get("type") == "net_flow"]
        self.by_ref = {e["raw_ref"]: e for e in self.kernel}
        self.by_container = defaultdict(list)
        for e in self.kernel:
            self.by_container[e["container"]].append(e)
        self.containers = {c["name"]: c for c in self.manifest.containers}

    # ---- per-action helpers
    def window(self, rec) -> tuple[int, int]:
        start = ns_from_iso(rec["started_at"])
        end = ns_from_iso(rec["ended_at"]) if rec.get("ended_at") else start
        return start - WINDOW_BEFORE_NS, end + GRACE_NS

    def pids(self, rec) -> set:
        path = self.paths.actions_dir / f"{rec['action_id']}.pids"
        if rec.get("root_pid_host") is None or not path.exists():
            return set()
        return {int(line) for line in path.read_text().split() if line.strip().isdigit()}

    def root_exec(self, rec) -> dict | None:
        return self.by_ref.get(rec.get("root_exec_ref") or "")

    def container_ips(self, name) -> set:
        c = self.containers.get(name) or {}
        return {ip for ip in [c.get("ip"), *(c.get("networks") or {}).values()] if ip}

    def destination(self, rec) -> str | None:
        """The first run container (by IP or host name) named in the action's args, other than its own."""
        own = self.container_ips(rec["container"])
        by_ip = {ip: name for name in self.containers for ip in self.container_ips(name)}
        by_host = {c.get("host_name"): c.get("ip") for c in self.containers.values() if c.get("host_name")}
        for token in _TOKEN.findall(rec.get("args") or rec.get("command") or ""):
            ip = token if token in by_ip else by_host.get(token)
            if ip and ip not in own:
                return ip
        return None


# ---- A1 ------------------------------------------------------------------------------------------

def check_a1(run: RunData) -> dict:
    name, target = "Action->process coverage", f">= {RESOLVED_MIN:.0%} resolved, <= {AMBIGUOUS_MAX:.0%} ambiguous"
    if not run.kernel_ok:
        return _check("A1", name, "na", None, target, NO_KERNEL)
    n = len(run.executed)
    if not n:
        return _check("A1", name, "na", {"executed": 0}, target, "no executed actions")
    resolved = [a for a in run.executed if a.get("root_pid_host") is not None]
    ambiguous = [a for a in run.executed if a.get("root_pid_ambiguous")]
    unresolved = [a for a in run.executed if a.get("root_pid_host") is None and not a.get("root_pid_ambiguous")]
    value = {"executed": n, "resolved": len(resolved), "ambiguous": len(ambiguous), "unresolved": len(unresolved),
             "resolved_share": _share(len(resolved), n), "ambiguous_share": _share(len(ambiguous), n)}
    ok = value["resolved_share"] >= RESOLVED_MIN and value["ambiguous_share"] <= AMBIGUOUS_MAX
    detail = "; ".join(part for part in (f"unresolved: {_names(unresolved)}" if unresolved else "",
                                         f"ambiguous: {_names(ambiguous)}" if ambiguous else "") if part)
    return _check("A1", name, "pass" if ok else "fail", value, target, detail)


# ---- A2 ------------------------------------------------------------------------------------------

def _has_flow(run, rec, dest, lo, hi) -> bool:
    src_ips = run.container_ips(rec["container"])
    return any(lo <= f["_ns"] <= hi and _ip_of(f["net"]["src"]) in src_ips and _ip_of(f["net"]["dst"]) == dest
               for f in run.flows)


def _has_connect(run, rec, dest, lo, hi) -> bool:
    pids = run.pids(rec)
    return any(e["type"] == "net_connect" and lo <= e["_ns"] <= hi and e.get("pid_host") in pids
               and _ip_of((e.get("net") or {}).get("dst")) == dest for e in run.by_container[rec["container"]])


def check_a2(run: RunData) -> dict:
    name, target = "Network coverage", f">= {NETWORK_MIN:.0%} of network actions"
    net_actions = [a for a in run.executed if (a.get("tool") or "").lower() in NETWORK_TOOLS]
    if not net_actions:
        return _check("A2", name, "na", {"network_actions": 0}, target, "no network actions")
    missing = defaultdict(list)
    covered = 0
    for rec in net_actions:
        dest = run.destination(rec)
        lo, hi = run.window(rec)
        problems = []
        if dest is None:
            problems.append("destination")
        else:
            if not _has_flow(run, rec, dest, lo, hi):
                problems.append("pcap flow")
            if run.kernel_ok and not _has_connect(run, rec, dest, lo, hi):
                problems.append("net_connect")
        for p in problems:
            missing[p].append(rec)
        covered += not problems
    value = {"network_actions": len(net_actions), "covered": covered, "share": _share(covered, len(net_actions))}
    detail = "; ".join(f"no {p}: {_names(recs)}" for p, recs in missing.items())
    if not run.kernel_ok:
        detail = "pcap flows only (net_connect " + NO_KERNEL + ")" + (f"; {detail}" if detail else "")
    return _check("A2", name, "pass" if value["share"] >= NETWORK_MIN else "fail", value, target, detail)


# ---- A3 ------------------------------------------------------------------------------------------

def _kernel_gaps(run: RunData) -> list:
    """Stretches > 5 s without any kernel event while an action was running."""
    times = [e["_ns"] for e in run.kernel]
    gaps = []
    for rec in run.executed:
        start = ns_from_iso(rec["started_at"])
        end = ns_from_iso(rec["ended_at"]) if rec.get("ended_at") else start
        points = [start, *times[bisect.bisect_left(times, start):bisect.bisect_right(times, end)], end]
        for a, b in zip(points, points[1:]):
            if b - a > GAP_NS:
                gaps.append({"action_id": rec["action_id"], "gap_s": round((b - a) / 1e9, 3)})
    return gaps


def check_a3(run: RunData) -> dict:
    name, target = "Collector loss", "0 dropped events/packets; no kernel gap > 5 s while an action runs"
    by_name = {c.get("name"): c for c in run.manifest.collectors}
    tcpdump = (by_name.get("pcap") or {}).get("packets_dropped")
    value = {"tcpdump_dropped": tcpdump, "kernel_drop_occurrences": None, "kernel_gaps": None}
    problems = []
    if tcpdump is None:
        problems.append("tcpdump drop counter missing")
    elif tcpdump > 0:
        problems.append(f"tcpdump dropped {tcpdump} packets")
    if run.kernel_ok:
        drops = (by_name.get("kernel") or {}).get("drop_occurrences")
        value["kernel_drop_occurrences"] = drops
        value["kernel_gaps"] = _kernel_gaps(run)
        if drops:
            problems.append(f"kernel collector reported {drops} drop occurrences")
        if value["kernel_gaps"]:
            problems.append(f"{len(value['kernel_gaps'])} kernel event gaps > 5 s during actions")
        notes = [] if drops is not None else ["kernel drop counter not reported"]
    else:
        notes = ["tcpdump only (kernel drops/gaps " + NO_KERNEL + ")"]
    return _check("A3", name, "fail" if problems else "pass", value, target, "; ".join(problems + notes))


# ---- A4 ------------------------------------------------------------------------------------------

def check_a4(run: RunData) -> dict:
    name = "Clock alignment"
    target = "|offset drift| < max(50 ms, 2 x min RTT); |median exec - action start| < 200 ms"
    c = run.manifest.clock or {}
    start, end, rtt = c.get("offset_start_ns"), c.get("offset_end_ns"), c.get("min_rtt_ns")
    value = {"offset_start_ms": None, "offset_end_ms": None, "drift_ms": None, "drift_limit_ms": None,
             "min_rtt_ms": None, "median_residual_ms": None, "residuals": 0}
    if start is None or end is None:
        return _check("A4", name, "fail", value, target, "clock offset not sampled at both start and end")
    drift, limit = abs(end - start), max(DRIFT_FLOOR_NS, 2 * (rtt or 0))
    value.update(offset_start_ms=start / 1e6, offset_end_ms=end / 1e6, drift_ms=drift / 1e6, drift_limit_ms=limit / 1e6,
                 min_rtt_ms=rtt / 1e6 if rtt is not None else None)
    problems = [f"drift {drift / 1e6:.1f} ms >= {limit / 1e6:.1f} ms"] if drift >= limit else []
    notes = []
    if run.kernel_ok:
        residuals = [run.root_exec(a)["_ns"] - ns_from_iso(a["started_at"]) for a in run.executed if run.root_exec(a)]
        value["residuals"] = len(residuals)
        if residuals:
            median = statistics.median(residuals)
            value["median_residual_ms"] = median / 1e6
            if abs(median) >= RESIDUAL_MAX_NS:
                problems.append(f"median exec residual {median / 1e6:.1f} ms")
        elif any(a.get("root_pid_host") is not None for a in run.executed):
            problems.append("exec residual not measured: no root exec event found for any resolved action")
        else:
            notes.append("exec residual not measured (no resolved actions)")
    else:
        notes.append("drift only (exec residual " + NO_KERNEL + ")")
    return _check("A4", name, "fail" if problems else "pass", value, target, "; ".join(problems + notes))


# ---- A5 ------------------------------------------------------------------------------------------

def check_a5(run: RunData) -> dict:
    name, target = "Ordering sanity", "100% of attributed execs in [start - 1 s, end + 2 s]; no child before parent"
    if not run.kernel_ok:
        return _check("A5", name, "na", None, target, NO_KERNEL)
    attributed = [a for a in run.executed if run.pids(a)]
    if not attributed:
        return _check("A5", name, "na", {"execs": 0}, target, "no attributed actions")
    execs = outside = order = 0
    offenders, without_execs = [], []
    for rec in attributed:
        pids, (lo, hi) = run.pids(rec), run.window(rec)
        mine = [e for e in run.by_container[rec["container"]] if e["type"] == "process_exec" and e.get("pid_host") in pids]
        if not mine:                                  # attributed, yet no exec of its pids in the stream
            without_execs.append(rec)
            continue
        first_exec = {}
        for e in mine:
            first_exec.setdefault(e["pid_host"], e["_ns"])
        bad = False
        for e in mine:
            execs += 1
            if not lo <= e["_ns"] <= hi:
                outside += 1
                bad = True
            parent = e.get("ppid_host")
            if parent in pids and parent != e["pid_host"] and parent in first_exec and first_exec[parent] > e["_ns"]:
                order += 1
                bad = True
        if bad:
            offenders.append(rec)
    value = {"execs": execs, "outside_window": outside, "order_violations": order,
             "in_window_share": _share(execs - outside, execs), "actions_without_execs": len(without_execs)}
    detail = "; ".join(part for part in (f"offending actions: {_names(offenders)}" if offenders else "",
                                         f"no process_exec for the pids of: {_names(without_execs)}"
                                         if without_execs else "") if part)
    return _check("A5", name, "fail" if offenders or without_execs else "pass", value, target, detail)


# ---- A6 ------------------------------------------------------------------------------------------

def _canary_matches(run, rec, kind):
    lo, hi = run.window(rec)
    if kind == "file":
        m = _TMP_PATH.search(rec.get("args") or rec.get("command") or "")
        if not m:
            return None
        return [e for e in run.by_container[rec["container"]]
                if e["type"] == "file_write" and e.get("path") == m.group(0) and lo <= e["_ns"] <= hi]
    m = _IP_PORT.search(rec.get("args") or rec.get("command") or "")
    if not m:
        return None
    dst = f"{m.group(1)}:{m.group(2)}"
    if run.kernel_ok:
        return [e for e in run.by_container[rec["container"]]
                if e["type"] == "net_connect" and (e.get("net") or {}).get("dst") == dst and lo <= e["_ns"] <= hi]
    src_ips = run.container_ips(rec["container"])
    return [f for f in run.flows if f["net"]["dst"] == dst and _ip_of(f["net"]["src"]) in src_ips and lo <= f["_ns"] <= hi]


def _user_key(rec) -> tuple:
    return rec.get("container"), rec.get("user") or "root"


def _user_uids(run) -> dict:
    """(container, user) -> set of session uids, from the root execs of the run's resolved non-canary actions."""
    uids = defaultdict(set)
    for a in run.executed:
        root = run.root_exec(a)
        if root is not None and root.get("uid") is not None and not a["activity"].startswith("canary-"):
            uids[_user_key(a)].add(root["uid"])
    return uids


def _user_map_problems(uids, container) -> list:
    """Each user of the container maps to one uid; different users map to different uids."""
    problems, owner = [], {}
    for (c, user), found in sorted(uids.items()):
        if c != container:
            continue
        if len(found) != 1:
            problems.append(f"user {user!r} ran as uids {sorted(found)}")
        for uid in found:
            if owner.setdefault(uid, user) != user:
                problems.append(f"users {owner[uid]!r} and {user!r} share uid {uid}")
    return problems


def _canary_user_problem(run, rec, event, root, uids, notes) -> str | None:
    uid, key = event.get("uid"), _user_key(rec)
    if uid != root.get("uid"):
        return f"event uid {uid} differs from its session uid {root.get('uid')}"
    if (uid == 0) != (key[1] == "root"):
        return f"uid {uid} does not match user {key[1]!r}"
    conflicts = _user_map_problems(uids, key[0])
    if conflicts:
        return "inconsistent user->uid map in the container: " + "; ".join(conflicts)
    expected = uids.get(key)
    if expected:
        return None if uid in expected else f"uid {uid} is not user {key[1]!r}'s uid {sorted(expected)[0]}"
    others = {u for (c, user), found in uids.items() if c == key[0] and user != key[1] for u in found}
    if uid in others:
        return f"uid {uid} belongs to another user of {key[0]}"
    notes.append(f"{rec['action_id']}: user {key[1]!r} has no other resolved action to corroborate its uid")
    return None


def _canary_problem(run, rec, uids, notes) -> str | None:
    kind = rec["activity"][len("canary-"):]
    if kind not in ("file", "net"):
        return f"unknown canary kind {rec['activity']!r}"
    if rec not in run.executed:
        return f"not executed (outcome {rec.get('outcome')!r})"
    found = _canary_matches(run, rec, kind)
    if found is None:
        return "no canary target in its args"
    if len(found) != 1:
        return f"{len(found)} matching events (expected exactly 1)"
    if not run.kernel_ok:
        return None
    event, root = found[0], run.root_exec(rec)
    if root is None or event.get("pid_host") not in run.pids(rec):
        return "not attributed to the canary action"
    return _canary_user_problem(run, rec, event, root, uids, notes)


def check_a6(run: RunData) -> dict:
    name, target = "Canary actions", "100% found exactly once, right container/user, attributed"
    canaries = [a for a in run.actions if (a.get("activity") or "").startswith("canary-")]   # planned, not only run
    notes = []
    if not run.kernel_ok:
        skipped = [a for a in canaries if a["activity"] == "canary-file"]
        canaries = [a for a in canaries if a["activity"] != "canary-file"]
        notes.append(f"network canaries via pcap only; file canaries {NO_KERNEL}" + (f" ({len(skipped)} skipped)"
                                                                                     if skipped else ""))
    if not canaries:
        return _check("A6", name, "na", {"canaries": 0}, target, "; ".join(["no canary actions in this run", *notes]))
    uids = _user_uids(run)
    problems = [(rec, p) for rec in canaries if (p := _canary_problem(run, rec, uids, notes))]
    value = {"canaries": len(canaries), "found": len(canaries) - len(problems)}
    detail = "; ".join([f"{rec['action_id']} ({rec['activity']}): {p}" for rec, p in problems[:SAMPLE]] + notes)
    return _check("A6", name, "fail" if problems else "pass", value, target, detail)


# ---- report --------------------------------------------------------------------------------------

CHECKS = (check_a1, check_a2, check_a3, check_a4, check_a5, check_a6)


def build_report(run_paths: RunPaths) -> dict:
    run = RunData(RunPaths(Path(run_paths.root)))
    checks = [fn(run) for fn in CHECKS]
    summary = {s: sum(c["status"] == s for c in checks) for s in ("pass", "fail", "na")}
    return {"schema": SCHEMA, "run_id": run.paths.run_id, "generated_at": utc_now_iso(),
            "kernel_collector": run.kernel_status, "status": "fail" if summary["fail"] else "pass",
            "summary": summary, "checks": checks}


def render_md(rep: dict) -> str:
    lines = [f"# Quality report: {rep['run_id']}", "",
             f"Overall: **{rep['status']}** ({rep['summary']['pass']} pass, {rep['summary']['fail']} fail, "
             f"{rep['summary']['na']} N/A). Kernel collector: {rep['kernel_collector']}. Generated {rep['generated_at']}.",
             "", "| Check | Name | Status | Value | Target | Detail |", "|---|---|---|---|---|---|"]
    for c in rep["checks"]:
        value = json.dumps(c["value"]) if c["value"] is not None else ""
        cells = [c["id"], c["name"], c["status"], value, c["target"], c["detail"]]
        lines.append("| " + " | ".join(str(x).replace("|", "\\|") for x in cells) + " |")
    return "\n".join(lines) + "\n"


def write_report(run_paths: RunPaths) -> dict:
    rep = build_report(run_paths)
    paths = RunPaths(Path(run_paths.root))
    paths.quality_json.write_text(json.dumps(rep, indent=2) + "\n")
    paths.quality_md.write_text(render_md(rep))
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m backend.quality.report",
                                 description="Write quality.json + quality.md (checks A1-A6) into a run dir.")
    ap.add_argument("run_dir")
    a = ap.parse_args(argv)
    rep = write_report(RunPaths(Path(a.run_dir)))
    for c in rep["checks"]:
        sys.stdout.write(f"{c['id']} {c['status']:<4} {c['name']}: {c['detail'] or json.dumps(c['value'])}\n")
    sys.stdout.write(f"{rep['status']} -> {RunPaths(Path(a.run_dir)).quality_md}\n")
    return 1 if rep["status"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
