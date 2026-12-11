# Telemetry normalizer: raw captures (Falco JSON lines, pcap files, `docker events`) -> events.jsonl, schema
# cyblocks.event.v1. Timestamps are corrected from Docker-host time to host time with the manifest's
# clock samples; container ids become names via the manifest; anything from a container that is not
# part of the run is dropped here too (not only at capture). Kernel events of the attacker container
# go to attacker_events.jsonl, so the benign/host dataset never contains the attacker's own activity.
import json
import re
from calendar import timegm
from pathlib import Path

from backend.experiment.context import iso_from_ns
from backend.experiment.records import write_jsonl

from . import clock as clock_mod
from . import docker_runner, ensure_helper_image

SCHEMA = "cyblocks.event.v1"
FALCO_TYPES = {
    "cyblocks_process_exec": "process_exec", "cyblocks_process_exit": "process_exit",
    "cyblocks_file_write": "file_write", "cyblocks_file_open": "file_open",
    "cyblocks_file_unlink": "file_unlink", "cyblocks_net_connect": "net_connect",
    "cyblocks_net_accept": "net_accept",
}
SHELLS = ("sh", "bash", "ash", "dash")
PCAP_HEADER_BYTES = 24                       # a pcap with no packets is just the global header
TSHARK_FIELDS = ("frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "ip.proto",
                 "ipv6.nxt", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "frame.len")
_IP_PROTOS = {"1": "icmp", "58": "icmpv6", "6": "tcp", "17": "udp"}
_TUPLE = re.compile(r"tuple=(\S+?)->(\S+)")
_ISO_NS = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z$")


def clock_fn(manifest):
    """Docker-host ns -> host ns, from the manifest's clock samples (identity when none were taken)."""
    c = manifest.clock or {}
    if c.get("offset_start_ns") is None:
        return lambda ns: ns
    t0, t1 = c.get("t_start_ns") or 0, c.get("t_end_ns") or 0
    return lambda ns: clock_mod.interpolate(ns, c, t0, t1)


def _event(run_ts_ns, clock, source, type_, container, raw_ref, **fields) -> dict:
    ev = {"schema": SCHEMA, "event_id": None, "ts": iso_from_ns(clock(run_ts_ns)), "source": source, "type": type_,
          "container": container, "pid_host": None, "pid_ns": None, "ppid_host": None, "uid": None,
          "exe": None, "argv": None, "path": None, "net": None, "raw_ref": raw_ref}
    ev.update(fields)
    return ev


def _ts_ns(out) -> int | None:
    raw = out.get("evt.rawtime")
    if isinstance(raw, int):
        return raw
    return None


def _ns_from_falco_time(text: str) -> int | None:
    m = _ISO_NS.match(text or "")
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    return timegm((int(y), int(mo), int(d), int(h), int(mi), int(s))) * 1_000_000_000 + int(((frac or "") + "000000000")[:9])


def _endpoint(ip, port) -> str | None:
    if not ip:
        return None
    ip = f"[{ip}]" if ":" in str(ip) else str(ip)
    return f"{ip}:{port}" if port not in (None, "") else ip


def _argv(cmdline: str) -> list:
    parts = cmdline.split(" ", 2)
    if len(parts) == 3 and parts[0] in SHELLS and parts[1] == "-c":
        return parts                          # the command string stays one element, exactly as executed
    return cmdline.split()


def _net_fields(out) -> dict:
    proto = out.get("fd.l4proto")
    proto = None if proto in (None, "", "<NA>") else str(proto).lower()
    src = _endpoint(out.get("fd.cip"), out.get("fd.cport"))
    dst = _endpoint(out.get("fd.sip"), out.get("fd.sport"))
    if src is None and dst is None:                 # refused connect: no socket tuple, but evt.args may have one
        m = _TUPLE.search(str(out.get("evt.args") or ""))
        if m:
            src, dst = m.group(1), m.group(2)
    return {"proto": proto, "src": src, "dst": dst}


def falco_events(raw_path, manifest, clock):
    """Yield normalized kernel events of the run's containers from a Falco raw.jsonl."""
    raw_path = Path(raw_path)
    if not raw_path.exists():
        return
    ref = f"{raw_path.parent.name}/{raw_path.name}"
    with open(raw_path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                out = rec["output_fields"]
                type_ = FALCO_TYPES.get(rec["rule"])
            except (ValueError, KeyError, TypeError):
                continue                             # torn or foreign line
            if type_ is None or not isinstance(out, dict):
                continue
            container = manifest.container_by_id(out.get("container.id") or "")
            ns = _ts_ns(out) or _ns_from_falco_time(rec.get("time"))
            if container is None or ns is None:
                continue
            fields = {"pid_host": out.get("proc.pid"), "pid_ns": out.get("proc.vpid"),
                      "ppid_host": out.get("proc.ppid"), "uid": out.get("user.uid"), "exe": out.get("proc.exepath")}
            if type_ == "process_exec":
                fields["argv"] = _argv(out.get("proc.cmdline") or "")
                fields["pname"] = out.get("proc.pname")
            elif type_ in ("file_write", "file_open"):
                fields["path"] = out.get("fd.name")
            elif type_ == "file_unlink":
                fields["path"] = out.get("evt.arg.name") or out.get("evt.arg.oldpath") or out.get("evt.arg.newpath")
            elif type_ in ("net_connect", "net_accept"):
                fields["net"] = _net_fields(out)
            yield _event(ns, clock, "kernel", type_, container["name"], f"{ref}:{lineno}", **fields)


# ---- pcap (tshark) ---------------------------------------------------------------------------

def epoch_to_ns(text: str) -> int:
    secs, _, frac = text.strip().partition(".")
    return int(secs) * 1_000_000_000 + int((frac + "000000000")[:9])


def _first(value: str) -> str:
    return value.split(",")[0].strip()


def parse_tshark_fields(text: str) -> list:
    """Pure parser of `tshark -T fields -E separator=/t` output (columns: TSHARK_FIELDS); non-IP and bad lines are skipped."""
    packets = []
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < len(TSHARK_FIELDS):
            continue
        frame, epoch, ip4s, ip4d, ip6s, ip6d, p4, p6, tsp, tdp, usp, udp, length = (_first(c) for c in cols[:13])
        src_ip, dst_ip = ip4s or ip6s, ip4d or ip6d
        try:
            ts_ns, frame_no, size = epoch_to_ns(epoch), int(frame), int(length or 0)
        except ValueError:
            continue
        if not src_ip or not dst_ip:
            continue
        if tsp or tdp:
            proto, sport, dport = "tcp", tsp, tdp
        elif usp or udp:
            proto, sport, dport = "udp", usp, udp
        else:
            number = p4 or p6
            proto, sport, dport = _IP_PROTOS.get(number, f"ip{number}"), "", ""
        packets.append({"frame": frame_no, "ts_ns": ts_ns, "proto": proto, "bytes": size,
                        "src": _endpoint(src_ip, sport), "dst": _endpoint(dst_ip, dport)})
    return packets


def aggregate_flows(packets: list) -> list:
    """One flow per (proto, unordered endpoint pair); src/dst are the first packet's direction."""
    flows = {}
    for p in packets:
        key = (p["proto"], frozenset((p["src"], p["dst"])))
        f = flows.get(key)
        if f is None:
            flows[key] = {"proto": p["proto"], "src": p["src"], "dst": p["dst"], "packets": 1, "bytes": p["bytes"],
                          "first_ns": p["ts_ns"], "last_ns": p["ts_ns"], "first_frame": p["frame"], "last_frame": p["frame"]}
        else:
            f["packets"] += 1
            f["bytes"] += p["bytes"]
            if p["ts_ns"] < f["first_ns"]:
                f["first_ns"], f["first_frame"] = p["ts_ns"], p["frame"]
            if p["ts_ns"] >= f["last_ns"]:
                f["last_ns"], f["last_frame"] = p["ts_ns"], p["frame"]
    return sorted(flows.values(), key=lambda f: (f["first_ns"], f["first_frame"]))


def _ip_of(endpoint: str | None) -> str | None:
    if not endpoint:
        return None
    if endpoint.startswith("["):
        return endpoint[1:].split("]")[0]
    return endpoint.rsplit(":", 1)[0] if endpoint.count(":") == 1 else endpoint


def _ip_owners(manifest) -> dict:
    owners = {}
    for c in manifest.containers:
        for ip in [c.get("ip"), *(c.get("networks") or {}).values()]:
            if ip:
                owners[ip] = c["name"]
    return owners


def flow_events(flows: list, network: str, manifest, clock) -> list:
    """net_flow events for flows that touch at least one run container (by IP)."""
    owners = _ip_owners(manifest)
    events = []
    for f in flows:
        src_c, dst_c = owners.get(_ip_of(f["src"])), owners.get(_ip_of(f["dst"]))
        if not (src_c or dst_c):
            continue
        net = {"proto": f["proto"], "src": f["src"], "dst": f["dst"], "last_ts": iso_from_ns(clock(f["last_ns"])),
               "packets": f["packets"], "bytes": f["bytes"], "network": network,
               "src_container": src_c, "dst_container": dst_c}
        events.append(_event(f["first_ns"], clock, "pcap", "net_flow", None,
                             f"net/{network}.pcap#frames={f['first_frame']}-{f['last_frame']}", net=net))
    return events


def tshark_args(net_dir: Path, pcap_name: str, tag: str) -> list:
    argv = ["run", "--rm", "--net=none", "-v", f"{net_dir}:/pcap:ro", tag, "tshark", "-r", f"/pcap/{pcap_name}",
            "-T", "fields", "-E", "separator=/t"]
    for field in TSHARK_FIELDS:
        argv += ["-e", field]
    return argv


def pcap_flows(run_paths, manifest, clock, runner=None, warnings=None) -> list:
    """net_flow events from every non-empty net/<network>.pcap (tshark runs in the helper image)."""
    warnings = [] if warnings is None else warnings
    net_dir = Path(run_paths.net).resolve()
    pcaps = sorted(p for p in net_dir.glob("*.pcap") if p.stat().st_size > PCAP_HEADER_BYTES) if net_dir.is_dir() else []
    if not pcaps:
        return []
    runner = runner or docker_runner()
    try:
        tag = ensure_helper_image(runner)
    except Exception as exc:
        warnings.append(f"pcap not converted: helper image unavailable: {exc}")
        return []
    events = []
    for pcap in pcaps:
        try:
            result = runner(tshark_args(net_dir, pcap.name, tag))
        except Exception as exc:                     # docker missing, timeout, ...: keep the other sources
            warnings.append(f"tshark on {pcap.name} failed to run: {exc}")
            continue
        packets = parse_tshark_fields(result.stdout or "")
        if result.returncode != 0:                   # a pcap cut off by the kill still yields its good packets
            detail = ((result.stderr or "").strip()[-200:]) or f"exit {result.returncode}"
            warnings.append(f"tshark on {pcap.name}: {detail} ({len(packets)} packets read)")
        events += flow_events(aggregate_flows(packets), pcap.stem, manifest, clock)
    return events


# ---- docker events -----------------------------------------------------------------------------

def docker_event_records(path, manifest, clock):
    """container_event records from docker_events.jsonl (container-type events of the run's containers)."""
    path = Path(path)
    if not path.exists():
        return
    by_name = {c["name"]: c for c in manifest.containers}
    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                actor = rec.get("Actor") or {}
                name = (actor.get("Attributes") or {}).get("name")
                ns, action = int(rec["timeNano"]), rec.get("Action") or rec.get("status") or ""
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if rec.get("Type") != "container":
                continue
            container = by_name.get(name) or manifest.container_by_id(actor.get("ID") or rec.get("id") or "")
            if container is None:
                continue
            yield _event(ns, clock, "docker", "container_event", container["name"],
                         f"{path.name}:{lineno}", action=action)


# ---- the whole run -----------------------------------------------------------------------------

def normalize_run(run_paths, manifest, runner=None) -> dict:
    """Write telemetry/events.jsonl and attacker_events.jsonl; returns the event counts."""
    clock = clock_fn(manifest)
    warnings = []
    attacker_names = {c["name"] for c in manifest.containers if c.get("role") == "attacker"}
    kernel = list(falco_events(Path(run_paths.kernel) / "raw.jsonl", manifest, clock))
    attacker = [e for e in kernel if e["container"] in attacker_names]
    events = [e for e in kernel if e["container"] not in attacker_names]
    events += pcap_flows(run_paths, manifest, clock, runner, warnings)
    events += docker_event_records(run_paths.docker_events, manifest, clock)
    events.sort(key=lambda e: e["ts"])               # stable: ties keep kernel, pcap, docker order
    attacker.sort(key=lambda e: e["ts"])
    for i, e in enumerate(events, 1):
        e["event_id"] = f"{run_paths.run_id}-{i:07d}"
    for i, e in enumerate(attacker, 1):
        e["event_id"] = f"{run_paths.run_id}-a{i:07d}"
    Path(run_paths.telemetry).mkdir(parents=True, exist_ok=True)
    write_jsonl(run_paths.events, events)
    write_jsonl(run_paths.attacker_events, attacker)
    counts = {"events": len(events), "attacker_events": len(attacker)}
    manifest.telemetry["normalized"] = counts
    if warnings:
        manifest.telemetry["normalize_warnings"] = warnings
    else:
        manifest.telemetry.pop("normalize_warnings", None)
    return counts
