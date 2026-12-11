# Benign-user generator. From an environment (flat IDE export or DSL) it builds one benign agent graph per
# User block: a seeded Human Script graph (`limited`) or an LLM persona graph (`realistic`), each in two shapes --
# the IDE canvas (nodes/edges, like the demos.jsx builders) and the buildAttackFrom shape the mapper compiles.
# Deterministic: equal inputs give byte-identical output through dumps().
import argparse
import copy
import ipaddress
import json
import math
import random
import shlex
import sys
import uuid

from backend import common
from backend.benign import personas
from backend.compiler.dsl import to_dsl
from backend.compiler.payloads import bind_payloads
from backend.experiment.targets import hosts as dsl_hosts
from backend.library import services as service_library
from backend.tools import registry
from backend.tools.registry import ToolContext

GENERATOR_VERSION = "1"
LEVELS = ("limited", "realistic")
NAMESPACE = uuid.UUID("6f1d2a5e-7c1b-5b8e-9a43-0c3f2b1e4d77")   # fixed: node ids are uuid5 under it
LOCAL_TOOLS = ("edit-file", "read-file", "list-dir", "run-script", "archive")
CREDENTIAL_TOOLS = ("ssh-command", "db-query")   # usable only with the user's own account on that host
NON_ADMIN_ROLES = ("Developer", "Analyst", "BenignUser")
MEDIAN_DELAY_S = 20.0
DELAY_SIGMA = 0.6
UNLISTED_TOOL_WEIGHT = 3          # an allowed tool the template's mix does not mention
WORKSTATION_IMAGE = "ubuntu:22.04"
AGENDA_LEN = 4

SSH_COMMANDS = ("uptime", "df -h", "ls -la")
SSH_FILE_COMMANDS = ("ls -la {dir}", "cat {path}", "wc -l {path}", "tail -n 3 {path}")
SQL_QUERIES = (
    "SELECT id, name, dept FROM company.employees",
    "SELECT COUNT(*) FROM company.orders",
    "SELECT item, amount, created FROM company.orders WHERE amount > 500 ORDER BY created",
    "SELECT dept, COUNT(*) FROM company.employees GROUP BY dept",
    "SHOW TABLES FROM company",
    "DESCRIBE company.orders",
    "INSERT INTO company.orders (item, amount, created) VALUES ('stapler', 12.50, CURDATE())",
)
NOTES = ("finished the first draft of the quarterly report", "call facilities about the printer",
         "review the Q3 numbers again tomorrow", "send the meeting notes to the team",
         "update the onboarding checklist", "ask IT about the new laptop")
WORK_FILES = ("worklog.txt", "notes.txt", "todo.txt")
GREP_WORDS = ("todo", "report", "Q3", "meeting")


def dumps(obj) -> str:
    """The one serialisation used for goldens and determinism checks."""
    return json.dumps(obj, sort_keys=True, indent=2) + "\n"


# ---- environment facts ----

class _Env:
    """What the generator needs to know about one environment, all in canvas order."""

    def __init__(self, dsl):
        self.dsl = dsl
        self.payloads = bind_payloads(dsl)
        self.hosts = [(s["name"], h) for s, h in dsl_hosts(dsl)]          # (subnet name, host)
        self.subnet_of = {h["name"]: s for s, h in self.hosts}
        self.users = list(dsl.get("users", []))

    def bucket(self, host, kind):
        return self.payloads[host][kind] if host in self.payloads else []

    def bound(self, user, host):
        return any(u["name"] == user for u in self.bucket(host, "users"))

    def has_service(self, host, name):
        return any(s["name"] == name for s in self.bucket(host, "services"))

    def reachable_subnets(self, subnet):
        # same subnet, or one router hop (a router that bridges both), as compiler/routes.py routes them
        out = {subnet}
        for r in self.dsl.get("routers", []):
            if subnet in r.get("networks", []):
                out.update(r.get("networks", []))
        return out

    def home(self, user):
        # first host in canvas order with user-tools that the user is bound to
        return next((h for _s, h in self.hosts if self.has_service(h["name"], "user-tools")
                     and self.bound(user, h["name"])), None)


def _web_pages(env, host):
    pages = []
    for f in env.bucket(host, "files"):
        path = f.get("path", "")
        if path.startswith("/var/www/html/"):
            rel = path[len("/var/www/html/"):]
            pages.append("" if rel == "index.html" else rel)
    return sorted(set(pages)) or [""]


def _netloc(resource):
    # host[:port] for a web resource: port 80 (or none) stays implicit, any other port is written out
    port = resource.get("port")
    return resource["ip"] if port in ("", "80", None) else f"{resource['ip']}:{port}"


def _shareable(f):
    # files a benign user may legitimately look at on a server: not the planted secrets, not the FTP drop
    sens = (f.get("sensitivity") or "").lower()
    path = f.get("path", "")
    return "secret" not in sens and not path.startswith("/srv/ftp") and not path.startswith("/var/www/")


def _resources(env, user, password, home):
    """Resource dicts for the persona and the step sampler: every (host, service, tool) the user may use."""
    out = []
    home_files = [f["path"] for f in env.bucket(home["name"], "files")
                  if f.get("path", "").startswith(f"/home/{user}/")]
    note = f"your workstation, home directory /home/{user}"
    if home_files:
        note += "; files: " + ", ".join(home_files)
    out.append({"host": home["name"], "ip": home.get("ip", ""), "notes": note})
    reach = env.reachable_subnets(env.subnet_of[home["name"]])
    for subnet, host in env.hosts:
        if subnet not in reach:
            continue
        for svc in env.bucket(host["name"], "services"):
            for tool in service_library.benign_tools(svc["name"]):
                if tool not in registry.names("benign"):
                    continue
                res = {"host": host["name"], "ip": host.get("ip", ""), "service": svc["name"],
                       "port": str(svc.get("port") or ""), "tool": tool}
                if tool in CREDENTIAL_TOOLS:
                    if not env.bound(user, host["name"]):
                        continue
                    res.update(username=user, password=password)
                if tool in ("browse", "download"):
                    res["pages"] = _web_pages(env, host["name"])
                    res["notes"] = "pages: " + ", ".join("/" + p for p in res["pages"])
                if tool == "ssh-command":
                    res["files"] = [f["path"] for f in env.bucket(host["name"], "files") if _shareable(f)]
                    if res["files"]:
                        res["notes"] = "shared files: " + ", ".join(res["files"])
                if tool == "db-query":
                    res["notes"] = "database company: tables company.employees, company.orders"
                out.append(res)
    return out


def _allowed_tools(resources):
    used = {r["tool"] for r in resources if r.get("tool")}
    return [t for t in registry.names("benign") if t in LOCAL_TOOLS or t in used]


def _persona_roles(env, seed):
    # admin -> Admin; everybody else round-robin over the other templates from a seeded offset. Indexed over
    # ALL users of the env, so a `users` filter never changes anyone's persona.
    offset = random.Random(f"{seed}/persona").randrange(len(NON_ADMIN_ROLES))
    roles, k = {}, 0
    for u in env.users:
        if (u.get("privilege_level") or "").lower() in ("admin", "root"):
            roles[u["name"]] = "Admin"
        else:
            roles[u["name"]] = NON_ADMIN_ROLES[(offset + k) % len(NON_ADMIN_ROLES)]
            k += 1
    return roles


# ---- limited: seeded script steps ----

def _delay(rng):
    return round(rng.lognormvariate(math.log(MEDIAN_DELAY_S), DELAY_SIGMA), 1)


def _tool_sequence(rng, template, tools, n):
    weights = {t: template["mix"].get(t, UNLISTED_TOOL_WEIGHT) for t in tools}
    names = [t for t in tools if weights[t] > 0]
    seq = ["list-dir"] + rng.choices(names, weights=[weights[t] for t in names], k=max(0, n - 1))
    # every allowed tool appears at least once: overwrite random later slots for any that were not drawn
    missing = [t for t in names if t not in seq]
    free = list(range(1, n))
    rng.shuffle(free)
    for tool, pos in zip(missing, free):
        seq[pos] = tool
    return seq[:n]


class _Sampler:
    def __init__(self, rng, user, resources, home_files):
        self.rng, self.user, self.home = rng, user, f"/home/{user}"
        self.by_tool = {}
        for r in resources:
            if r.get("tool"):
                self.by_tool.setdefault(r["tool"], []).append(r)
        self.files = list(home_files)              # files known to exist in the user's home

    def args(self, tool):
        rng = self.rng
        if tool == "list-dir":
            return rng.choice([self.home, self.home, "/tmp"])
        if tool == "browse":
            r = rng.choice(self.by_tool["browse"])
            page = rng.choice(r["pages"])
            target = _netloc(r)
            return f"{target} /{page}" if page else target
        if tool == "download":
            r = rng.choice(self.by_tool["download"])
            page = rng.choice(r["pages"]) or "index.html"
            name = page.rsplit("/", 1)[-1]
            self._add(f"{self.home}/{name}")
            return f"http://{_netloc(r)}/{page} {self.home}/{name}"
        if tool == "ssh-command":
            r = rng.choice(self.by_tool["ssh-command"])
            cmds = list(SSH_COMMANDS)
            for path in r.get("files", []):
                cmds += [c.format(path=path, dir=path.rsplit("/", 1)[0] or "/") for c in SSH_FILE_COMMANDS]
            return f"{r['username']}@{r['ip']} {shlex.quote(r['password'])} -- {rng.choice(cmds)}"
        if tool == "db-query":
            r = rng.choice(self.by_tool["db-query"])
            return f"{r['ip']} {r['username']} {shlex.quote(r['password'])} -- {rng.choice(SQL_QUERIES)}"
        if tool == "edit-file":
            texts = [f for f in self.files if f.endswith(".txt")]
            path = rng.choice(texts + [f"{self.home}/{rng.choice(WORK_FILES)}"])
            self._add(path)
            return f"{shlex.quote(path)} -- {rng.choice(NOTES)}"
        if tool == "read-file":
            return shlex.quote(rng.choice(self.files)) if self.files else None
        if tool == "run-script":
            if not self.files:
                return None
            csvs = [f for f in self.files if f.endswith(".csv")]
            choice = rng.choice(["wordcount", "log-grep"] + (["csv-summary"] if csvs else []))
            if choice == "csv-summary":
                return f"csv-summary {shlex.quote(rng.choice(csvs))}"
            path = shlex.quote(rng.choice(self.files))
            return f"wordcount {path}" if choice == "wordcount" else f"log-grep {path} {rng.choice(GREP_WORDS)}"
        if tool == "archive":
            return f"{self.home} /tmp/{self.user}-home.tgz"
        raise ValueError(f"no argument sampler for tool {tool!r}")

    def _add(self, path):
        if path not in self.files:
            self.files.append(path)


def _script_steps(rng, user, template, tools, resources, home_files, n, ctx):
    sampler = _Sampler(rng, user, resources, home_files)
    steps = []
    for i, tool in enumerate(_tool_sequence(rng, template, tools, n)):
        args = f"/home/{user}" if i == 0 else sampler.args(tool)
        if args is None:                            # nothing to read yet: start a notes file instead
            tool, args = "edit-file", sampler.args("edit-file")
        built = registry.construct(tool, args, ctx)
        if not built["ok"]:
            raise ValueError(f"generated step for {user} does not construct: {tool} {args}: {built['error']}")
        steps.append({"tool": tool, "args": args, "delay_s": _delay(rng)})
    return steps


# ---- graph layout (canvas) and the attack shape ----

def _node(node_id, block, position, props, parent=None, cf_out=None):
    data = {"id": node_id, "label": block, "blockType": block, "properties": props}
    if cf_out is not None:
        data["enabledCfOut"] = cf_out
    node = {"id": node_id, "type": block, "position": {"x": position[0], "y": position[1]}, "data": data}
    if parent:
        node["parentId"] = parent
        data["parentId"] = parent
    return node


def _ctrl(eid, src, label, dst):
    return {"id": eid, "source": src, "target": dst, "sourceHandle": f"cf-out-{label}", "targetHandle": "cf-in"}


def _data(eid, src, dst, handle="data-in"):
    return {"id": eid, "source": src, "target": dst, "sourceHandle": "data-out", "targetHandle": handle}


def build_attack_from(canvas, name, generator=None):
    """Python port of App.jsx buildAttackFrom: canvas {nodes, edges} -> the attack JSON the mapper compiles."""
    nodes, edges = canvas["nodes"], canvas["edges"]
    by_id = {n["id"]: n for n in nodes}
    start = next((n for n in nodes if n["data"]["blockType"] == "Start"), None)
    blocks = [{"id": n["id"], "name": n["data"]["blockType"], "properties": dict(n["data"].get("properties") or {})}
              for n in nodes]
    control, data = [], []
    for e in edges:
        src, dst = by_id.get(e["source"]), by_id.get(e["target"])
        if not src or not dst:
            continue
        sh = e.get("sourceHandle") or ""
        if sh.startswith("cf"):
            label = sh[len("cf-out-"):] if sh.startswith("cf-out-") else "next"
            conn = {"from": e["source"], "to": e["target"], "label": label}
            if src["data"]["blockType"] == "Choice":
                conn["backend_decides"] = True
            control.append(conn)
        else:
            access = "read" if src["data"]["blockType"] in ("DataFile", "Parameter") else "write"
            data.append({"from": e["source"], "to": e["target"], "access": access})
    for n in nodes:                                   # cradle: a seated agent gets the Choice data wiring
        parent = by_id.get(n.get("parentId"))
        if parent and parent["data"]["blockType"] == "Choice":
            data.append({"from": parent["id"], "to": n["id"], "access": "write"})
    attack = {"name": name, "start": start["id"] if start else None, "blocks_on_canvas": blocks,
              "control_connections": control, "data_connections": data}
    if generator is not None:
        attack["generator"] = generator
    return attack


def _canvas(ids, agent_block, agent_props, user, home, tools, param_props=None):
    choice = _node(ids("choice"), "Choice", (480, 360), {"name": "tools", "useLlmSuggestion": False})
    choice["data"]["cradleW"], choice["data"]["cradleH"] = 200, 60
    nodes = [
        _node(ids("start"), "Start", (80, 320), {}),
        choice,                                                      # parent precedes its child
        _node(ids("agent"), agent_block, (92, 16), agent_props, parent=ids("choice"), cf_out=["next", "done"]),
    ]
    if param_props is not None:
        nodes.append(_node(ids("param"), "Parameter", (480, 160), param_props))
    nodes += [
        _node(ids("datafile"), "DataFile", (860, 560), {"name": "transcript", "format": "text"}),
        _node(ids("executor"), "Executor", (1040, 300), {"container": "", "host": home, "user": user}),
        _node(ids("stop"), "Stop", (1120, 160), {"debug": False}),
    ]
    edges = [
        _ctrl("c-start-agent", ids("start"), "next", ids("agent")),
        _ctrl("c-agent-stop", ids("agent"), "done", ids("stop")),
        _ctrl("c-agent-exec", ids("agent"), "next", ids("executor")),
        _ctrl("c-exec-agent", ids("executor"), "next", ids("agent")),
    ]
    if param_props is not None:
        edges.append(_data("d-param-agent", ids("param"), ids("agent"), "param-in"))
    for i, tool in enumerate(tools):
        aid = ids(f"action-{tool}")
        nodes.append(_node(aid, "Action", (240 + 180 * (i % 4), 640 + 160 * (i // 4)), {"tool": tool, "user": user}))
        edges.append(_data(f"d-{tool}-choice", aid, ids("choice")))
    edges += [
        _data("d-agent-df", ids("agent"), ids("datafile")),
        _data("d-df-exec", ids("datafile"), ids("executor")),
        _data("d-exec-df", ids("executor"), ids("datafile")),
    ]
    return {"nodes": nodes, "edges": edges}


def _graph(env, user, home, level, seed, steps, role):
    name, password = user["name"], user.get("password") or ""
    actor_id = f"benign-{name}"
    env_name = env.dsl.get("name", "")
    rng = random.Random(f"{seed}/{env_name}/{name}/{level}")

    def ids(part):
        return str(uuid.uuid5(NAMESPACE, f"{env_name}/{name}/{level}/{seed}/{part}"))

    resources = _resources(env, name, password, home)
    tools = _allowed_tools(resources)
    template = personas.TEMPLATES[role]
    home_files = [f["path"] for f in env.bucket(home["name"], "files")
                  if f.get("path", "").startswith(f"/home/{name}/")]
    if level == "limited":
        ctx = ToolContext(dsl=env.dsl, user=name)
        script = _script_steps(rng, name, template, tools, resources, home_files, steps, ctx)
        agent_block = "Human"
        agent_props = {"name": actor_id, "mode": "Script", "goal": "", "steps": json.dumps(script),
                       "seed": seed, "jitter_s": 0, "repeat": 1}
        param_props = None
    else:
        agenda = rng.sample(template["tasks"], min(AGENDA_LEN, len(template["tasks"])))
        persona_resources = [{k: v for k, v in r.items() if k not in ("pages", "files")} for r in resources]
        agent_block = "LLM"
        agent_props = {"name": actor_id, "provider": "", "model": "", "apiKey": "", "baseUrl": ""}
        param_props = {"role": role, "instruction": personas.render_persona(
            template, name=name, agenda=agenda, resources=persona_resources, tools=tools)}
    canvas = _canvas(ids, agent_block, agent_props, name, home["name"], tools, param_props)
    meta = {"version": GENERATOR_VERSION, "level": level, "seed": seed, "user": name, "host": home["name"],
            "actor_id": actor_id, "template": role}
    return {"actor_id": actor_id, "user": name, "host": home["name"], "level": level, "canvas": canvas,
            "attack": build_attack_from(canvas, actor_id, meta)}


# ---- workstation proposal ----

def _proposals(env, missing):
    taken = {h["name"] for _s, h in env.hosts}
    by_subnet, out = {}, []
    for user in missing:
        first = next((h for _s, h in env.hosts if env.bound(user, h["name"])), None)
        subnet = env.subnet_of[first["name"]] if first else (env.hosts[0][0] if env.hosts else None)
        if subnet is None:
            raise ValueError("the environment has no subnet with hosts to put a workstation on")
        if subnet not in by_subnet:
            base = f"workstation-{common.slugify(subnet)}"
            host, n = base, 2
            while host in taken:
                host, n = f"{base}-{n}", n + 1
            taken.add(host)
            by_subnet[subnet] = host
        out.append({"user": user, "host": by_subnet[subnet], "subnet": subnet, "services": ["user-tools"],
                    "image": WORKSTATION_IMAGE})
    return out


def _apply_proposals(raw_env, proposals):
    env = copy.deepcopy(raw_env)
    flat = "networks" not in env
    if not any(s.get("name") == "user-tools" for s in env.get("services", [])):
        lib = service_library.get_service("user-tools") or {}
        env.setdefault("services", []).append({"name": "user-tools", "protocol": "", "port": "",
                                               "version": lib.get("version", "client tools")})
        if not flat:
            env["services"][-1]["type"] = "user-tools"
    conns = env.setdefault("connections", [])

    def connect(src, dst, src_type, dst_type, kind):
        c = {"from": src, "to": dst, "fromType": src_type, "toType": dst_type}
        c.update({"kind": kind} if flat else {"label": kind})
        conns.append(c)

    added = set()
    for p in proposals:
        host = p["host"]
        if host not in added:
            added.add(host)
            spec = {"name": host, "image": p["image"], "ram": "512m", "disk": "1g"}
            if flat:
                env.setdefault("hosts", []).append(spec)
                connect(p["subnet"], host, "Subnet", "Host", "topology")
            else:
                subnet = next(s for net in env["networks"] for s in net["subnets"] if s["name"] == p["subnet"])
                spec["ip"] = _next_ip(subnet)
                subnet.setdefault("hosts", []).append(spec)
            connect("user-tools", host, "Service", "Host", "service")
        connect(p["user"], host, "User", "Host", "account")
    return env


def _next_ip(subnet):
    net = ipaddress.ip_network(subnet["cidr"], strict=False)
    used = {h.get("ip") for h in subnet.get("hosts", [])}
    last = max([int(ipaddress.ip_address(ip)) for ip in used if ip] or [int(net.network_address) + 9])
    return str(ipaddress.ip_address(last + 1))


# ---- entry point ----

def generate(env, level="limited", seed=42, users=None, add_workstation=False, steps=20) -> dict:
    if level not in LEVELS:
        raise ValueError(f"level must be one of {', '.join(LEVELS)}")
    out_env = env
    facts = _Env(to_dsl(env))
    known = [u["name"] for u in facts.users]
    unknown = [u for u in (users or []) if u not in known]
    if unknown:
        raise ValueError(f"unknown user(s) {unknown}; the environment has {known}")
    wanted = [u for u in known if users is None or u in users]
    missing = [u for u in wanted if facts.home(u) is None]
    proposals = _proposals(facts, missing) if missing else None
    if proposals and add_workstation:
        out_env = _apply_proposals(env, proposals)
        facts = _Env(to_dsl(out_env))
        proposals = None
    roles = _persona_roles(facts, seed)
    graphs = []
    for user in facts.users:
        home = facts.home(user["name"])
        if user["name"] in wanted and home is not None:
            graphs.append(_graph(facts, user, home, level, seed, steps, roles[user["name"]]))
    return {"graphs": graphs, "needs_workstation": proposals, "env": out_env,
            "generator_version": GENERATOR_VERSION}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m backend.benign.generator",
                                 description="Generate benign-user agent graphs for an environment.")
    ap.add_argument("--env", required=True, help="environment JSON (flat IDE export or DSL)")
    ap.add_argument("--level", choices=LEVELS, default="limited")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--user", action="append", help="only this user (repeatable)")
    ap.add_argument("--add-workstation", action="store_true")
    ap.add_argument("--attack", action="store_true",
                    help="print only the attack JSON of the single selected user's graph")
    a = ap.parse_args(argv)
    with open(a.env) as fh:
        env = json.load(fh)
    res = generate(env, a.level, a.seed, users=a.user, add_workstation=a.add_workstation, steps=a.steps)
    if a.attack:
        if len(res["graphs"]) != 1:
            ap.error(f"--attack needs exactly one generated graph, got {len(res['graphs'])}")
        sys.stdout.write(dumps(res["graphs"][0]["attack"]))
    else:
        sys.stdout.write(dumps(res))


if __name__ == "__main__":
    main()
