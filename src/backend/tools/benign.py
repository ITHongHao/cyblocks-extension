# Benign tool specs. Free shell is never allowed: each tool parses strict arguments,
# validates them against the environment (targets) and the user's directories (paths), and builds its
# command from a template with every interpolated value passed through shlex.quote.
import ipaddress
import posixpath
import re
import shlex
from urllib.parse import urlsplit

from backend.experiment.targets import hosts

from .registry import ToolContext, ToolError, ToolSpec, register

SSH_ALLOWED = ("ls", "cat", "df", "uptime", "ps", "tail", "grep", "wc", "mkdir", "touch", "echo")
SSH_META = set(";&|$`<>()\n")
SQL_STARTS = ("select", "insert", "update", "show", "describe")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")  # no leading "-": never read as an option

# fixed python3 -c snippets; the path (and pattern) arrive as argv, never spliced into code
SCRIPTS = {
    "wordcount": "import sys\nprint(len(open(sys.argv[1]).read().split()))",
    "csv-summary": ("import csv, sys\n"
                    "rows = list(csv.reader(open(sys.argv[1])))\n"
                    "print('rows', max(len(rows) - 1, 0), 'columns', len(rows[0]) if rows else 0)"),
    "log-grep": ("import sys\n"
                 "for line in open(sys.argv[1]):\n"
                 "    if sys.argv[2] in line:\n"
                 "        print(line.rstrip())"),
}


# ---- shared parsing / validation helpers ----

def _split(args):
    try:
        return shlex.split(args)
    except ValueError as e:
        raise ToolError(f"cannot parse arguments ({e})")


def _split_dashes(args):
    # "<head> -- <free text>": the head is shell-split, the text is kept verbatim
    head, sep, tail = (" " + args + " ").partition(" -- ")
    if not sep:
        raise ToolError("expected '--' before the final argument")
    tail = tail.strip()
    if not tail:
        raise ToolError("nothing given after '--'")
    return _split(head), tail


def _expect(tokens, n, usage, optional=0):
    if not n <= len(tokens) <= n + optional:
        raise ToolError(f"expected {usage}")


def _check_target(host, ctx):
    if ctx.dsl is None:
        raise ToolError("no environment context: network tools are unavailable")
    if any(h["name"] == host for _s, h in hosts(ctx.dsl)):
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ToolError(f"{host!r} is not a host of this environment")
    for net in ctx.dsl.get("networks", []):
        for subnet in net.get("subnets", []):
            try:
                if ip in ipaddress.ip_network(subnet.get("cidr", ""), strict=False):
                    return
            except ValueError:
                continue
    raise ToolError(f"{host!r} is outside the environment's subnets")


def _check_name(value, what):
    if not USER_RE.match(value):
        raise ToolError(f"invalid {what} {value!r}")


def _home(ctx):
    if ctx.home:
        return ctx.home
    if ctx.user:
        _check_name(ctx.user, "user")
        return f"/home/{ctx.user}"
    return None


def _under(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def _resolve_path(path, ctx):
    # Absolute paths must sit under the user's home or /tmp; relative ones resolve against the home.
    home = _home(ctx)
    if not path.startswith("/"):
        if home is None:
            raise ToolError(f"relative path {path!r} needs a user home")
        path = posixpath.join(home, path)
    norm = posixpath.normpath(path)
    if norm.startswith("//"):          # normpath keeps a leading '//'
        norm = "/" + norm.lstrip("/")
    roots = ["/tmp"] + ([home] if home else [])
    if not any(_under(norm, r) for r in roots):
        raise ToolError(f"path {path!r} is outside {' and '.join(roots)}")
    return norm


def _no_validate(parsed, ctx):
    return None


# ---- browse ----

BROWSE_USAGE = "<host-or-ip>[:port] [path]"


def _parse_browse(args):
    t = _split(args)
    _expect(t, 1, BROWSE_USAGE, optional=1)
    host, sep, port = t[0].partition(":")
    if sep:
        # digits only (no sign, no spaces); the host part is validated as an environment target
        if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
            raise ToolError(f"invalid port {port!r}: expected a number 1-65535")
        port = str(int(port))
    return {"host": host, "port": port or None, "path": t[1].lstrip("/") if len(t) > 1 else ""}


def _validate_browse(p, ctx):
    _check_target(p["host"], ctx)


def _build_browse(p, ctx):
    netloc = f"{p['host']}:{p['port']}" if p.get("port") else p["host"]
    url = shlex.quote(f"http://{netloc}/{p['path']}")
    return f"curl -sS -o /dev/null -w '%{{http_code}} %{{size_download}}\\n' {url}"


# ---- download (HTTP only) ----

def _parse_download(args):
    t = _split(args)
    _expect(t, 1, "<http-url> [dest]", optional=1)
    return {"url": t[0], "dest": t[1] if len(t) > 1 else None}


def _validate_download(p, ctx):
    try:
        u = urlsplit(p["url"])
        host = u.hostname
        u.port
    except ValueError as e:
        raise ToolError(f"invalid URL ({e})")
    if u.scheme != "http":
        raise ToolError("only http:// URLs are allowed")
    if u.username is not None or not host:
        raise ToolError("invalid URL")
    _check_target(host, ctx)
    p["dest_path"] = _resolve_path(p["dest"] or "/tmp/" + _default_name(u.path), ctx)


def _default_name(url_path):
    base = posixpath.basename(url_path)
    return base if base and NAME_RE.match(base) and base not in (".", "..") else "download"


def _build_download(p, ctx):
    return f"curl -sS -o {shlex.quote(p['dest_path'])} {shlex.quote(p['url'])}"


# ---- ssh-command ----

def _parse_ssh(args):
    t, remote = _split_dashes(args)
    _expect(t, 2, "<user>@<host> <password> -- <remote cmd>")
    user, at, host = t[0].rpartition("@")
    if not at:
        raise ToolError("expected <user>@<host>")
    return {"user": user, "host": host, "password": t[1], "remote": remote}


def _validate_ssh(p, ctx):
    _check_name(p["user"], "user")
    _check_target(p["host"], ctx)
    bad = SSH_META & set(p["remote"])
    if bad:
        raise ToolError(f"shell metacharacter {sorted(bad)[0]!r} not allowed in the remote command")
    if p["remote"].split()[0] not in SSH_ALLOWED:
        raise ToolError(f"remote command must start with one of {', '.join(SSH_ALLOWED)}")


def _build_ssh(p, ctx):
    return (f"sshpass -p {shlex.quote(p['password'])} ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 "
            f"{shlex.quote(p['user'] + '@' + p['host'])} {shlex.quote(p['remote'])}")


# ---- db-query ----

def _parse_db(args):
    t, sql = _split_dashes(args)
    _expect(t, 3, "<host> <user> <password> -- <SQL>")
    return {"host": t[0], "user": t[1], "password": t[2], "sql": sql}


def _validate_db(p, ctx):
    _check_name(p["user"], "user")
    _check_target(p["host"], ctx)
    sql = p["sql"].strip()
    if sql.endswith(";"):
        sql = sql[:-1].rstrip()
    low = sql.lower()
    if not re.match(r"(%s)\b" % "|".join(SQL_STARTS), low):
        raise ToolError(f"SQL must start with one of {', '.join(s.upper() for s in SQL_STARTS)}")
    if ";" in sql:
        raise ToolError("only one SQL statement is allowed")
    if "--" in sql or "/*" in sql or "#" in sql:
        raise ToolError("SQL comments are not allowed")
    if "\\" in sql:
        raise ToolError("backslash (mysql client commands) is not allowed in SQL")
    if re.search(r"into\s+(out|dump)file|load_file", low):
        raise ToolError("file access from SQL is not allowed")
    p["sql"] = sql


def _build_db(p, ctx):
    return (f"mysql -h {shlex.quote(p['host'])} -u {shlex.quote(p['user'])} "
            f"-p{shlex.quote(p['password'])} -e {shlex.quote(p['sql'])}")


# ---- local file tools ----

def _parse_path(args):
    t = _split(args)
    _expect(t, 1, "<path>")
    return {"path": t[0]}


def _validate_path(p, ctx):
    p["path"] = _resolve_path(p["path"], ctx)


def _parse_edit(args):
    t, text = _split_dashes(args)
    _expect(t, 1, "<path> -- <text>")
    return {"path": t[0], "text": text}


def _build_edit(p, ctx):
    return f"printf '%s\\n' {shlex.quote(p['text'])} >> {shlex.quote(p['path'])}"


def _parse_archive(args):
    t = _split(args)
    _expect(t, 2, "<dir> <out.tgz>")
    return {"path": t[0], "out": t[1]}


def _validate_archive(p, ctx):
    p["path"] = _resolve_path(p["path"], ctx)
    p["out"] = _resolve_path(p["out"], ctx)


def _parse_script(args):
    t = _split(args)
    if not t or t[0] not in SCRIPTS:
        raise ToolError(f"script must be one of {', '.join(SCRIPTS)}")
    if t[0] == "log-grep":
        _expect(t, 3, "log-grep <path> <pattern>")
        return {"name": t[0], "path": t[1], "pattern": t[2]}
    _expect(t, 2, f"{t[0]} <path>")
    return {"name": t[0], "path": t[1], "pattern": None}


def _build_script(p, ctx):
    argv = [shlex.quote(p["path"])] + ([shlex.quote(p["pattern"])] if p["pattern"] is not None else [])
    return f"python3 -c {shlex.quote(SCRIPTS[p['name']])} " + " ".join(argv)


def _spec(name, binaries, args_format, description, parse, validate, build):
    register(ToolSpec(name, "benign", binaries, args_format, description, parse, validate, build))


_spec("browse", ("curl",), BROWSE_USAGE,
      "Open an intranet web page and report the HTTP status and size.",
      _parse_browse, _validate_browse, _build_browse)
_spec("download", ("curl",), "<http-url> [dest]",
      "Download a file from an intranet web server (http only) into your home or /tmp.",
      _parse_download, _validate_download, _build_download)
_spec("ssh-command", ("sshpass", "ssh"), "<user>@<host> <password> -- <remote cmd>",
      "Run a simple command (" + ", ".join(SSH_ALLOWED) + ") on another host over ssh with your credentials.",
      _parse_ssh, _validate_ssh, _build_ssh)
_spec("db-query", ("mysql",), "<host> <user> <password> -- <SQL>",
      "Run one SELECT, INSERT, UPDATE, SHOW or DESCRIBE statement on the company database.",
      _parse_db, _validate_db, _build_db)
_spec("edit-file", (), "<path> -- <text>",
      "Append a line of text to a file in your home directory or /tmp.",
      _parse_edit, _validate_path, _build_edit)
_spec("read-file", (), "<path>",
      "Show the contents of a file in your home directory or /tmp.",
      _parse_path, _validate_path, lambda p, ctx: f"cat {shlex.quote(p['path'])}")
_spec("list-dir", (), "<path>",
      "List a directory in your home directory or /tmp.",
      _parse_path, _validate_path, lambda p, ctx: f"ls -la {shlex.quote(p['path'])}")
_spec("run-script", ("python3",), "<wordcount|csv-summary|log-grep> <path> [pattern]",
      "Run a small data task on a file: count words, summarise a CSV, or grep a log for a pattern.",
      _parse_script, _validate_path, _build_script)
_spec("archive", ("tar",), "<dir> <out.tgz>",
      "Pack a work directory into a .tgz archive.",
      _parse_archive, _validate_archive,
      lambda p, ctx: f"tar czf {shlex.quote(p['out'])} {shlex.quote(p['path'])}")
