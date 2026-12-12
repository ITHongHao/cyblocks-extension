import base64
import ipaddress
import posixpath
import re
import shlex

from .types import Payloads
from backend.library import services as service_library
from backend.library import vulnerabilities

DB_INIT_PATH = "/opt/cyblocks/db-init.sql"
_SQL_IDENT = re.compile(r"[A-Za-z0-9_.-]{1,32}")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# Canvas values end up inside Dockerfile instructions and a router shell script, and a canvas can come
# from anyone. Identifiers are validated (a newline or shell metacharacter is rejected); free text is
# base64-encoded. Valid names keep rendering exactly as before.
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}")
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_:-]{0,127}")
_PORT = re.compile(r"[0-9]{1,5}(/(tcp|udp))?")
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


def _checked(value, pattern, what: str) -> str:
    text = str(value)
    if not pattern.fullmatch(text):
        raise ValueError(f"invalid {what} {text[:40]!r}: only letters, digits and . _ - + : / @ are allowed "
                         f"(no spaces, quotes, newlines or shell characters)")
    return text


def write_file_line(path: str, contents: str, owner: str | None = None) -> str:
    # One RUN line that writes `contents` to `path` byte-for-byte. The text travels as base64, so
    # quotes, newlines and shell metacharacters in it cannot break (or inject into) the build.
    # quoting cannot protect a newline: it ends the Dockerfile instruction
    if not path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError(f"invalid file path {path[:40]!r}: it is empty or contains a control character")
    parent = posixpath.dirname(path) or "/"
    line = f"RUN mkdir -p {shlex.quote(parent)} && echo {_b64(contents)} | base64 -d > {shlex.quote(path)}"
    if owner:
        line += f" && chown {owner}:{owner} {shlex.quote(path)}"
    return line


def _sql_str(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def render_db_init_sql(users: list[dict]) -> str:
    # Seed data for the `company-db` service plus one database account per User block bound to
    # the host (same name and password as the OS account). Idempotent, so a container restart
    # can replay it.
    sql = [
        "CREATE DATABASE IF NOT EXISTS company;",
        "CREATE TABLE IF NOT EXISTS company.employees (id INT PRIMARY KEY, name VARCHAR(64), dept VARCHAR(32));",
        "CREATE TABLE IF NOT EXISTS company.orders (id INT PRIMARY KEY AUTO_INCREMENT, item VARCHAR(64), amount DECIMAL(10,2), created DATE);",
        "INSERT IGNORE INTO company.employees (id, name, dept) VALUES "
        "(1,'Alice Martin','engineering'),(2,'Bob Chen','finance'),(3,'Carol Diaz','it'),(4,'Dan Okafor','sales'),"
        "(5,'Eve Larsen','engineering'),(6,'Farid Aziz','finance'),(7,'Grace Kim','sales'),(8,'Hugo Brandt','support'),"
        "(9,'Ines Costa','support'),(10,'Jun Sato','engineering');",
        "INSERT IGNORE INTO company.orders (id, item, amount, created) VALUES "
        "(1,'laptop',1450.00,'2026-07-02'),(2,'monitor',320.50,'2026-07-09'),(3,'keyboard',79.90,'2026-07-15'),"
        "(4,'licenses',2200.00,'2026-08-01'),(5,'dock',189.00,'2026-08-11'),(6,'headset',99.00,'2026-08-19'),"
        "(7,'laptop',1510.00,'2026-09-03'),(8,'chairs',860.00,'2026-09-12'),(9,'cables',45.25,'2026-09-20'),"
        "(10,'server',5400.00,'2026-09-28');",
    ]
    for user in users:
        name = str(user.get("name", ""))
        if not _SQL_IDENT.fullmatch(name):
            continue                      # not expressible as a safe account name -> no DB account
        account = f"{_sql_str(name)}@'%'"
        password = _sql_str(user.get("password") or "")
        sql.append(f"CREATE USER IF NOT EXISTS {account} IDENTIFIED BY {password};")
        sql.append(f"ALTER USER {account} IDENTIFIED BY {password};")
        sql.append(f"GRANT SELECT, INSERT, UPDATE ON company.* TO {account};")
    sql.append("FLUSH PRIVILEGES;")
    return "\n".join(sql) + "\n"


def render_host_docker(image: str, payloads_for_host: Payloads, routed: bool = False) -> str:
    # Returns the Dockerfile text for one host (called for hosts WITH payloads OR routed hosts).
    # service["name"] IS the package name; vulns/misconfigs become marker files. Values are
    # interpolated raw -- shell-injection hardening intentionally skipped for now.
    # iproute2 THREAD: add a `routed: bool = False` param to the signature so write_artifact can
    #   tell this renderer whether to install the `ip` tool (see Step 4b below).

    # Step 1: base image. Every line below appends to this string.
    dockerfile = f"FROM {_checked(image, _IMAGE, 'image')}\n"

    # Step 2: services -> install layers (portable across debian/alpine/rhel), then EXPOSE.
    for service in payloads_for_host["services"]:
        pkg = _checked(service["name"], _PACKAGE, "service name")   # the PACKAGE name -- NOT the whole service dict
        recipe = service_library.recipe_lines(pkg)
        if recipe:
            # catalog entry with its own install recipe (services.json "lines"), like vulns have
            dockerfile += "\n".join(recipe) + "\n"
            if service.get("port"):
                dockerfile += f"EXPOSE {_checked(service['port'], _PORT, 'port')}\n"
            continue
        # Best-effort install: a service may be a LOGICAL anchor rather than an apt package -- e.g.
        # a web app served by the base image (struts on a tomcat:* host) or a vuln that installs its
        # own software. Those have no package by that name, so we end the chain with `|| true` and
        # let the service act purely as an expose/vuln anchor instead of failing the whole build.
        # Trade-off: a typo in a REAL package name installs nothing silently -- check the marker
        # files / `docker logs` if a service you expected to install isn't running.
        dockerfile += f"RUN (apt-get update && apt-get install -y {pkg}) \\\n"
        dockerfile += f" || (apk add --no-cache {pkg}) \\\n"
        dockerfile += f" || (yum install -y {pkg}) \\\n"
        dockerfile += f" || true\n"
        # EXPOSE only when the service declares a port.
        if service.get("port"):
            dockerfile += f"EXPOSE {_checked(service['port'], _PORT, 'port')}\n"

    # Step 3: vulnerabilities -> query the library for the real recipe (Dockerfile lines that stand
    #   up the vuln + a marker file). Unknown names fall back to a marker file only (see
    #   vulnerability_library.render_for_host), so an unrecognized vuln never breaks the build.
    for vuln in payloads_for_host["vulnerabilities"]:
        for line in vulnerabilities.render_for_host(vuln):
            dockerfile += line + "\n"

    # Step 4: misconfigurations -> marker file (description if present, else name).
    for misc in payloads_for_host["misconfigurations"]:
        tag = misc.get("description") or misc["name"]
        dockerfile += f"RUN mkdir -p /etc/cyblocks && echo {_b64(str(tag) + chr(10))} | base64 -d >> /etc/cyblocks/misconfigurations\n"

    # Step 4b (iproute2 THREAD): when `routed`, install the `ip` binary so deploy's apply_routes
    #   can run `docker exec ... ip route replace`. Append the SAME portable install you use for
    #   services, with package "iproute2":
    #     if routed:
    #         dockerfile += "RUN (apt-get update && apt-get install -y iproute2) \\\n"
    #         dockerfile += " || (apk add --no-cache iproute2) \\\n"
    #         dockerfile += " || (yum install -y iproute2)\n"
    #   (Optional: factor the apt||apk||yum triple into a helper portable_install(pkg) -- it's now
    #    used for both services and iproute2.)
    if routed:
        dockerfile += "RUN (apt-get update && apt-get install -y iproute2) \\\n"
        dockerfile += " || (apk add --no-cache iproute2) \\\n"
        dockerfile += " || (yum install -y iproute2)\n"

    # Step 6 (users/files milestone): realize accounts from payloads_for_host["users"].
    #   For each user {name, password, privilege_level}:
    #     - create the account WITH a home dir + shell,
    #     - set the password only if one is given,
    #     - elevate admins/root (sudo on debian, wheel on rhel/alpine -- same || fallback style).
    #   NOTE: do users BEFORE files so a future `chown <user> <path>` has an account to point at.
    for user in payloads_for_host["users"]:
        _checked(user["name"], _USER, "user name")
        dockerfile += f"RUN useradd -m -s /bin/bash {user['name']}\n"
        if user.get("password"):
            # base64 so a quote in the password cannot break the build
            dockerfile += f"RUN echo {_b64(user['name'] + ':' + user['password'])} | base64 -d | chpasswd\n"
        if user.get("privilege_level") in ("admin", "root"):
            dockerfile += f"RUN usermod -aG sudo {user['name']} || usermod -aG wheel {user['name']}\n"

    # Step 7 (users/files milestone): write files from payloads_for_host["files"], AFTER users so
    #   a file under /home/<user>/ can be handed to that user. Contents fall back to the
    #   sensitivity label, then the name.
    bound_users = {u["name"] for u in payloads_for_host["users"]}
    for f in payloads_for_host["files"]:
        body = f.get("contents") or f.get("sensitivity") or f["name"]#so our file can always fall back to abody if one was not set up 
        parts = f["path"].split("/")
        owner = parts[2] if len(parts) > 3 and parts[1] == "home" and parts[2] in bound_users else None
        dockerfile += write_file_line(f["path"], body + "\n", owner) + "\n"

    # Step 8: services that need generated seed data (company-db) get their init SQL, built from
    #   the users bound to this host.
    if any(service_library.needs_db_init(s.get("name", "")) for s in payloads_for_host["services"]):
        dockerfile += write_file_line(DB_INIT_PATH, render_db_init_sql(payloads_for_host["users"])) + "\n"

    # Step 5: done -- one string, already newline-terminated per line.
    return dockerfile


def render_router_docker(image: str) -> str:
    # FROM <image>
    # RUN (apt-get update && apt-get install -y iptables) || (apk add --no-cache iptables) || (yum install -y iptables)
    # COPY entrypoint.sh /entrypoint.sh
    # RUN chmod +x /entrypoint.sh
    # ENTRYPOINT ["/entrypoint.sh"]
    dockerfile = f"FROM {_checked(image, _IMAGE, 'image')}\n"
    dockerfile += "RUN (apt-get update && apt-get install -y iptables) \\\n"
    dockerfile += " || (apk add --no-cache iptables) \\\n"
    dockerfile += " || (yum install -y iptables)\n"
    dockerfile += "COPY entrypoint.sh /entrypoint.sh\n"
    dockerfile += "RUN chmod +x /entrypoint.sh\n"
    dockerfile += "ENTRYPOINT [\"/entrypoint.sh\"]\n"
    return dockerfile


def render_router_entrypoint(env_cidrs: list[str] | None = None) -> str:
    # Enable forwarding + NAT, then HAND OFF: run the given command if there is one, else stay alive.
    # Without the keep-alive the script returns after setup and the router container Exits (0) -- but
    # the router must keep running to forward traffic for the subnets it bridges.
    #
    # NAT scope: only traffic LEAVING the environment is masqueraded. For every environment subnet
    # a RETURN rule comes first, so internal flows keep their real source IP (a server sees the
    # client, not the router) -- needed for attribution and true to a single organisation's network.
    entrypoint = "#!/bin/sh\n"
    entrypoint += "sysctl -w net.ipv4.ip_forward=1\n"
    for cidr in env_cidrs or []:
        cidr = str(ipaddress.ip_network(cidr, strict=False))      # ValueError on anything but a network
        entrypoint += f"iptables -t nat -A POSTROUTING -d {cidr} -j RETURN\n"
    entrypoint += "iptables -t nat -A POSTROUTING -j MASQUERADE\n"
    entrypoint += "if [ \"$#\" -gt 0 ]; then\n"
    entrypoint += "  exec \"$@\"\n"
    entrypoint += "else\n"
    entrypoint += "  exec tail -f /dev/null\n"
    entrypoint += "fi\n"
    return entrypoint
