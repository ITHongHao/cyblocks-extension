"""Office-demo rendering -- company-db init SQL (with escaping), File blocks written via base64 with chown to a
bound user, and the per-host Dockerfiles/compose entries of the office demo. No Docker, no network."""
import base64
import json
import re
import shlex
import unittest

from backend.compiler.compose import build_compose
from backend.compiler.dsl import to_dsl
from backend.compiler.hosts_routers import READY_MARKER
from backend.compiler.payloads import bind_payloads
from backend.compiler.render import DB_INIT_PATH, render_db_init_sql, render_host_docker, write_file_line
from tests.support import load_fixture


def decode_write(line):
    """-> (path, text, owner) of a write_file_line RUN line."""
    m = re.fullmatch(r"RUN mkdir -p (\S+) && echo ([A-Za-z0-9+/=]+) \| base64 -d > (\S+)(?: && chown (\S+):\S+ \S+)?",
                     line)
    assert m, line
    return shlex.split(m.group(3))[0], base64.b64decode(m.group(2)).decode(), m.group(4)


class DbInitSqlTest(unittest.TestCase):
    def test_schema_seed_and_accounts(self):
        sql = render_db_init_sql([{"name": "alice", "password": "alice-Pass1"}])
        self.assertIn("CREATE DATABASE IF NOT EXISTS company;", sql)
        self.assertIn("company.employees", sql)
        self.assertIn("company.orders", sql)
        self.assertEqual(sql.count("(1,'Alice Martin'"), 1)
        self.assertIn("CREATE USER IF NOT EXISTS 'alice'@'%' IDENTIFIED BY 'alice-Pass1';", sql)
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON company.* TO 'alice'@'%';", sql)
        self.assertTrue(sql.rstrip().endswith("FLUSH PRIVILEGES;"))

    def test_password_escaping(self):
        sql = render_db_init_sql([{"name": "bob", "password": "it's\\a'; DROP DATABASE company; --"}])
        self.assertIn("IDENTIFIED BY 'it''s\\\\a''; DROP DATABASE company; --';", sql)
        # every quote in the value is doubled, so the literal never closes early
        literal = re.search(r"IDENTIFIED BY ('(?:[^'\\]|''|\\\\)*');", sql)
        self.assertIsNotNone(literal, sql)

    def test_unsafe_account_names_get_no_account(self):
        sql = render_db_init_sql([{"name": "x'@'%", "password": "p"}, {"name": "", "password": "p"},
                                  {"name": "carol", "password": ""}])
        self.assertNotIn("x'", sql)
        self.assertEqual(sql.count("CREATE USER"), 1)
        self.assertIn("'carol'@'%' IDENTIFIED BY ''", sql)


class FileWriteTest(unittest.TestCase):
    def test_base64_roundtrip_and_quoting(self):
        text = "line 1\nit's \"quoted\" $(rm -rf /) `x`\n"
        line = write_file_line("/srv/my share/a b.txt", text)
        self.assertNotIn("rm -rf", line)
        b64 = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d", line).group(1)
        self.assertEqual(base64.b64decode(b64).decode(), text)
        self.assertNotIn("chown", line)
        self.assertIn("mkdir -p '/srv/my share'", line)
        self.assertIn("> '/srv/my share/a b.txt'", line)

    def test_chown_to_owner(self):
        line = write_file_line("/home/alice/notes.txt", "todo\n", "alice")
        self.assertTrue(line.endswith("&& chown alice:alice /home/alice/notes.txt"))
        self.assertEqual(decode_write(line), ("/home/alice/notes.txt", "todo\n", "alice"))


class OfficeDemoRenderTest(unittest.TestCase):
    def setUp(self):
        self.dsl = to_dsl(load_fixture("envs/benign_demo.json"))
        self.payloads = bind_payloads(self.dsl)

    def docker(self, host):
        return render_host_docker("ubuntu:22.04", self.payloads[host])

    def test_workstation_users_tools_and_owned_home_file(self):
        df = self.docker("workstation-1")
        self.assertIn("sshpass mariadb-client python3", df)
        self.assertIn("RUN useradd -m -s /bin/bash alice\n", df)
        self.assertIn("RUN useradd -m -s /bin/bash bob\n", df)
        writes = [decode_write(l) for l in df.splitlines() if "base64 -d >" in l]
        self.assertIn(("/home/alice/notes.txt", "todo: quarterly report\n", "alice"), writes)
        # users exist before their files are written
        self.assertLess(df.index("useradd -m -s /bin/bash alice"), df.index("chown alice:alice"))

    def test_home_file_of_unbound_user_not_chowned(self):
        payloads = {"services": [], "vulnerabilities": [], "misconfigurations": [], "users": [],
                    "files": [{"name": "n", "path": "/home/alice/n.txt", "contents": "x"}]}
        df = render_host_docker("ubuntu:22.04", payloads)
        self.assertNotIn("chown", df)

    def test_fileserver_password_ssh_and_accounts(self):
        df = self.docker("fileserver")
        self.assertIn("PasswordAuthentication yes", df)
        for user in ("alice", "bob", "carol"):
            self.assertIn(f"useradd -m -s /bin/bash {user}", df)
        self.assertIn("usermod -aG sudo carol", df)
        paths = [decode_write(l)[0] for l in df.splitlines() if "base64 -d >" in l]
        self.assertIn("/srv/share/budget.csv", paths)

    def test_db_host_gets_init_sql_for_bound_users(self):
        df = self.docker("db")
        self.assertIn("mariadb-server", df)
        writes = {p: body for p, body, _o in (decode_write(l) for l in df.splitlines() if "base64 -d >" in l)}
        sql = writes[DB_INIT_PATH]
        self.assertIn("'alice'@'%' IDENTIFIED BY 'alice-Pass1'", sql)
        self.assertIn("'bob'@'%' IDENTIFIED BY 'bob-Pass1'", sql)
        self.assertNotIn("carol", sql)

    def test_intranet_pages(self):
        df = self.docker("intranet")
        self.assertIn("nginx", df)
        paths = [decode_write(l)[0] for l in df.splitlines() if "base64 -d >" in l]
        self.assertEqual(sorted(paths), ["/var/www/html/index.html", "/var/www/html/policies.html",
                                         "/var/www/html/reports/q3.html"])

    def test_compose_start_commands(self):
        compose, _files = build_compose(self.dsl)
        services = compose["services"]
        db_cmd = " ".join(next(s for s in services.values() if s["container_name"].endswith("_db"))["command"])
        self.assertIn("mysqld_safe", db_cmd)
        self.assertIn(DB_INIT_PATH, db_cmd)
        web_cmd = " ".join(next(s for s in services.values() if s["container_name"].endswith("_intranet"))["command"])
        self.assertIn("nginx", web_cmd)
        fs_cmd = " ".join(next(s for s in services.values() if s["container_name"].endswith("_fileserver"))["command"])
        self.assertIn("sshd", fs_cmd)
        # the start script ends by touching the ready marker (after db init), then keeps the container alive
        self.assertTrue(db_cmd.endswith(f"touch {READY_MARKER}; exec tail -f /dev/null"), db_cmd)
        ws = next(s for s in services.values() if s["container_name"] == "cyblocks_office-demo_workstation-1")
        self.assertEqual(ws["command"], ["tail", "-f", "/dev/null"])


class FakeDocker:
    """Injectable runner for wait_until_started: `ready_after` failed marker checks per container, then ready;
    `running` is what `docker inspect` reports; `hang` makes every exec raise TimeoutExpired."""

    def __init__(self, ready_after=0, running="true", hang=False):
        self.ready_after, self.running, self.hang = ready_after, running, hang
        self.calls, self.checks = [], 0

    def __call__(self, argv):
        import subprocess
        self.calls.append(argv)
        if argv[1] == "inspect":
            return subprocess.CompletedProcess(argv, 0, stdout=self.running + "\n", stderr="")
        if self.hang:
            raise subprocess.TimeoutExpired(argv, 30)
        self.checks += 1
        return subprocess.CompletedProcess(argv, 0 if self.checks > self.ready_after else 1, stdout="", stderr="")


class WaitUntilStartedTest(unittest.TestCase):
    COMPOSE = {"services": {
        "db": {"container_name": "cyblocks_p_db",
               "command": ["/bin/sh", "-c", f"x; touch {READY_MARKER}; exec tail -f /dev/null"]},
        "ws": {"container_name": "cyblocks_p_ws", "command": ["tail", "-f", "/dev/null"]},
        "web": {"container_name": "cyblocks_p_web", "image": "nginx"}}}

    def run_wait(self, fake, timeout):
        import tempfile
        from pathlib import Path
        import yaml
        from backend.deploy import docker as deploy_docker
        with tempfile.TemporaryDirectory() as d:
            compose, log = Path(d) / "c.yaml", Path(d) / "deploy.log"
            compose.write_text(yaml.safe_dump(self.COMPOSE))
            log.write_text("")
            not_started = deploy_docker.wait_until_started("docker", compose, log, timeout=timeout, interval=0,
                                                           runner=fake)
            return not_started, log.read_text()

    def execs(self, fake):
        return [c for c in fake.calls if c[1] == "exec"]

    def test_polls_only_hosts_with_start_scripts(self):
        fake = FakeDocker(ready_after=2)
        not_started, _log = self.run_wait(fake, timeout=5)
        self.assertEqual(not_started, {})
        self.assertEqual(len(self.execs(fake)), 3)
        self.assertTrue(all(c[-1] == "cyblocks_p_db" or c[2] == "cyblocks_p_db" for c in fake.calls))
        self.assertEqual(self.execs(fake)[0], ["docker", "exec", "cyblocks_p_db", "test", "-f", READY_MARKER])

    def test_timeout_reports_not_started(self):
        not_started, log = self.run_wait(FakeDocker(ready_after=10**6), timeout=0)
        self.assertEqual(list(not_started), ["cyblocks_p_db"])
        self.assertIn("not started", not_started["cyblocks_p_db"])
        self.assertIn("cyblocks_p_db", log)

    def test_hung_exec_counts_as_not_ready(self):
        fake = FakeDocker(hang=True)
        not_started, _log = self.run_wait(fake, timeout=0)       # no TimeoutExpired escapes
        self.assertEqual(list(not_started), ["cyblocks_p_db"])

    def test_exited_container_fails_fast(self):
        import time
        fake = FakeDocker(ready_after=10**6, running="false")
        t0 = time.monotonic()
        not_started, log = self.run_wait(fake, timeout=60)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(len(self.execs(fake)), 1)
        self.assertIn("not running", not_started["cyblocks_p_db"])
        self.assertIn("not running", log)

    def test_deploy_state_carries_warnings(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from backend.deploy import docker as deploy_docker
        with tempfile.TemporaryDirectory() as d:
            build = Path(d) / "p" / "build"
            build.mkdir(parents=True)
            (build / "docker-compose.yaml").write_text("services: {}\n")
            with mock.patch.object(deploy_docker.common, "DEFAULT_RUNS_DIR", Path(d)), \
                    mock.patch.object(deploy_docker.boot, "ensure_docker_backend_running"), \
                    mock.patch.object(deploy_docker.common, "ensure_docker_ready", return_value="docker"), \
                    mock.patch.object(deploy_docker.common, "run"), \
                    mock.patch.object(deploy_docker.preflight, "check_subnets"), \
                    mock.patch.object(deploy_docker, "wait_until_started",
                                      return_value={"cyblocks_p_db": "container is not running"}):
                state = deploy_docker.deploy({"name": "p"}, docker="docker", project_override=None)
                saved = json.loads((Path(d) / "p" / "deployment.json").read_text())
        self.assertEqual(state["warnings"], ["cyblocks_p_db: container is not running"])
        self.assertEqual(saved["warnings"], state["warnings"])

if __name__ == "__main__":
    unittest.main()
