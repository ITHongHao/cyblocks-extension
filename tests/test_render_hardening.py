"""Canvas values are interpolated into Dockerfiles and a router script. An imported canvas must not be
able to add Dockerfile instructions (a newline) or shell fragments through them: values that are
identifiers are validated, free text is encoded."""
import base64
import re
import unittest

from backend.compiler import render
from backend.compiler.compose import build_compose
from backend.library import vulnerabilities


def payloads(**kw):
    base = {"services": [], "vulnerabilities": [], "misconfigurations": [], "users": [], "files": []}
    base.update(kw)
    return base


class DockerfileHardeningTest(unittest.TestCase):
    def test_instruction_injection_through_each_field_is_rejected(self):
        cases = {
            "image": lambda v: render.render_host_docker(v, payloads()),
            "package": lambda v: render.render_host_docker("ubuntu:22.04", payloads(services=[{"name": v}])),
            "port": lambda v: render.render_host_docker("ubuntu:22.04", payloads(services=[{"name": "nginx", "port": v}])),
            "user": lambda v: render.render_host_docker("ubuntu:22.04", payloads(users=[{"name": v}])),
            "router image": lambda v: render.render_router_docker(v),
        }
        bad = ["x\nRUN touch /pwned", "x; touch /pwned", "x && curl evil", "$(id)", "x y", ""]
        for field, make in cases.items():
            for value in (bad[:-1] if field == "port" else bad):     # an empty port just means 'no port'
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    make(value)

    def test_normal_values_still_render(self):
        out = render.render_host_docker("ubuntu:22.04", payloads(
            services=[{"name": "openssh-server", "port": 22}], users=[{"name": "alice", "password": "pw"}]))
        self.assertIn("FROM ubuntu:22.04\n", out)
        self.assertIn("apt-get install -y openssh-server", out)
        self.assertIn("EXPOSE 22\n", out)
        self.assertIn("useradd -m -s /bin/bash alice", out)
        render.render_host_docker("registry.example.com:5000/team/app@sha256:" + "a" * 64, payloads())

    def test_misconfiguration_text_cannot_break_out_of_its_line(self):
        evil = "it's\nRUN touch /pwned' ; echo '"
        out = render.render_host_docker("ubuntu:22.04", payloads(misconfigurations=[{"name": "m", "description": evil}]))
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("RUN touch /pwned")]), 0)
        line = next(l for l in out.splitlines() if "misconfigurations" in l)
        encoded = re.search(r"echo ([A-Za-z0-9+/=]+) \|", line).group(1)
        self.assertEqual(base64.b64decode(encoded).decode().rstrip("\n"), evil)   # content preserved exactly

    def test_router_entrypoint_rejects_non_cidr_values(self):
        for bad in ("10.0.0.0/24; touch /pwned", "10.0.0.0/24\nrm -rf /", "not-a-cidr"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render.render_router_entrypoint([bad])
        self.assertIn("-d 172.20.0.0/24 -j RETURN", render.render_router_entrypoint(["172.20.0.0/24"]))

    def test_vulnerability_tag_cannot_add_instructions(self):
        evil = "a'; echo PWNED; echo '\nRUN touch /pwned"
        for vuln in ({"name": "no-such-recipe", "cve": evil}, {"name": evil},
                     {"name": next(iter(vulnerabilities.LIBRARY)), "cve": evil}):
            with self.subTest(vuln=vuln["name"][:20]):
                line = vulnerabilities.render_for_host(vuln)[-1]
                self.assertNotIn("\n", line)
                self.assertNotIn("PWNED", line)
                encoded = re.search(r"echo ([A-Za-z0-9+/=]+) \|", line).group(1)
                self.assertEqual(base64.b64decode(encoded).decode(), evil + "\n")

    def test_plain_vulnerability_tag_renders_as_before(self):
        line = vulnerabilities.render_for_host({"name": "x", "cve": "CVE-2014-6271"})[-1]
        self.assertIn("echo 'CVE-2014-6271' >> /etc/cyblocks/vulnerabilities", line)

    def test_file_path_with_control_characters_is_rejected(self):
        for bad in ("/tmp/a\nFROM x\nRUN touch /pwned\n#", "/tmp/a\rb", "/tmp/a\x00", ""):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "file path"):
                render.render_host_docker("ubuntu:22.04", payloads(files=[{"name": "f", "path": bad}]))
        render.render_host_docker("ubuntu:22.04", payloads(files=[{"name": "f", "path": "/home/a b/it's.txt"}]))

    def test_overlong_host_name_is_a_readable_error(self):
        env = {"name": "e", "networks": [{"name": "e", "subnets": [{"name": "s", "cidr": "172.30.0.0/24",
               "hosts": [{"name": "h" * 300, "image": "ubuntu:22.04", "ip": "172.30.0.10"}]}]}],
               **{k: [] for k in ("services", "vulnerabilities", "misconfigurations", "users", "files",
                                  "routers", "connections", "subnet_connections")}}
        with self.assertRaisesRegex(ValueError, "name is too long"):
            build_compose(env)


if __name__ == "__main__":
    unittest.main()
