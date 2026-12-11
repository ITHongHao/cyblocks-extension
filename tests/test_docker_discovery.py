"""Backend-agnostic Docker daemon discovery order."""
import unittest
from pathlib import Path

from backend import common

HOME = Path("/Users/someone")
none = lambda: ("", "")


class ResolveDockerHostTest(unittest.TestCase):
    def test_explicit_docker_host_wins(self):
        r = common.resolve_docker_host({"DOCKER_HOST": "tcp://1.2.3.4:2375"}, system="darwin", home=HOME,
                                       context_endpoint=lambda: ("unix:///ctx.sock", "ctx"), exists=lambda p: True)
        self.assertEqual((r["host"], r["source"]), ("tcp://1.2.3.4:2375", "env"))

    def test_active_context_before_socket_search(self):
        r = common.resolve_docker_host({}, system="darwin", home=HOME,
                                       context_endpoint=lambda: ("unix:///Users/someone/.docker/run/docker.sock", "desktop-linux"),
                                       exists=lambda p: True)
        self.assertEqual(r, {"host": "unix:///Users/someone/.docker/run/docker.sock", "source": "context",
                             "context": "desktop-linux"})

    def test_macos_colima_socket_fallback(self):
        sock = HOME / ".colima" / "default" / "docker.sock"
        r = common.resolve_docker_host({}, system="darwin", home=HOME, context_endpoint=none,
                                       exists=lambda p: Path(p) == sock)
        self.assertEqual((r["host"], r["source"]), (f"unix://{sock}", "socket"))

    def test_macos_colima_profile(self):
        sock = HOME / ".colima" / "lab" / "docker.sock"
        r = common.resolve_docker_host({"COLIMA_PROFILE": "lab"}, system="darwin", home=HOME,
                                       context_endpoint=none, exists=lambda p: Path(p) == sock)
        self.assertEqual(r["host"], f"unix://{sock}")

    def test_macos_docker_desktop_socket_without_colima(self):
        sock = HOME / ".docker" / "run" / "docker.sock"
        r = common.resolve_docker_host({}, system="darwin", home=HOME, context_endpoint=none,
                                       exists=lambda p: Path(p) == sock)
        self.assertEqual(r["host"], f"unix://{sock}")

    def test_linux_rootful_then_rootless(self):
        env = {"XDG_RUNTIME_DIR": "/run/user/1000"}
        r = common.resolve_docker_host(env, system="linux", home=HOME, context_endpoint=none, exists=lambda p: True)
        self.assertEqual(r["host"], "unix:///var/run/docker.sock")
        r = common.resolve_docker_host(env, system="linux", home=HOME, context_endpoint=none,
                                       exists=lambda p: str(p) == "/run/user/1000/docker.sock")
        self.assertEqual(r["host"], "unix:///run/user/1000/docker.sock")

    def test_nothing_found(self):
        r = common.resolve_docker_host({}, system="darwin", home=HOME, context_endpoint=none, exists=lambda p: False)
        self.assertEqual((r["host"], r["source"]), ("", "none"))

    def test_unsupported_system(self):
        with self.assertRaises(RuntimeError):
            common.resolve_docker_host({}, system="windows", home=HOME, context_endpoint=none, exists=lambda p: False)

    def test_backend_names(self):
        self.assertEqual(common.docker_backend_name("unix:///Users/x/.colima/default/docker.sock"), "colima")
        self.assertEqual(common.docker_backend_name("unix:///Users/x/.docker/run/docker.sock", "desktop-linux"), "docker-desktop")
        self.assertEqual(common.docker_backend_name("tcp://10.0.0.1:2375"), "other")


if __name__ == "__main__":
    unittest.main()
