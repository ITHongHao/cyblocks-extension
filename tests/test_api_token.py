"""A container reaches the host API as 127.0.0.1 with any Host/Origin header it likes, so those
checks cannot tell it from the IDE. The API therefore also requires a per-session token that only the
browser learns (via the URL fragment, which is never sent over the network)."""
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from backend import api

TOKEN = "t0ken-for-tests"


class ApiRobustnessTest(unittest.TestCase):
    """Malformed requests get a 4xx, and a client that stalls cannot hold a thread forever."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_port

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def raw(self, headers, body=b""):
        import socket
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        s.sendall(b"POST /compile HTTP/1.1\r\nHost: localhost:8000\r\nContent-Type: application/json\r\n"
                  + headers + b"\r\n\r\n" + body)
        data = s.recv(4096)
        s.close()
        return int(data.split(b" ", 2)[1])

    def post(self, path, body: bytes):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Host": "localhost:8000"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_wrong_shape_bodies_are_400(self):
        with mock.patch.object(api.boot, "stop_docker_backend") as stop:
            for path in ("/compile", "/deploy", "/quit", "/end", "/experiment/status"):
                for body in (b"[]", b"1", b'"x"'):
                    with self.subTest(path=path, body=body):
                        self.assertEqual(self.post(path, body)[0], 400)
        stop.assert_not_called()
        code, body = self.post("/attack-status", b"{}")
        self.assertEqual(code, 400)
        self.assertIn("missing field", body["error"])

    def test_deeply_nested_json_is_a_400_not_a_dropped_connection(self):
        self.assertEqual(self.post("/compile", b"[" * 100_000 + b"]" * 100_000)[0], 400)

    def test_quit_and_end_refuse_names_that_are_not_project_slugs(self):
        with mock.patch.object(api.common, "run") as run, \
                mock.patch.object(api.boot, "stop_docker_backend") as stop:
            for path in ("/quit", "/end"):
                for name in ("../x", "/tmp/x", "..", "a b", 5):
                    with self.subTest(path=path, name=name):
                        self.assertEqual(self.post(path, json.dumps({"project": name}).encode())[0], 400)
        run.assert_not_called()
        stop.assert_not_called()

    def test_end_reports_whether_the_backend_was_stopped(self):
        with mock.patch.object(api, "do_quit", return_value={"project": "p", "status": "down"}):
            for stopped, word in ((True, "stopped"), (False, "running")):
                with mock.patch.object(api.boot, "stop_docker_backend", return_value=stopped):
                    self.assertEqual(self.post("/end", b'{"project": "p"}')[1]["backend"], word)

    def test_a_second_experiment_start_is_a_409(self):
        from backend.experiment import orchestrator
        busy = orchestrator.ExperimentRunning("experiment abc is still running; stop it first")
        with mock.patch.object(orchestrator, "start_experiment", side_effect=busy):
            code, body = self.post("/experiment/start", b'{"env": {"name": "p"}}')
        self.assertEqual(code, 409)
        self.assertIn("still running", body["error"])

    def test_invalid_json_is_a_400_not_a_500(self):
        self.assertEqual(self.raw(b"Content-Length: 5", b"{nope"), 400)

    def test_negative_or_garbage_content_length_is_a_400(self):
        self.assertEqual(self.raw(b"Content-Length: -5"), 400)
        self.assertEqual(self.raw(b"Content-Length: abc"), 400)

    def test_request_body_over_the_limit_is_a_413(self):
        self.assertEqual(self.raw(b"Content-Length: %d" % (api.MAX_BODY_BYTES + 1)), 413)

    def test_handler_has_a_read_timeout(self):
        self.assertIsNotNone(api.Handler.timeout)
        self.assertLessEqual(api.Handler.timeout, 120)


class PortInUseTest(unittest.TestCase):
    def test_second_api_exits_cleanly_and_leaves_the_first_ones_runs_alone(self):
        import socket
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        port = holder.getsockname()[1]
        self.addCleanup(holder.close)
        err = []
        with mock.patch("backend.experiment.manifest.mark_abandoned") as abandoned, \
                mock.patch.object(api, "sweep_leftover_collectors") as swept, \
                mock.patch.object(api, "API_TOKEN", None), \
                mock.patch("sys.stderr") as stderr:
            stderr.write.side_effect = err.append
            with self.assertRaises(SystemExit) as cm:
                api.main(["--port", str(port)])
        self.assertEqual(cm.exception.code, 1)
        self.assertIn(str(port), "".join(err))              # a one-line message, not a traceback
        self.assertNotIn("Traceback", "".join(err))
        abandoned.assert_not_called()                       # the API already on that port owns those runs
        swept.assert_not_called()


class ApiTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        p = mock.patch.object(api, "API_TOKEN", TOKEN)
        p.start()
        self.addCleanup(p.stop)

    def req(self, path, method="GET", token=None, body=None, headers=None):
        h = {"Host": "localhost:8000", **(headers or {})}      # what a container would spoof
        if token is not None:
            h["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_get_without_token_is_refused(self):
        self.assertEqual(self.req("/vulnerabilities")[0], 401)
        self.assertEqual(self.req("/services")[0], 401)
        self.assertEqual(self.req("/experiment/runs")[0], 401)

    def test_post_without_or_with_wrong_token_is_refused(self):
        self.assertEqual(self.req("/quit", "POST", body={"project": "x"})[0], 401)
        self.assertEqual(self.req("/quit", "POST", token="nope", body={"project": "x"})[0], 401)

    def test_spoofed_host_and_origin_do_not_substitute_for_the_token(self):
        h = {"Origin": "http://localhost:5173"}
        self.assertEqual(self.req("/deploy", "POST", body={}, headers=h)[0], 401)

    def test_unknown_post_path_does_not_answer_before_the_checks(self):
        self.assertEqual(self.req("/no-such-route", "POST", body={})[0], 401)           # no token
        self.assertEqual(self.req("/no-such-route", "POST", token=TOKEN, body={})[0], 404)
        self.assertEqual(self.req("/no-such-route", "POST", token=TOKEN, body={},
                                  headers={"Host": "evil.example"})[0], 403)             # foreign Host

    def test_valid_token_passes(self):
        status, body = self.req("/vulnerabilities", token=TOKEN)
        self.assertEqual(status, 200)
        json.loads(body)

    def test_health_stays_open_and_does_not_leak_the_token(self):
        status, body = self.req("/health")
        self.assertEqual(status, 200)
        self.assertNotIn(TOKEN.encode(), body)

    def test_preflight_needs_no_token_and_allows_the_authorization_header(self):
        r = urllib.request.Request(self.base + "/deploy", method="OPTIONS", headers={
            "Host": "localhost:8000", "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"})
        with urllib.request.urlopen(r) as resp:
            self.assertEqual(resp.status, 204)
            self.assertIn("Authorization", resp.headers["Access-Control-Allow-Headers"])

    def test_main_generates_a_token_and_prints_the_ide_url(self):
        out = []
        server = mock.MagicMock()
        server.serve_forever.side_effect = KeyboardInterrupt
        with mock.patch.object(api, "ThreadingHTTPServer", return_value=server), \
                mock.patch("backend.experiment.manifest.mark_abandoned"), \
                mock.patch.object(api, "sweep_leftover_collectors"), \
                mock.patch.object(api, "stop_live_experiment"), \
                mock.patch.dict("os.environ", {"CYBLOCKS_API_TOKEN": ""}), \
                mock.patch("signal.signal"), \
                mock.patch("builtins.print", side_effect=lambda *a, **k: out.append(" ".join(map(str, a)))), \
                mock.patch.object(api, "API_TOKEN", None):
            api.main(["--port", "0"])
            token = api.API_TOKEN
        self.assertGreaterEqual(len(token or ""), 20)
        self.assertTrue(any(f"#token={token}" in line for line in out))

    def test_no_token_configured_means_no_check(self):
        with mock.patch.object(api, "API_TOKEN", None):
            self.assertEqual(self.req("/vulnerabilities")[0], 200)


if __name__ == "__main__":
    unittest.main()
