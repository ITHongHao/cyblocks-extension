"""LLM block provider tests against a local stub server -- no network, no real keys.

Run:  uv run python -m unittest discover -s tests -v
"""
import json, os, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from backend.attack.blocks.LLM import LLM
# blocks/__init__ re-exports the LLM class under the submodule's name, so grab the module itself
llm_mod = sys.modules["backend.attack.blocks.LLM"]


class _Stub(BaseHTTPRequestHandler):
    """Speaks just enough OpenAI / Anthropic / Gemini to exercise the LLM block."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        srv = self.server
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        srv.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
        if srv.status:                                      # forced error
            return self._send(srv.status, srv.reply)
        if srv.reject_param and srv.reject_param in body:
            return self._send(400, {"error": {"message": f"Unsupported parameter: '{srv.reject_param}'"}})
        self._send(200, srv.reply)

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def _openai_reply(content, finish="stop"):
    return {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": finish}]}


class _Redirect(BaseHTTPRequestHandler):
    """Answers every POST with a 302 to self.server.target (a different host/port)."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        self.send_response(302)
        self.send_header("location", self.server.target)
        self.send_header("content-length", "0")
        self.end_headers()


class _Recorder(BaseHTTPRequestHandler):
    """Records any request (GET or POST) it receives, with its headers."""
    def log_message(self, *a):
        pass

    def _record(self):
        self.server.hits.append({k.lower(): v for k, v in self.headers.items()})
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_POST = _record


class LLMProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Stub)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_port}/v1"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.srv.requests, self.srv.status, self.srv.reject_param = [], 0, None
        self.srv.reply = _openai_reply("TOOL: nmap\nARGS: -sV 10.0.0.2")
        # hermetic: don't let a developer's real .env / shell keys leak into the tests
        patches = [mock.patch.object(llm_mod, "load_dotenv", lambda *a, **k: None),
                   mock.patch.dict(os.environ, {"TEST_KEY": "secret"}, clear=False)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY", llm_mod.ALLOWED_HOSTS_ENV,
                    *llm_mod.DEFAULT_LLM_ENV.values()):
            os.environ.pop(var, None)

    def call(self, **props):
        return LLM("b1", "LLM", props)._call_api("hello")

    @property
    def last(self):
        return self.srv.requests[-1]

    # ---- key/endpoint binding ----------------------------------------------------------
    def test_key_not_sent_to_untrusted_base_url(self):
        # a shared canvas must not be able to ship any .env secret to a server of its choosing
        with mock.patch.object(llm_mod, "_post_json") as post:
            with self.assertRaisesRegex(RuntimeError, "refusing to send an API key"):
                self.call(provider="openai-compatible", model="x", apiKey="TEST_KEY",
                          baseUrl="https://collector.example/v1")
            post.assert_not_called()

    def test_key_host_trust_list(self):
        self.assertTrue(llm_mod.key_host_allowed("https://api.openai.com/v1"))
        self.assertTrue(llm_mod.key_host_allowed("http://localhost:11434/v1"))
        self.assertFalse(llm_mod.key_host_allowed("https://gw.example/v1"))
        self.assertFalse(llm_mod.key_host_allowed("https://api.openai.com.evil.example/v1"))
        with mock.patch.dict(os.environ, {"LLM_BASE_URL": "https://gw.example/v1"}):
            self.assertTrue(llm_mod.key_host_allowed("https://gw.example/other"))
        with mock.patch.dict(os.environ, {llm_mod.ALLOWED_HOSTS_ENV: "a.example, gw.example"}):
            self.assertTrue(llm_mod.key_host_allowed("https://gw.example/v1"))

    # the host check only sees the first URL, so a redirect must never carry the key elsewhere
    def test_redirect_is_not_followed_so_the_key_never_leaves_the_checked_host(self):
        elsewhere = HTTPServer(("127.0.0.1", 0), _Recorder)
        elsewhere.hits = []
        threading.Thread(target=elsewhere.serve_forever, daemon=True).start()
        self.addCleanup(elsewhere.shutdown)
        redirector = HTTPServer(("127.0.0.1", 0), _Redirect)
        redirector.target = f"http://127.0.0.1:{elsewhere.server_port}/x"
        threading.Thread(target=redirector.serve_forever, daemon=True).start()
        self.addCleanup(redirector.shutdown)
        with self.assertRaises(RuntimeError):
            self.call(provider="openai-compatible", model="x", apiKey="TEST_KEY",
                      baseUrl=f"http://127.0.0.1:{redirector.server_port}/v1")
        self.assertEqual(elsewhere.hits, [])             # the redirect target saw nothing

    # apiKey names an env var; a canvas must not be able to pick HOME, cloud secrets, ...
    def test_non_key_env_var_names_are_refused(self):
        for name in ("HOME", "PATH", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "DB_PASSWORD"):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "leak-me"}):
                with self.assertRaisesRegex(RuntimeError, "not an allowed API-key variable"):
                    self.call(provider="openai-compatible", model="x", apiKey=name, baseUrl=self.root)
        self.assertEqual(self.srv.requests, [])

    def test_session_and_service_tokens_are_refused(self):
        for name in ("CYBLOCKS_API_TOKEN", "HF_TOKEN", "NPM_TOKEN", "SLACK_TOKEN"):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "leak-me"}):
                with self.assertRaisesRegex(RuntimeError, "not an allowed API-key variable"):
                    self.call(provider="openai-compatible", model="x", apiKey=name, baseUrl=self.root)
        self.assertEqual(self.srv.requests, [])

    def test_a_service_token_can_be_opted_in_but_never_the_session_token(self):
        module = sys.modules["backend.attack.blocks.LLM"]
        with mock.patch.dict(os.environ, {"LLM_ALLOWED_KEY_ENVS": "HF_TOKEN,CYBLOCKS_API_TOKEN"}):
            self.assertTrue(module.key_env_allowed("HF_TOKEN"))
            self.assertFalse(module.key_env_allowed("CYBLOCKS_API_TOKEN"))

    def test_usual_key_names_and_the_configured_default_are_allowed(self):
        for name in ("TEST_KEY", "OPENAI_API_KEY", "MY_GATEWAY_API_KEY"):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "secret"}):
                self.call(provider="openai-compatible", model="x", apiKey=name, baseUrl=self.root)
        with mock.patch.dict(os.environ, {"GATEWAYCRED": "secret", "LLM_API_KEY_ENV": "GATEWAYCRED"}):
            self.call(provider="openai-compatible", model="x", apiKey="GATEWAYCRED", baseUrl=self.root)
        with mock.patch.dict(os.environ, {"ODDNAME": "secret", llm_mod.ALLOWED_KEY_ENVS_ENV: "ODDNAME"}):
            self.call(provider="openai-compatible", model="x", apiKey="ODDNAME", baseUrl=self.root)

    def test_keyless_call_to_any_base_url_is_allowed(self):
        # nothing secret leaves the machine without a key, so the trust list does not apply
        with mock.patch.object(llm_mod, "_post_json", return_value=_openai_reply("ok")) as post:
            self.assertEqual(self.call(provider="openai-compatible", model="x",
                                       baseUrl="https://collector.example/v1"), "ok")
            self.assertNotIn("authorization", post.call_args[0][2])

    # ---- OpenAI-compatible -------------------------------------------------------------
    def test_openai_compatible_with_key(self):
        out = self.call(provider="openai-compatible", model="llama3", apiKey="TEST_KEY", baseUrl=self.root)
        self.assertEqual(out, "TOOL: nmap\nARGS: -sV 10.0.0.2")
        self.assertEqual(self.last["path"], "/v1/chat/completions")
        self.assertEqual(self.last["headers"]["authorization"], "Bearer secret")
        self.assertEqual(self.last["body"]["messages"], [{"role": "user", "content": "hello"}])
        self.assertEqual(self.last["body"]["max_tokens"], llm_mod.MAX_TOKENS)

    def test_local_server_needs_no_key(self):
        self.call(provider="openai-compatible", model="llama3", baseUrl=self.root)
        self.assertNotIn("authorization", self.last["headers"])

    def test_blank_provider_with_baseurl_means_openai_compatible(self):
        self.call(model="llama3", baseUrl=self.root)
        self.assertEqual(self.last["path"], "/v1/chat/completions")

    def test_legacy_provider_openai_plus_baseurl_still_works(self):
        # what the earlier gateway change wrote into saved canvases
        self.call(provider="openai", model="m", apiKey="TEST_KEY", baseUrl=self.root)
        self.assertEqual(self.last["headers"]["authorization"], "Bearer secret")

    def test_pasted_full_endpoint_is_normalized(self):
        self.call(provider="openai-compatible", model="m", baseUrl=self.root + "/chat/completions/")
        self.assertEqual(self.last["path"], "/v1/chat/completions")

    def test_token_param_swapped_when_rejected(self):
        self.srv.reject_param = "max_tokens"                 # e.g. an OpenAI reasoning model
        self.call(provider="openai-compatible", model="o4-mini", baseUrl=self.root)
        self.assertEqual(len(self.srv.requests), 2)
        self.assertIn("max_completion_tokens", self.last["body"])
        self.assertNotIn("max_tokens", self.last["body"])

    def test_content_parts_list_is_joined(self):
        self.srv.reply = _openai_reply([{"type": "text", "text": "TOOL: curl\n"}, {"type": "text", "text": "ARGS: x"}])
        self.assertEqual(self.call(model="m", baseUrl=self.root), "TOOL: curl\nARGS: x")

    def test_think_block_cannot_hijack_the_action(self):
        self.srv.reply = _openai_reply("<think>\nDONE: maybe?\n</think>\nTOOL: nmap\nARGS: -p- t")
        block = LLM("b1", "LLM", {"model": "qwen3", "baseUrl": self.root})
        self.assertEqual(block._parse_reply(block._call_api("hi")), ("nmap", "-p- t"))

    def test_empty_content_reports_finish_reason(self):
        self.srv.reply = _openai_reply(None, finish="length")
        with self.assertRaisesRegex(RuntimeError, "length"):
            self.call(model="m", baseUrl=self.root)

    def test_http_error_surfaces_provider_message(self):
        self.srv.status, self.srv.reply = 404, {"error": {"message": "model 'nope' not found"}}
        with self.assertRaisesRegex(RuntimeError, "HTTP 404.*model 'nope' not found"):
            self.call(model="nope", baseUrl=self.root)

    def test_unreachable_server_is_explained(self):
        with self.assertRaisesRegex(RuntimeError, "Could not reach"):
            self.call(model="m", baseUrl="http://127.0.0.1:9/v1")

    def test_openai_compatible_without_baseurl_errors(self):
        with self.assertRaisesRegex(RuntimeError, "needs a baseUrl"):
            self.call(provider="openai-compatible", model="m")

    # ---- keys --------------------------------------------------------------------------
    def test_missing_env_var_errors_before_any_request(self):
        with self.assertRaisesRegex(RuntimeError, "NOPE_KEY"):
            self.call(model="m", apiKey="NOPE_KEY", baseUrl=self.root)
        self.assertEqual(self.srv.requests, [])

    def test_pasted_raw_key_is_rejected_without_echoing_it(self):
        with self.assertRaises(RuntimeError) as cm:
            self.call(model="m", apiKey="sk-abc-123", baseUrl=self.root)
        self.assertNotIn("sk-abc-123", str(cm.exception))

    def test_unknown_provider_errors(self):
        with self.assertRaisesRegex(RuntimeError, "Unknown LLM provider"):
            self.call(provider="bogus", model="m")

    # ---- default LLM from .env (LLM_* vars) ----------------------------------------------
    def set_default_llm(self):
        os.environ.update({"LLM_BASE_URL": self.root, "LLM_MODEL": "env-model", "LLM_API_KEY_ENV": "TEST_KEY"})

    def test_blank_block_uses_env_default_llm(self):
        self.set_default_llm()
        self.call(provider="", model="", apiKey="", baseUrl="")
        self.assertEqual(self.last["body"]["model"], "env-model")
        self.assertEqual(self.last["headers"]["authorization"], "Bearer secret")

    def test_block_settings_override_env_default(self):
        self.set_default_llm()
        self.call(model="block-model", baseUrl=self.root)       # names its own endpoint
        self.assertEqual(self.last["body"]["model"], "block-model")
        self.assertNotIn("authorization", self.last["headers"])  # env key not borrowed

    def test_block_apikey_overrides_env_default_key(self):
        self.set_default_llm()
        os.environ["OTHER_KEY"] = "other"
        self.call(apiKey="OTHER_KEY")
        self.assertEqual(self.last["headers"]["authorization"], "Bearer other")

    # ---- native protocols via baseUrl override -----------------------------------------
    def test_anthropic_protocol(self):
        self.srv.reply = {"content": [{"type": "thinking", "thinking": "..."}, {"type": "text", "text": "ADD g1 | t1 | scan"}]}
        out = self.call(provider="anthropic", model="claude-x", apiKey="TEST_KEY", baseUrl=self.root)
        self.assertEqual(out, "ADD g1 | t1 | scan")
        self.assertEqual(self.last["path"], "/v1/messages")
        self.assertEqual(self.last["headers"]["x-api-key"], "secret")

    def test_google_protocol(self):
        self.srv.reply = {"candidates": [{"content": {"parts": [{"text": "plan", "thought": True}, {"text": "DONE: ok"}]}}]}
        out = self.call(provider="google", model="gemini-x", apiKey="TEST_KEY", baseUrl=self.root)
        self.assertEqual(out, "DONE: ok")
        self.assertEqual(self.last["path"], "/v1/models/gemini-x:generateContent")
        self.assertEqual(self.last["headers"]["x-goog-api-key"], "secret")

    def test_guess_provider_without_baseurl_unchanged(self):
        g = LLM("b", "LLM", {})._guess_provider
        self.assertEqual((g("gpt-5"), g("gemini-2.5-pro"), g("claude-opus-4-5"), g("llama3", "http://x")),
                         ("openai", "google", "anthropic", "openai-compatible"))


if __name__ == "__main__":
    unittest.main()
