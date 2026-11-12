"""Opt-in LIVE test against whatever default LLM this machine's .env configures. Makes a real
API call, so it is skipped unless LLM_LIVE=1.

It builds a *blank* LLM block, which picks up the default LLM from the repo-root .env
(git-ignored): LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL, LLM_API_KEY_ENV -- see .env.example.

Run:  LLM_LIVE=1 uv run python -m unittest tests.test_llm_live -v
"""
import os, unittest
from pathlib import Path

from dotenv import load_dotenv

from backend.attack.blocks.LLM import LLM

load_dotenv(Path(__file__).resolve().parents[1] / ".env")


@unittest.skipUnless(os.environ.get("LLM_LIVE") == "1", "set LLM_LIVE=1 to call the real default LLM")
class DefaultLLMLiveTest(unittest.TestCase):
    def test_blank_block_round_trip(self):
        if not (os.environ.get("LLM_BASE_URL") or os.environ.get("LLM_PROVIDER")):
            self.skipTest("no default LLM configured in .env (see .env.example)")
        block = LLM("live", "LLM", {"provider": "", "model": "", "apiKey": "", "baseUrl": ""})
        reply = block._call_api("Reply with exactly these two lines and nothing else:\n"
                                "TOOL: nmap\nARGS: -sV 10.0.0.2")
        print(f"\n[{os.environ.get('LLM_MODEL', '?')}] {reply!r}")
        self.assertEqual(block._parse_reply(reply)[0], "nmap")


if __name__ == "__main__":
    unittest.main()
