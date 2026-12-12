"""`.env.example` offers the CYBLOCKS_* settings, so they have to work from `.env`. Only those names are
read at startup: the API must not pull every provider key into its environment."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend import common, session_token


def env_file(text):
    d = tempfile.TemporaryDirectory()
    path = Path(d.name) / ".env"
    path.write_text(text)
    return d, path


class EnvFileTest(unittest.TestCase):
    def test_only_cyblocks_settings_are_loaded_and_real_variables_win(self):
        d, path = env_file("# c\nCYBLOCKS_ISOLATE_NETWORKS=1\nCYBLOCKS_STOP_DOCKER=1\n"
                           "OPENAI_API_KEY=fake\nCYBLOCKS_UI_PORTS=\n")
        with d, mock.patch.dict(os.environ, {"CYBLOCKS_STOP_DOCKER": "0"}, clear=True):
            common.load_cyblocks_env(path)
            self.assertEqual(dict(os.environ), {"CYBLOCKS_ISOLATE_NETWORKS": "1", "CYBLOCKS_STOP_DOCKER": "0"})

    def test_a_missing_file_changes_nothing(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            common.load_cyblocks_env(Path("/nonexistent/.env"))
            self.assertEqual(dict(os.environ), {})

    def test_session_token_prefers_the_variable_then_the_file_then_random(self):
        d, path = env_file("CYBLOCKS_API_TOKEN=from-file\n")
        with d:
            with mock.patch.dict(os.environ, {"CYBLOCKS_API_TOKEN": "preset"}, clear=True):
                self.assertEqual(session_token.resolve(path), "preset")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(session_token.resolve(path), "from-file")
        with mock.patch.dict(os.environ, {}, clear=True):
            first = session_token.resolve(Path("/nonexistent/.env"))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertNotEqual(first, session_token.resolve(Path("/nonexistent/.env")))
        self.assertGreaterEqual(len(first), 24)


if __name__ == "__main__":
    unittest.main()
