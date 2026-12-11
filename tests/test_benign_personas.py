"""Benign persona templates + prompt rendering, IDLE/DONE/TOOL/RECORD reply parsing, idle pacing in the
LLM text loop, the consecutive-rejection loop guard, and the generic persona roles in Parameter."""
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

from backend.attack.blocks import Choice, DataFile, Parameter
from backend.attack.blocks.LLM import LLM
from backend.benign import personas
from backend.tools import registry

llm_mod = sys.modules["backend.attack.blocks.LLM"]
ROLES = ("BenignUser", "Developer", "Analyst", "Admin")

RESOURCES = [
    {"host": "intranet", "ip": "10.1.0.5", "service": "http", "port": 80, "tool": "browse"},
    {"host": "db1", "ip": "10.1.0.9", "service": "mysql", "port": 3306, "tool": "db-query",
     "username": "alice", "password": "pw-alice", "notes": "database: sales"},
]


class _Stack:
    def __init__(self, df):
        self.df = df

    def peek(self):
        return self.df


def make_agent(reply):
    """An LLM block in text mode whose model call returns `reply`; a Choice with no Actions wired."""
    llm = LLM("l", "LLM", {"instruction": "be a person"})
    llm.choice = Choice("c", "Choice", {})
    df = DataFile("d", "DataFile", {"format": "text"})
    df.format = "text"
    return llm, df, mock.patch.object(llm, "_call_api", return_value=reply)


class ReplyParsingTest(unittest.TestCase):
    def parse(self, reply):
        return LLM("l", "LLM", {})._parse_reply(reply)

    def test_idle(self):
        self.assertEqual(self.parse("IDLE: 45"), ("idle", "45"))
        self.assertEqual(self.parse("idle: 7 seconds, coffee"), ("idle", "7"))

    def test_idle_bad_or_missing_number_defaults_to_30(self):
        for reply in ("IDLE:", "IDLE: soon", "IDLE: -5x"):
            self.assertEqual(self.parse(reply), ("idle", "30"), reply)

    def test_done_record_tool_unchanged(self):
        self.assertEqual(self.parse("DONE: finished"), ("done", ""))
        self.assertEqual(self.parse("RECORD: flag{x} - host"), ("record", "flag{x} - host"))
        self.assertEqual(self.parse("TOOL: browse\nARGS: 10.1.0.5 /"), ("browse", "10.1.0.5 /"))


class IdleLoopTest(unittest.TestCase):
    def setUp(self):
        # the pacing knobs come from the environment: start every test from their defaults
        patch = mock.patch.dict(os.environ, clear=False)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("CYBLOCKS_IDLE_MAX", None)
        os.environ.pop("CYBLOCKS_DELAY_SCALE", None)

    def run_idle(self, reply, **env):
        llm, df, patch_call = make_agent(reply)
        with patch_call, mock.patch.dict(os.environ, env), mock.patch("time.sleep") as sleep, \
                contextlib.redirect_stdout(io.StringIO()):
            llm.run(_Stack(df))
        return llm, df, sleep

    def test_idle_sleeps_notes_and_routes_next_without_command(self):
        llm, df, sleep = self.run_idle("IDLE: 20")
        sleep.assert_called_once_with(20)
        self.assertEqual(llm._label, "next")
        self.assertIsNone(df.take_command()[0])
        self.assertEqual(df.transcript[-1]["role"], "note")
        self.assertIn("20", df.transcript[-1]["text"])

    def test_idle_clamped_to_idle_max(self):
        _, _, sleep = self.run_idle("IDLE: 9999")
        sleep.assert_called_once_with(300)
        _, _, sleep = self.run_idle("IDLE: 9999", CYBLOCKS_IDLE_MAX="60")
        sleep.assert_called_once_with(60)

    def test_idle_scaled_by_delay_scale(self):
        _, _, sleep = self.run_idle("IDLE: 100", CYBLOCKS_DELAY_SCALE="0.01")
        sleep.assert_called_once_with(1.0)

    def test_invalid_idle_max_never_reaches_sleep(self):
        for cap, expected in (("-5", 0), ("nan", 300), ("NaN", 300), ("inf", 300), ("-inf", 300), ("lots", 300),
                              ("", 300), ("0", 0), ("12.5", 12.5)):
            _, df, sleep = self.run_idle("IDLE: 9999", CYBLOCKS_IDLE_MAX=cap)
            sleep.assert_called_once_with(expected)
            self.assertIn(f"idle for {expected} s", df.transcript[-1]["text"], cap)

    def test_invalid_idle_value_never_reaches_sleep(self):
        llm = LLM("l", "LLM", {})
        df = DataFile("d", "DataFile", {"format": "text"})
        for args, expected in (("-5", 0), ("nan", 30), ("inf", 30), ("x", 30), ("45", 45)):
            with mock.patch("time.sleep") as sleep, contextlib.redirect_stdout(io.StringIO()):
                llm._idle(df, args)
            sleep.assert_called_once_with(expected)

    def test_done_unchanged(self):
        llm, df, sleep = self.run_idle("DONE: bye")
        sleep.assert_not_called()
        self.assertEqual(llm._label, "done")


class RejectGuardTest(unittest.TestCase):
    def test_five_consecutive_rejections_end_a_benign_session(self):
        llm, df, patch_call = make_agent("TOOL: browse\nARGS: nowhere")
        labels = []
        with patch_call, mock.patch.dict(os.environ, {"CYBLOCKS_ACTOR_KIND": "benign"}), \
                mock.patch("backend.attack.blocks.exec_util.record_rejected"), \
                contextlib.redirect_stdout(io.StringIO()):
            for _ in range(5):
                llm.run(_Stack(df))
                labels.append(llm._label)
        self.assertEqual(labels, ["next"] * 4 + ["done"])


class EmptyReplyTest(unittest.TestCase):
    """An endpoint returned no text (finish_reason 'length'); the text loop must not crash."""

    def run_turns(self, replies):
        llm, df, _ = make_agent("")
        labels, commands = [], []
        with mock.patch.object(llm, "_call_api", side_effect=replies), \
                mock.patch("backend.attack.blocks.exec_util.record_rejected"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            for _ in replies:
                llm.run(_Stack(df))
                labels.append(llm._label)
                commands.append(df.take_command()[0])
                if llm._label == "done":
                    break
        return llm, df, labels, commands, out.getvalue()

    def test_one_empty_reply_then_a_tool_reply_continues(self):
        empty = llm_mod.EmptyReply("LLM returned no text (finish_reason='length')")
        llm, df, labels, commands, out = self.run_turns([empty, "TOOL: browse\nARGS: 10.1.0.5 /"])
        self.assertEqual(labels, ["next", "next"])
        self.assertIsNone(commands[0])                       # nothing dispatched on the empty reply
        self.assertEqual(llm._empty_replies, 0)              # a non-empty reply resets the counter
        self.assertIn("empty model reply (1/3)", out)
        roles = [t["role"] for t in df.transcript]
        self.assertIn("note", roles)
        self.assertTrue(any("TOOL: browse" in t["text"] for t in df.transcript))
        self.assertFalse(df.done)

    def test_three_empty_replies_in_a_row_end_the_session_cleanly(self):
        replies = [llm_mod.EmptyReply("empty")] * 3
        llm, df, labels, commands, out = self.run_turns(replies)
        self.assertEqual(labels, ["next", "next", "done"])
        self.assertEqual(commands, [None, None, None])
        self.assertTrue(df.done)
        self.assertIn("[AGENT] DONE after 3 empty model replies in a row", out)

    def test_counter_counts_only_consecutive_empties(self):
        e = llm_mod.EmptyReply("empty")
        _, df, labels, _, _ = self.run_turns([e, e, "IDLE: 0", e, e])
        self.assertEqual(labels, ["next"] * 5)
        self.assertFalse(df.done)

    def test_provider_without_text_raises_empty_reply(self):
        llm = LLM("l", "LLM", {})
        data = {"choices": [{"message": {"content": ""}, "finish_reason": "length"}]}
        with mock.patch.object(llm_mod, "_post_json", return_value=data):
            with self.assertRaises(llm_mod.EmptyReply):
                llm._call_openai("http://x/v1", "m", "", "hi", None)

    def test_tree_mode_still_raises(self):
        llm = LLM("l", "LLM", {"instruction": "x"})
        ptt = mock.Mock(format="ptt")
        ptt.render.return_value = ""
        ptt.take_human_note.return_value = None
        with mock.patch.object(llm, "_call_api", side_effect=llm_mod.EmptyReply("empty")):
            with self.assertRaises(llm_mod.EmptyReply):
                llm.run(_Stack(ptt))


class RenderPersonaTest(unittest.TestCase):
    def render(self, role="Developer", **kw):
        args = dict(name="Dana", agenda=["Check the intranet", "Update notes.txt"],
                    resources=RESOURCES, tools=registry.names("benign"))
        args.update(kw)
        return personas.render_persona(personas.TEMPLATES[role], **args)

    def test_templates_cover_roles_with_weights_over_benign_tools(self):
        self.assertEqual(set(personas.TEMPLATES), set(ROLES))
        for role, t in personas.TEMPLATES.items():
            self.assertTrue(t["job"] and t["style"] and len(t["tasks"]) >= 3, role)
            self.assertTrue(set(t["mix"]) <= set(registry.names("benign")), role)
            self.assertTrue(all(w > 0 for w in t["mix"].values()), role)

    def test_contract_comes_first_then_sections_in_order(self):
        text = self.render()
        self.assertTrue(text.startswith("OUTPUT CONTRACT"))
        marks = ["OUTPUT CONTRACT", "WHO YOU ARE", "YOUR WORK TODAY", "KNOWN RESOURCES", "YOUR TOOLS", "PACING"]
        pos = [text.index(m) for m in marks]
        self.assertEqual(pos, sorted(pos))
        for line in ("IDLE: <seconds>", "DONE:", "TOOL: <tool>", "ARGS: <args>"):
            self.assertIn(line, text.split("WHO YOU ARE")[0])

    def test_persona_agenda_resources_and_tools(self):
        text = self.render()
        self.assertIn("Dana", text)
        self.assertIn("1. Check the intranet", text)
        self.assertIn("db1 (10.1.0.9) mysql:3306 via db-query as alice / pw-alice", text)
        self.assertIn("database: sales", text)
        for name, fmt, _ in registry.describe(registry.names("benign")):
            self.assertIn(f"- {name}: ", text)
            self.assertIn(fmt, text)          # ARGS formats come from the registry

    def test_only_listed_tools_are_shown(self):
        text = self.render(tools=["browse", "read-file"])
        self.assertIn("- browse: ", text)
        self.assertNotIn("- db-query: ", text)

    def test_render_is_pure(self):
        self.assertEqual(self.render(), self.render())
        self.assertIn("(none given)", self.render(resources=[]))


class ParameterRolesTest(unittest.TestCase):
    def test_default_instructions_for_the_four_roles(self):
        for role in ROLES:
            p = Parameter("p", "Parameter", {"role": role})
            self.assertTrue(p.instruction().startswith("OUTPUT CONTRACT"), role)
            self.assertIn("IDLE: <seconds>", p.instruction())
            self.assertEqual(p.instruction(), personas.generic_prompt(role))


if __name__ == "__main__":
    unittest.main()
