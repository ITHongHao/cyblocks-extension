# Benign personas. A template describes an ordinary office role; render_persona() turns one template plus a
# name, a work agenda, the known resources and the tool list into the prompt the LLM block runs on.
# Pure functions only: no I/O, no randomness (the generator picks the agenda and resources).
from backend.tools import registry

# job: one line. style: how this person works. tasks: pool the generator draws the agenda from.
# mix: relative weights over the nine benign tools (the generator's activity mix).
TEMPLATES = {
    "BenignUser": {
        "job": "an office employee who uses the company intranet and shared files for day-to-day work",
        "style": "You work steadily but take frequent short pauses, read a lot more than you write, and "
                 "occasionally mistype a path or forget where a file lives.",
        "tasks": ["Check the intranet home page and the news page",
                  "Read your notes file and add a line about today's work",
                  "Look through your home directory for last week's documents",
                  "Download the latest company handbook from the intranet",
                  "Look up one customer record in the company database",
                  "Pack your finished documents into an archive"],
        "mix": {"browse": 30, "read-file": 20, "list-dir": 15, "edit-file": 15, "download": 10,
                "db-query": 5, "archive": 5},
    },
    "Developer": {
        "job": "a software developer maintaining internal tools and a small database-backed service",
        "style": "You work in bursts: read code and logs, edit a file, run a small script, then step away for a "
                 "few minutes. You sometimes retry a command after fixing a typo.",
        "tasks": ["Read the project notes and update the changelog file",
                  "Search the service log for errors",
                  "Run the word-count or CSV summary script on a data file",
                  "Check the staging database with a SELECT query",
                  "Look at the build server over ssh (disk space, uptime)",
                  "Archive the work directory before the end of the day"],
        "mix": {"read-file": 20, "edit-file": 20, "run-script": 15, "list-dir": 10, "ssh-command": 10,
                "db-query": 10, "browse": 10, "archive": 5},
    },
    "Analyst": {
        "job": "a data analyst who prepares reports from the company database and spreadsheets",
        "style": "You are methodical: query the database, save the numbers into a file, summarise them, and "
                 "pause to think between steps.",
        "tasks": ["Run the weekly sales SELECT query against the database",
                  "Summarise the exported CSV file with the CSV script",
                  "Write the key figures into your report file",
                  "Download the latest data export from the intranet",
                  "Check the intranet dashboard page",
                  "Archive the finished report folder"],
        "mix": {"db-query": 25, "run-script": 20, "edit-file": 15, "read-file": 15, "download": 10,
                "browse": 10, "archive": 5},
    },
    "Admin": {
        "job": "a system administrator who looks after the office servers",
        "style": "You make quick routine checks across several hosts, read logs, and tidy files. You pause "
                 "between rounds of checks and sometimes revisit a host you already looked at.",
        "tasks": ["Check uptime and disk space on each server over ssh",
                  "Look through a server's log with log-grep",
                  "List the shared directories and check nothing odd is there",
                  "Confirm the intranet pages load",
                  "Check the database is answering with a harmless SHOW query",
                  "Archive the old logs directory"],
        "mix": {"ssh-command": 30, "run-script": 15, "list-dir": 15, "read-file": 10, "browse": 10,
                "db-query": 10, "edit-file": 5, "archive": 5},
    },
}

_CONTRACT = """OUTPUT CONTRACT -- READ FIRST:
Each reply is EXACTLY ONE action, in one of these three forms and nothing else:

  TOOL: <tool>
  ARGS: <args>
--or--
  IDLE: <seconds>
--or--
  DONE: <one line saying you are finished for the day>

Do NOT repeat, quote, echo, or continue the transcript, tool output, or any previous turn.
Do NOT write [tool-output], [llm], or any prior text. Emit only your ONE next action, with nothing before
or after it. Write literal hosts, paths and values, never placeholders like <host>."""

_PACING = """PACING -- behave like a real person:
- People pause. After a few actions, or when a task is finished, reply IDLE: <seconds> (for example IDLE: 45).
- Vary what you do; do not run the identical command twice in a row. Occasionally go back to something you
  did earlier.
- A command may be rejected or fail (wrong path, typo, host down). That is normal: read the note, correct
  yourself or move on to another task.
- Stay within your agenda and the resources listed above. Use only your own accounts.
- When the agenda is done, reply DONE: with one line."""


def _resource_line(r):
    line = f"- {r.get('host', '?')}"
    if r.get("ip"):
        line += f" ({r['ip']})"
    if r.get("service"):
        line += f" {r['service']}" + (f":{r['port']}" if r.get("port") else "")
    if r.get("tool"):
        line += f" via {r['tool']}"
    if r.get("username"):
        line += f" as {r['username']}" + (f" / {r['password']}" if r.get("password") else "")
    if r.get("notes"):
        line += f" -- {r['notes']}"
    return line


def render_persona(template, *, name, agenda, resources, tools) -> str:
    """The full prompt: contract, persona, agenda, known resources, tools (ARGS formats from the registry), pacing."""
    agenda_text = "\n".join(f"{i}. {t}" for i, t in enumerate(agenda, 1)) or "(nothing planned)"
    resource_text = "\n".join(_resource_line(r) for r in resources) or "(none given)"
    tool_text = "\n".join(f"- {n}: {d}\n    ARGS: {fmt}" for n, fmt, d in registry.describe(tools))
    return "\n\n".join([
        _CONTRACT,
        f"WHO YOU ARE:\nYour name is {name}. You are {template['job']}.\n{template['style']}",
        f"YOUR WORK TODAY (roughly in this order, not rigidly):\n{agenda_text}",
        f"KNOWN RESOURCES (hosts, services and your own accounts):\n{resource_text}",
        f"YOUR TOOLS -- the ONLY actions available to you:\n{tool_text}",
        _PACING,
    ]) + "\n"


def generic_prompt(role) -> str:
    """Role prompt for a hand-built benign graph: the template's own tasks as the agenda, no resources."""
    t = TEMPLATES[role]
    return render_persona(t, name="a colleague", agenda=t["tasks"][:4], resources=[],
                          tools=registry.names("benign"))
