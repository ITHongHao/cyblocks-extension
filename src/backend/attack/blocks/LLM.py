#template for PentestGPT agent. Behaviour and skills comes from the connected Parameter's instructions
#instruction/parameter (laoded by the mapper)
#Writeback uses the tree-op grammar our DataFile uses. 
#The API key is read from an env var whose NAME is in the apiKey property
#provider + baseUrl pick the endpoint: anthropic / openai / google natively, or "openai-compatible"
#for any server that speaks the OpenAI Chat Completions standard (see PROVIDERS below)
#each time this module is reached we open a new session and giev it contexta and the current state of the attack. 
#The LLM is expected to return a set of updates to the PTT, which we apply to the shared data structure.

import os, json, time, urllib.request #we need os so we can read the API key from the env var, json to parse the API response, and urllib to make the HTTP request
#the api speaks json so we need to encode the prompt as json and decode the response as json
from .block import Block
import ssl, certifi

#Dotenv is a library that manages environment variables for applications. It reads key-value pairs
# from a .env file and loads them into the application's environment, allowing for configuration 
#settings to be stored separately from the code
try: 
    from dotenv import load_dotenv          # rather than hardcoding the API key in the code, we read it from a .env file for security
except ImportError: # if not installed, we define a no-op load_dotenv so the code still runs, but the user must set the env var manually
    load_dotenv = lambda *a, **k: None
import re, urllib.error, urllib.parse

MAX_TOKENS = 4096

# provider -> (wire protocol, default API root, default env var holding the key).
# Every provider honors the block's baseUrl, which replaces the default root -- so e.g. an
# Anthropic-format proxy works under "anthropic". "openai-compatible" is the generic one: any
# server speaking OpenAI Chat Completions (university/enterprise gateways, OpenRouter, Together, Groq, vLLM, Ollama,
# LM Studio, LiteLLM, ...). It has no default root (baseUrl is required) and no default key
# (local servers usually need none).
PROVIDERS = {
    "anthropic":         ("anthropic", "https://api.anthropic.com/v1",                      "ANTHROPIC_API_KEY"),
    "openai":            ("openai",    "https://api.openai.com/v1",                         "OPENAI_API_KEY"),
    "google":            ("google",    "https://generativelanguage.googleapis.com/v1beta",  "GOOGLE_API_KEY"),
    "openai-compatible": ("openai",    None,                                                None),
}
PROVIDER_ALIASES = {"openai_compatible": "openai-compatible", "compatible": "openai-compatible",
                    "custom": "openai-compatible", "gemini": "google", "claude": "anthropic"}

# endpoint paths people tend to paste onto the root by mistake; we append these ourselves
_ENDPOINT_SUFFIXES = {"openai": ("/chat/completions",), "anthropic": ("/messages",), "google": ()}
# .env settings that define this machine's default LLM, used by blocks that leave provider,
# baseUrl and model blank (see LLM._settings)
DEFAULT_LLM_ENV = {"provider": "LLM_PROVIDER", "baseUrl": "LLM_BASE_URL",
                   "model": "LLM_MODEL", "apiKey": "LLM_API_KEY_ENV"}
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REASONING_TAGS = re.compile(r"<(think|thinking|reasoning)>.*?</\1>", re.S | re.I)


class EmptyReply(RuntimeError):
    """The model answered with no text (e.g. a reasoning model that spent its whole token budget thinking)."""


EMPTY_REPLY_LIMIT = 3     # text mode: this many empty replies in a row end the session
IDLE_MAX_DEFAULT = 300.0  # text mode: longest IDLE in seconds unless CYBLOCKS_IDLE_MAX says otherwise


def _non_negative(value, default):
    # float(value) clamped at 0; NaN, infinity or an unparsable value give `default`
    try:
        x = float(value)
    except (TypeError, ValueError):
        return default
    if x != x or x in (float("inf"), float("-inf")):
        return default
    return max(0.0, x)


class LLMHTTPError(RuntimeError):
    def __init__(self, status, url, body):
        self.status, self.url, self.body = status, url, body
        super().__init__(f"LLM API returned HTTP {status} from {url}: {body[:500]}")


# A canvas can be shared or imported, so its baseUrl is untrusted: a key from .env is only sent to
# a host this machine already trusts -- a provider's default host, the host of LLM_BASE_URL, a host
# listed in LLM_ALLOWED_HOSTS (comma-separated), or a local server. Otherwise a block could name any
# env var as apiKey and point baseUrl at a server that collects it.
ALLOWED_HOSTS_ENV = "LLM_ALLOWED_HOSTS"
ALLOWED_KEY_ENVS_ENV = "LLM_ALLOWED_KEY_ENVS"   # comma-separated extra env-var names usable as apiKey
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _host(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


# apiKey names an env var, and a canvas is untrusted, so it must not be able to pick HOME or a cloud
# credential and have it sent to a provider. Allowed: a provider's default key variable, the default
# LLM's (LLM_API_KEY_ENV), anything listed in LLM_ALLOWED_KEY_ENVS, or a name that looks like an LLM
# key (…_KEY / …_TOKEN) and is not a well-known cloud/VCS/system secret.
_KEY_LIKE = re.compile(r".*(_KEY|_TOKEN)", re.IGNORECASE)
_SECRET_LIKE = re.compile(r"(?i)(AWS_|GCP_|AZURE_|GITHUB|GITLAB|SSH|SECRET|PASSW|CREDENTIAL|PRIVATE|"
                          r"NPM|PYPI|SLACK|DISCORD|TELEGRAM|DOCKER|VAULT|VERCEL|NETLIFY|CLOUDFLARE|HF_|HUGGING)")


def key_env_allowed(name):
    if name.upper().startswith("CYBLOCKS_"):          # the IDE's own session token: never, not even by opt-in
        return False
    if name in {k for _, _, k in PROVIDERS.values() if k}:
        return True
    if name == os.environ.get(DEFAULT_LLM_ENV["apiKey"], "").strip():
        return True
    if name in {n.strip() for n in os.environ.get(ALLOWED_KEY_ENVS_ENV, "").split(",") if n.strip()}:
        return True
    return bool(_KEY_LIKE.fullmatch(name)) and not _SECRET_LIKE.search(name)


def key_host_allowed(root):
    host = _host(root)
    if not host:
        return False
    trusted = {_host(r) for _, r, _ in PROVIDERS.values() if r} | _LOCAL_HOSTS
    trusted.add(_host(os.environ.get(DEFAULT_LLM_ENV["baseUrl"], "")))
    trusted |= {h.strip().lower() for h in os.environ.get(ALLOWED_HOSTS_ENV, "").split(",") if h.strip()}
    return host in trusted - {""}


def _normalize_root(url, protocol):
    url = url.strip().rstrip("/")
    for suffix in _ENDPOINT_SUFFIXES.get(protocol, ()):
        if url.endswith(suffix):
            url = url[: -len(suffix)].rstrip("/")
    return url


# open-weight reasoning models (DeepSeek-R1, Qwen3, ...) served through Ollama/vLLM often inline
# their chain of thought as <think>...</think> in the reply text. Our reply parsers act on the
# first TOOL:/DONE:/ADD line they see, so a line inside the thinking could hijack the action.
def _strip_reasoning(text):
    return _REASONING_TAGS.sub("", text or "").strip()


# POST a JSON body and return the decoded JSON reply. urllib's own HTTPError only says
# "HTTP Error 400: Bad Request"; the provider's error body is what actually tells you what's wrong
# (bad model name, unsupported parameter, bad key...), so surface it.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The key-host check only looks at the first URL, so a redirect (which urllib would follow,
    replaying our headers) could carry the API key to a host we never approved."""
    def redirect_request(self, *args, **kwargs):
        return None


def _open(req, ctx, timeout):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)
    return opener.open(req, timeout=timeout)


def _post_json(url, body, headers, ctx):
    timeout = float(os.environ.get("LLM_TIMEOUT", "120"))   # local models can be slow
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json", **headers})
    try:
        with _open(req, ctx, timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise LLMHTTPError(e.code, url, e.read().decode("utf-8", "replace")) from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"Could not reach LLM API at {url}: {e.reason} "
                           f"(is the server running / is baseUrl right?)") from None

class LLM(Block):
    def run(self, data_stack):
        df = data_stack.peek()
        if getattr(df, "format", "ptt") == "text":# since we have more data types we nee dto pass taht to LLM to know how it can deal with data now 
            return self._run_text(data_stack, df)  #new way of reposnding and orgnizing data       
        instruction = self.properties.get("instruction", "")#to decide which mode of agent we are using
        prompt = f"{instruction}\n\nCurrent task tree:\n{df.render()}"
        note = df.take_human_note()
        if note:
            print(f"[reasoning] human {note['kind']}: {note['text']}")
        prompt += self._render_human_note(note)
        reply = self._call_api(prompt)
        task_id, tool, args = self._parse_task_command(reply)
        if tool:
            # Generation-style reply (TASK:/TOOL:/ARGS:): build+validate the command through the
            # same Choice/Action pipeline ReasonAct uses, instead of trusting a hand-written
            # tree-op command string. Parsing/Reasoning replies have no TOOL: line and never hit
            # this branch -- they fall straight through to _apply_updates below, unchanged.
            if task_id:
                try:
                    df.set_status(task_id, "doing")
                except ValueError as e:
                    print(f"[LLM] warning: {e}")
            self.dispatch_choice(data_stack, tool, args, task_id=task_id)
            print(f"[LLM] dispatched {tool} for task {task_id}")
        else:
            self._apply_updates(df, reply) # The LLM reply is expected to be in a specific format that indicates what tasks to add, what statuses to update, and what the goal is
            # The agent itself decides whether the goal is reached from the PTT it just updated
            # (set via "STATUS g1 | done" in its reply) and routes straight to the done edge --
            # there is no separate Condition block making this call.
            self._label = "done" if df.goal_reached() else "next"
            print(df.render())

    # A pending Reviewer note (override/suggest) is framed differently depending on which one it
    # was: override points at a specific problem without necessarily knowing the fix, so the
    # agent is told to figure out what changes; suggest is broader strategic guidance, so the
    # agent is told to reconsider its whole plan in light of it. By the time this note exists,
    # the graph has already routed straight to the Reasoning agent, so whichever LLM calls this
    # is the one meant to act on it.
    def _render_human_note(self, note):
        if not note:
            return ""
        if note["kind"] == "override":
            return (f"\n\nHuman override -- they flagged something specific that needs to change "
                     f"(they may not know exactly what the fix should be): {note['text']}\n"
                     f"Determine what needs to change and revise the tree accordingly.")
        return (f"\n\nHuman suggestion -- general guidance for your overall strategy: {note['text']}\n"
                f"Reconsider your current plan, taking this into account.")

    # ptt-mode Generation replies use TASK:/TOOL:/ARGS: instead of ADD/STATUS tree-ops -- this
    # only matches that shape; a plain tree-op reply (Parsing/Reasoning) has no TOOL: line, so
    # tool stays empty and run() falls back to _apply_updates.
    def _parse_task_command(self, reply):
        task_id, tool, args = None, "", ""
        for line in reply.splitlines():
            s = line.strip()
            if s.upper().startswith("TASK:"):
                task_id = s[5:].strip()
            elif s.upper().startswith("TOOL:"):
                tool = s[5:].strip()
            elif s.upper().startswith("ARGS:"):
                args = s[5:].strip()
        return task_id, tool, args


    def _run_text(self, data_stack, df):
        prompt = self.properties.get("instruction", "")#our parameters 
        transcript = df.render_tail(12)
        try:
            reply = self._call_api(prompt, transcript)
        except EmptyReply as exc:
            return self._empty_reply(df, exc)
        self._empty_replies = 0
        tool, args = self._parse_reply(reply)
        if tool == "record":#recored each run 
            df.add_finding(args)
            df.append("llm", f"RECORD: {args}")
            print(f"[FOUND] {args}", flush=True)
            return                                  # no command to send to executor 
        if tool == "idle":                          # benign pacing: pause like a person, run nothing
            self._idle(df, args)
            return
        if tool == "done":
            df.append("llm", "DONE")
            df.done = True
            print("[AGENT] DONE", flush=True)
            print("[FINDINGS]\n" + df.render_findings(), flush=True)   # the end of attack report(transcropt)
        else:
            df.append("llm", f"TOOL: {tool}\nARGS: {args}")# a command we want to run 
            print(f"[RUN] {tool} {args}", flush=True)
        self.dispatch_choice(data_stack, tool, args)#sets self._label (done/next) that control() routes  depending on it 

    # An empty model reply runs nothing: note it for the next turn and ask again (route "next"); after
    # EMPTY_REPLY_LIMIT in a row end the session the way DONE: does instead of crashing the actor.
    def _empty_reply(self, df, exc):
        self._empty_replies = getattr(self, "_empty_replies", 0) + 1
        df.append("note", "the model returned an empty reply; answer with exactly one action line")
        if self._empty_replies >= EMPTY_REPLY_LIMIT:
            df.append("llm", "DONE")
            df.done = True
            print(f"[AGENT] DONE after {self._empty_replies} empty model replies in a row ({exc})", flush=True)
            print("[FINDINGS]\n" + df.render_findings(), flush=True)
            self._label = "done"
        else:
            print(f"[AGENT] empty model reply ({self._empty_replies}/{EMPTY_REPLY_LIMIT}), asking again", flush=True)
            self._label = "next"

    # IDLE: <n> -- sleep min(n, CYBLOCKS_IDLE_MAX) scaled by CYBLOCKS_DELAY_SCALE (as Human Script delays are),
    # leave a note for the next turn, dispatch nothing and route "next"
    def _idle(self, df, args):
        from .Human import _delay_scale
        # NaN / unparsable / infinite -> the default; negative -> 0. Nothing invalid ever reaches time.sleep.
        cap = _non_negative(os.environ.get("CYBLOCKS_IDLE_MAX", "300"), IDLE_MAX_DEFAULT)
        secs = min(_non_negative(args, 30.0), cap)          # 30: the parser's default for a bad IDLE number
        secs = int(secs) if secs == int(secs) else secs
        df.append("llm", f"IDLE: {args}")
        df.append("note", f"idle for {secs} s")
        print(f"[AGENT] idle {secs}s", flush=True)
        time.sleep(secs * _delay_scale())
        self._label = "next"

        #redas the LLm reply and parse it to get one action out of the reply 
    def _parse_reply(self, reply):
        tool, args = "", ""
        for line in reply.splitlines():
            s = line.strip()
            if s.upper().startswith("DONE:"):
                return "done", ""
            if s.upper().startswith("IDLE:"):
                m = re.match(r"\d+(?:\.\d+)?", s[5:].strip())
                return "idle", m.group(0) if m else "30"   # bad/missing number -> 30 s
            if s.upper().startswith("RECORD:"):
                return "record", s[7:].strip()   # everything after RECORD is the finding
            if s.upper().startswith("TOOL:"):
                tool = s[5:].strip()
            elif s.upper().startswith("ARGS:"):
                args = s[5:].strip()
        return tool, args

 #becsue our agent can have different  control handels so it need to decide which one to route control to  
# depending on what dispatch choice choose as self label we detrmind which blcokw e are giving control to 
    def control(self, control_queue, edges):
        from ..runtime import resolve
        by_id = {b.id: b for b in control_queue.all_blocks}
        label = getattr(self, "_label", "next")
        nxt = resolve(self, label, by_id, edges)
        if nxt is None:
            nxt = resolve(self, "next", by_id, edges)   # fallback
        if nxt:
            control_queue.add(nxt)

    # which provider owns a model name, when the block doesn't say so itself (older exported
    # attacks compiled before the "provider" property existed never set it). A block that has a
    # baseUrl but no provider is assumed to be pointing at an OpenAI-compatible server, since that
    # is the de-facto standard every gateway / local runtime speaks.
    def _guess_provider(self, model, base_url=""):
        if base_url:
            return "openai-compatible"
        m = (model or "").lower()
        if m.startswith(("gpt", "o1", "o3", "o4")):
            return "openai"
        if m.startswith("gemini"):
            return "google"
        return "anthropic"

    def _call_api(self, prompt, transcript=None):#this is the function that actually calls the API and returns the response. It uses urllib to make a POST request to whichever provider this block is set to
        load_dotenv()                                        # read .env into os.environ
        cfg = self._settings()
        model = cfg["model"] or "claude-sonnet-4-6"
        base_url = cfg["baseUrl"]
        provider = cfg["provider"].lower() or self._guess_provider(model, base_url)
        provider = PROVIDER_ALIASES.get(provider, provider)
        if provider not in PROVIDERS:
            raise RuntimeError(f"Unknown LLM provider {provider!r}; pick one of {sorted(PROVIDERS)}")
        protocol, default_root, default_key_env = PROVIDERS[provider]
        root = _normalize_root(base_url or default_root or "", protocol)
        if not root:
            raise RuntimeError(f"provider {provider!r} needs a baseUrl (the API root, e.g. "
                               f"http://localhost:11434/v1 or https://openrouter.ai/api/v1)")
        key_env = cfg["apiKey"] or default_key_env
        if key_env and not key_host_allowed(root):
            raise RuntimeError(f"refusing to send an API key to {_host(root) or root!r}: it is not a "
                               f"provider's host, LLM_BASE_URL's host or a local server; add it to "
                               f"{ALLOWED_HOSTS_ENV} in your .env if you trust it")
        api_key = self._resolve_api_key(key_env)
        content =prompt if not transcript else f"{prompt}\n\n{transcript}"
        ctx = ssl.create_default_context(cafile=certifi.where())
        call = {"openai": self._call_openai, "anthropic": self._call_anthropic,
                "google": self._call_google}[protocol]
        text = _strip_reasoning(call(root, model, api_key, content, ctx))
        if not text:
            raise EmptyReply(f"LLM ({provider}, {model}) returned an empty reply")
        return text

    # The block's own provider/baseUrl/model/apiKey, or -- when provider, baseUrl and model are all
    # left blank -- the developer's default LLM from .env (LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL,
    # LLM_API_KEY_ENV). That keeps canvases, demos and tests endpoint-agnostic: a blank LLM block
    # uses whatever endpoint this machine is configured for, and nothing endpoint-specific gets
    # committed. A block that names its own provider/baseUrl/model ignores the .env default.
    def _settings(self):
        props = {k: str(self.properties.get(k) or "").strip()
                 for k in ("provider", "baseUrl", "model", "apiKey")}
        if not (props["provider"] or props["baseUrl"] or props["model"]):
            for prop, env in DEFAULT_LLM_ENV.items():
                props[prop] = props[prop] or os.environ.get(env, "").strip()
        return props

    # The apiKey property holds the NAME of an env var (never the key itself, so keys don't end up
    # in saved canvases / compiled main.py). Self-hosted OpenAI-compatible servers (Ollama, vLLM,
    # LM Studio, llama.cpp) usually need no key at all, so for that provider a blank apiKey means
    # "send no Authorization header" instead of an error.
    def _resolve_api_key(self, key_env):
        if not key_env:
            return ""
        if not _ENV_NAME.fullmatch(key_env):         # don't echo it: it's probably a pasted secret
            raise RuntimeError("apiKey must be the NAME of an env var in your .env (e.g. "
                               "MY_LLM_API_KEY), not the key itself")
        if not key_env_allowed(key_env):
            raise RuntimeError(f"{key_env!r} is not an allowed API-key variable: use a name ending in "
                               f"_API_KEY/_KEY/_TOKEN, or list it in {ALLOWED_KEY_ENVS_ENV} in your .env")
        api_key = os.environ.get(key_env, "")
        if not api_key:                                      # fail clearly, not with a cryptic HTTP error
            raise RuntimeError(f"No API key: env var {key_env!r} is not set (check your .env)")
        return api_key

    def _call_anthropic(self, root, model, api_key, content, ctx):
        data = _post_json(f"{root}/messages",
            {"model": model, "max_tokens": MAX_TOKENS,
             "messages": [{"role": "user", "content": content}]},
            {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, ctx)
        # content is a list of blocks; thinking/tool blocks have no "text", so join the text ones
        return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")

    # OpenAI Chat Completions -- the wire format nearly every LLM API also speaks (OpenAI, hosted
    # gateways, OpenRouter, Together, Groq, vLLM, Ollama, LM Studio, LiteLLM, and Anthropic's and
    # Google's own compatibility endpoints). Only the root URL and the key change between them.
    def _call_openai(self, root, model, api_key, content, ctx):
        headers = {"authorization": f"Bearer {api_key}"} if api_key else {}
        # OpenAI deprecated max_tokens in favor of max_completion_tokens (and its reasoning models
        # reject max_tokens), while many compatible servers only understand max_tokens. Start with
        # the one the endpoint most likely wants and swap once if it complains about it.
        token_param = "max_completion_tokens" if "api.openai.com" in root else "max_tokens"
        body = {"model": model, "messages": [{"role": "user", "content": content}],
                token_param: MAX_TOKENS}
        try:
            data = _post_json(f"{root}/chat/completions", body, headers, ctx)
        except LLMHTTPError as e:
            other = "max_tokens" if token_param == "max_completion_tokens" else "max_completion_tokens"
            if e.status != 400 or not ({token_param, other} & set(re.findall(r"max_\w+", e.body))):
                raise
            body[other] = body.pop(token_param)
            data = _post_json(f"{root}/chat/completions", body, headers, ctx)
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError(f"LLM response had no choices: {json.dumps(data)[:300]}")
        msg = choices[0].get("message") or {}
        text = msg.get("content")
        if isinstance(text, list):                   # some servers return content as typed parts
            text = "".join(p.get("text", "") for p in text if isinstance(p, dict))
        if not text:
            raise EmptyReply(f"LLM returned no text (finish_reason="
                               f"{choices[0].get('finish_reason')!r}); if this is a reasoning "
                               f"model it may have spent its whole token budget thinking")
        return text

    def _call_google(self, root, model, api_key, content, ctx):
        data = _post_json(f"{root}/models/{model}:generateContent",
            {"contents": [{"parts": [{"text": content}]}]}, {"x-goog-api-key": api_key}, ctx)
        parts = ((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
        return "".join(p.get("text", "") for p in parts if not p.get("thought"))

#our paramester instructions alraedy return tasks with specific words, but our PTT does not use those words so we need to normalize them to the PTT's status values.
    def _apply_updates(self, ptt, reply):
        norm = {"to-do": "todo", "completed": "done", "not applicable": "na"}
        for line in reply.strip().splitlines():
            line = line.strip()
            if line.startswith("ADD "):
                parent, task_id, title = [p.strip() for p in line[4:].split("|", 2)]
                ptt.add_task(title, parent_id=parent, task_id=task_id)
            elif line.startswith("STATUS "):
                node_id, status = [p.strip() for p in line[7:].split("|")]
                ptt.set_status(node_id, norm.get(status, status))
            elif line.startswith("RESULT "):
                node_id, result = [p.strip() for p in line[7:].split("|", 1)]
                ptt.set_result(node_id, result)      # overwrites a raw tool dump with Parsing's summary
            elif line.startswith("GOAL "):
                ptt.mark_goal(line[5:].strip())