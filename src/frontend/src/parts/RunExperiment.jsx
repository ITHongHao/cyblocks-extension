// Run Experiment v2: one environment, an optional attacker agent tab and any number of benign agent
// tabs, run together by the backend orchestrator (/experiment/*). Output is polled every 1.5 s
// (like the classic /attack-status flow) into one <pre> per actor. Only the attacker gets Reviewer
// buttons. The component stays mounted while closed, so a running experiment keeps polling.
// Only one poll loop is live: each Start takes a fresh token and older loops exit when the token
// changes (also on unmount). After MAX_POLL_FAILURES failed polls in a row the view detaches from
// the run (the form becomes usable again; the run dir and the output so far stay visible).
import { useState, useRef, useEffect } from 'react';
import { buildExperimentStart, benignActorId } from './importExport';

const FINAL_STATES = ["COMPLETED", "FAILED", "STOPPED"];
const REVIEW_MARKER = "[human:reviewer] AWAITING INPUT";
const ATTACKER = "attacker";
const POLL_MS = 1500;
const RUN_KEY = "cyblocksRun";
const MAX_POLL_FAILURES = 5;
const SCHEDULE_FIELDS = [["benign_warmup_s", "warmup (s)"], ["cooldown_s", "cooldown (s)"], ["max_duration_s", "max duration (s)"]];

const preStyle = {
  flex: 1, minHeight: 0, overflow: "auto", whiteSpace: "pre-wrap", wordBreak: "break-word",
  textAlign: "left", background: "#0d0d0d", color: "#d0d0d0", padding: 8, margin: 0,
};

export default function RunExperiment({ open, onClose, files, post, kindOf }) {
  const [envId, setEnvId] = useState("");
  const [atkId, setAtkId] = useState("");
  const [benignIds, setBenignIds] = useState([]);
  const [schedule, setSchedule] = useState({ benign_warmup_s: "60", cooldown_s: "30", max_duration_s: "900" });
  const [run, setRun] = useState(null);              // {run_id, run_dir}
  const [state, setState] = useState("");            // orchestrator state, e.g. BENIGN_WARMUP
  const [summary, setSummary] = useState(null);      // manifest_summary of the last status
  const [lines, setLines] = useState({});            // actor_id -> [line]
  const [done, setDone] = useState({});              // actor_id -> bool
  const [shown, setShown] = useState("");            // actor whose output is shown
  const [message, setMessage] = useState("");
  const [awaitingInput, setAwaitingInput] = useState(false);
  const [reviewNote, setReviewNote] = useState("");
  const [starting, setStarting] = useState(false);   // the /experiment/start request is in flight
  const [detached, setDetached] = useState(false);   // polling gave up; the run may still be going on the backend
  const loop = useRef(null);                         // token of the one live poll loop
  useEffect(() => () => { loop.current = null; }, []);

  const envTabs = files.filter((f) => f.type === "environment");
  const agentTabs = files.filter((f) => f.type === "attacker");
  const running = !!run && !detached && !FINAL_STATES.includes(state);
  const chosenBenign = agentTabs.filter((f) => benignIds.includes(f.id) && f.id !== atkId);

  const toggleBenign = (id) =>
    setBenignIds((cur) => cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]);

  // Poll one run until it ends. Used by Start, and on page load to reattach to a run that was
  // started before a reload (its id is kept in sessionStorage; the canvases themselves are not).
  const follow = async (started, live, reattach = false) => {
    setRun(started);
    setState("CREATED");
    setMessage("");
    const cursors = {};
    let final = false, failures = 0, seen = false;
    while (!final) {
      let s;
      try {
        s = await post("/experiment/status", { run_id: started.run_id, cursors });
      } catch (e) {
        if (!live()) return;
        // the API no longer knows this run (restarted); any other failure may pass, so it is retried
        if (reattach && !seen && /unknown experiment/.test(e.message)) {
          sessionStorage.removeItem(RUN_KEY);
          setRun(null); setState(""); setMessage("");
          return;
        }
        failures += 1;
        if (failures >= MAX_POLL_FAILURES) {
          setDetached(true);
          setAwaitingInput(false);
          setMessage(`Lost the run after ${failures} failed status polls: ${e.message}. It may still be running on the backend; its logs are in the run dir.`);
          return;
        }
        setMessage(`Status failed (${failures}/${MAX_POLL_FAILURES}), retrying: ${e.message}`);
        await new Promise((r) => setTimeout(r, POLL_MS));
        continue;
      }
      if (!live()) return;
      seen = true;
      if (failures) { failures = 0; setMessage(""); }
      const fresh = {};
      for (const [actor, a] of Object.entries(s.actors)) {
        cursors[actor] = a.cursor;
        fresh[actor] = a.lines;
        if (actor === ATTACKER && a.lines.length) {
          const waiting = a.lines[a.lines.length - 1].startsWith(REVIEW_MARKER);
          setAwaitingInput(waiting);
          if (waiting) setShown(ATTACKER);           // the Reviewer buttons sit on the attacker's tab
        }
      }
      setLines((prev) => Object.fromEntries(Object.entries(fresh).map(([k, v]) => [k, [...(prev[k] || []), ...v]])));
      setDone(Object.fromEntries(Object.entries(s.actors).map(([k, a]) => [k, a.done])));
      setShown((cur) => cur || Object.keys(s.actors)[0] || "");
      setState(s.state);
      setSummary(s.manifest_summary);
      final = FINAL_STATES.includes(s.state);
      if (final) setMessage("");
      else await new Promise((r) => setTimeout(r, POLL_MS));
    }
    setAwaitingInput(false);
  };

  useEffect(() => {                                  // reattach after a page reload
    const saved = sessionStorage.getItem(RUN_KEY);
    if (!saved) return;
    const token = {};
    loop.current = token;
    follow(JSON.parse(saved), () => loop.current === token, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const start = async () => {
    const token = {};
    loop.current = token;                            // any older loop exits at its next check
    const live = () => loop.current === token;
    setLines({}); setDone({}); setShown(""); setSummary(null); setAwaitingInput(false); setState("");
    setRun(null); setDetached(false); setStarting(true); setMessage("Starting…");
    let started;
    try {
      const payload = buildExperimentStart({
        envFile: files.find((f) => f.id === envId),
        attackerFile: files.find((f) => f.id === atkId) || null,
        benignFiles: chosenBenign,
        schedule: Object.fromEntries(Object.entries(schedule).map(([k, v]) => [k, Number(v)])),
        kindOf,
      });
      started = await post("/experiment/start", payload);
    } catch (e) {
      if (live()) { setMessage("Error: " + e.message); setStarting(false); }
      return;
    }
    if (!live()) return;
    setStarting(false);
    sessionStorage.setItem(RUN_KEY, JSON.stringify(started));
    await follow(started, live);
  };

  // returns at once; the polling loop keeps going until the run reaches STOPPED
  const stop = async () => {
    try {
      await post("/experiment/stop", { run_id: run.run_id });
      setMessage("Stop requested…");
    } catch (e) {
      setMessage("Stop failed: " + e.message);
    }
  };

  const answerReview = async (value) => {
    setAwaitingInput(false);
    const text = reviewNote;
    setReviewNote("");
    try {
      await post("/experiment/input", { run_id: run.run_id, actor_id: ATTACKER, value, text });
    } catch (e) {
      setMessage(`Failed to send "${value}": ${e.message}`);
    }
  };

  const actors = Object.keys(lines);
  const quality = summary?.quality?.status;
  return (
    <div className="Dialog" style={{ display: open ? "flex" : "none", flexDirection: "column", resize: "both",
      overflow: "auto", minWidth: 420, minHeight: 320, width: 760, height: 620, gap: 6 }}>
      <button onClick={onClose} style={{ alignSelf: "flex-start" }}>×</button>
      <h3 style={{ margin: 0 }}>Run Experiment</h3>

      <div>
        <label>Environment </label>
        <select value={envId} disabled={running || starting} onChange={(e) => setEnvId(e.target.value)}>
          <option value="">-- choose --</option>
          {envTabs.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>
      </div>
      <div>
        <label>Attacker (optional) </label>
        <select value={atkId} disabled={running || starting} onChange={(e) => setAtkId(e.target.value)}>
          <option value="">-- none: benign-only run --</option>
          {agentTabs.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>
      </div>
      <div>
        <label>Benign users </label>
        {agentTabs.filter((f) => f.id !== atkId).map((f) => (
          <label key={f.id} style={{ marginRight: 12, whiteSpace: "nowrap" }} title={`actor id ${benignActorId(f.name)}`}>
            <input type="checkbox" disabled={running || starting} checked={benignIds.includes(f.id)} onChange={() => toggleBenign(f.id)} /> {f.name}
          </label>
        ))}
        {agentTabs.length === 0 && <span style={{ opacity: 0.7 }}>no agent tabs (Environment ▸ Generate benign users)</span>}
      </div>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {SCHEDULE_FIELDS.map(([key, label]) => (
          <label key={key}>{label}{" "}
            <input type="number" min="0" style={{ width: 70 }} disabled={running || starting} value={schedule[key]}
              onChange={(e) => setSchedule((s) => ({ ...s, [key]: e.target.value }))} />
          </label>
        ))}
      </div>
      <div style={{ display: "flex", gap: 8 }}>
        <button disabled={running || starting || !envId || (!atkId && chosenBenign.length === 0)} onClick={start}>Start</button>
        <button disabled={!running} onClick={stop}>Stop</button>
      </div>

      {(state || message) && (
        <div>
          {state && <>State: {state}{summary?.status ? ` (${summary.status})` : ""}{quality ? ` · quality: ${quality}` : ""}{detached ? " · detached (last known)" : ""}</>}
          {message && <div>{message}</div>}
          {summary?.error && <div style={{ color: "#ff6b6b" }}>Error: {summary.error}</div>}
        </div>
      )}
      {run && <div style={{ fontSize: 12, opacity: 0.85 }}>Run dir: <span style={{ userSelect: "all", fontFamily: "monospace" }}>{run.run_dir}</span></div>}

      {shown === ATTACKER && awaitingInput && (
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <span style={{ opacity: 0.8 }}>Reviewer needs a decision:</span>
          <input value={reviewNote} onChange={(e) => setReviewNote(e.target.value)} style={{ width: "100%" }}
            placeholder="For Override: what's wrong (the model figures out the fix). For Suggest: general guidance." />
          <div style={{ display: "flex", gap: 8 }}>
            <button onClick={() => answerReview("continue")}>Continue</button>
            <button onClick={() => answerReview("override")}>Override</button>
            <button onClick={() => answerReview("suggest")}>Suggest</button>
          </div>
        </div>
      )}

      {actors.length > 0 && (
        <div className="Toolbar" style={{ flexWrap: "wrap" }}>
          {actors.map((a) => (
            <div key={a} className={a === shown ? "Tab active" : "Tab"}>
              <button onClick={() => setShown(a)} style={{ opacity: 1, fontSize: "inherit" }}>
                {a}{done[a] ? " ✓" : ""}{a === ATTACKER && awaitingInput ? " ●" : ""}
              </button>
            </div>
          ))}
        </div>
      )}
      <pre style={preStyle}>{(lines[shown] || []).join("\n")}</pre>
    </div>
  );
}
