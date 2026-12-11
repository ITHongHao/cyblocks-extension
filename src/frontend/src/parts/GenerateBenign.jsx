// Environment ▸ Generate benign users: level + seed -> POST /generate-benign. If some users have no
// workstation, the backend proposes one; the user can accept (retry with add_workstation, which
// also returns the extended env) or skip those users. It never edits the environment silently.
import { useState, useRef, useEffect } from 'react';

export default function GenerateBenign({ envFile, onClose, onGenerated, post, buildEnv }) {
  const [level, setLevel] = useState("limited");
  const [seed, setSeed] = useState("42");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [proposal, setProposal] = useState(null);    // the response that came back with needs_workstation
  const closed = useRef(false);                       // a response arriving after Cancel/close is ignored
  useEffect(() => { closed.current = false; return () => { closed.current = true; }; }, []);
  const cancel = () => { closed.current = true; onClose(); };

  const generate = async (addWorkstation) => {
    setBusy(true); setMessage("");
    try {
      const res = await post("/generate-benign", { env: buildEnv(envFile), level, seed: Number(seed), add_workstation: addWorkstation });
      if (closed.current) return;
      if (res.needs_workstation && !addWorkstation) setProposal(res);
      else onGenerated(res, addWorkstation);
    } catch (e) {
      if (closed.current) return;
      setMessage("Error: " + e.message);
    }
    setBusy(false);
  };

  return (
    <div className="Dialog" style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 360 }}>
      <h3 style={{ margin: 0 }}>Generate benign users for {envFile.name}</h3>
      {!proposal ? (
        <>
          <label>Level{" "}
            <select value={level} onChange={(e) => setLevel(e.target.value)}>
              <option value="limited">limited (scripted)</option>
              <option value="realistic">realistic (LLM persona)</option>
            </select>
          </label>
          <label>Seed <input value={seed} onChange={(e) => setSeed(e.target.value)} style={{ width: 80 }} /></label>
          <div style={{ display: "flex", gap: 8 }}>
            <button disabled={busy || !/^\d+$/.test(seed)} onClick={() => generate(false)}>Generate</button>
            <button onClick={cancel}>Cancel</button>
          </div>
        </>
      ) : (
        <>
          <p style={{ margin: 0 }}>These users have no workstation. Add one?</p>
          <ul style={{ margin: 0 }}>
            {proposal.needs_workstation.map((p) => (
              <li key={p.user}>{p.user} → new host <b>{p.host}</b> ({p.image}, {p.services.join(", ")}) on subnet {p.subnet}</li>
            ))}
          </ul>
          <div style={{ display: "flex", gap: 8 }}>
            <button disabled={busy} onClick={() => generate(true)}>Add workstation and retry</button>
            <button disabled={busy} onClick={() => onGenerated(proposal, false)}>Skip those users</button>
            <button onClick={cancel}>Cancel</button>
          </div>
        </>
      )}
      {message && <div style={{ color: "#ff6b6b" }}>{message}</div>}
    </div>
  );
}
