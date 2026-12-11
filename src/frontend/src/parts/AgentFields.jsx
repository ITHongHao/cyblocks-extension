// Inspector fields for agent blocks that need more than a plain input or a flat dropdown:
// Action `tool` (grouped Attack / Benign), Executor `host` and Executor/Action `user` (names from a
// chosen environment tab), and Human Script mode (`steps`, `seed`, `jitter_s`, `repeat`; App.jsx
// hides those keys from the generic list and renders ScriptFields when mode is Script).

const ATTACK_TOOLS = ["nmap", "curl", "nc", "hydra", "ssh", "sshpass", "mysql"];
const BENIGN_TOOLS = ["browse", "download", "ssh-command", "db-query", "edit-file", "read-file", "list-dir", "run-script", "archive"];

const namesOf = (envTab, blockType) => (envTab?.nodes || [])
  .filter((n) => n.data.blockType === blockType && n.data.properties?.name)
  .map((n) => n.data.properties.name);

export function ToolSelect({ value, onChange }) {
  return (
    <select value={value ?? ""} onChange={(e) => onChange(e.target.value)}>
      <option value="">-- choose tool --</option>
      <optgroup label="Attack">{ATTACK_TOOLS.map((t) => <option key={t} value={t}>{t}</option>)}</optgroup>
      <optgroup label="Benign">{BENIGN_TOOLS.map((t) => <option key={t} value={t}>{t}</option>)}</optgroup>
    </select>
  );
}

// Executor host: a host of the chosen environment tab; blank = the attacker container.
export function HostField({ value, envTabs, envTab, onEnvTab, onChange }) {
  const hosts = namesOf(envTab, "Host");
  if (value && !hosts.includes(value)) hosts.unshift(value);   // keep a value set elsewhere (e.g. generated)
  return (
    <>
      <select value={envTab?.id ?? ""} onChange={(e) => onEnvTab(e.target.value)} title="environment tab the host names come from">
        {envTabs.length === 0 && <option value="">(no environment tab open)</option>}
        {envTabs.map((f) => <option key={f.id} value={f.id}>hosts of {f.name}</option>)}
      </select>
      <select value={value ?? ""} onChange={(e) => onChange(e.target.value)}>
        <option value="">-- none (attacker container) --</option>
        {hosts.map((h) => <option key={h} value={h}>{h}</option>)}
      </select>
    </>
  );
}

// user: free text (an account inside the container), suggesting the chosen env's User blocks.
export function UserField({ value, envTab, listId, onChange }) {
  return (
    <>
      <input list={listId} value={value ?? ""} placeholder="blank = container default" onChange={(e) => onChange(e.target.value)} />
      <datalist id={listId}>{namesOf(envTab, "User").map((u) => <option key={u} value={u} />)}</datalist>
    </>
  );
}

export function ScriptFields({ properties, onChange }) {
  const steps = properties.steps ?? "";
  const text = typeof steps === "string" ? steps : JSON.stringify(steps);
  let problem = "";
  if (text.trim()) {
    try {
      if (!Array.isArray(JSON.parse(text))) problem = "steps must be a JSON list";
    } catch { problem = "steps is not valid JSON"; }
  }
  return (
    <>
      <div>
        <label>steps</label>
        <textarea rows={6} value={text} spellCheck={false}
          placeholder='[{"tool": "list-dir", "args": "/home/alice", "delay_s": 5}]'
          style={{ width: "100%", fontFamily: "monospace", fontSize: 11 }}
          onChange={(e) => onChange("steps", e.target.value)} />
        {problem && <div style={{ color: "#ff6b6b", fontSize: 11 }}>{problem}</div>}
      </div>
      {["seed", "jitter_s", "repeat"].map((key) => (
        <div key={key}>
          <label>{key}</label>
          <input value={properties[key] ?? ""} onChange={(e) => onChange(key, e.target.value)} />
        </div>
      ))}
    </>
  );
}
