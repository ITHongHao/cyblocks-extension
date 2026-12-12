// Pure helpers for canvas import/export and for the JSON payloads the IDE sends to the backend.
// Nothing here touches React state, the DOM or the network, so it can be unit-tested later.

export const CANVAS_FORMAT = "cyblocks-canvas";

// ---- canvas -> JSON payloads (moved here from App.jsx unchanged) ----

// Flat environment JSON ("Export Environment", /deploy-attacker, /experiment/start).
// kindOf(fromType, toType) gives the edge kind when an edge has none stored.
export const buildEnvFrom = (file, kindOf) => {
  const fnodes = file.nodes, fedges = file.edges;
  const findN = (id) => fnodes.find((n) => n.id === id);
  const env = { name: file.name, hosts: [], subnets: [], routers: [],
    services: [], vulnerabilities: [], misconfigurations: [], users: [], files: [], connections: [] };
  for (const node of fnodes) {
    const p = node.data.properties || {};
    switch (node.data.blockType) {
      case "Host":            env.hosts.push({ name: p.name, image: p.image, ram: p.RAM, disk: p.disk }); break;
      case "Subnet":          env.subnets.push({ name: p.name, cidr: p.CIDR }); break;
      case "Router":          env.routers.push({ name: p.name, image: p.image }); break;
      case "Service":         env.services.push({ name: p.name, protocol: p.protocol, port: p.port, version: p.version }); break;
      case "Vulnerability":   env.vulnerabilities.push({ name: p.name, cve: p.CVE, description: p.Description, severity: p.severity }); break;
      case "Misconfiguration":env.misconfigurations.push({ name: p.name, description: p.Description }); break;
      case "User":            env.users.push({ name: p.name, privilege_level: p.privilege_level, password: p.password }); break;
      case "File":            env.files.push({ name: p.name, path: p.path, sensitivity: p.sensitivity, contents: p.contents }); break;
    }
  }
  for (const edge of fedges) {
    const source = findN(edge.source), target = findN(edge.target);
    if (!source || !target) continue;
    const fromType = source.data.blockType, toType = target.data.blockType;
    env.connections.push({ from: source.data.properties?.name, to: target.data.properties?.name, fromType, toType,
      kind: edge.data?.kind || kindOf(fromType, toType) });
  }
  return env;
};

// Agent graph JSON ("Export Agent Graph", /compile-attack, /experiment/start).
export const buildAttackFrom = (file) => {
  const fnodes = file.nodes, fedges = file.edges;
  const findN = (id) => fnodes.find((n) => n.id === id);
  const startNode = fnodes.find((n) => n.data.blockType === "Start");
  const blocks_on_canvas = fnodes.map((node) => ({
    id: node.id, name: node.data.blockType, properties: { ...(node.data.properties || {}) } }));
  const control_connections = [], data_connections = [];
  for (const edge of fedges) {
    const sh = edge.sourceHandle || "";
    const source = findN(edge.source), target = findN(edge.target);
    if (!source || !target) continue;
    if (sh.startsWith("cf")) {
      const label = sh.startsWith("cf-out-") ? sh.slice("cf-out-".length) : "next";
      const conn = { from: edge.source, to: edge.target, label };
      if (source.data.blockType === "Choice") conn.backend_decides = true;
      control_connections.push(conn);
    } else {
      data_connections.push({ from: edge.source, to: edge.target,
        access: ["DataFile", "Parameter"].includes(source.data.blockType) ? "read" : "write" });
    }
  }
  // a seated agent (parentId = Choice) carries no edge; it is the Choice -> agent data wiring
  for (const node of fnodes) {
    if (!node.parentId) continue;
    const parent = findN(node.parentId);
    if (parent?.data.blockType === "Choice")
      data_connections.push({ from: parent.id, to: node.id, access: "write" });
  }
  return { name: file.name, start: startNode ? startNode.id : null,
    blocks_on_canvas, control_connections, data_connections };
};

// ---- Export Canvas (lossless) ----

// React Flow writes transient UI state onto nodes/edges; it is not part of the canvas.
const NODE_TRANSIENT = ["selected", "dragging", "measured", "resizing"];
const omit = (obj, keys) => Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.includes(k)));
const dropFunctions = (obj) => Object.fromEntries(Object.entries(obj).filter(([, v]) => typeof v !== "function"));

export const exportCanvas = (file, viewport) => {
  const out = {
    format: CANVAS_FORMAT, version: 1, name: file.name, type: file.type,
    nodes: file.nodes.map((n) => ({ ...omit(n, NODE_TRANSIENT), data: dropFunctions(n.data) })),
    edges: file.edges.map((e) => omit(e, ["selected"])),
    viewport: viewport ?? null,
  };
  if (file.generator) out.generator = file.generator;
  return out;
};

// ---- Import ----

// An unknown block type would load as an empty box with no handles, so refuse the file instead.
const AGENT_TYPES = ["Human", "LLM", "Start", "Stop", "Choice", "DataFile", "Parameter", "Action", "Executor"];
const ENV_TYPES = ["Subnet", "Router", "Host", "Service", "Vulnerability", "Misconfiguration", "User", "File"];
const checkTypes = (types, allowed) => {
  const bad = types.find((t) => !allowed.includes(t));
  if (bad !== undefined) throw new Error(`unknown block type "${String(bad).slice(0, 40)}"`);
};

// -> {kind: "canvas", file, viewport} | {kind: "env", env} | {kind: "attack", attack}
export const parseImport = (text) => {
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new Error(`not valid JSON (${e.message})`, { cause: e }); }
  if (data?.format === CANVAS_FORMAT) {
    if (!Array.isArray(data.nodes) || !Array.isArray(data.edges) || !["environment", "attacker"].includes(data.type))
      throw new Error("canvas file is missing nodes, edges or a valid type");
    const bad = data.nodes.findIndex((n) => !n?.id || !n.data?.blockType || !n.position);
    if (bad >= 0) throw new Error(`canvas node #${bad + 1} lacks an id, data.blockType or position`);
    if (data.edges.some((e) => !e?.id || !e.source || !e.target))
      throw new Error("canvas has an edge without id, source or target");
    checkTypes(data.nodes.map((n) => n.data.blockType), data.type === "attacker" ? AGENT_TYPES : ENV_TYPES);
    const file = { name: data.name, type: data.type, nodes: data.nodes, edges: data.edges };
    if (data.generator) file.generator = data.generator;
    return { kind: "canvas", file, viewport: data.viewport ?? null };
  }
  if (Array.isArray(data?.blocks_on_canvas)) {
    checkTypes(data.blocks_on_canvas.map((b) => b?.name), AGENT_TYPES);
    return { kind: "attack", attack: data };
  }
  if (Array.isArray(data?.hosts) && Array.isArray(data?.connections)) return { kind: "env", env: data };
  throw new Error("expected a *-canvas.json, *-env.json (flat environment) or *-attack.json file");
};

// Host handles in HostNode.jsx accept exactly one block type each.
const HOST_HANDLE = { Subnet: "host-subnet", Service: "host-service", Router: "host-router", File: "host-file", User: "host-user" };
const ENV_SECTIONS = [   // [section, blockType, row, json -> inspector properties]
  ["subnets", "Subnet", 0, (x) => ({ name: x.name, CIDR: x.cidr })],
  ["routers", "Router", 0, (x) => ({ name: x.name, image: x.image })],
  ["hosts", "Host", 1, (x) => ({ name: x.name, image: x.image, RAM: x.ram, disk: x.disk })],
  ["services", "Service", 2, (x) => ({ name: x.name, protocol: x.protocol, port: x.port, version: x.version })],
  ["vulnerabilities", "Vulnerability", 3, (x) => ({ name: x.name, CVE: x.cve, Description: x.description, severity: x.severity })],
  ["misconfigurations", "Misconfiguration", 3, (x) => ({ name: x.name, Description: x.description })],
  ["users", "User", 4, (x) => ({ name: x.name, password: x.password, privilege_level: x.privilege_level })],
  ["files", "File", 5, (x) => ({ name: x.name, path: x.path, sensitivity: x.sensitivity, contents: x.contents })],
];

// Flat env JSON -> environment canvas. Blocks that already exist in `previous` (same type and name)
// keep their id and position, so regenerating an env (e.g. after adding a workstation) does not
// scramble the layout. New blocks are laid out in rows by type.
export const canvasFromEnv = (env, makeLabel, previous = []) => {
  const nodes = [], rowCount = {};
  const old = (type, name) => previous.find((n) => n.data.blockType === type && n.data.properties?.name === name);
  for (const [section, type, row, toProps] of ENV_SECTIONS) {
    for (const item of env[section] || []) {
      const props = toProps(item);
      const prev = old(type, props.name);
      const col = rowCount[row] = (rowCount[row] ?? -1) + 1;
      nodes.push({ id: prev?.id ?? `${type}:${props.name}`, type,
        position: prev?.position ?? { x: 80 + col * 200, y: 40 + row * 160 },
        data: { label: makeLabel(type, props.name), blockType: type, properties: props } });
    }
  }
  const idOf = (type, name) => nodes.find((n) => n.data.blockType === type && n.data.properties.name === name)?.id;
  const edges = [];
  (env.connections || []).forEach((c, i) => {
    const source = idOf(c.fromType, c.from), target = idOf(c.toType, c.to);
    if (!source || !target) return;
    const edge = { id: `e-${i}`, source, target, data: { kind: c.kind ?? c.label } };
    if (c.toType === "Host" && HOST_HANDLE[c.fromType]) edge.targetHandle = HOST_HANDLE[c.fromType];
    if (["Vulnerability", "Misconfiguration"].includes(c.fromType) && c.toType === "Service") {
      edge.sourceHandle = "s-top"; edge.targetHandle = "t-bottom";
    }
    edges.push(edge);
  });
  return { nodes, edges };
};

const AGENTS = ["LLM", "Human"];

// Agent graph JSON -> agent canvas. Choice -> agent data connections become a seated agent
// (parentId), as buildAttackFrom expects; everything else becomes an edge on the matching handles.
export const canvasFromAttack = (attack) => {
  const blocks = attack.blocks_on_canvas;
  const typeOf = Object.fromEntries(blocks.map((b) => [b.id, b.name]));
  const parentOf = {}, edges = [];
  for (const c of attack.data_connections || []) {
    if (typeOf[c.from] === "Choice" && AGENTS.includes(typeOf[c.to]) && !parentOf[c.to]) { parentOf[c.to] = c.from; continue; }
    edges.push({ id: `d-${edges.length}`, source: c.from, target: c.to, sourceHandle: "data-out",
      targetHandle: typeOf[c.from] === "Parameter" && typeOf[c.to] === "LLM" ? "param-in" : "data-in" });
  }
  const cfOut = {};
  for (const c of attack.control_connections || []) {
    const label = c.label || "next";
    (cfOut[c.from] ??= new Set(["next"])).add(label);
    edges.push({ id: `c-${edges.length}`, source: c.from, target: c.to, sourceHandle: `cf-out-${label}`, targetHandle: "cf-in" });
  }
  const nodes = [];
  let col = 0;
  for (const b of blocks) {
    if (parentOf[b.id]) continue;   // seated agents are placed right after their Choice
    const node = mkAgentNode(b, { x: 80 + (col % 5) * 220, y: 40 + Math.floor(col / 5) * 180 }, cfOut);
    col += 1;
    nodes.push(node);
    for (const child of blocks.filter((x) => parentOf[x.id] === b.id)) {
      const seated = mkAgentNode(child, { x: 92, y: 16 }, cfOut);
      seated.parentId = b.id; seated.data.parentId = b.id;
      node.data.cradleW = 200; node.data.cradleH = 60;   // corrected to the measured size on first paint
      nodes.push(seated);
    }
  }
  return { nodes, edges };
};

const mkAgentNode = (b, position, cfOut) => {
  const data = { id: b.id, label: b.name, blockType: b.name, properties: { ...(b.properties || {}) } };
  if (AGENTS.includes(b.name)) data.enabledCfOut = [...(cfOut[b.id] ?? ["next"])];
  return { id: b.id, type: b.name, position, data };
};

// Fill in the style fields AttackerNode draws with (generated/imported graphs may lack them).
// Fields already present are kept, so an exported canvas re-imports unchanged.
export const hydrateAgentNodes = (nodes, styles) => nodes.map((n) => {
  const s = styles[n.data.blockType] || {};
  const data = { ...n.data };
  data.id ??= n.id;
  data.label ??= n.data.blockType;
  data.accentColor ??= s.accentColor;
  data.textColor ??= s.textColor;
  data.icon ??= s.icon;
  data.category ??= s.category;
  if (AGENTS.includes(n.data.blockType)) data.enabledCfOut ??= ["next"];
  return { ...n, data };
});

// ---- experiment payloads ----

const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9_.-]+/g, "-").replace(/^-+|-+$/g, "");

// Benign actor id from the agent tab name: generated tabs are already named benign-<user>.
export const benignActorId = (tabName) => {
  const s = slug(tabName) || "actor";
  return s.startsWith("benign-") ? s : `benign-${s}`;
};

// An agent tab's graph as /compile-attack gets it, plus the generator metadata of a generated tab
// (so the run manifest records the actor as generated).
export const agentGraphFrom = (file) => {
  const graph = buildAttackFrom(file);
  if (file.generator) graph.generator = file.generator;
  return graph;
};

export const buildExperimentStart = ({ envFile, attackerFile, benignFiles, schedule, kindOf }) => {
  const payload = {
    env: buildEnvFrom(envFile, kindOf),
    benign: benignFiles.map((f) => ({ actor_id: benignActorId(f.name), graph: agentGraphFrom(f) })),
    schedule,
  };
  if (attackerFile) payload.attacker = buildAttackFrom(attackerFile);
  return payload;
};
