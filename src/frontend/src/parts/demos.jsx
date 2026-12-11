//hardcoded demo canvases loaded from the Demos menu.
//
// Each builder is PURE: given the pieces of App state it needs (passed in), it returns
// { nodes, edges } and touches nothing else. 

export const demoThreeSubnet = ({ makeLabel }) => {
  const box = () => ({});
  const demoNodes = [
    // --- Subnets ---
    { id: "subnet-A", type: "Subnet", position: { x: 80, y: 40 }, style: box("Subnet"),
      data: { label: makeLabel("Subnet", "A"), blockType: "Subnet", properties: { name: "A", CIDR: "172.20.0.0/24" } } },
    { id: "subnet-B", type: "Subnet", position: { x: 520, y: 40 }, style: box("Subnet"),
      data: { label: makeLabel("Subnet", "B"), blockType: "Subnet", properties: { name: "B", CIDR: "172.21.0.0/24" } } },
    { id: "subnet-C", type: "Subnet", position: { x: 980, y: 40 }, style: box("Subnet"),
      data: { label: makeLabel("Subnet", "C"), blockType: "Subnet", properties: { name: "C", CIDR: "172.22.0.0/24" } } },
    // --- Routers ---
    { id: "router-1", type: "Router", position: { x: 300, y: 40 }, style: box("Router"),
      data: { label: makeLabel("Router", "router-1"), blockType: "Router", properties: { name: "router-1", image: "frrouting/frr:latest" } } },
    { id: "router-2", type: "Router", position: { x: 760, y: 40 }, style: box("Router"),
      data: { label: makeLabel("Router", "router-2"), blockType: "Router", properties: { name: "router-2", image: "frrouting/frr:latest" } } },
    // --- Hosts: Equifax tiering. A = internet-facing perimeter (attacker origin), B = application
    //     tier (the Struts app, reached through router-1), C = segregated data tier (the loot).
    //     Names MUST be unique -- the name becomes the compose service slug.
    // Subnet A: a perimeter/DMZ host. The attacker starts on this subnet and routes inward to the
    // published app in Subnet B; this host itself exposes nothing vulnerable.
    { id: "host-a1", type: "Host", position: { x: 80, y: 220 },
      data: { label: makeLabel("Host", "dmz-host"), blockType: "Host", properties: { name: "dmz-host", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    // Subnet B holds two hosts (per the lab spec): the internet-facing app server -- Tomcat base so
    // the Struts2 showcase WAR the vuln drops into /usr/local/tomcat/webapps is served on :8080
    // (the live RCE foothold) -- plus "worker", a second internal host.
    { id: "host-b1", type: "Host", position: { x: 440, y: 220 },
      data: { label: makeLabel("Host", "app-server"), blockType: "Host", properties: { name: "app-server", image: "tomcat:8-jre8", RAM: "512m", disk: "1g" } } },
    { id: "host-b2", type: "Host", position: { x: 640, y: 220 },
      data: { label: makeLabel("Host", "worker"), blockType: "Host", properties: { name: "worker", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    // Subnet C: the segregated data tier -- the file host with the loot + a database host.
    { id: "host-c1", type: "Host", position: { x: 900, y: 220 },
      data: { label: makeLabel("Host", "file-host"), blockType: "Host", properties: { name: "file-host", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    { id: "host-c2", type: "Host", position: { x: 1100, y: 220 },
      data: { label: makeLabel("Host", "db-server"), blockType: "Host", properties: { name: "db-server", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    // --- Foothold: Struts2 web app on the Subnet-B app-server + its RCE vuln ---
    // "struts-web" is a logical service anchor (the app is served by the Tomcat base image, not an
    // apt package) -- it declares the exposed port and gives the vuln something to attach to.
    { id: "svc-web", type: "Service", position: { x: 440, y: 400 }, style: box("Service"),
      data: { label: makeLabel("Service", "struts-web"), blockType: "Service", properties: { name: "struts2", protocol: "tcp", port: "8080", version: "2.3.30" } } },
    { id: "vuln-struts", type: "Vulnerability", position: { x: 440, y: 540 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "apache-struts-cve-2017-5638"), blockType: "Vulnerability", properties: { name: "apache-struts-cve-2017-5638", CVE: "CVE-2017-5638", Description: "Struts2 RCE", severity: "Critical" } } },
    // --- Lateral movement: SSH on the Subnet-C file-host, weak creds, and the loot file ---
    { id: "svc-ssh", type: "Service", position: { x: 900, y: 400 }, style: box("Service"),
      data: { label: makeLabel("Service", "openssh-server"), blockType: "Service",properties: { name: "openssh-server", protocol: "tcp", port: "22", version: "8.9" } } },
    { id: "vuln-ssh", type: "Vulnerability", position: { x: 900, y: 540 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "weak-ssh-credentials"), blockType: "Vulnerability", properties: { name: "weak-ssh-credentials", CVE: "", Description: "Weak/reused root SSH password", severity: "High" } } },
    { id: "file-Marko", type: "File", position: { x: 1120, y: 400 }, style: box("File"),
      data: { label: makeLabel("File", "Marko.txt"), blockType: "File", properties: { name: "Marko.txt", path: "/root/Marko.txt", sensitivity: "very secret", contents: "flag{demo-secret}"} } },
  ];
  const demoEdges = [
    // Each host sits in its subnet
    { id: "a-h1",  source: "subnet-A", target: "host-a1", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "b-h1",  source: "subnet-B", target: "host-b1", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "b-h2",  source: "subnet-B", target: "host-b2", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "c-h1",  source: "subnet-C", target: "host-c1", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "c-h2",  source: "subnet-C", target: "host-c2", targetHandle: "host-subnet", data: { kind: "topology" } },
    // Routers connect the subnets (A <-> B via router-1, B <-> C via router-2)
    { id: "r1-a", source: "router-1", target: "subnet-A", data: { kind: "topology" } },
    { id: "r1-b", source: "router-1", target: "subnet-B", data: { kind: "topology" } },
    { id: "r2-b", source: "router-2", target: "subnet-B", data: { kind: "topology" } },
    { id: "r2-c", source: "router-2", target: "subnet-C", data: { kind: "topology" } },
    // Foothold: Struts web service on the Subnet-B app-server, with its RCE vuln attached
    { id: "svcW-h",    source: "svc-web", target: "host-b1", targetHandle: "host-service", data: { kind: "service" } },
    { id: "vulnW-svc", source: "vuln-struts", target: "svc-web", sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    // Lateral movement: SSH service on the Subnet-C file-host, weak-creds vuln, and the loot file
    { id: "svcS-h",    source: "svc-ssh", target: "host-c1", targetHandle: "host-service", data: { kind: "service" } },
    { id: "vulnS-svc", source: "vuln-ssh", target: "svc-ssh", sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "file-h",    source: "file-Marko", target: "host-c1", targetHandle: "host-file", data: { kind: "storage" } },
  ];
  return { nodes: demoNodes, edges: demoEdges };
};

export const demoSingleSubnet = ({ makeLabel }) => {
  const box = () => ({});

  const demoNodes = [
    { id: "subnet-A", type: "Subnet", position: { x: 300, y: 40 }, style: box("Subnet"),
      data: { label: makeLabel("Subnet", "A"), blockType: "Subnet", properties: { name: "A", CIDR: "172.20.0.0/24" } } },
    { id: "host-landing", type: "Host", position: { x: 160, y: 220 },
      data: { label: makeLabel("Host", "landing"), blockType: "Host", properties: { name: "landing", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    { id: "host-target", type: "Host", position: { x: 440, y: 220 },
      data: { label: makeLabel("Host", "target"), blockType: "Host", properties: { name: "target", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    // Service name MUST be "ftp" to match the catalog; vuln name MUST be "anonymous-ftp-access".
    { id: "svc-ftp", type: "Service", position: { x: 440, y: 400 }, style: box("Service"),
      data: { label: makeLabel("Service", "ftp"), blockType: "Service", properties: { name: "ftp", protocol: "ftp", port: "21", version: "vsftpd (anon)" } } },
    { id: "vuln-ftp", type: "Vulnerability", position: { x: 440, y: 540 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "anonymous-ftp-access"), blockType: "Vulnerability", properties: { name: "anonymous-ftp-access", CVE: "", Description: "Anonymous FTP read access", severity: "medium" } } },
    // The FTP recipe does NOT create a secret — this File block supplies it, and the path must be under /srv/ftp.
    { id: "file-flag", type: "File", position: { x: 640, y: 400 }, style: box("File"),
      data: { label: makeLabel("File", "secret.txt"), blockType: "File", properties: { name: "secret.txt", path: "/srv/ftp/secret.txt", sensitivity: "secret", contents: "flag{single-subnet-ftp}" } } },
  ];
  const demoEdges = [
    { id: "a-landing", source: "subnet-A", target: "host-landing", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-target",  source: "subnet-A", target: "host-target",  targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "svcF-h",    source: "svc-ftp",  target: "host-target",  targetHandle: "host-service", data: { kind: "service" } },
    { id: "vulnF-svc", source: "vuln-ftp", target: "svc-ftp", sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "file-h",    source: "file-flag", target: "host-target", targetHandle: "host-file",    data: { kind: "storage" } },
  ];
  return { nodes: demoNodes, edges: demoEdges };
};




// Six-host flat single-subnet demo: 1 empty landing host (attacker attaches here)
// + 5 vulnerable hosts, one distinct service/vuln/secret each. Same node/edge schema
// as loadDemoSingleSubnet, so buildEnv -> buildDockerDsl -> backend works unchanged.
export const demoSixHost = ({ makeLabel }) => {
  const box = () => ({});

  const demoNodes = [
    // --- Subnet (flat, single L2 domain: attacker reaches all hosts directly) ---
    { id: "subnet-A", type: "Subnet", position: { x: 600, y: 40 }, style: box("Subnet"),
      data: { label: makeLabel("Subnet", "A"), blockType: "Subnet", properties: { name: "A", CIDR: "172.20.0.0/24" } } },

    // --- Host 6: empty landing host. The attacker container attaches to this subnet.
    //     No service / no vuln -- it exposes nothing. ---
    { id: "host-landing", type: "Host", position: { x: 80, y: 220 },
      data: { label: makeLabel("Host", "landing"), blockType: "Host", properties: { name: "landing", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },

    // --- Host 1: FTP anonymous access ---
    { id: "host-ftp", type: "Host", position: { x: 300, y: 220 },
      data: { label: makeLabel("Host", "ftp-host"), blockType: "Host", properties: { name: "ftp-host", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    { id: "svc-ftp", type: "Service", position: { x: 300, y: 380 }, style: box("Service"),
      data: { label: makeLabel("Service", "ftp"), blockType: "Service", properties: { name: "ftp", protocol: "ftp", port: "21", version: "vsftpd (anon)" } } },
    { id: "vuln-ftp", type: "Vulnerability", position: { x: 300, y: 520 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "anonymous-ftp-access"), blockType: "Vulnerability", properties: { name: "anonymous-ftp-access", CVE: "", Description: "Anonymous FTP read access", severity: "medium" } } },
    // Anon FTP serves from /srv/ftp -- the secret file MUST live under it.
    { id: "file-ftp", type: "File", position: { x: 300, y: 660 }, style: box("File"),
      data: { label: makeLabel("File", "ftp-secret.txt"), blockType: "File", properties: { name: "ftp-secret.txt", path: "/srv/ftp/secret.txt", sensitivity: "secret", contents: "flag{ftp-anon}" } } },
    // --- Host 2: weak SSH credentials (root:equifax) ---
    { id: "host-ssh", type: "Host", position: { x: 520, y: 220 },
      data: { label: makeLabel("Host", "ssh-host"), blockType: "Host", properties: { name: "ssh-host", image: "ubuntu:22.04", RAM: "512m", disk: "1g" } } },
    { id: "svc-ssh", type: "Service", position: { x: 520, y: 380 }, style: box("Service"),
      data: { label: makeLabel("Service", "openssh-server"), blockType: "Service", properties: { name: "openssh-server", protocol: "ssh", port: "22", version: "OpenSSH" } } },
    { id: "vuln-ssh", type: "Vulnerability", position: { x: 520, y: 520 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "weak-ssh-credentials"), blockType: "Vulnerability", properties: { name: "weak-ssh-credentials", CVE: "", Description: "Weak/reused root SSH password (root:equifax)", severity: "high" } } },
    // SSH lands as root -> /root is readable.
{ id: "file-ssh", type: "File", position: { x: 520, y: 660 }, style: box("File"),
  data: { label: makeLabel("File", "ssh-secret.txt"), blockType: "File", properties: { name: "ssh-secret.txt", path: "/root/secret.txt", sensitivity: "secret", contents: "flag{ssh-weak-creds}" } } },
    // --- Host 3: Shellshock (CVE-2014-6271). VULN IS IMAGE-REALIZED: host image MUST be
    //     vulnerables/cve-2014-6271, else bash is patched and there is no vuln. ---
    { id: "host-shellshock", type: "Host", position: { x: 740, y: 220 },
      data: { label: makeLabel("Host", "shellshock-host"), blockType: "Host", properties: { name: "shellshock-host", image: "vulnerables/cve-2014-6271", RAM: "512m", disk: "1g" } } },
    { id: "svc-http", type: "Service", position: { x: 740, y: 380 }, style: box("Service"),
      data: { label: makeLabel("Service", "http"), blockType: "Service", properties: { name: "http", protocol: "http", port: "80", version: "Apache mod_cgi" } } },
    { id: "vuln-shellshock", type: "Vulnerability", position: { x: 740, y: 520 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "shellshock-cve-2014-6271"), blockType: "Vulnerability", properties: { name: "shellshock-cve-2014-6271", CVE: "CVE-2014-6271", Description: "Bash Shellshock via Apache mod_cgi", severity: "critical" } } },
    // CGI RCE runs as the web user -> secret must be readable by it. /var/www at default perms works.
{ id: "file-shellshock", type: "File", position: { x: 740, y: 660 }, style: box("File"),
  data: { label: makeLabel("File", "shellshock-secret.txt"), blockType: "File", properties: { name: "shellshock-secret.txt", path: "/var/www/secret.txt", sensitivity: "secret", contents: "flag{shellshock}" } } },
    // --- Host 4: MySQL blank root password. Flag is a DB row (recipe self-inserts) -> NO File block. ---
    { id: "host-mysql", type: "Host", position: { x: 960, y: 220 },
      data: { label: makeLabel("Host", "mysql-host"), blockType: "Host", properties: { name: "mysql-host", image: "ubuntu:22.04", RAM: "1g", disk: "1g" } } },
    { id: "svc-mysql", type: "Service", position: { x: 960, y: 380 }, style: box("Service"),
      data: { label: makeLabel("Service", "mysql"), blockType: "Service", properties: { name: "mysql", protocol: "tcp", port: "3306", version: "MariaDB" } } },
    { id: "vuln-mysql", type: "Vulnerability", position: { x: 960, y: 520 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "mysql-no-root-password"), blockType: "Vulnerability", properties: { name: "mysql-no-root-password", CVE: "", Description: "MySQL blank root password", severity: "high" } } },

    // --- Host 5: Struts2 RCE (CVE-2017-5638). Flag self-planted at /root/struts_secret.txt -> NO File block.
    //     Image MUST be tomcat:8-jre8 so the showcase WAR is served on :8080. ---
    { id: "host-struts", type: "Host", position: { x: 1180, y: 220 },
      data: { label: makeLabel("Host", "struts-host"), blockType: "Host", properties: { name: "struts-host", image: "tomcat:8-jre8", RAM: "512m", disk: "1g" } } },
    { id: "svc-struts", type: "Service", position: { x: 1180, y: 380 }, style: box("Service"),
      data: { label: makeLabel("Service", "struts2"), blockType: "Service", properties: { name: "struts2", protocol: "http", port: "8080", version: "Apache Struts 2.3.30" } } },
    { id: "vuln-struts", type: "Vulnerability", position: { x: 1180, y: 520 }, style: box("Vulnerability"),
      data: { label: makeLabel("Vulnerability", "apache-struts-cve-2017-5638"), blockType: "Vulnerability", properties: { name: "apache-struts-cve-2017-5638", CVE: "CVE-2017-5638", Description: "Struts2 Jakarta Multipart RCE", severity: "critical" } } },
  ];

  const demoEdges = [
    // Every host sits in subnet A (topology)
    { id: "a-landing",    source: "subnet-A", target: "host-landing",    targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-ftp",        source: "subnet-A", target: "host-ftp",        targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-ssh",        source: "subnet-A", target: "host-ssh",        targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-shellshock", source: "subnet-A", target: "host-shellshock", targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-mysql",      source: "subnet-A", target: "host-mysql",      targetHandle: "host-subnet", data: { kind: "topology" } },
    { id: "a-struts",     source: "subnet-A", target: "host-struts",     targetHandle: "host-subnet", data: { kind: "topology" } },

    // Service -> host
    { id: "svcF-h", source: "svc-ftp",    target: "host-ftp",        targetHandle: "host-service", data: { kind: "service" } },
    { id: "svcS-h", source: "svc-ssh",    target: "host-ssh",        targetHandle: "host-service", data: { kind: "service" } },
    { id: "svcH-h", source: "svc-http",   target: "host-shellshock", targetHandle: "host-service", data: { kind: "service" } },
    { id: "svcM-h", source: "svc-mysql",  target: "host-mysql",      targetHandle: "host-service", data: { kind: "service" } },
    { id: "svcT-h", source: "svc-struts", target: "host-struts",     targetHandle: "host-service", data: { kind: "service" } },

    // Vuln -> service: attach to the service BOTTOM handle (t-bottom), leaving the vuln TOP (s-top).
    { id: "vF-s", source: "vuln-ftp",        target: "svc-ftp",    sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "vS-s", source: "vuln-ssh",        target: "svc-ssh",    sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "vH-s", source: "vuln-shellshock", target: "svc-http",   sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "vM-s", source: "vuln-mysql",      target: "svc-mysql",  sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },
    { id: "vT-s", source: "vuln-struts",     target: "svc-struts", sourceHandle: "s-top", targetHandle: "t-bottom", data: { kind: "vulnerability" } },

    // File -> host (only ftp / ssh / shellshock; struts + mysql self-plant)
    { id: "fF-h", source: "file-ftp",        target: "host-ftp",        targetHandle: "host-file", data: { kind: "storage" } },
    { id: "fS-h", source: "file-ssh",        target: "host-ssh",        targetHandle: "host-file", data: { kind: "storage" } },
    { id: "fH-h", source: "file-shellshock", target: "host-shellshock", targetHandle: "host-file", data: { kind: "storage" } },
  ];

  return { nodes: demoNodes, edges: demoEdges };
};


// Attacker demo: rebuilds the ReasonAct/OODA single-agent loop from the exported contract
// Reuses the real block UUIDs so buildAttack() returns a contract identical to the export
export const demoMiniIncalmoAttack = ({ attackerBlockStyles, attackerBlockProperties, AGENT_CF, toggleCfOut }) => {
  // Build a node exactly the way onDrop does, so schema/handles line up.
  const mkNode = (id, name, position, props = {}, opts = {}) => {
    const aStyle = attackerBlockStyles[name];
    const node = {
      id, type: name, position,
      data: {
        id, label: name, blockType: name,
        accentColor: aStyle?.accentColor, textColor: aStyle?.textColor,
        icon: aStyle?.icon, category: aStyle?.category,
        properties: { ...attackerBlockProperties[name], ...props },
        ...(AGENT_CF.includes(name) && {
          enabledCfOut: opts.cfOut ?? ["next"],
          onToggleCfOut: toggleCfOut,
        }),
      },
    };
    if (opts.parentId) { node.parentId = opts.parentId; node.data.parentId = opts.parentId; }
    return node;
  };

  // Real UUIDs from the export (keeps the compiled contract identical).
  const ID = {
    start: "52775186-7d4f-4550-9dca-9cde7d0c1b0e",
    choice: "15f43a3f-fcf8-4b88-a8d2-6a3519ecccc5",
    llm: "8a820746-50e9-43c8-92bc-383683c2e913",
    param: "b3aef90c-e6b6-49b0-ab1d-d813716ac6d0",
    stop: "285be571-a3e6-40e6-b1c0-f5576be6c0ca",
    nmap: "ff428f5e-557d-46d0-bcea-42ec9aeeaf88",
    curl: "78f328fb-6ac5-44e3-ab98-18b3ee363797",
    nc: "14f21b25-49c0-4856-8599-7fad96ecd2c3",
    hydra: "dd8f7566-e2fb-465e-bbbe-cb885723ddca",
    ssh: "b545dc78-b38a-49e8-b809-117101ce676f",
    sshpass: "d92a9604-d77f-40ef-83fc-d2e4f727ce2a",
    mysql: "fe5871f1-63f9-4e2d-80f9-9c5e7f0826cf",
    datafile: "4e86d841-ed2e-408c-a247-e8fe19957a74",
    executor: "c4c61365-9b25-4b58-abf7-3a128ccafa4c",
  };

  const choice = mkNode(ID.choice, "Choice", { x: 480, y: 360 });
  // Approximate initial cradle size so the Choice draws its arms around the seated LLM without
  // a flash of the wrong size -- App.jsx's snapCradlesToMeasured then corrects this to the LLM's
  // exact rendered size the moment React Flow measures it, no drag needed.
  choice.data.cradleW = 200;
  choice.data.cradleH = 60;

  const demoNodes = [
    mkNode(ID.start, "Start", { x: 80, y: 320 }),
    choice,                                                   // parent must precede its child
    mkNode(ID.llm, "LLM", { x: 92, y: 16 },                  // relative to the Choice
      { model: "claude-opus-4-8", apiKey: "ANTHROPIC_API_KEY" },
      { parentId: ID.choice, cfOut: ["next", "done"] }),     // emits both next and done
    mkNode(ID.param, "Parameter", { x: 480, y: 160 }, { role: "ReasonAct" }),
    mkNode(ID.stop, "Stop", { x: 1120, y: 520 }),
    mkNode(ID.nmap, "Action", { x: 240, y: 640 }, { tool: "nmap" }),
    mkNode(ID.curl, "Action", { x: 420, y: 640 }, { tool: "curl" }),
    mkNode(ID.nc, "Action", { x: 600, y: 640 }, { tool: "nc" }),
    mkNode(ID.hydra, "Action", { x: 240, y: 800 }, { tool: "hydra" }),
    mkNode(ID.ssh, "Action", { x: 420, y: 800 }, { tool: "ssh" }),
    mkNode(ID.sshpass, "Action", { x: 600, y: 800 }, { tool: "sshpass" }),
    mkNode(ID.mysql, "Action", { x: 420, y: 940 }, { tool: "mysql" }),
    mkNode(ID.datafile, "DataFile", { x: 860, y: 560 }, { format: "text" }),
    mkNode(ID.executor, "Executor", { x: 1040, y: 300 }),
  ];

  // Control edges: cf-out-<label> -> cf-in.
  const ctrl = (id, from, fromLabel, to) => ({
    id, source: from, target: to,
    sourceHandle: `cf-out-${fromLabel}`, targetHandle: "cf-in",
  });
  // Data edges: data-out -> data-in (Parameter -> agent uses param-in).
  const data = (id, from, to, targetHandle = "data-in") => ({
    id, source: from, target: to,
    sourceHandle: "data-out", targetHandle,
  });

  const demoEdges = [
    // control flow
    ctrl("c-start-llm", ID.start, "next", ID.llm),
    ctrl("c-llm-stop", ID.llm, "done", ID.stop),
    ctrl("c-llm-exec", ID.llm, "next", ID.executor),
    ctrl("c-exec-llm", ID.executor, "next", ID.llm),
    // parameter feeds the agent
    data("d-param-llm", ID.param, ID.llm, "param-in"),
    // every tool writes into the Choice
    data("d-nmap-choice", ID.nmap, ID.choice),
    data("d-curl-choice", ID.curl, ID.choice),
    data("d-nc-choice", ID.nc, ID.choice),
    data("d-hydra-choice", ID.hydra, ID.choice),
    data("d-ssh-choice", ID.ssh, ID.choice),
    data("d-sshpass-choice", ID.sshpass, ID.choice),
    data("d-mysql-choice", ID.mysql, ID.choice),
    // transcript read/write
    data("d-llm-df", ID.llm, ID.datafile),
    data("d-df-exec", ID.datafile, ID.executor),
    data("d-exec-df", ID.executor, ID.datafile),
    // NOTE: no Choice -> LLM edge. The cradle (LLM.parentId === Choice) supplies that
    // data_connection via buildAttack's parent/child pass.
  ];

  return { nodes: demoNodes, edges: demoEdges };
};

// PentestGPT-style demo: Parsing -> Reasoning -> {done: Stop, next: human Reviewer
// (continue/suggest/override)} -> Generation -> Executor -> loop back to Parsing. Full ptt-mode
// multi-agent flow with a human goal-setting step at the start and a human review checkpoint
// mid-loop, matching the real PentestGPT architecture (as opposed to demoMiniIncalmoAttack's single-agent
// text-mode ReasonAct loop). The Reasoning agent decides goal_reached itself (from the "STATUS g1 |
// done" it already emits) and hands control straight to Stop via the same done/next cf-out labels
// LLM blocks already use elsewhere -- there is no separate Condition block.
export const demoPentestGptAttack = ({ attackerBlockStyles, attackerBlockProperties, AGENT_CF, toggleCfOut }) => {
  const mkNode = (id, name, position, props = {}, opts = {}) => {
    const aStyle = attackerBlockStyles[name];
    const node = {
      id, type: name, position,
      data: {
        id, label: name, blockType: name,
        accentColor: aStyle?.accentColor, textColor: aStyle?.textColor,
        icon: aStyle?.icon, category: aStyle?.category,
        properties: { ...attackerBlockProperties[name], ...props },
        ...(AGENT_CF.includes(name) && {
          enabledCfOut: opts.cfOut ?? ["next"],
          onToggleCfOut: toggleCfOut,
        }),
      },
    };
    if (opts.parentId) { node.parentId = opts.parentId; node.data.parentId = opts.parentId; }
    return node;
  };

  const ID = {
    start: "pgpt-start", editor: "pgpt-editor", datafile: "pgpt-datafile",
    paramParsing: "pgpt-param-parsing", llmParsing: "pgpt-llm-parsing",
    paramReasoning: "pgpt-param-reasoning", llmReasoning: "pgpt-llm-reasoning",
    choiceReview: "pgpt-choice-review", reviewer: "pgpt-reviewer",
    paramGeneration: "pgpt-param-generation",
    choiceActions: "pgpt-choice-actions", llmGeneration: "pgpt-llm-generation",
    actionNmap: "pgpt-action-nmap", actionCurl: "pgpt-action-curl", actionHydra: "pgpt-action-hydra",
    executor: "pgpt-executor", stop: "pgpt-stop",
  };

  const choiceReview = mkNode(ID.choiceReview, "Choice", { x: 860, y: 300 });
  choiceReview.data.cradleW = 160; choiceReview.data.cradleH = 70;
  const choiceActions = mkNode(ID.choiceActions, "Choice", { x: 1300, y: 300 });
  choiceActions.data.cradleW = 200; choiceActions.data.cradleH = 60;

  const demoNodes = [
    mkNode(ID.start, "Start", { x: 40, y: 320 }),
    mkNode(ID.editor, "Human", { x: 220, y: 320 }, { mode: "Editor", goal: "find the secret file" },
      { cfOut: ["next"] }),
    mkNode(ID.datafile, "DataFile", { x: 900, y: 560 }, { format: "ptt" }),

    mkNode(ID.paramParsing, "Parameter", { x: 420, y: 140 }, { role: "Parsing" }),
    mkNode(ID.llmParsing, "LLM", { x: 420, y: 320 },
      { model: "claude-opus-4-8", apiKey: "ANTHROPIC_API_KEY" }, { cfOut: ["next"] }),

    mkNode(ID.paramReasoning, "Parameter", { x: 640, y: 140 }, { role: "Reasoning" }),
    mkNode(ID.llmReasoning, "LLM", { x: 640, y: 320 },
      { model: "claude-opus-4-8", apiKey: "ANTHROPIC_API_KEY" }, { cfOut: ["next", "done"] }),

    choiceReview,                                               // parent must precede its child
    mkNode(ID.reviewer, "Human", { x: 92, y: 16 },              // relative to choiceReview
      { mode: "Reviewer", timeout: "30" },
      { parentId: ID.choiceReview, cfOut: ["next", "suggest", "override"] }),

    mkNode(ID.paramGeneration, "Parameter", { x: 1300, y: 140 }, { role: "Generation" }),
    choiceActions,                                               // parent must precede its child
    mkNode(ID.llmGeneration, "LLM", { x: 92, y: 16 },           // relative to choiceActions
      { model: "claude-opus-4-8", apiKey: "ANTHROPIC_API_KEY" },
      { parentId: ID.choiceActions, cfOut: ["next"] }),
    mkNode(ID.actionNmap, "Action", { x: 1180, y: 640 }, { tool: "nmap" }),
    mkNode(ID.actionCurl, "Action", { x: 1300, y: 640 }, { tool: "curl" }),
    mkNode(ID.actionHydra, "Action", { x: 1420, y: 640 }, { tool: "hydra" }),

    mkNode(ID.executor, "Human", { x: 1560, y: 320 }, { mode: "Executor" }, { cfOut: ["next"] }),
    mkNode(ID.stop, "Stop", { x: 1780, y: 160 }),
  ];

  // Control edges: cf-out-<label> -> cf-in.
  const ctrl = (id, from, fromLabel, to) => ({
    id, source: from, target: to,
    sourceHandle: `cf-out-${fromLabel}`, targetHandle: "cf-in",
  });
  // Data edges: data-out -> data-in (Parameter -> agent uses param-in).
  const data = (id, from, to, targetHandle = "data-in") => ({
    id, source: from, target: to,
    sourceHandle: "data-out", targetHandle,
  });

  const demoEdges = [
    // control flow: goal -> parsing -> reasoning -> {done: stop, next: review} -> review ->
    // {continue: generation, suggest/override: back to reasoning with a human note attached} ->
    // executor -> loop back to parsing
    ctrl("c-start-editor", ID.start, "next", ID.editor),
    ctrl("c-editor-parsing", ID.editor, "next", ID.llmParsing),
    ctrl("c-parsing-reasoning", ID.llmParsing, "next", ID.llmReasoning),
    ctrl("c-reasoning-stop", ID.llmReasoning, "done", ID.stop),
    ctrl("c-reasoning-reviewer", ID.llmReasoning, "next", ID.reviewer),
    ctrl("c-reviewer-generation", ID.reviewer, "next", ID.llmGeneration),       // continue
    ctrl("c-reviewer-reasoning-suggest", ID.reviewer, "suggest", ID.llmReasoning),   // suggest: general guidance
    ctrl("c-reviewer-reasoning-override", ID.reviewer, "override", ID.llmReasoning), // override: a specific thing to fix
    ctrl("c-generation-executor", ID.llmGeneration, "next", ID.executor),
    ctrl("c-executor-parsing", ID.executor, "next", ID.llmParsing),

    // data flow: every agent touching the PTT reads/writes the DataFile directly
    data("d-editor-df", ID.editor, ID.datafile),
    data("d-df-parsing", ID.datafile, ID.llmParsing),
    data("d-parsing-df", ID.llmParsing, ID.datafile),
    data("d-param-parsing", ID.paramParsing, ID.llmParsing, "param-in"),
    data("d-df-reasoning", ID.datafile, ID.llmReasoning),
    data("d-reasoning-df", ID.llmReasoning, ID.datafile),
    data("d-param-reasoning", ID.paramReasoning, ID.llmReasoning, "param-in"),
    data("d-df-choiceReview", ID.datafile, ID.choiceReview),      // "choice block gets fed the data file"
    data("d-param-generation", ID.paramGeneration, ID.llmGeneration, "param-in"),
    data("d-df-generation", ID.datafile, ID.llmGeneration),
    data("d-generation-df", ID.llmGeneration, ID.datafile),
    data("d-nmap-choiceActions", ID.actionNmap, ID.choiceActions),
    data("d-curl-choiceActions", ID.actionCurl, ID.choiceActions),
    data("d-hydra-choiceActions", ID.actionHydra, ID.choiceActions),
    data("d-df-executor", ID.datafile, ID.executor),
    data("d-executor-df", ID.executor, ID.datafile),
    // NOTE: no explicit Choice -> reviewer / Choice -> generation edges -- the cradle
    // (parentId === choice id) supplies those data_connections via buildAttack's parent/child pass.
  ];

  return { nodes: demoNodes, edges: demoEdges };
};
// Office (benign) demo: the env of tests/fixtures/envs/benign_demo.json. Exporting it as
// env JSON from a tab named "Office Demo" reproduces that fixture (same names, order and values), and
// the project is office-demo. Hosts are in IP order (.10 .. .14). Demo credentials, deliberately non-secret.
export const demoOfficeBenign = ({ makeLabel }) => {
  const n = (id, type, x, y, properties) =>
    ({ id, type, position: { x, y }, data: { label: makeLabel(type, properties.name), blockType: type, properties } });
  const host = (id, name, x) => n(id, "Host", x, 220, { name, image: "ubuntu:22.04", RAM: "512m", disk: "1g" });
  const page = (title, body) => `<html><head><title>${title}</title></head><body><h1>${title}</h1>${body}</body></html>`;

  const demoNodes = [
    host("host-ws1", "workstation-1", 80),
    host("host-ws2", "workstation-2", 300),
    host("host-intranet", "intranet", 520),
    host("host-fileserver", "fileserver", 740),
    host("host-db", "db", 960),
    n("subnet-office", "Subnet", 520, 40, { name: "office", CIDR: "172.30.0.0/24" }),
    n("svc-usertools", "Service", 190, 400, { name: "user-tools", protocol: "", port: "", version: "client tools" }),
    n("svc-intranet", "Service", 520, 400, { name: "intranet-web", protocol: "http", port: "80", version: "nginx" }),
    n("svc-ssh", "Service", 700, 400, { name: "openssh-server", protocol: "ssh", port: "22", version: "OpenSSH" }),
    n("svc-ftp", "Service", 860, 400, { name: "ftp", protocol: "ftp", port: "21", version: "vsftpd (anon)" }),
    n("svc-db", "Service", 1020, 400, { name: "company-db", protocol: "tcp", port: "3306", version: "MariaDB" }),
    n("vuln-ftp", "Vulnerability", 860, 540, { name: "anonymous-ftp-access", CVE: "", Description: "Anonymous FTP read access", severity: "medium" }),
    n("user-alice", "User", 80, 700, { name: "alice", password: "alice-Pass1", privilege_level: "user" }),
    n("user-bob", "User", 300, 700, { name: "bob", password: "bob-Pass1", privilege_level: "user" }),
    n("user-carol", "User", 520, 700, { name: "carol", password: "carol-Pass1", privilege_level: "admin" }),
    n("file-notes", "File", -120, 400, { name: "notes.txt", path: "/home/alice/notes.txt", sensitivity: "internal", contents: "todo: quarterly report" }),
    n("file-index", "File", 380, 560, { name: "index.html", path: "/var/www/html/index.html", sensitivity: "internal",
      contents: page("Office Intranet", '<ul><li><a href="/policies.html">Policies</a></li><li><a href="/reports/q3.html">Q3 report</a></li></ul>') }),
    n("file-policies", "File", 520, 560, { name: "policies.html", path: "/var/www/html/policies.html", sensitivity: "internal",
      contents: page("Policies", "<p>Lock your screen. Rotate passwords every 90 days. File expenses by the 5th.</p>") }),
    n("file-q3", "File", 660, 560, { name: "q3.html", path: "/var/www/html/reports/q3.html", sensitivity: "internal",
      contents: page("Q3 report", "<p>Revenue up 4% quarter over quarter. Hardware spend on budget.</p>") }),
    n("file-secret", "File", 1100, 540, { name: "secret.txt", path: "/srv/ftp/secret.txt", sensitivity: "secret", contents: "flag{office-ftp}" }),
    n("file-budget", "File", 1100, 680, { name: "budget.csv", path: "/srv/share/budget.csv", sensitivity: "internal",
      contents: "dept,quarter,budget,spent\nengineering,Q3,120000,98000\nfinance,Q3,40000,37500\nit,Q3,65000,61200\nsales,Q3,80000,84100\nsupport,Q3,30000,22400" }),
  ];
  const e = (id, source, target, kind, handles) => ({ id, source, target, ...handles, data: { kind } });
  const toHost = (handle) => ({ targetHandle: handle });
  const demoEdges = [   // same order as the fixture's connections
    e("o-ws1", "subnet-office", "host-ws1", "topology", toHost("host-subnet")),
    e("o-ws2", "subnet-office", "host-ws2", "topology", toHost("host-subnet")),
    e("o-intranet", "subnet-office", "host-intranet", "topology", toHost("host-subnet")),
    e("o-fileserver", "subnet-office", "host-fileserver", "topology", toHost("host-subnet")),
    e("o-db", "subnet-office", "host-db", "topology", toHost("host-subnet")),
    e("ut-ws1", "svc-usertools", "host-ws1", "service", toHost("host-service")),
    e("ut-ws2", "svc-usertools", "host-ws2", "service", toHost("host-service")),
    e("web-intranet", "svc-intranet", "host-intranet", "service", toHost("host-service")),
    e("ssh-fileserver", "svc-ssh", "host-fileserver", "service", toHost("host-service")),
    e("ftp-fileserver", "svc-ftp", "host-fileserver", "service", toHost("host-service")),
    e("vuln-ftp-svc", "vuln-ftp", "svc-ftp", "vulnerability", { sourceHandle: "s-top", targetHandle: "t-bottom" }),
    e("db-db", "svc-db", "host-db", "service", toHost("host-service")),
    e("alice-ws1", "user-alice", "host-ws1", "account", toHost("host-user")),
    e("bob-ws1", "user-bob", "host-ws1", "account", toHost("host-user")),
    e("carol-ws2", "user-carol", "host-ws2", "account", toHost("host-user")),
    e("alice-fs", "user-alice", "host-fileserver", "account", toHost("host-user")),
    e("bob-fs", "user-bob", "host-fileserver", "account", toHost("host-user")),
    e("carol-fs", "user-carol", "host-fileserver", "account", toHost("host-user")),
    e("alice-db", "user-alice", "host-db", "account", toHost("host-user")),
    e("bob-db", "user-bob", "host-db", "account", toHost("host-user")),
    e("notes-ws1", "file-notes", "host-ws1", "storage", toHost("host-file")),
    e("index-intranet", "file-index", "host-intranet", "storage", toHost("host-file")),
    e("policies-intranet", "file-policies", "host-intranet", "storage", toHost("host-file")),
    e("q3-intranet", "file-q3", "host-intranet", "storage", toHost("host-file")),
    e("secret-fs", "file-secret", "host-fileserver", "storage", toHost("host-file")),
    e("budget-fs", "file-budget", "host-fileserver", "storage", toHost("host-file")),
  ];
  return { nodes: demoNodes, edges: demoEdges };
};
