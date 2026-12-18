// SentinelOps Mesh — Interactive Browser Mission Control Dashboard.
// Runs the exact same pure-ESM OrchestratorEngine, ToolRegistry, EventStore, and 6 Agents as the Node.js CLI.

import { createSentinelMesh, parsePackageSpec } from "../agents/mesh_agents.js";

const PRESETS = {
  "express-vuln": {
    repo: "expressjs/express",
    pkgs: "npm:lodash@4.17.20, npm:express",
    env: "production",
    slo: 99.9,
    err: 0.08,
    size: "medium",
    faults: { ghT: false, gh503: false, osvT: false },
  },
  "fastapi-vuln": {
    repo: "fastapi/fastapi",
    pkgs: "PyPI:urllib3@1.26.4, PyPI:requests",
    env: "production",
    slo: 99.95,
    err: 0.14,
    size: "large",
    faults: { ghT: false, gh503: false, osvT: false },
  },
  "clean-release": {
    repo: "psf/requests",
    pkgs: "PyPI:requests",
    env: "canary",
    slo: 99.9,
    err: 0.02,
    size: "small",
    faults: { ghT: false, gh503: false, osvT: false },
  },
  "chaos-drill": {
    repo: "expressjs/express",
    pkgs: "npm:lodash@4.17.20",
    env: "production",
    slo: 99.9,
    err: 0.05,
    size: "medium",
    faults: { ghT: false, gh503: true, osvT: true },
  },
};

let activeMesh = createSentinelMesh();
let lastRun = null;
let liveStatuses = {};

const $ = (sel) => document.querySelector(sel);

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function statusColor(st) {
  if (st === "COMPLETED") return { fill: "rgba(34,197,94,0.18)", stroke: "#22c55e", text: "#86efac" };
  if (st === "RUNNING") return { fill: "rgba(56,189,248,0.22)", stroke: "#38bdf8", text: "#7dd3fc" };
  if (st === "DEGRADED") return { fill: "rgba(245,158,11,0.20)", stroke: "#f59e0b", text: "#fcd34d" };
  if (st === "FAILED") return { fill: "rgba(239,68,68,0.22)", stroke: "#ef4444", text: "#fca5a5" };
  return { fill: "#141d2e", stroke: "#334155", text: "#94a3b8" };
}

function renderDag(statuses = {}, criticLoopActive = false) {
  const nodes = [
    { id: "planner_router", label: "Planner & Router", sub: "Stage 0 · DAG", x: 18, y: 92 },
    { id: "repo_forensics", label: "Repo Forensics", sub: "GitHub REST v3", x: 186, y: 18 },
    { id: "cve_intel", label: "CVE & Supply Chain", sub: "npm/PyPI + OSV", x: 186, y: 92 },
    { id: "sre_policy", label: "SRE SLO Policy", sub: "Policy-as-Code", x: 186, y: 166 },
    { id: "adversarial_critic", label: "Adversarial Critic", sub: "Grounding + Loop", x: 376, y: 92 },
    { id: "release_commander", label: "Release Commander", sub: "Signed Dossier", x: 548, y: 92 },
  ];
  const pos = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const edges = [
    ["planner_router", "repo_forensics"],
    ["planner_router", "cve_intel"],
    ["planner_router", "sre_policy"],
    ["repo_forensics", "adversarial_critic"],
    ["cve_intel", "adversarial_critic"],
    ["sre_policy", "adversarial_critic"],
    ["adversarial_critic", "release_commander"],
  ];

  const edgeSvg = edges.map(([a, b]) => {
    const p1 = pos[a], p2 = pos[b];
    const x1 = p1.x + 136, y1 = p1.y + 26;
    const x2 = p2.x, y2 = p2.y + 26;
    const mx = (x1 + x2) / 2;
    const active = statuses[a] === "COMPLETED" || statuses[a] === "DEGRADED";
    return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${active ? "#38bdf8" : "#334155"}" stroke-width="${active ? 2 : 1.4}" marker-end="url(#arrow)"/>`;
  }).join("");

  const loopSvg = `<path d="M 444 92 C 444 4, 254 4, 254 18" fill="none" stroke="${criticLoopActive ? "#a78bfa" : "#475569"}" stroke-width="${criticLoopActive ? 2.2 : 1.2}" stroke-dasharray="5 4" marker-end="url(#arrow-loop)"/>`
    + `<text x="350" y="13" text-anchor="middle" font-size="10" fill="${criticLoopActive ? "#c4b5fd" : "#64748b"}">Autonomous Revision Loop (<=2x)</text>`;

  const nodeSvg = nodes.map((n) => {
    const st = statuses[n.id] || "PENDING";
    const c = statusColor(st);
    return `
      <g>
        <rect x="${n.x}" y="${n.y}" width="136" height="52" rx="10" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.8"/>
        <text x="${n.x + 68}" y="${n.y + 20}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#e6edf7">${esc(n.label)}</text>
        <text x="${n.x + 68}" y="${n.y + 34}" text-anchor="middle" font-size="9.5" fill="#94a3b8">${esc(n.sub)}</text>
        <text x="${n.x + 68}" y="${n.y + 46}" text-anchor="middle" font-size="8.5" font-weight="700" fill="${c.text}">${esc(st)}</text>
      </g>`;
  }).join("");

  $("#dag-canvas").innerHTML = `
    <svg viewBox="0 0 700 236" width="100%" height="236" role="img" aria-label="SentinelOps Mesh DAG">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
        </marker>
        <marker id="arrow-loop" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#a78bfa"/>
        </marker>
      </defs>
      ${edgeSvg}${loopSvg}${nodeSvg}
    </svg>`;
}

function renderBreakers(snapshots) {
  const el = $("#breaker-pills");
  if (!el) return;
  const entries = Object.entries(snapshots || {});
  el.innerHTML = entries.map(([name, snap]) => {
    const cls = snap.state === "OPEN" ? "pill-bad" : (snap.state === "HALF_OPEN" ? "pill-warn" : "pill-ok");
    const short = name.replace("_repo_forensics", "").replace("_cve_intel", "").replace("_policy_gate", "");
    return `<span class="pill ${cls}" title="Trips: ${snap.totalTrips}, Failures: ${snap.consecutiveFailures}">CB:${esc(short)} ${esc(snap.state)}</span>`;
  }).join("");
}

function appendEventRow(ev) {
  const list = $("#event-stream");
  if (ev.seq === 1) list.innerHTML = "";
  let cls = "ev-item";
  if (ev.type.includes("RETRY") || ev.type.includes("DEGRADED")) cls += " ev-warn";
  else if (ev.type.includes("TRIPPED") || ev.type.includes("FAILED")) cls += " ev-bad";
  else if (ev.type.includes("CRITIC")) cls += " ev-critic";
  else if (ev.type.includes("COMPLETED") || ev.type.includes("SUCCEEDED")) cls += " ev-ok";

  const detail = ev.payload?.summary
    || ev.payload?.reason
    || ev.payload?.error
    || (ev.payload?.toolName ? `tool=${ev.payload.toolName} ${ev.payload.attempts ? `(attempts=${ev.payload.attempts})` : ""}` : "")
    || (ev.payload?.agentId ? `agent=${ev.payload.agentId}` : "")
    || (ev.payload?.verdict ? `verdict=${ev.payload.verdict}, risk=${ev.payload.riskScore}/100` : "");

  const li = document.createElement("li");
  li.className = cls;
  li.innerHTML = `
    <div class="ev-top">
      <span class="ev-type">#${ev.seq} ${esc(ev.type)}</span>
      <span>${esc(ev.hash.slice(0, 10))}…</span>
    </div>
    <div>${esc(detail || JSON.stringify(ev.payload).slice(0, 110))}</div>`;
  list.append(li);
  list.scrollTop = list.scrollHeight;
}

function renderDossier(state) {
  const root = $("#dossier-root");
  const d = state?.decisionDossier;
  if (!d) {
    root.innerHTML = `<div class="dossier-empty">Checkpoint does not yet contain the final Release Commander dossier. Scrub forward to the final checkpoint.</div>`;
    $("#dossier-hash").textContent = "SHA-256: pending";
    return;
  }

  $("#dossier-hash").textContent = `SHA-256: ${d.dossierSha256.slice(0, 24)}…`;
  const vCls = d.verdict === "GO" ? "verdict-go" : (d.verdict === "HOLD_FOR_REVIEW" ? "verdict-hold" : "verdict-block");
  const repoTel = state.artifacts?.repo_forensics?.telemetry || {};
  const pkgs = state.artifacts?.cve_intel?.packages || [];
  const criticRounds = state.criticRounds || [];

  const riskBar = (label, val) => {
    const color = val >= 60 ? "#ef4444" : (val >= 30 ? "#f59e0b" : "#22c55e");
    return `<div class="bar-row"><span>${esc(label)}</span><div class="bar-track"><div class="bar-fill" style="width:${val}%;background:${color}"></div></div><strong>${val}/100</strong></div>`;
  };

  const gatesHtml = (d.policyGates || []).map((g) =>
    `<li class="${g.passed ? "gate-pass" : "gate-fail"}"><strong>[${g.passed ? "PASS" : "FAIL"}] ${esc(g.label)}</strong> — ${esc(g.detail)}</li>`
  ).join("");

  const cvesHtml = pkgs.map((p) => {
    const advs = (p.advisories || []).slice(0, 5).map((a) =>
      `<li><code>${esc(a.severity)}</code> <strong>${esc(a.id)}</strong>${a.cve ? ` (${esc(a.cve)})` : ""} — ${esc(a.summary)} <em>Fix: ${esc(a.fixedIn)}</em></li>`
    ).join("");
    return `
      <div style="margin-bottom:10px">
        <strong>${esc(p.ecosystem)}/${esc(p.packageName)}@${esc(p.version)}</strong>
        <span class="muted">(${p.degraded ? "DEGRADED FALLBACK" : `${p.advisoryCount} OSV advisories · ${esc(p.license)} · ${p.maintainerCount} maintainers`})</span>
        ${advs ? `<ul class="cve-list" style="margin-top:4px">${advs}</ul>` : `<p class="muted" style="margin:4px 0 0">No known OSV.dev advisories.</p>`}
      </div>`;
  }).join("");

  const commitsHtml = (repoTel.recentCommits || []).slice(0, 5).map((c) =>
    `<li><code>${esc(c.sha)}</code> ${esc(c.message)} <span class="muted">(${esc(c.author)})</span></li>`
  ).join("") || `<li class="muted">${esc(repoTel.degradedReason || "No commits loaded.")}</li>`;

  const criticHtml = criticRounds.map((r) =>
    `<li><strong>Round ${r.round}</strong> (${r.approved ? "APPROVED" : "REVISION TRIGGERED"} · ${r.confidence}% confidence): ${esc(r.critiqueNote)}</li>`
  ).join("");

  root.innerHTML = `
    <div class="verdict-banner ${vCls}">
      <div>
        <div class="verdict-title">${esc(d.verdict)} — ${esc(d.repo)} (${esc(d.environment)})</div>
        <div>${esc(d.executiveSummary)}</div>
      </div>
      <div class="pill-row">
        <span class="pill">Composite Risk: <strong>${d.compositeRiskScore}/100</strong></span>
        <span class="pill">Confidence: <strong>${d.confidence}%</strong></span>
        <span class="pill">Grounding: <strong>${d.criticVerdict?.groundingPassed ? "100% VERIFIED" : "ALERT"}</strong></span>
      </div>
    </div>

    <div class="dossier-grid">
      <div class="sub-card">
        <h3>Risk Decomposition &amp; Policy-as-Code Gates</h3>
        <div class="risk-bars" style="margin-bottom:12px">
          ${riskBar("Repo Forensics", d.riskBreakdown.repoRisk)}
          ${riskBar("Supply Chain / CVE", d.riskBreakdown.supplyChainRisk)}
          ${riskBar("SRE Policy Gate", d.riskBreakdown.policyRisk)}
        </div>
        <ul class="gate-list">${gatesHtml}</ul>
      </div>

      <div class="sub-card">
        <h3>Remediation &amp; Staged Rollout Playbook</h3>
        <pre class="cmd-block">${esc((d.remediationCommands || []).join("\n"))}</pre>
        <h3 style="margin-top:12px">Rollout Steps</h3>
        <ol style="margin:0;padding-left:18px;font-size:0.83rem">${(d.rolloutPlan || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
      </div>

      <div class="sub-card">
        <h3>Live Supply-Chain &amp; OSV.dev Advisories</h3>
        ${cvesHtml || `<p class="muted">No target packages specified.</p>`}
      </div>

      <div class="sub-card">
        <h3>Live GitHub Forensics (${esc(repoTel.source || "—")}) &amp; Critic Audit</h3>
        <p class="muted" style="margin:0 0 8px;font-size:0.8rem">
          Stars: ${repoTel.stars ?? "—"} · Open Issues: ${repoTel.openIssues ?? "—"} · Latest Release: <code>${esc(repoTel.latestRelease?.tag || "none")}</code> · Rate Left: ${repoTel.rateLimitRemaining ?? "—"}
        </p>
        <ul class="commit-list">${commitsHtml}</ul>
        <h3 style="margin-top:12px">Adversarial Critic Rounds</h3>
        <ul class="gate-list">${criticHtml}</ul>
      </div>
    </div>`;
}

function bindPresets() {
  for (const btn of document.querySelectorAll("[data-preset]")) {
    btn.addEventListener("click", () => {
      const p = PRESETS[btn.dataset.preset];
      if (!p) return;
      $("#in-repo").value = p.repo;
      $("#in-pkgs").value = p.pkgs;
      $("#in-env").value = p.env;
      $("#in-slo").value = String(p.slo);
      $("#in-err").value = String(p.err);
      $("#in-size").value = p.size;
      $("#flt-gh-transient").checked = p.faults.ghT;
      $("#flt-gh-503").checked = p.faults.gh503;
      $("#flt-osv-timeout").checked = p.faults.osvT;
      $("#run-status").textContent = `Loaded preset "${btn.textContent.trim()}". Click Launch to run.`;
    });
  }
}

async function handleLaunch(e) {
  e.preventDefault();
  const launchBtn = $("#btn-launch");
  launchBtn.disabled = true;

  const llmKey = $("#in-llm-key").value.trim();
  activeMesh = createSentinelMesh({
    llmConfig: {
      apiKey: llmKey,
      baseUrl: $("#in-llm-url").value.trim(),
      model: $("#in-llm-model").value.trim(),
    },
  });

  $("#mode-badge").textContent = llmKey ? `BYOK Live LLM (${$("#in-llm-model").value.trim()})` : "Hybrid Deterministic (Zero Key)";
  $("#run-status").textContent = "Executing live multi-agent DAG across GitHub REST v3, npm/PyPI, and OSV.dev…";
  $("#event-stream").innerHTML = "";
  liveStatuses = {};
  let criticLoopSeen = false;
  renderDag(liveStatuses, false);

  const packages = $("#in-pkgs").value.split(",").map((s) => s.trim()).filter(Boolean).map(parsePackageSpec);
  const mission = {
    repo: $("#in-repo").value.trim(),
    packages,
    environment: $("#in-env").value,
    sloTargetPct: Number($("#in-slo").value),
    currentErrorRatePct: Number($("#in-err").value),
    changeSize: $("#in-size").value,
    githubToken: $("#in-gh-token").value.trim() || undefined,
  };
  const faultProfile = {
    transientGithubOnce: $("#flt-gh-transient").checked,
    github503: $("#flt-gh-503").checked,
    osvTimeout: $("#flt-osv-timeout").checked,
  };

  try {
    const res = await activeMesh.engine.runMission(mission, {
      faultProfile,
      onEvent(ev) {
        appendEventRow(ev);
        if (ev.type === "AGENT_STARTED") liveStatuses[ev.payload.agentId] = "RUNNING";
        if (ev.type === "AGENT_COMPLETED") liveStatuses[ev.payload.agentId] = ev.payload.status;
        if (ev.type === "AGENT_FAILED") liveStatuses[ev.payload.agentId] = "FAILED";
        if (ev.type === "CRITIC_REVISION_TRIGGERED") criticLoopSeen = true;
        renderDag(liveStatuses, criticLoopSeen);
        renderBreakers(activeMesh.toolRegistry.breakerSnapshots());
      },
    });
    lastRun = res;
    renderDag(res.state.nodeStatuses, (res.state.criticRounds || []).length > 1);
    renderBreakers(res.state.telemetry?.breakers || activeMesh.toolRegistry.breakerSnapshots());
    renderDossier(res.state);

    const t = res.state.telemetry || {};
    $("#telemetry-line").textContent = `${t.steps || 0} steps · ${t.toolCalls || 0} tool calls · ${t.elapsedMs || 0}ms`;
    $("#chain-badge").textContent = res.integrity?.valid
      ? `Hash Chain: VERIFIED (${res.integrity.eventCount} events)`
      : "Hash Chain: CHECK FAILED";
    $("#chain-badge").className = `pill ${res.integrity?.valid ? "pill-ok" : "pill-bad"}`;

    const cps = res.eventStore.checkpoints;
    const slider = $("#replay-slider");
    slider.disabled = cps.length === 0;
    slider.min = "0";
    slider.max = String(Math.max(0, cps.length - 1));
    slider.value = String(Math.max(0, cps.length - 1));
    $("#replay-label").textContent = cps.length
      ? `Checkpoint ${cps.length - 1}/${cps.length - 1}: ${cps[cps.length - 1].label} (seq ${cps[cps.length - 1].seq})`
      : "No checkpoints";

    $("#btn-verify-chain").disabled = false;
    $("#btn-export-bundle").disabled = false;
    $("#btn-copy-runbook").disabled = !res.state.decisionDossier;
    $("#run-status").textContent = res.ok
      ? `Mission ${res.state.runId} completed: ${res.state.decisionDossier.verdict} (Risk ${res.state.decisionDossier.compositeRiskScore}/100).`
      : `Mission failed: ${res.error}`;
  } finally {
    launchBtn.disabled = false;
  }
}

function bindControls() {
  $("#mission-form").addEventListener("submit", handleLaunch);
  $("#btn-reset-breakers").addEventListener("click", () => {
    activeMesh.toolRegistry.resetBreakers();
    renderBreakers(activeMesh.toolRegistry.breakerSnapshots());
    $("#run-status").textContent = "All circuit breakers reset to CLOSED.";
  });
  $("#replay-slider").addEventListener("input", (e) => {
    if (!lastRun) return;
    const idx = Number(e.target.value);
    const cp = lastRun.eventStore.getCheckpoint(idx);
    if (!cp) return;
    const maxIdx = lastRun.eventStore.checkpoints.length - 1;
    $("#replay-label").textContent = `Time-Travel Checkpoint ${idx}/${maxIdx}: ${cp.label} (seq ${cp.seq})`;
    renderDag(cp.state.nodeStatuses || {}, (cp.state.criticRounds || []).length > 1);
    renderDossier(cp.state);
  });
  $("#btn-verify-chain").addEventListener("click", async () => {
    if (!lastRun) return;
    const v = await lastRun.eventStore.verifyIntegrity();
    $("#run-status").textContent = v.valid
      ? `SHA-256 Event Chain VERIFIED across all ${v.eventCount} events (head ${v.headHash.slice(0, 16)}…).`
      : `Integrity FAILED at seq ${v.brokenAtSeq}: ${v.reason}`;
  });
  $("#btn-export-bundle").addEventListener("click", () => {
    if (!lastRun) return;
    const blob = new Blob([JSON.stringify(lastRun.checkpointBundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${lastRun.state.runId}-checkpoint.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
  $("#btn-copy-runbook").addEventListener("click", async () => {
    const md = lastRun?.state?.decisionDossier?.markdownRunbook;
    if (!md) return;
    try {
      await navigator.clipboard.writeText(md);
      $("#run-status").textContent = "Markdown Release Runbook copied to clipboard.";
    } catch {
      $("#run-status").textContent = "Clipboard blocked; export Checkpoint JSON instead.";
    }
  });
}

bindPresets();
bindControls();
renderDag();
renderBreakers(activeMesh.toolRegistry.breakerSnapshots());
