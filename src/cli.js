#!/usr/bin/env node
// SentinelOps Mesh — Production Node.js CLI sharing the exact same multi-agent kernel as the browser UI.
// Usage:
//   node src/cli.js audit --repo expressjs/express --pkg npm:lodash@4.17.20 --env production [--json] [--chaos]

import { writeFile } from "node:fs/promises";
import { createSentinelMesh, parsePackageSpec } from "./agents/mesh_agents.js";

function parseCliArgs(argv) {
  const opts = {
    command: argv[0] || "audit",
    repo: "expressjs/express",
    packages: [],
    environment: "production",
    sloTargetPct: 99.9,
    currentErrorRatePct: 0.08,
    changeSize: "medium",
    json: false,
    chaos: false,
    checkpointOut: "",
  };
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--repo") opts.repo = argv[++i];
    else if (a === "--pkg") opts.packages.push(parsePackageSpec(argv[++i]));
    else if (a === "--env") opts.environment = argv[++i];
    else if (a === "--slo") opts.sloTargetPct = Number(argv[++i]);
    else if (a === "--err") opts.currentErrorRatePct = Number(argv[++i]);
    else if (a === "--size") opts.changeSize = argv[++i];
    else if (a === "--json") opts.json = true;
    else if (a === "--chaos") opts.chaos = true;
    else if (a === "--checkpoint-out") opts.checkpointOut = argv[++i];
  }
  if (!opts.packages.length) {
    opts.packages.push(parsePackageSpec("npm:lodash@4.17.20"));
  }
  return opts;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const { engine } = createSentinelMesh({
    llmConfig: {
      apiKey: process.env.SENTINELOPS_LLM_KEY || "",
      baseUrl: process.env.SENTINELOPS_LLM_BASE_URL || "https://openrouter.ai/api/v1",
      model: process.env.SENTINELOPS_LLM_MODEL || "openai/gpt-4o-mini",
    },
  });

  const faultProfile = opts.chaos ? { github503: true, osvTimeout: true } : {};
  const result = await engine.runMission(
    {
      repo: opts.repo,
      packages: opts.packages,
      environment: opts.environment,
      sloTargetPct: opts.sloTargetPct,
      currentErrorRatePct: opts.currentErrorRatePct,
      changeSize: opts.changeSize,
      githubToken: process.env.GITHUB_TOKEN || undefined,
    },
    {
      faultProfile,
      onEvent: opts.json
        ? null
        : (ev) => {
            if (["AGENT_COMPLETED", "CIRCUIT_BREAKER_TRIPPED", "CRITIC_REVISION_TRIGGERED", "MISSION_COMPLETED"].includes(ev.type)) {
              console.error(`[#${ev.seq}] ${ev.type}: ${ev.payload.summary || ev.payload.reason || ev.payload.verdict || ev.payload.toolName || ""}`);
            }
          },
    }
  );

  if (opts.checkpointOut) {
    await writeFile(opts.checkpointOut, JSON.stringify(result.checkpointBundle, null, 2), "utf8");
  }

  if (opts.json) {
    console.log(JSON.stringify({
      ok: result.ok,
      runId: result.state.runId,
      integrity: result.integrity,
      telemetry: result.state.telemetry,
      dossier: result.state.decisionDossier,
    }, null, 2));
  } else if (result.state.decisionDossier) {
    console.log("\n" + result.state.decisionDossier.markdownRunbook);
  } else {
    console.error("Mission failed:", result.error);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
