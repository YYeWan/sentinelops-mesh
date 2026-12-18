// Six specialized autonomous agents forming SentinelOps Mesh:
// 1. planner_router       — synthesizes typed DAG & fan-out plan from mission parameters
// 2. repo_forensics       — parallel collector: live GitHub REST API commits/releases/health
// 3. cve_intel            — parallel collector: live npm/PyPI + OSV.dev advisory intelligence
// 4. sre_policy           — parallel collector: initial SLO error-budget & blast-radius evaluator
// 5. adversarial_critic   — grounding verifier + autonomous bounded revision-loop controller
// 6. release_commander    — final policy-gated synthesis + remediation runbook + SHA-256 attestation

import { sha256Hex } from "../engine/event_store.js";
import { OrchestratorEngine } from "../engine/orchestrator.js";
import { ReasoningAdapter } from "../engine/llm_adapter.js";
import { ToolRegistry } from "../tools/registry.js";
import { githubForensicsTool } from "../tools/github_tool.js";
import { registryOsvTool } from "../tools/registry_osv_tool.js";
import { sloPolicyTool } from "../tools/slo_policy_tool.js";

export function parsePackageSpec(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^(npm|PyPI):([^@\s]+)(?:@(.+))?$/i);
  if (!m) {
    return { ecosystem: "npm", packageName: s.split("@")[0] || "lodash", version: s.includes("@") ? s.split("@").pop() : "" };
  }
  const ecosystem = m[1].toLowerCase() === "pypi" ? "PyPI" : "npm";
  return { ecosystem, packageName: m[2], version: m[3] || "" };
}

export const MESH_AGENTS = [
  {
    id: "planner_router",
    role: "Mission Planner & DAG Router",
    async execute({ mission, reasoning }) {
      const packages = (Array.isArray(mission.packages) ? mission.packages : [])
        .map((p) => (typeof p === "string" ? parsePackageSpec(p) : p))
        .filter((p) => p?.packageName);

      const dag = {
        nodes: [
          { id: "planner_router", stage: 0, label: "Planner & Router" },
          { id: "repo_forensics", stage: 1, label: "Repo Forensics" },
          { id: "cve_intel", stage: 1, label: "CVE & Supply Chain" },
          { id: "sre_policy", stage: 1, label: "SRE SLO Policy" },
          { id: "adversarial_critic", stage: 2, label: "Adversarial Critic" },
          { id: "release_commander", stage: 3, label: "Release Commander" },
        ],
        edges: [
          { from: "planner_router", to: "repo_forensics" },
          { from: "planner_router", to: "cve_intel" },
          { from: "planner_router", to: "sre_policy" },
          { from: "repo_forensics", to: "adversarial_critic" },
          { from: "cve_intel", to: "adversarial_critic" },
          { from: "sre_policy", to: "adversarial_critic" },
          { from: "adversarial_critic", to: "release_commander", kind: "approve" },
          { from: "adversarial_critic", to: "repo_forensics", kind: "revision_loop" },
          { from: "adversarial_critic", to: "cve_intel", kind: "revision_loop" },
        ],
        parallelGroup: ["repo_forensics", "cve_intel", "sre_policy"],
      };

      const synth = await reasoning.synthesize({
        agentId: "planner_router",
        systemPrompt: "You are an autonomous SRE release planner. Summarize the execution plan in JSON with keys {missionObjective, prioritySignals}.",
        userPrompt: JSON.stringify({ repo: mission.repo, packages, environment: mission.environment, sloTargetPct: mission.sloTargetPct }),
        deterministicFallback: () => ({
          missionObjective: `Evaluate ${mission.environment || "production"} release readiness for ${mission.repo} with ${packages.length} target package(s).`,
          prioritySignals: [
            "Recent commit volatility and upstream repository health via GitHub REST v3",
            "Live OSV.dev CVE advisories and fixed-version paths across npm/PyPI",
            "SLO error-budget burn rate and deterministic policy-as-code release gates",
          ],
        }),
      });

      return {
        mode: synth.mode,
        fallbackReason: synth.fallbackReason,
        tokensEst: synth.tokensEst,
        summary: `Compiled 6-node DAG (3 parallel collectors + critic revision loop) for ${mission.repo}.`,
        output: {
          dag,
          normalizedPackages: packages,
          objective: synth.output.missionObjective || `Audit ${mission.repo}`,
          prioritySignals: synth.output.prioritySignals || [],
        },
      };
    },
  },

  {
    id: "repo_forensics",
    role: "Repository & Diff Forensics Specialist",
    async execute({ mission, invokeTool, extraContext }) {
      const args = { repo: mission.repo };
      if (mission.githubToken) args.githubToken = mission.githubToken;
      const receipt = await invokeTool("github_repo_forensics", args, {
        clearTransientFault: Boolean(extraContext?.clearTransientFault),
      });
      const data = receipt.data || {};
      let repoRisk = 10;
      if (receipt.degraded) repoRisk = 45;
      else {
        if (data.archived) repoRisk += 50;
        if (data.daysSincePush !== null && data.daysSincePush > 365) repoRisk += 20;
        if ((data.riskyCommitSignalsCount || 0) >= 2) repoRisk += 18;
        else if ((data.riskyCommitSignalsCount || 0) === 1) repoRisk += 8;
        if ((data.openIssues || 0) > 500) repoRisk += 10;
      }
      repoRisk = Math.min(100, repoRisk);

      return {
        degraded: Boolean(receipt.degraded),
        summary: receipt.degraded
          ? `Degraded fallback for ${mission.repo} (${receipt.error}).`
          : `Inspected ${data.repo}: ${data.stars} stars, ${data.recentCommits?.length || 0} recent commits, ${data.riskyCommitSignalsCount} high-signal commit(s).`,
        output: {
          degraded: Boolean(receipt.degraded),
          fallbackUsed: receipt.fallbackUsed || null,
          repoRisk,
          citedShas: (data.recentCommits || []).map((c) => c.sha).filter(Boolean),
          telemetry: data,
        },
      };
    },
  },

  {
    id: "cve_intel",
    role: "Supply-Chain & CVE Intelligence Analyst",
    async execute({ artifacts, invokeTool, extraContext }) {
      const pkgs = artifacts.planner_router?.normalizedPackages || [];
      const results = [];
      let anyDegraded = false;
      let totalAdvisories = 0;
      let criticalCount = 0;
      let highCount = 0;
      const citedIds = [];

      await Promise.all(
        pkgs.map(async (pkg) => {
          const receipt = await invokeTool("package_cve_intel", {
            ecosystem: pkg.ecosystem,
            packageName: pkg.packageName,
            ...(pkg.version ? { version: pkg.version } : {}),
          }, {
            clearTransientFault: Boolean(extraContext?.clearTransientFault),
          });
          if (receipt.degraded) anyDegraded = true;
          const d = receipt.data || {};
          totalAdvisories += Number(d.advisoryCount || 0);
          criticalCount += Number(d.criticalCount || 0);
          highCount += Number(d.highCount || 0);
          for (const adv of d.advisories || []) {
            if (adv.id) citedIds.push(adv.id);
          }
          results.push({ degraded: Boolean(receipt.degraded), fallbackUsed: receipt.fallbackUsed || null, ...d });
        })
      );

      let supplyChainRisk = anyDegraded ? 40 : 0;
      supplyChainRisk += criticalCount * 35 + highCount * 18 + Math.max(0, totalAdvisories - criticalCount - highCount) * 7;
      for (const r of results) {
        if (r.deprecated) supplyChainRisk += 30;
        if (r.maintainerCount === 1) supplyChainRisk += 8;
      }
      supplyChainRisk = Math.min(100, supplyChainRisk);

      return {
        degraded: anyDegraded,
        summary: anyDegraded
          ? `CVE intel partially degraded across ${results.length} package(s); flagged for critic review.`
          : `Audited ${results.length} package(s): ${totalAdvisories} live OSV advisories (${criticalCount} Critical, ${highCount} High).`,
        output: {
          degraded: anyDegraded,
          packageCount: results.length,
          totalAdvisories,
          criticalCount,
          highCount,
          supplyChainRisk,
          citedAdvisoryIds: citedIds,
          packages: results,
        },
      };
    },
  },

  {
    id: "sre_policy",
    role: "SRE SLO & Policy-as-Code Evaluator",
    async execute({ mission, invokeTool }) {
      const receipt = await invokeTool("sre_policy_gate", {
        environment: mission.environment || "production",
        sloTargetPct: Number(mission.sloTargetPct ?? 99.9),
        currentErrorRatePct: Number(mission.currentErrorRatePct ?? 0.08),
        changeSize: mission.changeSize || "medium",
        criticalCves: 0,
        highCves: 0,
        archivedRepo: false,
      });
      return {
        degraded: Boolean(receipt.degraded),
        summary: `Baseline SLO burn rate ${receipt.data.burnRate}x for ${receipt.data.environment} (${receipt.data.failedGateCount} baseline gate breach).`,
        output: receipt.data,
      };
    },
  },

  {
    id: "adversarial_critic",
    role: "Adversarial Critic & Grounding Verifier",
    async execute({ artifacts, toolReceipts, reasoning, extraContext }) {
      const round = extraContext?.round || 1;
      const maxRounds = extraContext?.maxRounds || 2;
      const repoArt = artifacts.repo_forensics || {};
      const cveArt = artifacts.cve_intel || {};

      // Grounding Audit: ensure every cited SHA and OSV ID actually came from raw tool receipts
      const rawShas = new Set();
      const rawOsvIds = new Set();
      for (const r of toolReceipts) {
        if (r.toolName === "github_repo_forensics" && r.data?.recentCommits) {
          for (const c of r.data.recentCommits) rawShas.add(c.sha);
        }
        if (r.toolName === "package_cve_intel" && r.data?.advisories) {
          for (const a of r.data.advisories) rawOsvIds.add(a.id);
        }
      }

      const ungroundedShas = (repoArt.citedShas || []).filter((s) => !rawShas.has(s));
      const ungroundedOsv = (cveArt.citedAdvisoryIds || []).filter((id) => !rawOsvIds.has(id));
      const groundingPassed = ungroundedShas.length === 0 && ungroundedOsv.length === 0;

      const degradedAgents = [];
      if (repoArt.degraded) degradedAgents.push("repo_forensics");
      if (cveArt.degraded) degradedAgents.push("cve_intel");

      // If any upstream collector degraded on round 1, request an autonomous targeted re-collection pass!
      const needsRevision = degradedAgents.length > 0 && round < maxRounds;
      const confidence = Math.max(
        30,
        100 - degradedAgents.length * 24 - (groundingPassed ? 0 : 40)
      );

      const findings = [];
      if (groundingPassed) {
        findings.push(`Grounding verified: ${rawShas.size} commit SHA(s) and ${rawOsvIds.size} OSV advisory ID(s) matched raw receipts 1:1.`);
      } else {
        findings.push(`Grounding violation detected: ${ungroundedShas.length} ungrounded SHAs, ${ungroundedOsv.length} ungrounded OSV IDs.`);
      }
      if (degradedAgents.length > 0) {
        findings.push(`Degraded telemetry detected in [${degradedAgents.join(", ")}]. ${needsRevision ? "Triggering bounded autonomous recovery pass." : "Proceeding with confidence penalty after bounded retry exhaustion."}`);
      } else {
        findings.push("All parallel collectors returned healthy live receipts; zero fallback penalties.");
      }

      const synth = await reasoning.synthesize({
        agentId: "adversarial_critic",
        systemPrompt: "You are an adversarial SRE critic verifying grounding and telemetry completeness. Return JSON {critiqueNote}.",
        userPrompt: JSON.stringify({ round, groundingPassed, degradedAgents, confidence, findings }),
        deterministicFallback: () => ({
          critiqueNote: needsRevision
            ? `Round ${round} critic rejected degraded telemetry from ${degradedAgents.join(", ")} and dispatched autonomous recovery.`
            : `Round ${round} critic approved evidence bundle at ${confidence}% confidence (${groundingPassed ? "100% grounded" : "grounding alert"}).`,
        }),
      });

      return {
        mode: synth.mode,
        fallbackReason: synth.fallbackReason,
        tokensEst: synth.tokensEst,
        summary: synth.output.critiqueNote || findings[0],
        output: {
          round,
          approved: !needsRevision && groundingPassed,
          groundingPassed,
          confidence,
          degradedAgents,
          recollectAgents: needsRevision ? degradedAgents : [],
          revisionReason: needsRevision ? `Degraded telemetry in ${degradedAgents.join(", ")}` : null,
          findings,
          critiqueNote: synth.output.critiqueNote || findings.join(" "),
        },
      };
    },
  },

  {
    id: "release_commander",
    role: "Release Commander & Remediation Synthesizer",
    async execute({ mission, artifacts, invokeTool, reasoning, nowFn }) {
      const repoArt = artifacts.repo_forensics || {};
      const cveArt = artifacts.cve_intel || {};
      const criticArt = artifacts.adversarial_critic || {};

      // Converged final Policy-as-Code Gate evaluation using actual live GitHub + OSV findings
      const finalGateReceipt = await invokeTool("sre_policy_gate", {
        environment: mission.environment || "production",
        sloTargetPct: Number(mission.sloTargetPct ?? 99.9),
        currentErrorRatePct: Number(mission.currentErrorRatePct ?? 0.08),
        changeSize: mission.changeSize || "medium",
        criticalCves: Number(cveArt.criticalCount || 0),
        highCves: Number(cveArt.highCount || 0),
        archivedRepo: Boolean(repoArt.telemetry?.archived),
      });

      const policyData = finalGateReceipt.data;
      const compositeRiskScore = Math.min(
        100,
        Math.round(
          (repoArt.repoRisk || 0) * 0.25 +
          (cveArt.supplyChainRisk || 0) * 0.45 +
          (policyData.policyRiskScore || 0) * 0.30
        )
      );

      let verdict = "GO";
      if (
        (cveArt.criticalCount || 0) > 0 ||
        policyData.burnRate > 5.0 ||
        repoArt.telemetry?.archived ||
        compositeRiskScore >= 65
      ) {
        verdict = "BLOCK_RELEASE";
      } else if (
        policyData.failedGateCount > 0 ||
        (cveArt.highCount || 0) > 0 ||
        repoArt.degraded ||
        cveArt.degraded ||
        compositeRiskScore >= 35
      ) {
        verdict = "HOLD_FOR_REVIEW";
      }

      const remediationCommands = [];
      for (const pkg of cveArt.packages || []) {
        if (pkg.advisoryCount > 0 || pkg.deprecated) {
          const fixTarget = pkg.latestVersion && pkg.latestVersion !== "unknown" && pkg.latestVersion !== pkg.version
            ? pkg.latestVersion
            : "latest";
          if (pkg.ecosystem === "npm") {
            remediationCommands.push(`npm install ${pkg.packageName}@${fixTarget} && npm audit`);
          } else {
            remediationCommands.push(`pip install --upgrade "${pkg.packageName}${fixTarget !== "latest" ? "==" + fixTarget : ""}"`);
          }
        }
      }
      if (!remediationCommands.length) {
        remediationCommands.push("# Zero vulnerable dependencies requiring version bumps; proceed with staged canary.");
      }

      const synth = await reasoning.synthesize({
        agentId: "release_commander",
        systemPrompt: "You are an executive SRE Release Commander. Produce JSON {executiveSummary} summarizing the exact verdict, risk drivers, and rollout stance.",
        userPrompt: JSON.stringify({
          repo: mission.repo,
          verdict,
          compositeRiskScore,
          confidence: criticArt.confidence,
          totalAdvisories: cveArt.totalAdvisories,
          burnRate: policyData.burnRate,
          failedGates: policyData.gates.filter((g) => !g.passed).map((g) => g.label),
        }),
        deterministicFallback: () => ({
          executiveSummary: `Verdict ${verdict} (Risk ${compositeRiskScore}/100, Confidence ${criticArt.confidence ?? 100}%) for ${mission.repo} (${mission.environment || "production"}). Detected ${cveArt.totalAdvisories || 0} live OSV advisory(ies), SLO burn rate ${policyData.burnRate}x, and ${policyData.failedGateCount} policy gate violation(s).`,
        }),
      });

      const issuedAt = new Date(nowFn()).toISOString();
      const canonicalBody = {
        issuedAt,
        repo: mission.repo,
        environment: mission.environment || "production",
        verdict,
        compositeRiskScore,
        confidence: criticArt.confidence ?? 100,
        executiveSummary: synth.output.executiveSummary || `Verdict ${verdict}`,
        policyGates: policyData.gates,
        rolloutPlan: policyData.rolloutPlan,
        remediationCommands,
        riskBreakdown: {
          repoRisk: repoArt.repoRisk || 0,
          supplyChainRisk: cveArt.supplyChainRisk || 0,
          policyRisk: policyData.policyRiskScore || 0,
        },
        criticVerdict: {
          approved: Boolean(criticArt.approved),
          groundingPassed: Boolean(criticArt.groundingPassed),
          degradedAgents: criticArt.degradedAgents || [],
        },
      };

      const dossierSha256 = await sha256Hex(JSON.stringify(canonicalBody));
      const markdownRunbook = [
        `# SentinelOps Mesh Release Readiness Dossier`,
        `- **Target Repo:** \`${canonicalBody.repo}\` (${canonicalBody.environment})`,
        `- **Verdict:** **${verdict}** | **Composite Risk:** ${compositeRiskScore}/100 | **Confidence:** ${canonicalBody.confidence}%`,
        `- **Dossier SHA-256:** \`${dossierSha256}\``,
        ``,
        `## Executive Summary`,
        canonicalBody.executiveSummary,
        ``,
        `## Policy-as-Code Gates`,
        ...policyData.gates.map((g) => `- [${g.passed ? "PASS" : "FAIL"}] **${g.label}**: ${g.detail}`),
        ``,
        `## Remediation Commands`,
        "```bash",
        ...remediationCommands,
        "```",
        ``,
        `## Rollout Playbook`,
        ...policyData.rolloutPlan.map((step, i) => `${i + 1}. ${step}`),
      ].join("\n");

      return {
        mode: synth.mode,
        fallbackReason: synth.fallbackReason,
        tokensEst: synth.tokensEst,
        summary: `Issued ${verdict} dossier (risk ${compositeRiskScore}/100, SHA-256 ${dossierSha256.slice(0, 12)}…).`,
        output: {
          ...canonicalBody,
          dossierSha256,
          markdownRunbook,
        },
      };
    },
  },
];

export function createSentinelMesh({
  fetcher = null,
  nowFn = () => Date.now(),
  sleepFn = null,
  llmConfig = {},
  budgetOptions = {},
} = {}) {
  const toolRegistry = new ToolRegistry({ fetcher, nowFn, sleepFn });
  toolRegistry.register(githubForensicsTool);
  toolRegistry.register(registryOsvTool);
  toolRegistry.register(sloPolicyTool);

  const reasoning = new ReasoningAdapter({ ...llmConfig, fetcher });
  const engine = new OrchestratorEngine({
    toolRegistry,
    agents: MESH_AGENTS,
    reasoning,
    nowFn,
    budgetOptions,
  });

  return { engine, toolRegistry, reasoning };
}
