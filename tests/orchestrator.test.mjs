// End-to-end tests for SentinelOps Mesh multi-agent orchestrator:
// 1. Healthy mission convergence (BLOCK_RELEASE on critical/high CVE + remediation commands)
// 2. Clean mission convergence (GO verdict + 100% grounding + valid SHA-256 event chain)
// 3. Chaos fault-injection (GitHub 503 + OSV timeout -> CircuitBreaker trip -> Critic autonomous revision loop -> recovery!)
// 4. BYOK LLM adapter fallback to deterministic synthesis on upstream LLM error
import assert from "node:assert/strict";
import test from "node:test";
import { createSentinelMesh, parsePackageSpec } from "../src/agents/mesh_agents.js";

function jsonRes(status, body, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => headers[k.toLowerCase()] ?? null },
    async json() { return body; },
  };
}

function makeMockFetcher() {
  return async (url, init = {}) => {
    const u = String(url);
    if (u.includes("api.github.com/repos/expressjs/express/commits")) {
      return jsonRes(200, [
        { sha: "abcdef123456", commit: { message: "fix: hotfix router regex edge case", author: { name: "Maintainer", date: "2026-12-10T00:00:00Z" } } },
        { sha: "123456789abc", commit: { message: "chore: release 5.1.0", author: { name: "Maintainer", date: "2026-12-01T00:00:00Z" } } },
      ]);
    }
    if (u.includes("api.github.com/repos/expressjs/express/releases/latest")) {
      return jsonRes(200, { tag_name: "v5.1.0", published_at: "2026-12-01T00:00:00Z", prerelease: false });
    }
    if (u.includes("api.github.com/repos/expressjs/express")) {
      return jsonRes(200, {
        full_name: "expressjs/express",
        html_url: "https://github.com/expressjs/express",
        default_branch: "master",
        archived: false,
        stargazers_count: 68000,
        forks_count: 16000,
        open_issues_count: 140,
        license: { spdx_id: "MIT" },
        pushed_at: "2026-12-15T00:00:00Z",
      }, { "x-ratelimit-remaining": "55" });
    }
    if (u.includes("registry.npmjs.org/lodash")) {
      return jsonRes(200, {
        name: "lodash",
        "dist-tags": { latest: "4.17.21" },
        maintainers: [{ name: "a" }, { name: "b" }, { name: "c" }, { name: "d" }],
        versions: {
          "4.17.20": { license: "MIT", dependencies: {} },
          "4.17.21": { license: "MIT", dependencies: {} },
        },
      });
    }
    if (u.includes("pypi.org/pypi/requests/json")) {
      return jsonRes(200, {
        info: { name: "requests", version: "2.34.2", license_expression: "Apache-2.0", author: "A, B, C, D", requires_dist: ["urllib3"] },
        urls: [{ yanked: false }],
      });
    }
    if (u.includes("api.osv.dev/v1/query")) {
      const body = JSON.parse(init.body || "{}");
      if (body.package?.name === "lodash" && body.version === "4.17.20") {
        return jsonRes(200, {
          vulns: [
            {
              id: "GHSA-35jh-r3h4-6jhm",
              aliases: ["CVE-2021-23337"],
              summary: "Command injection in lodash",
              database_specific: { severity: "CRITICAL" },
              affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ fixed: "4.17.21" }] }] }],
            },
          ],
        });
      }
      return jsonRes(200, {});
    }
    if (u.includes("/chat/completions")) {
      return jsonRes(503, { error: "simulated llm outage" });
    }
    throw new Error(`Unexpected test fetch URL: ${u}`);
  };
}

test("multi-agent DAG blocks release when critical OSV CVE is detected and verifies grounding + SHA-256 chain", async () => {
  const { engine } = createSentinelMesh({
    fetcher: makeMockFetcher(),
    nowFn: () => Date.parse("2026-12-18T12:00:00Z"),
    sleepFn: async () => {},
  });

  const res = await engine.runMission({
    repo: "expressjs/express",
    packages: [parsePackageSpec("npm:lodash@4.17.20")],
    environment: "production",
    sloTargetPct: 99.9,
    currentErrorRatePct: 0.05,
    changeSize: "medium",
  });

  assert.equal(res.ok, true);
  assert.equal(res.integrity.valid, true);
  assert.equal(res.state.decisionDossier.verdict, "BLOCK_RELEASE");
  assert.equal(res.state.decisionDossier.criticVerdict.groundingPassed, true);
  assert.equal(res.state.criticRounds.length, 1);
  assert.match(res.state.decisionDossier.remediationCommands.join("\n"), /npm install lodash@4\.17\.21/);
  assert.equal(res.state.decisionDossier.dossierSha256.length, 64);
});

test("chaos fault injection trips circuit breakers, triggers autonomous critic revision loop, and recovers live", async () => {
  const { engine } = createSentinelMesh({
    fetcher: makeMockFetcher(),
    nowFn: () => Date.parse("2026-12-18T12:00:00Z"),
    sleepFn: async () => {},
  });

  const events = [];
  const res = await engine.runMission(
    {
      repo: "expressjs/express",
      packages: [parsePackageSpec("PyPI:requests")],
      environment: "canary",
      sloTargetPct: 99.9,
      currentErrorRatePct: 0.02,
      changeSize: "small",
    },
    {
      faultProfile: { github503: true, osvTimeout: true },
      onEvent: (e) => events.push(e.type),
    }
  );

  assert.equal(res.ok, true);
  assert.equal(res.integrity.valid, true);
  assert.ok(events.includes("CIRCUIT_BREAKER_TRIPPED"), "Must record circuit breaker trip under sustained fault");
  assert.ok(events.includes("CRITIC_REVISION_TRIGGERED"), "Adversarial Critic must trigger autonomous revision loop");
  assert.equal(res.state.criticRounds.length, 2, "Must complete 2 critic rounds (reject degraded -> approve recovered)");
  assert.equal(res.state.criticRounds[0].approved, false);
  assert.equal(res.state.criticRounds[1].approved, true);
  assert.equal(res.state.decisionDossier.verdict, "GO");
  assert.equal(res.state.telemetry.breakers.github_repo_forensics.state, "CLOSED");
  assert.equal(res.state.telemetry.breakers.package_cve_intel.state, "CLOSED");
});

test("BYOK LLM outage gracefully falls back to deterministic synthesis without crashing pipeline", async () => {
  const { engine } = createSentinelMesh({
    fetcher: makeMockFetcher(),
    nowFn: () => Date.parse("2026-12-18T12:00:00Z"),
    sleepFn: async () => {},
    llmConfig: { apiKey: "sk-test-simulated-outage", baseUrl: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini" },
  });

  const res = await engine.runMission({
    repo: "expressjs/express",
    packages: [parsePackageSpec("PyPI:requests")],
    environment: "staging",
    sloTargetPct: 99.9,
    currentErrorRatePct: 0.01,
    changeSize: "small",
  });

  assert.equal(res.ok, true);
  assert.equal(res.state.decisionDossier.verdict, "GO");
  assert.equal(res.integrity.valid, true);
});
