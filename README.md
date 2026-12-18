# SentinelOps Mesh — Autonomous Multi-Agent Release Readiness & Incident Orchestrator

**Built for the Zyrelyx Global AI Hackathon (2026)**  
**Live Interactive Control Plane:** https://yyewan.github.io/sentinelops-mesh/  
**GitHub Repository:** https://github.com/YYeWan/sentinelops-mesh  
**Architecture Deep Dive:** [ARCHITECTURE.md](./ARCHITECTURE.md)

SentinelOps Mesh is a **production-grade, event-sourced multi-agent orchestration engine** that autonomously audits software releases and production change risk across **live GitHub REST v3 telemetry**, **live npm/PyPI + OSV.dev vulnerability feeds**, and **deterministic SRE SLO Policy-as-Code gates**—running from one shared pure-ESM kernel in **both the browser and Node.js CLI**.

---

## Key Capabilities

1. **6-Agent Typed DAG with Parallel Fan-Out & Autonomous Revision Loop**
   - `planner_router` compiles an executable 6-node DAG.
   - `repo_forensics`, `cve_intel`, and `sre_policy` fan out in parallel against live public APIs (GitHub REST v3, npm Registry, PyPI JSON API, OSV.dev).
   - `adversarial_critic` audits 100% of cited commit SHAs and OSV advisory IDs against raw tool receipts (zero hallucination tolerance) and triggers a bounded autonomous recovery loop when any upstream collector degrades.
   - `release_commander` evaluates converged Policy-as-Code gates (`GO` / `HOLD_FOR_REVIEW` / `BLOCK_RELEASE`), generates copy-pasteable remediation commands + staged canary rollout playbook, and seals a `SHA-256` tamper-evident dossier.
2. **Production Resilience & Built-In Chaos Fault-Injection Lab**
   - Per-tool **Circuit Breakers** (`CLOSED → OPEN → HALF_OPEN → CLOSED`), **exponential-backoff retries with jitter**, **timeouts**, and **BudgetGuard** (steps / tool calls / tokens / wall-clock).
   - Toggle **Sustained GitHub 503** or **OSV.dev Timeout** directly in the live web dashboard (or pass `--chaos` on the CLI) to watch circuit breakers trip, degraded fallbacks keep sibling agents alive, and the Adversarial Critic autonomously recover!
3. **Hash-Chained Event Store & Time-Travel Checkpoint Scrubber**
   - Every event is cryptographically chained with Web Crypto `SHA-256` (`prevHash → hash`).
   - Scrub backwards and forwards through immutable checkpoints in the live UI, verify chain integrity with one click, and export portable `sentinelops-checkpoint/v1` JSON bundles.
4. **Zero-Friction Dual Reasoning Mode**
   - Works out of the box with **zero API key** (`Hybrid Deterministic` mode over real live APIs).
   - Optionally supply any OpenRouter / OpenAI-compatible BYOK key in the UI drawer (or `SENTINELOPS_LLM_KEY` in CLI) to upgrade agent synthesis to live LLM JSON reasoning with seamless automatic fallback.

---

## Quick Start (CLI & Tests — Zero `npm install` Required)

Requires **Node.js 22+**:

```bash
# Run the full unit + multi-agent E2E + chaos recovery test suite
npm test

# Run a live multi-agent release audit against GitHub + npm + OSV.dev
node src/cli.js audit --repo expressjs/express --pkg npm:lodash@4.17.20 --env production

# Run a live chaos fault-injection drill with JSON output and checkpoint export
node src/cli.js audit --repo psf/requests --pkg PyPI:requests --env canary --chaos --json --checkpoint-out run-checkpoint.json
```

---

## 2.5-Minute Devpost Demo Walkthrough Script

1. **0:00 – 0:30 (Problem & Live Control Plane):** Open https://yyewan.github.io/sentinelops-mesh/ and select the **Express + Vulnerable Lodash** preset. Click **Launch Multi-Agent Mesh** to show live parallel fan-out against GitHub REST v3 + npm + OSV.dev returning a `BLOCK_RELEASE` dossier with exact CVEs and `npm install` remediation.
2. **0:30 – 1:15 (Chaos Fault-Injection & Autonomous Critic Recovery):** Select **Chaos Fault-Recovery Drill** (GitHub 503 + OSV Timeout) and launch. Point to the live `CIRCUIT_BREAKER_TRIPPED` events, red `CB:github OPEN` / `CB:package OPEN` pills, the purple `CRITIC_REVISION_TRIGGERED` dashed loop on the SVG DAG, and automatic `HALF_OPEN → CLOSED` recovery!
3. **1:15 – 1:55 (Time-Travel Replay & SHA-256 Tamper-Evident Chain):** Drag the **Time-Travel Checkpoint Scrubber** across historical states, click **Verify SHA-256 Chain**, and export the Checkpoint JSON bundle + Markdown Runbook.
4. **1:55 – 2:30 (Shared CLI & Architecture):** Run `npm test` and `node src/cli.js audit --repo expressjs/express --pkg npm:lodash@4.17.20` in terminal to prove identical pure-ESM engine execution across browser and server/CI environments.
