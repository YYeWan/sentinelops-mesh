# SentinelOps Mesh — System Architecture

## 1. Design Philosophy

Most hackathon AI demos are thin single-prompt wrappers that fail silently on upstream errors, hallucinate identifiers, and cannot be audited or replayed. **SentinelOps Mesh** is engineered from the ground up as a **production-grade, event-sourced multi-agent orchestration engine** that executes identically in **both Node.js CLI and the browser (zero backend, zero framework bloat)**.

## 2. Multi-Agent DAG Topology

```mermaid
flowchart LR
    M["Mission Spec + SLO Policy"] --> P["Stage 0: planner_router"]
    P --> R["Stage 1a: repo_forensics (GitHub REST v3)"]
    P --> C["Stage 1b: cve_intel (npm / PyPI + OSV.dev)"]
    P --> S["Stage 1c: sre_policy (SLO Burn + Blast Radius)"]
    R --> A["Stage 2: adversarial_critic (Grounding & Completeness)"]
    C --> A
    S --> A
    A -. "Autonomous Revision Loop (<=2x, HALF_OPEN Recovery)" .-> R
    A -. "Autonomous Revision Loop (<=2x, HALF_OPEN Recovery)" .-> C
    A --> K["Stage 3: release_commander (Policy Gates + SHA-256 Dossier)"]
```

## 3. Core Engine Subsystems (`src/engine/`)

| Module | Responsibility |
| --- | --- |
| `schema.js` | Zero-dependency strict JSON Schema validator enforcing types, enums, regex patterns, numeric bounds, required fields, and `additionalProperties: false` on every tool invocation. |
| `resilience.js` | Per-tool `CircuitBreaker` (`CLOSED → OPEN → HALF_OPEN → CLOSED`), exponential-backoff `executeWithRetry` with jitter + timeout guards, and `BudgetGuard` enforcing step, tool-call, token, and wall-clock ceilings. |
| `event_store.js` | Append-only `EventStore` where every event hashes `{runId, seq, timestamp, type, prevHash, payload}` via Web Crypto `SHA-256`. Supports immutable state `checkpoints`, full-chain tamper verification (`verifyIntegrity`), and deterministic `EventStore.fromBundle()` replay. |
| `llm_adapter.js` | Dual-mode `ReasoningAdapter`: runs **Hybrid Deterministic Mode** out of the box (zero API key) and seamlessly upgrades Planner, Critic, and Release Commander to **Live BYOK LLM Reasoning** (OpenAI/OpenRouter-compatible JSON mode) with automatic zero-downtime fallback if the LLM endpoint returns 429/5xx. |
| `orchestrator.js` | Typed DAG executor supporting parallel `Promise.all` collector fan-out, bounded autonomous Critic revision loops (`maxCriticRevisions = 2`), real-time event streaming, and checkpoint snapshots after every agent node. |

## 4. Adversarial Grounding & Fault Recovery Protocol

1. **Tool Fault Isolation**: If GitHub REST v3 returns 503 or OSV.dev times out, `ToolRegistry` retries with exponential backoff, trips the tool's `CircuitBreaker`, emits `CIRCUIT_BREAKER_TRIPPED`, and returns a structured degraded fallback payload (`degraded: true`) so sibling parallel branches keep running.
2. **Adversarial Critic Verification**:
   - Cross-checks 100% of cited commit SHAs and OSV advisory IDs against raw `toolReceipts` to guarantee **zero hallucinated identifiers**.
   - Detects any degraded collector on Round 1 and emits `CRITIC_REVISION_TRIGGERED`, automatically dispatching a targeted recovery pass that transitions tripped breakers `OPEN → HALF_OPEN` to re-probe live endpoints before closing them back to `CLOSED`.
3. **Tamper-Evident Attestation**: `release_commander` re-runs deterministic Policy-as-Code gates against the converged live telemetry and seals the final Release Readiness Dossier with a canonical `SHA-256` digest plus exportable Checkpoint JSON bundle.
