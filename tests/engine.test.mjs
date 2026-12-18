// Unit tests for SentinelOps Mesh core engine primitives:
// JSON Schema validation, CircuitBreaker state transitions, RetryPolicy backoff, BudgetGuard,
// and SHA-256 hash-chained EventStore + tamper detection + checkpoint replay.
import assert from "node:assert/strict";
import test from "node:test";
import { validateSchema } from "../src/engine/schema.js";
import { BudgetGuard, BudgetExceededError, CircuitBreaker, CircuitOpenError, executeWithRetry } from "../src/engine/resilience.js";
import { EventStore } from "../src/engine/event_store.js";

test("strict JSON schema validator enforces required fields, enums, patterns, and additionalProperties", () => {
  const schema = {
    type: "object",
    additionalProperties: false,
    required: ["repo", "env"],
    properties: {
      repo: { type: "string", pattern: "^[a-z0-9-]+/[a-z0-9-]+$" },
      env: { type: "string", enum: ["production", "staging"] },
      retries: { type: "integer", minimum: 0, maximum: 5 },
    },
  };
  assert.equal(validateSchema(schema, { repo: "org/app", env: "production", retries: 2 }).valid, true);
  assert.equal(validateSchema(schema, { repo: "bad repo", env: "production" }).valid, false);
  assert.equal(validateSchema(schema, { repo: "org/app", env: "dev" }).valid, false);
  assert.equal(validateSchema(schema, { repo: "org/app", env: "production", extra: 1 }).valid, false);
  assert.equal(validateSchema(schema, { repo: "org/app", env: "production", retries: 1.5 }).valid, false);
});

test("CircuitBreaker transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED and RetryPolicy backs off", async () => {
  let now = 1000;
  const breaker = new CircuitBreaker("github", { failureThreshold: 2, cooldownMs: 5000, nowFn: () => now });
  const retries = [];
  let tripped = false;

  await assert.rejects(
    executeWithRetry(
      async () => {
        const err = new Error("503 upstream");
        err.retryable = true;
        throw err;
      },
      {
        maxAttempts: 3,
        baseDelayMs: 5,
        breaker,
        sleepFn: async () => {},
        onRetry: (r) => retries.push(r),
        onBreakerTrip: () => { tripped = true; },
      }
    ),
    /503 upstream/
  );
  assert.equal(tripped, true);
  assert.equal(breaker.state, "OPEN");
  assert.equal(retries.length, 1); // failed attempt 1 -> retry -> failed attempt 2 -> breaker tripped!

  // While OPEN before cooldown, calls fail fast with CircuitOpenError
  await assert.rejects(
    executeWithRetry(async () => "ok", { breaker, sleepFn: async () => {} }),
    CircuitOpenError
  );

  // After cooldown, breaker moves to HALF_OPEN and closes on success
  now += 6000;
  const res = await executeWithRetry(async () => "recovered", { breaker, sleepFn: async () => {} });
  assert.equal(res.value, "recovered");
  assert.equal(breaker.state, "CLOSED");
});

test("BudgetGuard enforces step, tool call, and token ceilings", () => {
  const bg = new BudgetGuard({ maxSteps: 2, maxToolCalls: 2, maxTokenEst: 100 });
  bg.consumeStep();
  bg.consumeStep();
  assert.throws(() => bg.consumeStep(), BudgetExceededError);
  bg.consumeToolCall();
  bg.consumeToolCall();
  assert.throws(() => bg.consumeToolCall(), BudgetExceededError);
  bg.consumeTokens(90);
  assert.throws(() => bg.consumeTokens(20), BudgetExceededError);
});

test("EventStore SHA-256 hash chain detects tampering and supports checkpoint bundle replay", async () => {
  const store = new EventStore("RUN-TEST-1", { nowFn: () => 1797590000000 });
  await store.append("MISSION_STARTED", { repo: "a/b" });
  await store.saveCheckpoint("cp-0", { stage: 0 });
  await store.append("AGENT_COMPLETED", { agentId: "planner_router" });
  await store.saveCheckpoint("cp-1", { stage: 1 });

  const okCheck = await store.verifyIntegrity();
  assert.equal(okCheck.valid, true);
  assert.equal(okCheck.eventCount, 2);

  // Round-trip export & replay
  const bundle = store.exportBundle();
  const replayed = await EventStore.fromBundle(bundle);
  assert.equal(replayed.checkpoints.length, 2);
  assert.equal(replayed.getCheckpoint(0).state.stage, 0);

  // Tamper with payload in exported bundle -> fromBundle must reject!
  bundle.events[0].payload.repo = "tampered/repo";
  await assert.rejects(EventStore.fromBundle(bundle), /integrity failed/i);
});
