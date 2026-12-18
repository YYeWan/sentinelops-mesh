// Typed ToolRegistry with strict JSON Schema enforcement, per-tool CircuitBreaker,
// exponential-backoff retry execution, fault-injection hooks, and structured fallback recovery.

import { validateSchema } from "../engine/schema.js";
import { CircuitBreaker, executeWithRetry } from "../engine/resilience.js";

export class ToolRegistry {
  constructor({ fetcher = null, nowFn = () => Date.now(), sleepFn = null } = {}) {
    this.tools = new Map();
    this.breakers = new Map();
    this.fetcher = fetcher;
    this.nowFn = nowFn;
    this.sleepFn = sleepFn || ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  setFetcher(fn) {
    this.fetcher = fn;
  }

  register(toolDef) {
    if (!toolDef?.name || typeof toolDef.execute !== "function") {
      throw new Error("Tool definition requires name and execute function.");
    }
    this.tools.set(toolDef.name, toolDef);
    this.breakers.set(
      toolDef.name,
      new CircuitBreaker(toolDef.name, {
        failureThreshold: toolDef.failureThreshold ?? 2,
        cooldownMs: toolDef.cooldownMs ?? 15000,
        nowFn: this.nowFn,
      })
    );
  }

  resetBreakers() {
    for (const [name, tool] of this.tools.entries()) {
      this.breakers.set(
        name,
        new CircuitBreaker(name, {
          failureThreshold: tool.failureThreshold ?? 2,
          cooldownMs: tool.cooldownMs ?? 15000,
          nowFn: this.nowFn,
        })
      );
    }
  }

  breakerSnapshots() {
    const out = {};
    for (const [name, breaker] of this.breakers.entries()) {
      out[name] = breaker.snapshot();
    }
    return out;
  }

  async invoke(name, args, {
    faultProfile = {},
    clearTransientFault = false,
    onRetry = null,
    onBreakerTrip = null,
  } = {}) {
    const tool = this.tools.get(name);
    if (!tool) {
      return { ok: false, toolName: name, error: `Unknown tool "${name}"`, attempts: 0, durationMs: 0 };
    }

    if (tool.inputSchema) {
      const check = validateSchema(tool.inputSchema, args);
      if (!check.valid) {
        return {
          ok: false,
          toolName: name,
          error: `Input schema violation: ${check.errors.join("; ")}`,
          attempts: 0,
          durationMs: 0,
        };
      }
    }

    const breaker = this.breakers.get(name);
    if (clearTransientFault && breaker && breaker.state === "OPEN") {
      // Autonomous critic recovery probe transitions OPEN -> HALF_OPEN to test upstream health.
      breaker.state = "HALF_OPEN";
    }
    const startedAt = this.nowFn();
    const doFetch = async (url, init = {}) => {
      const fn = this.fetcher || globalThis.fetch;
      if (typeof fn !== "function") throw new Error("Fetch API unavailable.");
      return fn(url, init);
    };

    try {
      const { value, attempts } = await executeWithRetry(
        async (attempt) => {
          // Fault Injection Lab hooks for deterministic chaos testing
          if (!clearTransientFault && tool.injectFault) {
            tool.injectFault(faultProfile, attempt);
          }
          return tool.execute(args, { doFetch, attempt, nowFn: this.nowFn });
        },
        {
          maxAttempts: tool.maxAttempts ?? 3,
          baseDelayMs: tool.baseDelayMs ?? 90,
          maxDelayMs: tool.maxDelayMs ?? 600,
          timeoutMs: tool.timeoutMs ?? 10000,
          breaker,
          sleepFn: this.sleepFn,
          onRetry,
          onBreakerTrip,
        }
      );

      if (tool.outputSchema) {
        const outCheck = validateSchema(tool.outputSchema, value);
        if (!outCheck.valid) {
          throw new Error(`Output schema violation: ${outCheck.errors.join("; ")}`);
        }
      }

      return {
        ok: true,
        toolName: name,
        degraded: false,
        attempts,
        durationMs: this.nowFn() - startedAt,
        data: value,
      };
    } catch (err) {
      const durationMs = this.nowFn() - startedAt;
      if (typeof tool.fallback === "function") {
        const fallbackData = tool.fallback(args, err, { nowFn: this.nowFn });
        return {
          ok: true,
          toolName: name,
          degraded: true,
          fallbackUsed: `${name}:degraded_fallback`,
          error: String(err.message || err),
          attempts: err.attempts || 1,
          durationMs,
          data: fallbackData,
        };
      }
      return {
        ok: false,
        toolName: name,
        degraded: true,
        error: String(err.message || err),
        attempts: err.attempts || 1,
        durationMs,
        data: null,
      };
    }
  }
}
