// Production resilience primitives: CircuitBreaker, exponential-backoff RetryPolicy, and BudgetGuard.
// Designed for browser and Node.js runtimes with zero external dependencies.

export class CircuitOpenError extends Error {
  constructor(name, resetInMs) {
    super(`Circuit breaker "${name}" is OPEN (retry in ${Math.ceil(resetInMs / 1000)}s).`);
    this.name = "CircuitOpenError";
    this.breakerName = name;
    this.resetInMs = resetInMs;
  }
}

export class BudgetExceededError extends Error {
  constructor(kind, limit, actual) {
    super(`Execution budget exceeded (${kind}: ${actual} > ${limit}).`);
    this.name = "BudgetExceededError";
    this.kind = kind;
    this.limit = limit;
    this.actual = actual;
  }
}

export class CircuitBreaker {
  constructor(name, { failureThreshold = 2, cooldownMs = 15000, nowFn = () => Date.now() } = {}) {
    this.name = name;
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.nowFn = nowFn;
    this.state = "CLOSED"; // CLOSED | OPEN | HALF_OPEN
    this.consecutiveFailures = 0;
    this.openedAt = null;
    this.totalTrips = 0;
  }

  snapshot() {
    return {
      name: this.name,
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      totalTrips: this.totalTrips,
      openedAt: this.openedAt,
    };
  }

  canExecute() {
    if (this.state === "CLOSED" || this.state === "HALF_OPEN") return true;
    const elapsed = this.nowFn() - (this.openedAt || 0);
    if (elapsed >= this.cooldownMs) {
      this.state = "HALF_OPEN";
      return true;
    }
    return false;
  }

  remainingCooldownMs() {
    if (this.state !== "OPEN" || !this.openedAt) return 0;
    return Math.max(0, this.cooldownMs - (this.nowFn() - this.openedAt));
  }

  recordSuccess() {
    this.consecutiveFailures = 0;
    this.state = "CLOSED";
    this.openedAt = null;
  }

  recordFailure() {
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.failureThreshold || this.state === "HALF_OPEN") {
      if (this.state !== "OPEN") {
        this.totalTrips += 1;
      }
      this.state = "OPEN";
      this.openedAt = this.nowFn();
    }
  }
}

export async function executeWithRetry(fn, {
  maxAttempts = 3,
  baseDelayMs = 120,
  maxDelayMs = 1200,
  timeoutMs = 12000,
  breaker = null,
  sleepFn = (ms) => new Promise((r) => setTimeout(r, ms)),
  onRetry = null,
  onBreakerTrip = null,
} = {}) {
  let lastError = null;
  let attempts = 0;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    attempts = attempt;
    if (breaker && !breaker.canExecute()) {
      throw new CircuitOpenError(breaker.name, breaker.remainingCooldownMs());
    }

    try {
      const value = await _withTimeout(fn(attempt), timeoutMs);
      if (breaker) breaker.recordSuccess();
      return { value, attempts };
    } catch (err) {
      lastError = err;
      const prevState = breaker ? breaker.state : null;
      if (breaker) {
        breaker.recordFailure();
        if (prevState !== "OPEN" && breaker.state === "OPEN" && onBreakerTrip) {
          onBreakerTrip({ breaker: breaker.snapshot(), error: String(err.message || err), attempt });
        }
      }

      const retryable = err?.retryable !== false && !(err instanceof CircuitOpenError);
      if (!retryable || attempt >= maxAttempts || (breaker && breaker.state === "OPEN")) {
        break;
      }

      const jitter = Math.floor(Math.random() * Math.max(10, baseDelayMs * 0.25));
      const delayMs = Math.min(maxDelayMs, baseDelayMs * (2 ** (attempt - 1)) + jitter);
      if (onRetry) {
        onRetry({ attempt, nextAttempt: attempt + 1, delayMs, error: String(err.message || err) });
      }
      await sleepFn(delayMs);
    }
  }

  const wrapped = lastError instanceof Error ? lastError : new Error(String(lastError));
  wrapped.attempts = attempts;
  throw wrapped;
}

function _withTimeout(promise, timeoutMs) {
  let timer;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        const err = new Error(`Tool execution timed out after ${timeoutMs}ms`);
        err.code = "TIMEOUT";
        err.retryable = true;
        reject(err);
      }, timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

export class BudgetGuard {
  constructor({ maxSteps = 24, maxToolCalls = 30, maxWallMs = 45000, maxTokenEst = 64000, nowFn = () => Date.now() } = {}) {
    this.limits = { maxSteps, maxToolCalls, maxWallMs, maxTokenEst };
    this.nowFn = nowFn;
    this.startedAt = nowFn();
    this.steps = 0;
    this.toolCalls = 0;
    this.tokensEst = 0;
  }

  consumeStep() {
    this.steps += 1;
    this.checkWall();
    if (this.steps > this.limits.maxSteps) {
      throw new BudgetExceededError("steps", this.limits.maxSteps, this.steps);
    }
  }

  consumeToolCall() {
    this.toolCalls += 1;
    this.checkWall();
    if (this.toolCalls > this.limits.maxToolCalls) {
      throw new BudgetExceededError("toolCalls", this.limits.maxToolCalls, this.toolCalls);
    }
  }

  consumeTokens(n) {
    this.tokensEst += Math.max(0, Math.round(n || 0));
    if (this.tokensEst > this.limits.maxTokenEst) {
      throw new BudgetExceededError("tokens", this.limits.maxTokenEst, this.tokensEst);
    }
  }

  checkWall() {
    const elapsed = this.nowFn() - this.startedAt;
    if (elapsed > this.limits.maxWallMs) {
      throw new BudgetExceededError("wallMs", this.limits.maxWallMs, elapsed);
    }
  }

  telemetry() {
    return {
      steps: this.steps,
      toolCalls: this.toolCalls,
      tokensEst: this.tokensEst,
      elapsedMs: this.nowFn() - this.startedAt,
      limits: { ...this.limits },
    };
  }
}
