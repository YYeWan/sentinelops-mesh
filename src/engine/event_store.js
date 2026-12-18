// Append-only EventStore with immutable checkpoints, time-travel state reconstruction,
// and Web Crypto SHA-256 hash chaining for tamper-evident multi-agent execution logs.

function toHex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return toHex(digest);
  }
  // Fallback deterministic FNV-1a 64-bit hex only if subtle crypto is absent
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (const b of bytes) {
    h1 ^= b;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= (b + 17) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return ((h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0")).repeat(4);
}

export class EventStore {
  constructor(runId, { nowFn = () => Date.now() } = {}) {
    this.runId = runId;
    this.nowFn = nowFn;
    this.events = [];
    this.checkpoints = [];
    this.listeners = new Set();
    this._lastHash = "0".repeat(64);
    this._writeQueue = Promise.resolve();
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  append(type, payload = {}) {
    const cleanPayload = JSON.parse(JSON.stringify(payload));
    const task = this._writeQueue.then(async () => {
      const seq = this.events.length + 1;
      const timestamp = new Date(this.nowFn()).toISOString();
      const prevHash = this._lastHash;
      const hash = await sha256Hex(JSON.stringify({ runId: this.runId, seq, timestamp, type, prevHash, payload: cleanPayload }));
      const event = { seq, runId: this.runId, timestamp, type, prevHash, hash, payload: cleanPayload };
      this.events.push(event);
      this._lastHash = hash;
      for (const fn of this.listeners) {
        try { fn(event); } catch { /* listener isolation */ }
      }
      return event;
    });
    this._writeQueue = task.catch(() => {});
    return task;
  }

  async saveCheckpoint(label, stateSnapshot) {
    await this._writeQueue;
    const seq = this.events.length;
    const timestamp = new Date(this.nowFn()).toISOString();
    const state = JSON.parse(JSON.stringify(stateSnapshot));
    const stateHash = await sha256Hex(JSON.stringify(state));
    const cp = {
      index: this.checkpoints.length,
      seq,
      label,
      timestamp,
      eventHash: this._lastHash,
      stateHash,
      state,
    };
    this.checkpoints.push(cp);
    return cp;
  }

  getCheckpoint(index) {
    const cp = this.checkpoints[index];
    return cp ? JSON.parse(JSON.stringify(cp)) : null;
  }

  async verifyIntegrity() {
    await this._writeQueue;
    let expectedPrev = "0".repeat(64);
    for (const ev of this.events) {
      if (ev.prevHash !== expectedPrev) {
        return { valid: false, brokenAtSeq: ev.seq, reason: "prevHash chain mismatch" };
      }
      const recomputed = await sha256Hex(JSON.stringify({
        runId: ev.runId,
        seq: ev.seq,
        timestamp: ev.timestamp,
        type: ev.type,
        prevHash: ev.prevHash,
        payload: ev.payload,
      }));
      if (recomputed !== ev.hash) {
        return { valid: false, brokenAtSeq: ev.seq, reason: "event payload digest mismatch" };
      }
      expectedPrev = ev.hash;
    }
    return { valid: true, eventCount: this.events.length, headHash: expectedPrev };
  }

  exportBundle() {
    return {
      format: "sentinelops-checkpoint/v1",
      runId: this.runId,
      exportedAt: new Date(this.nowFn()).toISOString(),
      headHash: this._lastHash,
      eventCount: this.events.length,
      checkpointCount: this.checkpoints.length,
      events: JSON.parse(JSON.stringify(this.events)),
      checkpoints: JSON.parse(JSON.stringify(this.checkpoints)),
    };
  }

  static async fromBundle(bundle) {
    if (!bundle || bundle.format !== "sentinelops-checkpoint/v1" || !Array.isArray(bundle.events)) {
      throw new Error("Invalid SentinelOps checkpoint bundle.");
    }
    const store = new EventStore(bundle.runId || "replayed-run");
    store.events = JSON.parse(JSON.stringify(bundle.events));
    store.checkpoints = JSON.parse(JSON.stringify(bundle.checkpoints || []));
    store._lastHash = store.events.length ? store.events[store.events.length - 1].hash : "0".repeat(64);
    const check = await store.verifyIntegrity();
    if (!check.valid) {
      throw new Error(`Checkpoint integrity failed at seq ${check.brokenAtSeq}: ${check.reason}`);
    }
    return store;
  }
}
