// SentinelOps Mesh — Typed DAG + Parallel Fan-Out + Critic Revision Loop OrchestratorEngine.
// Shares one pure ESM kernel between the Node.js CLI and the browser Mission Control UI.

import { BudgetGuard } from "./resilience.js";
import { EventStore } from "./event_store.js";

export class OrchestratorEngine {
  constructor({ toolRegistry, agents, reasoning, nowFn = () => Date.now(), budgetOptions = {} }) {
    this.toolRegistry = toolRegistry;
    this.agents = new Map(agents.map((a) => [a.id, a]));
    this.reasoning = reasoning;
    this.nowFn = nowFn;
    this.budgetOptions = budgetOptions;
  }

  async runMission(missionInput, {
    faultProfile = {},
    onEvent = null,
    maxCriticRevisions = 2,
  } = {}) {
    const runId = `SOM-${new Date(this.nowFn()).toISOString().replace(/[-:.TZ]/g, "").slice(0, 14)}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
    const eventStore = new EventStore(runId, { nowFn: this.nowFn });
    if (onEvent) eventStore.subscribe(onEvent);

    const budget = new BudgetGuard({ ...this.budgetOptions, nowFn: this.nowFn });

    const state = {
      runId,
      status: "RUNNING",
      reasoningMode: this.reasoning.mode,
      mission: JSON.parse(JSON.stringify(missionInput)),
      faultProfile: JSON.parse(JSON.stringify(faultProfile)),
      dag: null,
      nodeStatuses: {},
      artifacts: {},
      toolReceipts: [],
      criticRounds: [],
      decisionDossier: null,
      telemetry: null,
    };

    await eventStore.append("MISSION_STARTED", {
      runId,
      mission: state.mission,
      reasoningMode: state.reasoningMode,
      faultProfile: state.faultProfile,
    });

    const invokeTool = async (agentId, toolName, args, opts = {}) => {
      budget.consumeToolCall();
      const callId = `${agentId}:${toolName}:${state.toolReceipts.length + 1}`;
      await eventStore.append("TOOL_CALL_START", { callId, agentId, toolName, args });

      const receipt = await this.toolRegistry.invoke(toolName, args, {
        faultProfile,
        ...opts,
        onRetry: (info) => {
          eventStore.append("TOOL_RETRY", { callId, agentId, toolName, ...info });
        },
        onBreakerTrip: (info) => {
          eventStore.append("CIRCUIT_BREAKER_TRIPPED", { callId, agentId, toolName, ...info });
        },
      });

      const tagged = { callId, agentId, ...receipt };
      state.toolReceipts.push(tagged);
      await eventStore.append(receipt.ok ? "TOOL_CALL_SUCCEEDED" : "TOOL_CALL_DEGRADED", {
        callId,
        agentId,
        toolName,
        ok: receipt.ok,
        degraded: Boolean(receipt.degraded),
        attempts: receipt.attempts,
        durationMs: receipt.durationMs,
        fallbackUsed: receipt.fallbackUsed || null,
        error: receipt.error || null,
      });
      return tagged;
    };

    const runAgentNode = async (agentId, extraContext = {}) => {
      const agent = this.agents.get(agentId);
      if (!agent) throw new Error(`Unknown agent "${agentId}" in DAG.`);
      budget.consumeStep();
      state.nodeStatuses[agentId] = "RUNNING";
      const startedAt = this.nowFn();
      await eventStore.append("AGENT_STARTED", { agentId, role: agent.role, extraContext });

      try {
        const result = await agent.execute({
          mission: state.mission,
          artifacts: state.artifacts,
          toolReceipts: state.toolReceipts,
          reasoning: this.reasoning,
          invokeTool: (toolName, args, opts) => invokeTool(agentId, toolName, args, opts),
          extraContext,
          nowFn: this.nowFn,
        });
        if (result?.tokensEst) budget.consumeTokens(result.tokensEst);
        state.artifacts[agentId] = result.output;
        state.nodeStatuses[agentId] = result.degraded ? "DEGRADED" : "COMPLETED";
        const durationMs = this.nowFn() - startedAt;
        await eventStore.append("AGENT_COMPLETED", {
          agentId,
          status: state.nodeStatuses[agentId],
          durationMs,
          summary: result.summary || "",
          mode: result.mode || this.reasoning.mode,
          fallbackReason: result.fallbackReason || null,
        });
        await eventStore.saveCheckpoint(`after:${agentId}`, {
          ...state,
          telemetry: budget.telemetry(),
        });
        return result;
      } catch (err) {
        state.nodeStatuses[agentId] = "FAILED";
        await eventStore.append("AGENT_FAILED", {
          agentId,
          error: String(err.message || err),
        });
        throw err;
      }
    };

    try {
      // Stage 1: Planner / Router Agent builds the execution DAG
      const planRes = await runAgentNode("planner_router");
      state.dag = planRes.output.dag;
      for (const node of state.dag.nodes) {
        if (!state.nodeStatuses[node.id]) state.nodeStatuses[node.id] = "PENDING";
      }
      await eventStore.append("DAG_COMPILED", { dag: state.dag });

      // Stage 2: Parallel Fan-Out across independent intelligence collectors
      const parallelIds = state.dag.parallelGroup || ["repo_forensics", "cve_intel", "sre_policy"];
      await eventStore.append("PARALLEL_FANOUT_STARTED", { agents: parallelIds });
      await Promise.all(parallelIds.map((id) => runAgentNode(id, { pass: 1 })));
      await eventStore.append("PARALLEL_FANOUT_COMPLETED", { agents: parallelIds });

      // Stage 3: Adversarial Critic + Bounded Autonomous Revision Loop
      let criticApproved = false;
      for (let round = 1; round <= maxCriticRevisions; round++) {
        const criticRes = await runAgentNode("adversarial_critic", { round, maxRounds: maxCriticRevisions });
        state.criticRounds.push({ round, ...criticRes.output });

        if (criticRes.output.approved || round >= maxCriticRevisions) {
          criticApproved = criticRes.output.approved;
          break;
        }

        // Autonomous targeted re-collection requested by Critic
        const retryTargets = criticRes.output.recollectAgents || [];
        if (!retryTargets.length) break;
        await eventStore.append("CRITIC_REVISION_TRIGGERED", {
          round,
          reason: criticRes.output.revisionReason,
          recollectAgents: retryTargets,
        });
        await Promise.all(
          retryTargets.map((id) => runAgentNode(id, { pass: round + 1, clearTransientFault: true }))
        );
      }

      // Stage 4: Release Commander synthesizes tamper-evident Decision Dossier
      const cmdRes = await runAgentNode("release_commander", { criticApproved });
      state.decisionDossier = cmdRes.output;
      state.status = "COMPLETED";
      state.telemetry = {
        ...budget.telemetry(),
        breakers: this.toolRegistry.breakerSnapshots(),
      };

      const integrity = await eventStore.verifyIntegrity();
      await eventStore.append("MISSION_COMPLETED", {
        verdict: state.decisionDossier.verdict,
        riskScore: state.decisionDossier.compositeRiskScore,
        confidence: state.decisionDossier.confidence,
        chainValid: integrity.valid,
        headHash: integrity.headHash,
      });
      await eventStore.saveCheckpoint("final:mission_completed", state);

      return {
        ok: true,
        state,
        integrity,
        eventStore,
        checkpointBundle: eventStore.exportBundle(),
      };
    } catch (err) {
      state.status = "FAILED";
      state.telemetry = {
        ...budget.telemetry(),
        breakers: this.toolRegistry.breakerSnapshots(),
      };
      await eventStore.append("MISSION_FAILED", { error: String(err.message || err) });
      await eventStore.saveCheckpoint("failed:mission", state);
      return {
        ok: false,
        error: String(err.message || err),
        state,
        eventStore,
        checkpointBundle: eventStore.exportBundle(),
      };
    }
  }
}
