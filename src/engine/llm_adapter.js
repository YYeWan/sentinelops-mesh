// Dual-mode ReasoningAdapter:
// - Hybrid Deterministic Mode (zero API key): runs real structured synthesis over live tool receipts.
// - Live BYOK LLM Mode (OpenAI / OpenRouter / Gemini-compatible chat completions endpoint):
//   enhances agent executive synthesis and adversarial critique with real LLM reasoning,
//   automatically falling back to deterministic synthesis on network/quota error.

export class ReasoningAdapter {
  constructor({ apiKey = "", baseUrl = "https://openrouter.ai/api/v1", model = "openai/gpt-4o-mini", fetcher = null } = {}) {
    this.apiKey = String(apiKey || "").trim();
    this.baseUrl = String(baseUrl || "https://openrouter.ai/api/v1").replace(/\/+$/, "");
    this.model = String(model || "openai/gpt-4o-mini").trim();
    this.fetcher = fetcher;
  }

  get mode() {
    return this.apiKey ? "byok-llm" : "hybrid-deterministic";
  }

  async synthesize({ agentId, systemPrompt, userPrompt, deterministicFallback }) {
    if (!this.apiKey) {
      const result = deterministicFallback();
      return {
        mode: "hybrid-deterministic",
        model: "deterministic-policy-engine",
        tokensEst: Math.ceil((JSON.stringify(result).length + userPrompt.length) / 4),
        output: result,
      };
    }

    const fn = this.fetcher || globalThis.fetch;
    try {
      const res = await fn(`${this.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: this.model,
          temperature: 0.1,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: `${systemPrompt}\nReturn strictly valid JSON only. Never invent CVE IDs, SHAs, or scores not present in the evidence.` },
            { role: "user", content: userPrompt },
          ],
        }),
      });
      if (!res.ok) {
        throw new Error(`LLM HTTP ${res.status}`);
      }
      const data = await res.json();
      const rawText = data?.choices?.[0]?.message?.content || "";
      const parsed = JSON.parse(rawText);
      const tokensEst = Number(data?.usage?.total_tokens) || Math.ceil((userPrompt.length + rawText.length) / 4);
      return {
        mode: "byok-llm",
        model: this.model,
        tokensEst,
        output: parsed,
      };
    } catch (err) {
      const fallback = deterministicFallback();
      return {
        mode: "hybrid-fallback",
        model: "deterministic-policy-engine",
        fallbackReason: `BYOK LLM failed for ${agentId} (${err.message || err}); seamlessly fell back to deterministic synthesis.`,
        tokensEst: Math.ceil((JSON.stringify(fallback).length + userPrompt.length) / 4),
        output: fallback,
      };
    }
  }
}
