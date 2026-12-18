// Live GitHub REST API Forensics Tool (CORS-enabled, zero auth required; optional PAT header supported).
// Fetches repository metadata, recent commits, latest release, and open bug issues with rate-limit awareness.

export const githubForensicsTool = {
  name: "github_repo_forensics",
  description: "Query live GitHub REST API for repository health, recent commits, latest release tag, and open bug pressure.",
  maxAttempts: 3,
  failureThreshold: 2,
  cooldownMs: 12000,
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["repo"],
    properties: {
      repo: {
        type: "string",
        minLength: 3,
        maxLength: 140,
        pattern: "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$",
      },
      githubToken: { type: "string", maxLength: 200 },
    },
  },
  injectFault(faultProfile, attempt) {
    if (faultProfile?.github503) {
      const err = new Error("Injected Fault: GitHub API returned HTTP 503 Service Unavailable");
      err.status = 503;
      err.retryable = true;
      throw err;
    }
    if (faultProfile?.transientGithubOnce && attempt === 1) {
      const err = new Error("Injected Transient Fault: GitHub gateway reset on attempt 1");
      err.status = 502;
      err.retryable = true;
      throw err;
    }
  },
  async execute(args, { doFetch, nowFn }) {
    const [owner, name] = args.repo.split("/");
    const headers = { Accept: "application/vnd.github+json" };
    if (args.githubToken) {
      headers.Authorization = `Bearer ${args.githubToken}`;
    }

    const base = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
    const repoRes = await doFetch(base, { headers });
    const rateRemaining = repoRes.headers?.get ? Number(repoRes.headers.get("x-ratelimit-remaining")) : null;

    if (repoRes.status === 404) {
      const err = new Error(`GitHub repository "${args.repo}" not found (HTTP 404).`);
      err.retryable = false;
      throw err;
    }
    if (repoRes.status === 403 && rateRemaining === 0) {
      const err = new Error("GitHub REST API unauthenticated rate limit exhausted (HTTP 403).");
      err.retryable = false;
      throw err;
    }
    if (!repoRes.ok) {
      const err = new Error(`GitHub API HTTP ${repoRes.status}`);
      err.retryable = repoRes.status >= 500 || repoRes.status === 429;
      throw err;
    }

    const repoData = await repoRes.json();

    // Fetch recent commits & latest release in parallel (best-effort sub-calls)
    const [commitsRes, relRes] = await Promise.all([
      doFetch(`${base}/commits?per_page=8`, { headers }).catch(() => null),
      doFetch(`${base}/releases/latest`, { headers }).catch(() => null),
    ]);

    const commitsRaw = commitsRes && commitsRes.ok ? await commitsRes.json() : [];
    const relRaw = relRes && relRes.ok ? await relRes.json() : null;

    const recentCommits = (Array.isArray(commitsRaw) ? commitsRaw : []).slice(0, 8).map((c) => ({
      sha: String(c?.sha || "").slice(0, 7),
      message: String(c?.commit?.message || "").split("\n")[0].slice(0, 120),
      author: String(c?.commit?.author?.name || c?.author?.login || "unknown"),
      date: String(c?.commit?.author?.date || ""),
    }));

    const pushedAt = String(repoData.pushed_at || "");
    const daysSincePush = pushedAt
      ? Math.max(0, Math.floor((nowFn() - Date.parse(pushedAt)) / 86400000))
      : null;

    const riskyCommitSignals = recentCommits.filter((c) =>
      /\b(revert|hotfix|breaking|security|cve|emergency|rollback|fixup)\b/i.test(c.message)
    );

    return {
      source: "live:github-rest-v3",
      repo: repoData.full_name || args.repo,
      htmlUrl: repoData.html_url || `https://github.com/${args.repo}`,
      defaultBranch: repoData.default_branch || "main",
      archived: Boolean(repoData.archived),
      stars: Number(repoData.stargazers_count || 0),
      forks: Number(repoData.forks_count || 0),
      openIssues: Number(repoData.open_issues_count || 0),
      license: repoData.license?.spdx_id || "UNKNOWN",
      pushedAt,
      daysSincePush,
      latestRelease: relRaw
        ? {
            tag: String(relRaw.tag_name || ""),
            publishedAt: String(relRaw.published_at || ""),
            prerelease: Boolean(relRaw.prerelease),
          }
        : null,
      recentCommits,
      riskyCommitSignalsCount: riskyCommitSignals.length,
      rateLimitRemaining: Number.isFinite(rateRemaining) ? rateRemaining : null,
    };
  },
  fallback(args, err) {
    return {
      source: "fallback:degraded-github-metadata",
      repo: args.repo,
      htmlUrl: `https://github.com/${args.repo}`,
      defaultBranch: "unknown",
      archived: false,
      stars: null,
      forks: null,
      openIssues: null,
      license: "UNKNOWN",
      pushedAt: "",
      daysSincePush: null,
      latestRelease: null,
      recentCommits: [],
      riskyCommitSignalsCount: 0,
      rateLimitRemaining: 0,
      degradedReason: String(err?.message || err),
    };
  },
};
