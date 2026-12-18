// Live Supply-Chain & CVE Intelligence Tool querying npm Registry, PyPI JSON API, and OSV.dev.

const SEV_RANK = { NONE: 0, LOW: 1, MODERATE: 2, HIGH: 3, CRITICAL: 4 };

function classifyOsvSeverity(v) {
  const db = String(v?.database_specific?.severity || "").toUpperCase();
  if (["CRITICAL", "HIGH", "MODERATE", "LOW"].includes(db)) return db;
  if (db === "MEDIUM") return "MODERATE";
  for (const s of Array.isArray(v?.severity) ? v.severity : []) {
    const scoreStr = String(s?.score || "");
    const num = Number.parseFloat(scoreStr);
    if (Number.isFinite(num)) {
      if (num >= 9.0) return "CRITICAL";
      if (num >= 7.0) return "HIGH";
      if (num >= 4.0) return "MODERATE";
      if (num > 0) return "LOW";
    }
    if (scoreStr.includes("CVSS:3")) {
      if (scoreStr.includes("/C:H/I:H/A:H")) return "CRITICAL";
      if (scoreStr.includes("/C:H") || scoreStr.includes("/I:H") || scoreStr.includes("/A:H")) return "HIGH";
      return "MODERATE";
    }
  }
  return "MODERATE";
}

function extractFix(v, pkgName) {
  const fixes = [];
  for (const aff of Array.isArray(v?.affected) ? v.affected : []) {
    if (aff?.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    for (const r of Array.isArray(aff?.ranges) ? aff.ranges : []) {
      for (const ev of Array.isArray(r?.events) ? r.events : []) {
        if (ev?.fixed && !fixes.includes(ev.fixed)) fixes.push(ev.fixed);
      }
    }
  }
  return fixes.length ? fixes.slice(0, 3).join(", ") : "Unlisted";
}

export const registryOsvTool = {
  name: "package_cve_intel",
  description: "Query live npm Registry or PyPI plus OSV.dev for package metadata, maintainer bus factor, deprecation, and known CVEs.",
  maxAttempts: 3,
  failureThreshold: 2,
  cooldownMs: 12000,
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["ecosystem", "packageName"],
    properties: {
      ecosystem: { type: "string", enum: ["npm", "PyPI"] },
      packageName: { type: "string", minLength: 1, maxLength: 214 },
      version: { type: "string", maxLength: 64 },
    },
  },
  injectFault(faultProfile, attempt) {
    if (faultProfile?.osvTimeout) {
      const err = new Error("Injected Fault: OSV.dev vulnerability endpoint timed out");
      err.code = "TIMEOUT";
      err.retryable = true;
      throw err;
    }
    if (faultProfile?.transientOsvOnce && attempt === 1) {
      const err = new Error("Injected Transient Fault: OSV.dev 503 on attempt 1");
      err.status = 503;
      err.retryable = true;
      throw err;
    }
  },
  async execute(args, { doFetch }) {
    const { ecosystem, packageName } = args;
    let version = String(args.version || "").trim();
    let latestVersion = version;
    let license = "UNKNOWN";
    let maintainerCount = 0;
    let deprecated = false;
    let directDeps = 0;

    if (ecosystem === "npm") {
      const encoded = encodeURIComponent(packageName).replace(/^%40/, "@");
      const res = await doFetch(`https://registry.npmjs.org/${encoded}`, { headers: { Accept: "application/json" } });
      if (res.status === 404) {
        const err = new Error(`npm package "${packageName}" not found.`);
        err.retryable = false;
        throw err;
      }
      if (!res.ok) throw new Error(`npm registry HTTP ${res.status}`);
      const data = await res.json();
      latestVersion = data?.["dist-tags"]?.latest || Object.keys(data?.versions || {}).slice(-1)[0] || "";
      version = version || latestVersion;
      const vObj = data?.versions?.[version];
      if (!vObj) {
        const err = new Error(`Version "${version}" not found for npm/${packageName} (latest: ${latestVersion}).`);
        err.retryable = false;
        throw err;
      }
      const rawLic = vObj.license || data.license;
      license = typeof rawLic === "string" ? rawLic : (rawLic?.type || "UNKNOWN");
      const maints = Array.isArray(vObj.maintainers) ? vObj.maintainers : (Array.isArray(data.maintainers) ? data.maintainers : []);
      maintainerCount = maints.length;
      deprecated = Boolean(vObj.deprecated);
      directDeps = vObj.dependencies ? Object.keys(vObj.dependencies).length : 0;
    } else {
      const encoded = encodeURIComponent(packageName);
      const url = version
        ? `https://pypi.org/pypi/${encoded}/${encodeURIComponent(version)}/json`
        : `https://pypi.org/pypi/${encoded}/json`;
      const res = await doFetch(url, { headers: { Accept: "application/json" } });
      if (res.status === 404) {
        const err = new Error(`PyPI package "${packageName}${version ? "@" + version : ""}" not found.`);
        err.retryable = false;
        throw err;
      }
      if (!res.ok) throw new Error(`PyPI HTTP ${res.status}`);
      const data = await res.json();
      const info = data?.info || {};
      version = info.version || version;
      latestVersion = version;
      license = String(info.license_expression || info.license || "UNKNOWN").slice(0, 48);
      const people = [info.maintainer, info.author].filter(Boolean).join(",").split(/[,;&]+/).map((s) => s.trim()).filter(Boolean);
      maintainerCount = new Set(people).size;
      deprecated = Boolean(info.yanked || (Array.isArray(data?.urls) && data.urls.some((u) => u?.yanked)));
      directDeps = (Array.isArray(info.requires_dist) ? info.requires_dist : []).filter((r) => !/;\s*extra\s*==/i.test(r)).length;
    }

    const osvRes = await doFetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: { name: packageName, ecosystem }, version }),
    });
    if (!osvRes.ok) {
      throw new Error(`OSV.dev HTTP ${osvRes.status}`);
    }
    const osvData = await osvRes.json();
    const rawVulns = Array.isArray(osvData?.vulns) ? osvData.vulns : [];
    const advisories = rawVulns.slice(0, 20).map((v) => {
      const severity = classifyOsvSeverity(v);
      const aliases = Array.isArray(v.aliases) ? v.aliases : [];
      const cve = aliases.find((a) => String(a).startsWith("CVE-")) || "";
      return {
        id: String(v.id || "UNKNOWN"),
        cve,
        severity,
        fixedIn: extractFix(v, packageName),
        summary: String(v.summary || v.details || "Advisory listed in OSV.dev").slice(0, 160),
      };
    });
    advisories.sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0));

    let maxSeverity = "NONE";
    let criticalCount = 0;
    let highCount = 0;
    for (const a of advisories) {
      if ((SEV_RANK[a.severity] || 0) > (SEV_RANK[maxSeverity] || 0)) maxSeverity = a.severity;
      if (a.severity === "CRITICAL") criticalCount += 1;
      if (a.severity === "HIGH") highCount += 1;
    }

    return {
      source: "live:registry+osv.dev",
      ecosystem,
      packageName,
      version,
      latestVersion,
      license,
      maintainerCount,
      deprecated,
      directDeps,
      advisoryCount: advisories.length,
      criticalCount,
      highCount,
      maxSeverity,
      advisories,
    };
  },
  fallback(args, err) {
    return {
      source: "fallback:degraded-cve-intel",
      ecosystem: args.ecosystem,
      packageName: args.packageName,
      version: args.version || "unknown",
      latestVersion: "unknown",
      license: "UNKNOWN",
      maintainerCount: null,
      deprecated: false,
      directDeps: null,
      advisoryCount: null,
      criticalCount: 0,
      highCount: 0,
      maxSeverity: "UNKNOWN",
      advisories: [],
      degradedReason: String(err?.message || err),
    };
  },
};
