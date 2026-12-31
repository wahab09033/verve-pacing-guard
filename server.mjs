import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

const BANNED_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function hasBannedKeys(obj) {
  if (!obj || typeof obj !== "object") return false;
  for (const key of Object.keys(obj)) {
    if (BANNED_KEYS.has(key)) return true;
    if (typeof obj[key] === "object" && hasBannedKeys(obj[key])) return true;
  }
  return false;
}

function createInitialState() {
  return {
    replaysBlocked: 142,
    seenIdempotencyKeys: new Set(["idem_8f91c2a0", "idem_4d01e7b9"]),
    campaigns: [
      { id: "vfa_ctv_01", name: "Verve Intelligence CTV Q1", channel: "Brand+ CTV", cap: 60000, spent: 54200, freqCap: "3 / 24h", drift: 0 },
      { id: "vfa_ret_02", name: "Retail Media Shopper Sprint", channel: "Verve Retail Media", cap: 45000, spent: 39800, freqCap: "5 / 12h", drift: 0 },
      { id: "vfa_sdk_03", name: "Performance+ SDK App Growth", channel: "Dataseat DSP", cap: 50000, spent: 47100, freqCap: "2 / 6h", drift: 0 },
      { id: "vfa_deal_04", name: "Deals Library AI Intent Pool", channel: "Deals Library", cap: 30000, spent: 26400, freqCap: "4 / 24h", drift: 0 }
    ],
    modules: [
      {
        id: "freq",
        name: "FrequencyCapRule.vue -> FrequencyCapRule.tsx",
        status: "drift",
        summary: "React component sends cap_window_hours instead of cap_window_sec expected by Rails/Postgres API.",
        checks: [
          { field: "campaign_id", vue: "string (UUID)", react: "string (UUID)", ok: true },
          { field: "max_impressions", vue: "integer (1..50)", react: "integer (1..50)", ok: true },
          { field: "cap_window_sec", vue: "86400 (int seconds)", react: "24 (hours, MISMATCH)", ok: false },
          { field: "idempotency_key", vue: "req_sha256_v1", react: "req_sha256_v1", ok: true }
        ]
      },
      {
        id: "budget",
        name: "BudgetCapEditor.vue -> BudgetCapEditor.tsx",
        status: "pass",
        summary: "Exact integer-micros serialization parity verified against Postgres numeric(18,0) column.",
        checks: [
          { field: "daily_cap_micros", vue: "60000000000 (bigint)", react: "60000000000 (bigint)", ok: true },
          { field: "pacing_strategy", vue: "'EVEN_IN_FLIGHT'", react: "'EVEN_IN_FLIGHT'", ok: true },
          { field: "currency_iso", vue: "'USD'", react: "'USD'", ok: true }
        ]
      },
      {
        id: "deals",
        name: "DealEnrichmentDrawer.vue -> DealEnrichmentDrawer.tsx",
        status: "pass",
        summary: "All Brand+ and Performance+ deal IDs, floor CPMs, and consent flags match legacy payloads.",
        checks: [
          { field: "deal_id", vue: "verve_bplus_8821", react: "verve_bplus_8821", ok: true },
          { field: "consent_tcf_v2", vue: "boolean (required)", react: "boolean (required)", ok: true },
          { field: "floor_cpm_micros", vue: "4250000", react: "4250000", ok: true }
        ]
      },
      {
        id: "chart",
        name: "InFlightPacingChart.vue -> InFlightPacingChart.tsx",
        status: "pass",
        summary: "UTC bucket alignment and spend delta buckets match backend GraphQL resolvers.",
        checks: [
          { field: "bucket_tz", vue: "'UTC'", react: "'UTC'", ok: true },
          { field: "spend_velocity_hr", vue: "number (2 decimals)", react: "number (2 decimals)", ok: true }
        ]
      }
    ],
    auditLogs: [
      { ts: "11:48:02.114", campaign: "Verve Intelligence CTV Q1", key: "idem_8f91c2a0", amount: 250, status: "committed", label: "Atomic Commit" },
      { ts: "11:48:01.908", campaign: "Performance+ SDK App Growth", key: "idem_4d01e7b9", amount: 500, status: "blocked", label: "Replay Blocked" },
      { ts: "11:47:59.442", campaign: "Retail Media Shopper Sprint", key: "idem_1a77c9f3", amount: 250, status: "committed", label: "Atomic Commit" },
      { ts: "11:47:55.102", campaign: "Deals Library AI Intent Pool", key: "idem_9e12b4a1", amount: 750, status: "blocked", label: "Cap Enforced" }
    ]
  };
}

let state = createInitialState();
const rateBuckets = new Map();

function checkRateLimit(ip) {
  const now = Date.now();
  const windowMs = 60_000;
  const maxReqs = 120;
  const entry = rateBuckets.get(ip) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  rateBuckets.set(ip, entry);
  return entry.count <= maxReqs;
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > 64 * 1024) {
        reject(new Error("BODY_TOO_LARGE"));
      }
    });
    req.on("end", () => {
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (hasBannedKeys(parsed)) return reject(new Error("INVALID_KEYS"));
        resolve(parsed);
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function formatTs() {
  return new Date().toISOString().slice(11, 23);
}

export function createAppServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname;
    const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "local").split(",")[0].trim();

    if (pathname.startsWith("/api/") && !checkRateLimit(ip)) {
      return sendJson(res, 429, { error: "Rate limit exceeded" });
    }

    if (req.method === "GET" && pathname === "/api/health") {
      return sendJson(res, 200, {
        status: "ok",
        service: "verve-pacing-guard",
        timestamp: new Date().toISOString()
      });
    }

    if (req.method === "GET" && pathname === "/api/state") {
      return sendJson(res, 200, {
        replaysBlocked: state.replaysBlocked,
        campaigns: state.campaigns,
        modules: state.modules,
        auditLogs: state.auditLogs.slice(0, 50)
      });
    }

    if (req.method === "POST" && pathname === "/api/pacing/burst") {
      try {
        const body = await readJsonBody(req);
        const campaignId = String(body.campaignId || "");
        const workers = Math.max(1, Math.min(200, Math.floor(Number(body.workers || 40))));
        const bidSize = Math.max(10, Math.min(5000, Math.floor(Number(body.bidSize || 250))));
        const atomicLock = body.atomicLock !== false;
        const idempotencyKey = body.idempotencyKey
          ? String(body.idempotencyKey).slice(0, 64)
          : `idem_${crypto.randomBytes(4).toString("hex")}`;

        const campaign = state.campaigns.find(c => c.id === campaignId);
        if (!campaign) {
          return sendJson(res, 404, { error: "Campaign not found" });
        }

        if (atomicLock && state.seenIdempotencyKeys.has(idempotencyKey)) {
          state.replaysBlocked += 1;
          const entry = {
            ts: formatTs(),
            campaign: campaign.name,
            key: idempotencyKey,
            amount: workers * bidSize,
            status: "blocked",
            label: "Replay Blocked"
          };
          state.auditLogs.unshift(entry);
          return sendJson(res, 200, {
            replayed: true,
            committed: 0,
            overspendDrift: 0,
            rejectedWorkers: workers,
            latencyMs: 1.4,
            trace: `-- IDEMPOTENCY GUARD: duplicate key '${idempotencyKey}' blocked\n-- 0 micros debited; 0 overspend drift`,
            state: {
              replaysBlocked: state.replaysBlocked,
              campaigns: state.campaigns,
              modules: state.modules,
              auditLogs: state.auditLogs.slice(0, 50)
            }
          });
        }

        const totalRequested = workers * bidSize;
        const remaining = Math.max(0, campaign.cap - campaign.spent);

        if (atomicLock) {
          state.seenIdempotencyKeys.add(idempotencyKey);
          const committed = Math.min(remaining, totalRequested);
          const rejectedWorkers = Math.max(0, workers - Math.floor(committed / bidSize));
          campaign.spent += committed;
          state.replaysBlocked += rejectedWorkers;

          state.auditLogs.unshift({
            ts: formatTs(),
            campaign: campaign.name,
            key: idempotencyKey,
            amount: committed,
            status: committed > 0 ? "committed" : "blocked",
            label: committed > 0 ? `Atomic Commit (${rejectedWorkers} capped)` : "Cap Enforced"
          });

          return sendJson(res, 200, {
            replayed: false,
            committed,
            overspendDrift: 0,
            rejectedWorkers,
            latencyMs: 4.6,
            trace: `BEGIN; -- ${workers} concurrent workers serialized via FOR UPDATE\nSELECT remaining_micros FROM vfa_pacing_ledgers WHERE id='${campaign.id}' FOR UPDATE;\n-- Idempotency Key: ${idempotencyKey}\n-- Committed: $${committed.toLocaleString("en-US")} | Cap-Rejected: ${rejectedWorkers} workers\n-- Overspend Drift: $0.00 (100% cap integrity preserved)\nCOMMIT;`,
            state: {
              replaysBlocked: state.replaysBlocked,
              campaigns: state.campaigns,
              modules: state.modules,
              auditLogs: state.auditLogs.slice(0, 50)
            }
          });
        }

        const overspendDrift = Math.max(0, totalRequested - remaining);
        campaign.spent += totalRequested;
        campaign.drift += overspendDrift;

        state.auditLogs.unshift({
          ts: formatTs(),
          campaign: campaign.name,
          key: `no_lock_${crypto.randomBytes(3).toString("hex")}`,
          amount: totalRequested,
          status: "drift",
          label: `Overspend +$${overspendDrift.toLocaleString("en-US")}`
        });

        return sendJson(res, 200, {
          replayed: false,
          committed: totalRequested,
          overspendDrift,
          rejectedWorkers: 0,
          latencyMs: 1.9,
          trace: `-- WARNING: Unserialized read-modify-write across ${workers} workers!\nSELECT spent FROM vfa_campaigns WHERE id='${campaign.id}'; -- stale snapshot\nUPDATE vfa_campaigns SET spent = spent + ${totalRequested};\n-- RACE CONDITION: Overspent cap by +$${overspendDrift.toLocaleString("en-US")}!`,
          state: {
            replaysBlocked: state.replaysBlocked,
            campaigns: state.campaigns,
            modules: state.modules,
            auditLogs: state.auditLogs.slice(0, 50)
          }
        });
      } catch (err) {
        const status = err.message === "BODY_TOO_LARGE" ? 413 : 400;
        return sendJson(res, status, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/parity/fix") {
      try {
        const body = await readJsonBody(req);
        const moduleId = String(body.moduleId || "");
        const mod = state.modules.find(m => m.id === moduleId);
        if (!mod) {
          return sendJson(res, 404, { error: "Module not found" });
        }
        mod.status = "pass";
        mod.summary = "Normalized cap_window_sec adapter applied; React 19 matches legacy Vue 2 integer-seconds contract.";
        mod.checks = mod.checks.map(ch => ({
          ...ch,
          react: ch.field === "cap_window_sec" ? "86400 (int seconds, FIXED)" : ch.react,
          ok: true
        }));
        return sendJson(res, 200, {
          fixed: true,
          module: mod,
          state: {
            replaysBlocked: state.replaysBlocked,
            campaigns: state.campaigns,
            modules: state.modules,
            auditLogs: state.auditLogs.slice(0, 50)
          }
        });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/reset") {
      state = createInitialState();
      return sendJson(res, 200, {
        reset: true,
        state: {
          replaysBlocked: state.replaysBlocked,
          campaigns: state.campaigns,
          modules: state.modules,
          auditLogs: state.auditLogs.slice(0, 50)
        }
      });
    }

    // Serve static frontend
    if (req.method === "GET") {
      const filePath = pathname === "/" ? path.join(PUBLIC_DIR, "index.html") : path.join(PUBLIC_DIR, path.basename(pathname));
      if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        const contentType = ext === ".html" ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
        res.writeHead(200, { "Content-Type": contentType, ...SECURITY_HEADERS });
        return fs.createReadStream(filePath).pipe(res);
      }
    }

    return sendJson(res, 404, { error: "Not found" });
  });
}

const server = createAppServer();

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT || 3040);
  server.listen(port, () => {
    console.log(`verve-pacing-guard listening on http://localhost:${port}`);
  });
}

export default server;
