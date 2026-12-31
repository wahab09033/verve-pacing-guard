import test from "node:test";
import assert from "node:assert/strict";
import { createAppServer } from "../server.mjs";

let server;
let baseUrl;

test.before(async () => {
  server = createAppServer();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
});

test("GET /api/health returns ok with strict security headers", async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.service, "verve-pacing-guard");
});

test("POST /api/pacing/burst enforces atomic cap integrity with zero overspend drift", async () => {
  await fetch(`${baseUrl}/api/reset`, { method: "POST" });
  const res = await fetch(`${baseUrl}/api/pacing/burst`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      campaignId: "vfa_ctv_01",
      workers: 100,
      bidSize: 250,
      atomicLock: true,
      idempotencyKey: "idem_test_atomic_01"
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.overspendDrift, 0);
  assert.equal(data.committed, 5800);
  const updated = data.state.campaigns.find(c => c.id === "vfa_ctv_01");
  assert.equal(updated.spent, updated.cap);
});

test("POST /api/pacing/burst blocks duplicate idempotency key replays", async () => {
  const res = await fetch(`${baseUrl}/api/pacing/burst`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      campaignId: "vfa_ctv_01",
      workers: 10,
      bidSize: 250,
      atomicLock: true,
      idempotencyKey: "idem_test_atomic_01"
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.replayed, true);
  assert.equal(data.committed, 0);
});

test("POST /api/pacing/burst rejects prototype pollution payloads", async () => {
  const res = await fetch(`${baseUrl}/api/pacing/burst`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: '{"campaignId":"vfa_ctv_01","__proto__":{"polluted":true}}'
  });
  assert.equal(res.status, 400);
});

test("POST /api/parity/fix resolves Vue-to-React cap_window_sec mismatch", async () => {
  await fetch(`${baseUrl}/api/reset`, { method: "POST" });
  const res = await fetch(`${baseUrl}/api/parity/fix`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ moduleId: "freq" })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.fixed, true);
  assert.equal(data.module.status, "pass");
  assert.ok(data.module.checks.every(ch => ch.ok === true));
});
