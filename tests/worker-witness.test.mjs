import test from "node:test";
import assert from "node:assert/strict";
import worker from "../worker/index.mjs";

function makeMockDb() {
  const rows = [
    {
      origin: "testied.risconlabs.com/drylab-seed/v0.3",
      tree_size: 1,
      root_hash_hex: "aca48d49f10bbc8f3ce39f41bdfb8546b28b91eebaf5cc59a304dad03d38992c",
      cosignature_line: "SEED_ANCHORED_TO_BITCOIN_MAINNET_981148_PENDING_EXTERNAL_PEER_QUORUM",
      updated_at_utc: "2026-12-23T03:00:00Z",
      bitcoin_anchor_height: 981148,
      bitcoin_anchor_hash: "0000000000000000000149272081ebdf1cfa87d74fc87c239035beae04617b00",
    },
  ];
  return {
    prepare(sql) {
      return {
        async first() {
          if (sql.includes("COUNT(*)")) return { cnt: rows.length };
          return rows[0];
        },
        async all() {
          return { results: rows };
        },
      };
    },
  };
}

test("/api/witness/status returns honest single-operator seed status & security headers", async () => {
  const env = { TESTIED_DB: makeMockDb(), ASSETS: { fetch: async () => new Response("404", { status: 404 }) } };
  const res = await worker.fetch(new Request("https://testied.risconlabs.com/api/witness/status"), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-testied-version"), "0.3.0.0");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.protocol, "c2sp.org/tlog-witness");
  assert.equal(body.independent_operator_count, 1);
  assert.equal(body.quorum_status, "SEED_SINGLE_OPERATOR_AWAITING_EXTERNAL_PEERS");
  assert.equal(body.tracked_origins_count, 1);
  assert.equal(body.contains_phi, false);
});

test("/api/witness/vkey and /api/witness/latest-checkpoint return D1 heads & Bitcoin anchors", async () => {
  const env = { TESTIED_DB: makeMockDb(), ASSETS: { fetch: async () => new Response("404", { status: 404 }) } };
  const vRes = await worker.fetch(new Request("https://testied.risconlabs.com/api/witness/vkey"), env);
  assert.equal(vRes.status, 200);
  const vBody = await vRes.json();
  assert.equal(vBody.independent_operator_count, 1);

  const cRes = await worker.fetch(new Request("https://testied.risconlabs.com/api/witness/latest-checkpoint"), env);
  assert.equal(cRes.status, 200);
  const cBody = await cRes.json();
  assert.equal(cBody.heads.length, 1);
  assert.equal(cBody.heads[0].bitcoin_anchor_height, 981148);
});

test("/api/witness/status rejects POST with 405 Method Not Allowed", async () => {
  const env = { TESTIED_DB: makeMockDb(), ASSETS: { fetch: async () => new Response("404", { status: 404 }) } };
  const res = await worker.fetch(new Request("https://testied.risconlabs.com/api/witness/status", { method: "POST" }), env);
  assert.equal(res.status, 405);
});
