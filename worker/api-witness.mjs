/**
 * HTTP Router for /api/witness/* — Testied v0.3.0.0 Live C2SP Seed Witness Discovery & Status API.
 *
 * Honesty contract:
 *   - Explicitly declares `independent_operator_count: 1` and
 *     `quorum_status: "SEED_SINGLE_OPERATOR_AWAITING_EXTERNAL_PEERS"`.
 *   - Never claims multi-institution quorum independence until >=3 external partner
 *     hospitals/consortia run independent C2SP tlog-witness nodes (via deploy/witness/ turnkey kit).
 *   - Zero PHI or clinical records ever touch this endpoint (32-byte Merkle roots only).
 */

const TESTIED_VERSION = "0.3.0.0";

const WITNESS_HEADERS = Object.freeze({
  "content-type": "application/json; charset=utf-8",
  "cache-control": "public, max-age=30",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "x-testied-version": TESTIED_VERSION,
});

const SEED_WITNESS_METADATA = Object.freeze({
  schema: "testied-c2sp-witness-discovery/v1",
  protocol: "c2sp.org/tlog-witness",
  cosignature_format: "c2sp.org/tlog-cosignature (cosignature/v1)",
  consistency_proof: "RFC 6962 §2.1.2 SUBPROOF",
  wire_interoperability: ["Transparency.dev OmniWitness", "Testied witness_node_server.py"],
  slot_id: "riscon-drylab-seed-01",
  witness_name: "testied.risconlabs.com/seed-witness-v0.3",
  operator_org: "RISCON Co., Ltd. (Dry-Lab Seed Operator)",
  independent_operator_count: 1,
  quorum_threshold_required: 3,
  quorum_total_slots: 4,
  quorum_status: "SEED_SINGLE_OPERATOR_AWAITING_EXTERNAL_PEERS",
  contains_phi: false,
  partner_turnkey_kit: {
    dockerfile: "deploy/witness/Dockerfile",
    docker_compose: "deploy/witness/docker-compose.witness.yml",
    systemd_unit: "deploy/witness/testied-witness.service",
    guide: "deploy/witness/README.md",
  },
  bitcoin_mainnet_anchors: [
    {
      sillok_id: "S-20261222-6711",
      height: 981142,
      block_hash: "000000000000000000008a530ae7d547761fb6bffec2d5ddb868ffe6ced1e5fc",
    },
    {
      sillok_id: "S-20261222-6732",
      height: 981148,
      block_hash: "0000000000000000000149272081ebdf1cfa87d74fc87c239035beae04617b00",
    },
  ],
});

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: WITNESS_HEADERS });
}

export async function handleWitnessApiRequest(request, env) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/api/witness")) {
    return null;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResp(
      {
        error: "method_not_allowed",
        note: "Public /api/witness/* endpoints on the edge worker are read-only discovery/status endpoints. Deploy deploy/witness/ for writable C2SP POST /add-checkpoint peer nodes.",
      },
      405
    );
  }

  const path = url.pathname.replace(/\/+$/, "");

  if (path === "/api/witness" || path === "/api/witness/status") {
    let trackedHeads = 0;
    let d1Ready = false;
    if (env?.TESTIED_DB) {
      try {
        const row = await env.TESTIED_DB.prepare("SELECT COUNT(*) AS cnt FROM witness_seed_heads").first();
        trackedHeads = Number(row?.cnt ?? 0);
        d1Ready = true;
      } catch {
        d1Ready = false;
      }
    }
    return jsonResp({
      ok: true,
      version: TESTIED_VERSION,
      d1_backing_ready: d1Ready,
      tracked_origins_count: trackedHeads,
      ...SEED_WITNESS_METADATA,
    });
  }

  if (path === "/api/witness/vkey") {
    return jsonResp({
      ok: true,
      slot_id: SEED_WITNESS_METADATA.slot_id,
      witness_name: SEED_WITNESS_METADATA.witness_name,
      operator_org: SEED_WITNESS_METADATA.operator_org,
      protocol: SEED_WITNESS_METADATA.protocol,
      quorum_status: SEED_WITNESS_METADATA.quorum_status,
      independent_operator_count: 1,
      note: "Peer hospital institutions generate their own non-exportable Ed25519 witness keys via deploy/witness/ and exchange /vkey strings out-of-band to form an independent 3-of-4 quorum.",
    });
  }

  if (path === "/api/witness/latest-checkpoint") {
    let heads = [];
    if (env?.TESTIED_DB) {
      try {
        const res = await env.TESTIED_DB.prepare(
          "SELECT origin, tree_size, root_hash_hex, cosignature_line, updated_at_utc, bitcoin_anchor_height, bitcoin_anchor_hash FROM witness_seed_heads ORDER BY updated_at_utc DESC LIMIT 10"
        ).all();
        heads = Array.isArray(res?.results) ? res.results : [];
      } catch {
        heads = [];
      }
    }
    return jsonResp({
      ok: true,
      protocol: SEED_WITNESS_METADATA.protocol,
      quorum_status: SEED_WITNESS_METADATA.quorum_status,
      independent_operator_count: 1,
      heads,
      offline_bitcoin_headers_url: "/data/verification-corpus/bitcoin-anchor-headers.json",
      offline_ots_proof_url: "/data/verification-corpus/s-20261222-6732-v0.2.0.0-btc981148.ots",
    });
  }

  return jsonResp({ error: "not_found" }, 404);
}
