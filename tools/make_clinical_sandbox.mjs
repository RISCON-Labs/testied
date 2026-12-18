#!/usr/bin/env node
/**
 * Deterministic generator for TESTIED × GALENOS Clinical Sandbox Merkle Checkpoint Bundle
 * (`public/data/clinical-sandbox-root.json` + `public/data/clinical-sandbox-checkpoint.json`).
 *
 * Implements RFC 6962 §2.1 SHA-256 Merkle Tree Head (MTH), inclusion proofs (PATH),
 * append-only consistency proof (SUBPROOF 4 -> 8), and domain-separated Ed25519 demo signing
 * (`key_scope: "DEMO-KEY-NOT-FOR-PRODUCTION"`). Zero real patient PHI.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson } from "../worker/closed-loop.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA_DIR = path.join(ROOT, "public", "data");

export const LEAF_DOMAIN = "TESTIED-CLINICAL-LEAF-V1";
export const CHECKPOINT_SIG_DOMAIN = "TESTIED-CLINICAL-SANDBOX-DEMO-V1";
export const KEY_SCOPE = "DEMO-KEY-NOT-FOR-PRODUCTION";

// Deterministic 32-byte demo seed exclusively for public synthetic sandbox verification.
// Explicitly domain-separated and published as DEMO-KEY-NOT-FOR-PRODUCTION.
const DEMO_SEED = crypto
  .createHash("sha256")
  .update("RISCON-TESTIED-CLINICAL-SANDBOX-PUBLIC-DEMO-SEED-20261218")
  .digest();

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const privateKey = crypto.createPrivateKey({
  key: Buffer.concat([PKCS8_ED25519_PREFIX, DEMO_SEED]),
  format: "der",
  type: "pkcs8",
});
const publicKey = crypto.createPublicKey(privateKey);
const spkiDer = publicKey.export({ format: "der", type: "spki" });
if (!spkiDer.subarray(0, SPKI_ED25519_PREFIX.length).equals(SPKI_ED25519_PREFIX)) {
  throw new Error("Unexpected Ed25519 SPKI DER prefix");
}
const pubKeyRaw = spkiDer.subarray(SPKI_ED25519_PREFIX.length);
const pubKeyHex = pubKeyRaw.toString("hex");
const pubKeyFingerprint = crypto.createHash("sha256").update(pubKeyRaw).digest("hex");

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

export function leafHashBuf(eventObj) {
  const canon = canonicalJson(eventObj);
  return sha256Buf(
    Buffer.concat([
      Buffer.from([0x00]),
      Buffer.from(`${LEAF_DOMAIN}\n`, "utf8"),
      Buffer.from(canon, "utf8"),
    ])
  );
}

export function nodeHashBuf(leftBuf, rightBuf) {
  return sha256Buf(Buffer.concat([Buffer.from([0x01]), leftBuf, rightBuf]));
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while (k << 1 < n) k <<= 1;
  return k;
}

export function merkleTreeHead(leaves) {
  const n = leaves.length;
  if (n === 0) return sha256Buf(Buffer.alloc(0));
  if (n === 1) return leaves[0];
  const k = largestPowerOfTwoLessThan(n);
  return nodeHashBuf(merkleTreeHead(leaves.slice(0, k)), merkleTreeHead(leaves.slice(k)));
}

export function inclusionPath(m, leaves) {
  const n = leaves.length;
  if (m < 0 || m >= n) throw new Error(`leaf index ${m} out of range 0..${n - 1}`);
  if (n === 1) return [];
  const k = largestPowerOfTwoLessThan(n);
  if (m < k) {
    return [...inclusionPath(m, leaves.slice(0, k)), merkleTreeHead(leaves.slice(k))];
  }
  return [...inclusionPath(m - k, leaves.slice(k)), merkleTreeHead(leaves.slice(0, k))];
}

export function verifyInclusionProof({ leafHashHex, leafIndex, treeSize, rootHashHex, auditPathHex }) {
  if (leafIndex < 0 || leafIndex >= treeSize) return false;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = Buffer.from(leafHashHex, "hex");
  for (const stepHex of auditPathHex) {
    const p = Buffer.from(stepHex, "hex");
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHashBuf(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = nodeHashBuf(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && r.toString("hex") === rootHashHex;
}

function subProof(m, leaves, b) {
  const n = leaves.length;
  if (m === n) {
    return b ? [] : [merkleTreeHead(leaves)];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    return [...subProof(m, leaves.slice(0, k), b), merkleTreeHead(leaves.slice(k))];
  }
  return [...subProof(m - k, leaves.slice(k), false), merkleTreeHead(leaves.slice(0, k))];
}

export function consistencyProof(m, leaves) {
  if (m <= 0 || m > leaves.length) throw new Error("Invalid consistency m");
  return subProof(m, leaves, true);
}

export function verifyConsistencyProof({ firstSize, secondSize, firstRootHex, secondRootHex, proofHex }) {
  if (firstSize <= 0 || firstSize > secondSize) return false;
  if (firstSize === secondSize) {
    return firstRootHex === secondRootHex && proofHex.length === 0;
  }
  if (proofHex.length === 0) return false;
  const pathBufs = proofHex.map((h) => Buffer.from(h, "hex"));
  let idx = 0;
  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while ((fn & 1) === 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr;
  let sr;
  if (fn !== 0) {
    fr = pathBufs[idx];
    sr = pathBufs[idx];
    idx += 1;
  } else {
    fr = Buffer.from(firstRootHex, "hex");
    sr = Buffer.from(firstRootHex, "hex");
  }
  while (idx < pathBufs.length) {
    const c = pathBufs[idx];
    idx += 1;
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = nodeHashBuf(c, fr);
      sr = nodeHashBuf(c, sr);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = nodeHashBuf(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && fr.toString("hex") === firstRootHex && sr.toString("hex") === secondRootHex;
}

function signCheckpoint(body) {
  const msg = Buffer.from(`${CHECKPOINT_SIG_DOMAIN}\n${canonicalJson(body)}`, "utf8");
  const sig = crypto.sign(null, msg, privateKey);
  const ok = crypto.verify(null, msg, publicKey, sig);
  if (!ok) throw new Error("Ed25519 self-verification failed");
  return sig.toString("hex");
}

const EVENTS = [
  {
    seq: 1,
    stream_id: "SYNTH-WARD-302B",
    event_type: "WARD_BED_EXIT_RADAR",
    recorded_at_utc: "2026-12-18T08:00:02Z",
    synthetic_fixture: true,
    verdict: "PASS",
    summary: "Bed-exit mmWave radar trigger captured as sent (zero patient identifiers).",
    metrics: { sensor_latency_ms: 42, ward_unit: "SYNTH-3W" },
  },
  {
    seq: 2,
    stream_id: "SYNTH-WARD-302B",
    event_type: "WARD_NURSE_BEDSIDE_ARRIVAL",
    recorded_at_utc: "2026-12-18T08:00:21Z",
    synthetic_fixture: true,
    verdict: "PASS",
    summary: "Nurse RFID badge tap at bedside 19.4 s after bed-exit trigger.",
    metrics: { response_seconds: 19.4, verification_mode: "RFID_BADGE_TAP" },
  },
  {
    seq: 3,
    stream_id: "SYNTH-LDR-02",
    event_type: "OB_CTG_MONITORING_GAP_SEALED",
    recorded_at_utc: "2026-12-18T08:06:00Z",
    synthetic_fixture: true,
    verdict: "HOLD",
    summary: "6.0-minute fetal heart-rate monitoring pause explicitly sealed as an immutable gap entry.",
    metrics: { gap_minutes: 6.0, sample_rate_hz: 4 },
  },
  {
    seq: 4,
    stream_id: "SYNTH-LDR-02",
    event_type: "OB_CAESAREAN_DECISION_DDI_ANCHOR",
    recorded_at_utc: "2026-12-18T08:31:00Z",
    synthetic_fixture: true,
    verdict: "PASS",
    summary: "Emergency caesarean decision-to-delivery interval anchored at 25.0 minutes.",
    metrics: { ddi_minutes: 25.0, missing_consent_fields: 0 },
  },
  {
    seq: 5,
    stream_id: "SYNTH-GALENOS-B03-ECG",
    event_type: "GALENOS_B03_ECG_SCOPE_GATE",
    recorded_at_utc: "2026-12-18T08:32:10Z",
    synthetic_fixture: true,
    verdict: "HOLD",
    audit_state: "OUT_OF_SCOPE_SINGLE_LEAD_MI",
    summary: "10-second Lead-I single-lead ECG acute MI rule-out claim blocked; routed to mandatory 12-lead ECG.",
    metrics: {
      claim_id: "C3_10S_1LEAD_MI_SCREEN",
      auroc_12lead: 0.944,
      auroc_1lead: 0.7459,
      delta_auroc: -0.1981,
      relative_auprc_drop_pct: 57.97,
    },
  },
  {
    seq: 6,
    stream_id: "SYNTH-GALENOS-B03-ECG",
    event_type: "CLINICIAN_12LEAD_ESCALATION_ACK",
    recorded_at_utc: "2026-12-18T08:33:04Z",
    synthetic_fixture: true,
    verdict: "HOLD",
    summary: "Ordering clinician acknowledged Lead-I attenuation HOLD and ordered standard 12-lead diagnostic ECG.",
    metrics: { escalation_order: "DIAGNOSTIC_12_LEAD_ECG", override_attempted: false },
  },
  {
    seq: 7,
    stream_id: "SYNTH-GALENOS-M2-DUR",
    event_type: "GALENOS_M2_DUR_MISSING_EGFR_GATE",
    recorded_at_utc: "2026-12-18T08:34:18Z",
    synthetic_fixture: true,
    verdict: "HOLD",
    summary: "Renally cleared prescription held automatically because mandatory eGFR laboratory value was absent.",
    metrics: { egfr_present: false, fail_closed_gate: "M2_CLINICAL_CONTEXT_COMPLETENESS" },
  },
  {
    seq: 8,
    stream_id: "SYNTH-MERKLE-WINDOW-02",
    event_type: "MERKLE_BATCH_WINDOW_CLOSE",
    recorded_at_utc: "2026-12-18T08:35:00Z",
    synthetic_fixture: true,
    verdict: "PASS",
    summary: "Per-minute batch Merkle checkpoint closed across 8 synthetic events for dual-TSA anchoring.",
    metrics: { window_events: 8, network_phi_bytes_egressed: 0 },
  },
];

const leafBufs = EVENTS.map(leafHashBuf);
const leafHashesHex = leafBufs.map((b) => b.toString("hex"));

const root4Hex = merkleTreeHead(leafBufs.slice(0, 4)).toString("hex");
const root8Hex = merkleTreeHead(leafBufs).toString("hex");

const checkpoint4Body = {
  checkpoint_id: "CP-SYNTH-20261218-0004",
  environment: "SYNTHETIC_SANDBOX",
  issued_at_utc: "2026-12-18T08:31:05Z",
  key_fingerprint_sha256: pubKeyFingerprint,
  key_scope: KEY_SCOPE,
  merkle_algorithm: "RFC6962-SHA256",
  root_hash: root4Hex,
  signer_pubkey_hex: pubKeyHex,
  tree_size: 4,
};
const checkpoint4Sig = signCheckpoint(checkpoint4Body);

const checkpoint8Body = {
  checkpoint_id: "CP-SYNTH-20261218-0008",
  environment: "SYNTHETIC_SANDBOX",
  issued_at_utc: "2026-12-18T08:35:05Z",
  key_fingerprint_sha256: pubKeyFingerprint,
  key_scope: KEY_SCOPE,
  merkle_algorithm: "RFC6962-SHA256",
  prior_checkpoint_id: checkpoint4Body.checkpoint_id,
  prior_root_hash: root4Hex,
  prior_tree_size: 4,
  root_hash: root8Hex,
  signer_pubkey_hex: pubKeyHex,
  tree_size: 8,
};
const checkpoint8Sig = signCheckpoint(checkpoint8Body);

const consistency4To8 = consistencyProof(4, leafBufs).map((b) => b.toString("hex"));
if (
  !verifyConsistencyProof({
    firstSize: 4,
    secondSize: 8,
    firstRootHex: root4Hex,
    secondRootHex: root8Hex,
    proofHex: consistency4To8,
  })
) {
  throw new Error("RFC 6962 consistency proof 4 -> 8 failed self-check");
}

const inclusionProofs = EVENTS.map((ev, idx) => {
  const auditPathHex = inclusionPath(idx, leafBufs).map((b) => b.toString("hex"));
  const ok = verifyInclusionProof({
    leafHashHex: leafHashesHex[idx],
    leafIndex: idx,
    treeSize: 8,
    rootHashHex: root8Hex,
    auditPathHex,
  });
  if (!ok) throw new Error(`RFC 6962 inclusion proof failed for seq=${ev.seq}`);
  return {
    seq: ev.seq,
    leaf_index: idx,
    leaf_hash: leafHashesHex[idx],
    tree_size: 8,
    audit_path: auditPathHex,
  };
});

const rootStatement = {
  schema: "TESTIED-CLINICAL-SANDBOX-ROOT-V1",
  environment: "SYNTHETIC_SANDBOX",
  contains_phi: false,
  production_phi_records: 0,
  leaf_domain: LEAF_DOMAIN,
  checkpoint_signature_domain: CHECKPOINT_SIG_DOMAIN,
  signing_key: {
    algorithm: "Ed25519",
    key_scope: KEY_SCOPE,
    public_key_hex: pubKeyHex,
    fingerprint_sha256: pubKeyFingerprint,
    trust_notice:
      "Public deterministic synthetic-sandbox key for browser and offline protocol verification only. Never used for hospital production signing.",
  },
  checkpoint_4: {
    body: checkpoint4Body,
    signature_hex: checkpoint4Sig,
  },
  checkpoint_8: {
    body: checkpoint8Body,
    signature_hex: checkpoint8Sig,
  },
  consistency_proof_4_to_8: consistency4To8,
};

const rootStatementBytes = Buffer.from(canonicalJson(rootStatement) + "\n", "utf8");
const rootStatementSha256 = sha256Buf(rootStatementBytes).toString("hex");
const rootPath = path.join(DATA_DIR, "clinical-sandbox-root.json");
fs.writeFileSync(rootPath, rootStatementBytes);

// Preserve existing Sillok dual-TSA anchor metadata if `--receipt` is passed on CLI.
const receiptIdx = process.argv.indexOf("--sillok-receipt");
const sillokReceiptId = receiptIdx >= 0 ? process.argv[receiptIdx + 1] : null;
const anchoredAtIdx = process.argv.indexOf("--anchored-at");
const anchoredAtUtc = anchoredAtIdx >= 0 ? process.argv[anchoredAtIdx + 1] : "2026-12-18T08:45:00Z";

const fullBundle = {
  schema: "TESTIED-CLINICAL-SANDBOX-V1",
  environment: "SYNTHETIC_SANDBOX",
  synthetic_only: true,
  contains_phi: false,
  production_phi_records: 0,
  regulatory_and_evidentiary_boundary: {
    hipaa_45_cfr_164_514c:
      "Under 45 CFR §164.514(c), patient-derived cryptographic hashes are treated as PHI/re-identification codes by default until institutionally cleared. This sandbox bundle contains 100% synthetic dry-lab fixtures and zero patient-derived hashes.",
    evidentiary_scope:
      "Tamper-evident integrity and time-existence verification supporting electronic evidence authentication workflows such as FRE 902(13)/(14). Admissibility and clinical truth are determined solely by the court and clinicians.",
    phi_disclosure_separation:
      "Cryptographic receipt verification is strictly separated from medical-record disclosure, which remains governed by hospital HIM/Legal authorization under 45 CFR §164.512 and applicable national law.",
  },
  root_statement_sha256: rootStatementSha256,
  root_statement: rootStatement,
  dual_tsa_anchor: {
    sillok_receipt_id: sillokReceiptId || "PENDING_SEAL",
    anchored_file: "public/data/clinical-sandbox-root.json",
    anchored_file_sha256: rootStatementSha256,
    anchored_at_utc: anchoredAtUtc,
    rfc3161_authorities: ["DigiCert", "Certum"],
    historical_freetsa_note:
      "Historical 2026-11-09 ward/delivery demo ledgers retain archived FreeTSA tokens (freetsa.org offline since 2026-12-07); current clinical evaluation checkpoints use dual independent RFC 3161 authorities (DigiCert + Certum) plus OpenTimestamps.",
  },
  events: EVENTS,
  inclusion_proofs: inclusionProofs,
};

const bundlePath = path.join(DATA_DIR, "clinical-sandbox-checkpoint.json");
fs.writeFileSync(bundlePath, JSON.stringify(fullBundle, null, 2) + "\n");

const workerModulePath = path.join(ROOT, "worker", "clinical-sandbox-data.mjs");
fs.writeFileSync(
  workerModulePath,
  `// Auto-generated by tools/make_clinical_sandbox.mjs — DO NOT EDIT MANUALLY.\nexport const CLINICAL_SANDBOX_BUNDLE = Object.freeze(${JSON.stringify(fullBundle, null, 2)});\n`
);

console.log(
  JSON.stringify(
    {
      ok: true,
      root_statement_sha256: rootStatementSha256,
      root_4: root4Hex,
      root_8: root8Hex,
      pubkey_hex: pubKeyHex,
      pubkey_fp: pubKeyFingerprint,
      sillok_receipt_id: fullBundle.dual_tsa_anchor.sillok_receipt_id,
    },
    null,
    2
  )
);
