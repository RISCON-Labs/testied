import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { LocalD1Database } from "../worker/d1-local.mjs";
import { handleIntakeApiRequest } from "../worker/api-intake.mjs";
import workerDefault from "../worker/index.mjs";
import {
  canonicalJson,
  sha256Hex,
  hmacSha256Hex,
  isAllowedPublicHttpsUrl,
  verifyAuditChain,
  verifyPoolInvariant,
  evaluatePoolOrWaitlist,
  runScheduledClosedLoopTick,
  processVerifiedInboundEmail,
  claimSealBatch,
  beginSealExecution,
  releaseSealExecution,
  commitSillokSeal,
  topUpStakedPool,
  claimGrantDispatch,
  releaseOrMarkGrantDispatchUncertain,
  resolveUncertainGrantDispatch,
  markGrantBatchDispatched,
  listPendingForOrchestrator,
} from "../worker/closed-loop.mjs";
import {
  validateAiReply,
  buildDeterministicIntakeReply,
  buildDeterministicEndorsementReply,
  generateAutoReply,
} from "../worker/ai-responder.mjs";
import {
  canonicalizeDkimBody,
  verifyInboundInstitutionalEmail,
} from "../worker/email-verify.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCHEMA_SQL = readFileSync(join(ROOT, "migrations/0001_closed_loop.sql"), "utf8");
const ADMIN_SECRET = "testied-rev2-admin-secret-0123456789abcdef0123456789";
const WEBHOOK_SECRET = "testied-rev2-webhook-hmac-secret-0123456789abcdef012";

async function sha256B64(str) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Buffer.from(digest).toString("base64");
}

async function buildSignedEmail({
  from,
  to = "testied-verify@risconlabs.com",
  dkimDomain,
  body,
  subject,
  dateHeader = "Wed, 09 Dec 2026 09:00:00 GMT",
  signedHeaders = "from:to:date:subject",
  dkimExtraTags = "",
  canon = "relaxed/relaxed",
  authserv = "mx.cloudflare.net",
  includeTrustedReceived = true,
  arOverride = "",
  extraDkimSigs = [],
  extraTopHeaders = "",
  extraLowerHeaders = "",
  includeLengthTag = false,
  algo = "rsa-sha256",
  tamperBodyAfterSign = "",
  dmarcResult = "pass",
  dkimResult = "pass",
  contentType = "text/plain; charset=utf-8",
  contentTransferEncoding = "",
}) {
  const fromDomain = from.split("@")[1];
  const dDomain = dkimDomain || fromDomain;
  const bodyCanonMode = canon.split("/")[1] || "simple";
  const bh = await sha256B64(canonicalizeDkimBody(body, bodyCanonMode));
  const lPart = includeLengthTag ? ` l=${Buffer.byteLength(body, "utf8")};` : "";
  const extraPart = dkimExtraTags ? ` ${dkimExtraTags}` : "";
  const caseMatch = String(body || "").match(/CASE:\s*(TST-\d{8}-[A-Z0-9]+)/i);
  const kindWord = String(to).toLowerCase().includes("endorse@") ? "Endorsement" : "Verification";
  const resolvedSubject =
    subject !== undefined ? subject : `Testied ${kindWord} ${caseMatch ? caseMatch[1] : "TST-20261209-00000000"}`;
  const arLine =
    arOverride ||
    `Authentication-Results: ${authserv}; dkim=${dkimResult} header.d=${dDomain} header.s=sel1 header.b=ABCDEF12; dmarc=${dmarcResult} header.from=${fromDomain}`;
  const headers = [
    ...(includeTrustedReceived
      ? [`Received: from mail.${fromDomain} (198.51.100.25) by route1.mx.cloudflare.net; ${dateHeader}`]
      : []),
    ...(extraTopHeaders ? [extraTopHeaders] : []),
    arLine,
    `DKIM-Signature: v=1; a=${algo}; c=${canon}; d=${dDomain}; s=sel1;${lPart}${extraPart} h=${signedHeaders}; bh=${bh}; b=ABCDEF1234567890`,
    ...extraDkimSigs.map((s) => s.replaceAll("__BH__", bh)),
    `From: Institutional Desk <${from}>`,
    `To: ${to}`,
    ...(dateHeader ? [`Date: ${dateHeader}`] : []),
    ...(resolvedSubject !== null ? [`Subject: ${resolvedSubject}`] : []),
    ...(extraLowerHeaders ? [extraLowerHeaders] : []),
    `Content-Type: ${contentType}`,
    ...(contentTransferEncoding ? [`Content-Transfer-Encoding: ${contentTransferEncoding}`] : []),
  ].join("\r\n");
  return `${headers}\r\n\r\n${body}${tamperBodyAfterSign}`;
}

async function createTestHarness(extraEnv = {}) {
  const db = new LocalD1Database(":memory:");
  await db.exec(SCHEMA_SQL);
  await db.exec(`
    INSERT OR IGNORE INTO trusted_hospital_domains (domain, institution_id, institution_label, country_code, tier, allow_self_staked_pool, allow_endorse, allow_subdomains, verified_by, created_at) VALUES
      ('synth-hospital-a.org', 'SYN-HOSP-A', 'Synthetic Medical Center A', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z'),
      ('synth-branch-a.org', 'SYN-HOSP-A', 'Synthetic Medical Center A Branch', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z'),
      ('synth-hospital-b.org', 'SYN-HOSP-B', 'Synthetic Medical Center B', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z');
  `);
  const env = {
    TESTIED_DB: db,
    TESTIED_LOOP_SECRET: ADMIN_SECRET,
    TRUST_XFF: "1",
    INTAKE_IP_HOURLY_CAP: "100",
    INTAKE_EMAIL_DAILY_CAP: "50",
    __NOW_ISO: "2026-12-09T09:00:00.000Z",
    ...extraEnv,
  };
  return { db, env };
}

async function apiReq(env, method, path, { body, headers = {}, fetchImpl } = {}) {
  const url = `https://testied.risconlabs.com${path}`;
  const reqHeaders = new Headers(headers);
  if (body !== undefined && !reqHeaders.has("content-type")) {
    reqHeaders.set("content-type", "application/json");
  }
  const req = new Request(url, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
  });
  const res = await handleIntakeApiRequest(req, env, fetchImpl);
  const json = await res.json();
  return { status: res.status, headers: res.headers, json };
}

async function adminReq(env, method, path, body, fetchImpl) {
  return apiReq(env, method, path, {
    body,
    headers: { Authorization: `Bearer ${ADMIN_SECRET}` },
    fetchImpl,
  });
}

async function submitAndVerifyDirectCase(env, {
  email = "qi@synth-hospital-a.org",
  hospital = "Seoul National University Hospital",
  beds = 60,
  track = "ward_pledge",
  tier = "tertiary",
  lang = "ko",
  ip = "198.51.100.10",
} = {}) {
  const sub = await apiReq(env, "POST", "/api/intake/submit", {
    headers: { "cf-connecting-ip": ip },
    body: {
      track,
      hospital_name: hospital,
      hospital_tier: tier,
      country_code: "KR",
      bed_count: beds,
      delivery_room_count: track === "delivery_pledge" ? 2 : 0,
      contact_department: "QI Office",
      contact_name: "Kim Auditor",
      contact_email: email,
      no_private_dividend_ack: true,
      privacy_notice_ack: true,
      lang,
    },
  });
  assert.equal(sub.status, 201, `submit failed: ${JSON.stringify(sub.json)}`);
  const ev = sub.json.email_verification;
  const rawEmail = await buildSignedEmail({
    from: email,
    dateHeader: new Date(env.__NOW_ISO || "2026-12-09T09:00:00.000Z").toUTCString(),
    body: `CASE: ${sub.json.case_id}\r\nCHALLENGE: ${ev.challenge_nonce}\r\n`,
  });
  const vRes = await processVerifiedInboundEmail({ db: env.TESTIED_DB, env, rawEmail, nowIso: env.__NOW_ISO });
  return { sub: sub.json, verify: vRes };
}

async function sealAllClaimed(env, receiptId) {
  const claimed = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
  assert.equal(claimed.status, 200);
  assert.ok(claimed.json.batch, "expected non-null seal batch");
  const commit = await adminReq(env, "POST", "/api/intake/admin/commit-seal", {
    seal_batch_id: claimed.json.batch.seal_batch_id,
    sillok_receipt_id: receiptId,
    manifest_sha256: claimed.json.batch.manifest_sha256,
  });
  assert.equal(commit.status, 200, `commit failed: ${JSON.stringify(commit.json)}`);
  return { claimed: claimed.json.batch, commit: commit.json };
}

// ============================================================================
// R2-01: Identity, Webmail Block, Self-Endorse Block, DKIM bh= & 2-Tier Gate
// ============================================================================

test("R2-01a: rejects free/disposable webmail domains and missing PIPA privacy ack", async () => {
  const { db, env } = await createTestHarness();
  try {
    for (const badEmail of ["user@gmail.com", "doc@naver.com", "x@sub.mailinator.com", "test@example.org"]) {
      const r = await apiReq(env, "POST", "/api/intake/submit", {
        body: {
          track: "ward_pledge",
          hospital_name: "Test Hospital",
          hospital_tier: "general",
          bed_count: 50,
          contact_department: "QI",
          contact_name: "Hong",
          contact_email: badEmail,
          no_private_dividend_ack: true,
          privacy_notice_ack: true,
        },
      });
      assert.equal(r.status, 400, `expected 400 for ${badEmail}`);
      assert.equal(r.json.code, "WEBMAIL_REJECTED");
    }

    const noPrivacy = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "ward_pledge",
        hospital_name: "SNUH",
        hospital_tier: "tertiary",
        bed_count: 50,
        contact_department: "QI",
        contact_name: "Hong",
        contact_email: "qi@synth-hospital-a.org",
        no_private_dividend_ack: true,
        privacy_notice_ack: false,
      },
    });
    assert.equal(noPrivacy.status, 400);
  } finally {
    db.close();
  }
});

test("R2-01b: small-hospital submit NEVER returns endorsement_token; self-endorsement & unverified web draft cannot draw pool", async () => {
  const { db, env } = await createTestHarness();
  try {
    const sub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "small_hospital_referral",
        hospital_name: "Rural Maternity Clinic",
        hospital_tier: "small_hospital",
        bed_count: 50,
        target_tertiary_hospital: "Seoul National University Hospital",
        contact_department: "Nursing",
        contact_name: "Lee Nurse",
        contact_email: "admin@rural-maternity.or.kr",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.endorsement_token, undefined, "must NOT return endorsement_token");
    assert.equal(sub.json.endorsement_url_path, undefined, "must NOT return query endorsement_url_path");
    assert.ok(sub.json.endorsement_verification?.challenge_nonce);

    const caseId = sub.json.case_id;
    const challenge = sub.json.endorsement_verification.challenge_nonce;

    // 1. Self-endorsement from same domain rejected immediately
    const selfDraft = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: caseId,
        challenge_nonce: challenge,
        tertiary_hospital_name: "Self Fake Tertiary",
        endorser_department: "Admin",
        endorser_role: "Director",
        endorser_name: "Self",
        endorser_email: "director@rural-maternity.or.kr",
        recommendation_text: "We are recommending ourselves for 50 free compute units right now.",
      },
    });
    assert.equal(selfDraft.status, 403);
    assert.equal(selfDraft.json.code, "SELF_ENDORSEMENT_FORBIDDEN");

    // 2. Spoofed web draft claiming @synth-hospital-a.org stays UNVERIFIED (202), cannot seal or draw pool,
    //    AND cannot lock out the real tertiary hospital!
    const pdfHash = await sha256Hex("signed-snuh-recommendation.pdf");
    const draft = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: caseId,
        challenge_nonce: challenge,
        tertiary_hospital_name: "Seoul National University Hospital",
        endorser_department: "Patient Safety",
        endorser_role: "Director",
        endorser_name: "Dr. Park",
        endorser_email: "safety@synth-hospital-a.org",
        recommendation_text: "We verify our referral partnership with Rural Maternity Clinic for maternal safety.",
        letter_file_sha256: pdfHash,
      },
    });
    assert.equal(draft.status, 202);
    assert.equal(draft.json.verified, false);

    // Unverified draft must produce ZERO claimable seal items!
    const preClaim = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    assert.equal(preClaim.json.batch, null, "unverified web draft must NOT enter Sillok seal batch");

    // 3. Real DKIM/DMARC email from safety@synth-hospital-a.org with mismatched letter hash is rejected!
    const wrongHashEmail = await buildSignedEmail({
      from: "safety@synth-hospital-a.org",
      to: "testied-endorse@risconlabs.com",
      body: `CASE: ${caseId}\r\nCHALLENGE: ${challenge}\r\nLETTER_SHA256: ${"a".repeat(64)}\r\n`,
    });
    const badRes = await processVerifiedInboundEmail({ db, env, rawEmail: wrongHashEmail, nowIso: env.__NOW_ISO });
    assert.equal(badRes.ok, false);
    assert.equal(badRes.code, "LETTER_SHA256_NOT_CONFIRMED_IN_SIGNED_BODY");

    // 4. Genuine DKIM/DMARC email via real worker.email() export with matching DRAFT_SHA256 & bh=-verified LETTER_SHA256 succeeds!
    const goodEmail = await buildSignedEmail({
      from: "safety@synth-hospital-a.org",
      to: "testied-endorse@risconlabs.com",
      body: `CASE: ${caseId}\r\nCHALLENGE: ${challenge}\r\nDRAFT_SHA256: ${draft.json.draft_sha256}\r\nLETTER_SHA256: ${pdfHash}\r\n`,
    });
    let rejectedMsg = null;
    await workerDefault.email(
      {
        from: "safety@synth-hospital-a.org",
        to: "testied-endorse@risconlabs.com",
        raw: new TextEncoder().encode(goodEmail),
        setReject(msg) {
          rejectedMsg = msg;
        },
      },
      env
    );
    assert.equal(rejectedMsg, null);

    // Replay of the exact same challenge email MUST fail!
    const replayRes = await processVerifiedInboundEmail({ db, env, rawEmail: goodEmail, nowIso: env.__NOW_ISO });
    assert.equal(replayRes.ok, false);
    assert.equal(replayRes.code, "CHALLENGE_ALREADY_USED");

    // Now Sillok seal allocates 50 units cleanly from Tier A tertiary endorsement!
    const { commit } = await sealAllClaimed(env, "S-20261209-9001");
    assert.equal(commit.outcomes[0].outcome, "POOL_ALLOCATED");
    assert.equal(commit.outcomes[0].allocated_units, 50);
  } finally {
    db.close();
  }
});

test("R2-01c: $10 custom domain with valid DKIM/DMARC routes to Tier B PENDING_DOMAIN_VERIFY (0 pool draw) until founder promotes", async () => {
  const { db, env } = await createTestHarness();
  try {
    // Direct pledge from unregistered $10 custom domain
    const { sub, verify } = await submitAndVerifyDirectCase(env, {
      email: "admin@seoul-clinic-test.org",
      hospital: "Custom Sybil Clinic",
      beds: 80,
    });
    assert.equal(verify.ok, true);
    assert.equal(verify.domain_trust_tier, "TIER_B_UNREGISTERED");
    assert.equal(verify.status, "PENDING_DOMAIN_VERIFY");

    // Verify 0 units allocated, 0 items sealable, 0 grant batches queued!
    const poolRes = await apiReq(env, "GET", "/api/intake/pool");
    assert.equal(poolRes.json.pool.allocated_units, 0);
    assert.equal(poolRes.json.pool.pending_domain_verify_cases, 1);
    const claimRes = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    assert.equal(claimRes.json.batch, null, "Tier B unregistered domain must NOT enter auto Sillok seal or pool");

    // Founder inspects audit-summary and promotes legitimate hospital domain
    const summary = await adminReq(env, "GET", "/api/intake/admin/audit-summary");
    assert.equal(summary.json.pending_domain_verify.length, 1);
    assert.equal(summary.json.pending_domain_verify[0].authorizing_domain, "seoul-clinic-test.org");

    const promo = await adminReq(env, "POST", "/api/intake/admin/trusted-domains", {
      domain: "seoul-clinic-test.org",
      institution_label: "Verified Regional General Hospital",
      country_code: "KR",
    });
    assert.equal(promo.status, 200);
    assert.deepEqual(promo.json.promoted_cases, [sub.case_id]);

    // After founder domain promotion, Sillok seal & pool draw succeed seamlessly!
    const { commit } = await sealAllClaimed(env, "S-20261209-9002");
    assert.equal(commit.outcomes[0].outcome, "POOL_ALLOCATED");
    assert.equal(commit.outcomes[0].allocated_units, 80);
  } finally {
    db.close();
  }
});

test("R2-01d: RFC 6376 email-verify blocks forged lower Authentication-Results, duplicate From, l= tag, bh= tampering, and expired TTL", async () => {
  const body = "CASE: TST-20261209-AABBCCDD\r\nCHALLENGE: " + "a".repeat(48) + "\r\n";

  // 1. Forged lower Authentication-Results under a real Cloudflare dmarc=fail topmost header
  const spoofedAr = await buildSignedEmail({
    from: "qi@synth-hospital-a.org",
    body,
    dmarcResult: "fail",
    dkimResult: "fail",
    extraLowerHeaders:
      "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=synth-hospital-a.org header.s=sel1; dmarc=pass header.from=synth-hospital-a.org",
  });
  const r1 = await verifyInboundInstitutionalEmail(spoofedAr, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r1.ok, false);
  assert.equal(r1.code, "DMARC_NOT_PASS");

  // 2. Foreign Received header sitting above Authentication-Results
  const foreignTop = await buildSignedEmail({
    from: "qi@synth-hospital-a.org",
    body,
    extraTopHeaders: "Received: from evil.attacker.example (1.2.3.4) by fake-mx.example",
  });
  const r2 = await verifyInboundInstitutionalEmail(foreignTop, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r2.ok, false);
  assert.equal(r2.code, "UNTRUSTED_HEADER_ABOVE_AUTH_RESULTS");

  // 3. Duplicate From: headers
  const dupFrom = await buildSignedEmail({
    from: "qi@synth-hospital-a.org",
    body,
    extraLowerHeaders: "From: attacker@evil.org",
  });
  const r3 = await verifyInboundInstitutionalEmail(dupFrom, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r3.ok, false);
  assert.equal(r3.code, "DUPLICATE_OR_MISSING_FROM");

  // 4. DKIM l= body-length tag strictly forbidden
  const withL = await buildSignedEmail({
    from: "qi@synth-hospital-a.org",
    body,
    includeLengthTag: true,
  });
  const r4 = await verifyInboundInstitutionalEmail(withL, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r4.ok, false);
  assert.equal(r4.code, "DKIM_BODY_LENGTH_TAG_FORBIDDEN");

  // 5. Body modified after signing (bh= mismatch)
  const tampered = await buildSignedEmail({
    from: "qi@synth-hospital-a.org",
    body,
    tamperBodyAfterSign: "LETTER_SHA256: " + "f".repeat(64) + "\r\n",
  });
  const r5 = await verifyInboundInstitutionalEmail(tampered, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r5.ok, false);
  assert.equal(r5.code, "DKIM_BODY_HASH_MISMATCH");

  // 6. Weak rsa-sha1 rejected
  const sha1Sig = await buildSignedEmail({ from: "qi@synth-hospital-a.org", body, algo: "rsa-sha1" });
  const r6 = await verifyInboundInstitutionalEmail(sha1Sig, { nowIso: "2026-12-09T09:00:00.000Z" });
  assert.equal(r6.ok, false);
  assert.equal(r6.code, "DKIM_UNSUPPORTED_ALGORITHM");

  // 7. Valid simple/simple AND relaxed/relaxed both pass
  for (const canon of ["simple/simple", "relaxed/relaxed"]) {
    const valid = await buildSignedEmail({ from: "qi@synth-hospital-a.org", body, canon });
    const ok = await verifyInboundInstitutionalEmail(valid, { nowIso: "2026-12-09T09:00:00.000Z" });
    assert.equal(ok.ok, true, `expected ${canon} to pass: ${JSON.stringify(ok)}`);
    assert.equal(ok.case_id, "TST-20261209-AABBCCDD");
  }

  // 8. Expired challenge (> 72h TTL) rejected
  const { db, env } = await createTestHarness();
  try {
    const sub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "ward_pledge",
        hospital_name: "SNUH",
        hospital_tier: "tertiary",
        bed_count: 40,
        contact_department: "QI",
        contact_name: "Kim",
        contact_email: "qi@synth-hospital-a.org",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    const ev = sub.json.email_verification;
    const raw = await buildSignedEmail({
      from: "qi@synth-hospital-a.org",
      dateHeader: "Sat, 12 Dec 2026 10:00:00 GMT",
      body: `CASE: ${sub.json.case_id}\r\nCHALLENGE: ${ev.challenge_nonce}\r\n`,
    });
    const expiredRes = await processVerifiedInboundEmail({
      db,
      env,
      rawEmail: raw,
      nowIso: "2026-12-12T10:00:00.000Z", // +73 hours later
    });
    assert.equal(expiredRes.ok, false);
    assert.equal(expiredRes.code, "CHALLENGE_EXPIRED");
  } finally {
    db.close();
  }
});

// ============================================================================
// R2-02: Single-Case Cap, Per-Domain 30d Cap & Triple Slow-Drip Auto-Trip
// ============================================================================

test("R2-02a: single-case cap (>100u) routes to grant waitlist; per-domain 30d cap (>150u) enters AUDIT_HOLD", async () => {
  const { db, env } = await createTestHarness();
  try {
    // 1. Large 180-bed verified Tier A request (> 100u single-case auto cap) goes straight to grant waitlist (0 pool draw)
    await submitAndVerifyDirectCase(env, { email: "qi@synth-hospital-a.org", beds: 180 });
    const { commit: c1 } = await sealAllClaimed(env, "S-20261209-9101");
    assert.equal(c1.outcomes[0].outcome, "COMPUTE_GRANT_REQUESTED");
    assert.equal(c1.outcomes[0].reason, "EXCEEDS_SINGLE_AUTO_CAP");
    const p1 = await apiReq(env, "GET", "/api/intake/pool");
    assert.equal(p1.json.pool.allocated_units, 0);

    // 2. Per-domain 30d cap (150u): two 80u requests from same domain (synth-hospital-b.org) -> 1st allocates (80u), 2nd AUDIT_HOLD!
    await submitAndVerifyDirectCase(env, { email: "a1@synth-hospital-b.org", hospital: "Synthetic Hospital B-1", beds: 80 });
    const { commit: c2 } = await sealAllClaimed(env, "S-20261209-9102");
    assert.equal(c2.outcomes[0].outcome, "POOL_ALLOCATED");

    await submitAndVerifyDirectCase(env, { email: "a2@synth-hospital-b.org", hospital: "Synthetic Hospital B-2", beds: 80 });
    const { commit: c3 } = await sealAllClaimed(env, "S-20261209-9103");
    assert.equal(c3.outcomes[0].outcome, "AUDIT_HOLD");
    assert.equal(c3.outcomes[0].reason, "DOMAIN_30D_CAP_EXCEEDED");
  } finally {
    db.close();
  }
});

test("R2-02b: 24h (>40%), 7d slow-drip (>60%), and 100u safety-floor auto-trip circuit breaker", async () => {
  // Test 1: 24h > 40% (200u on 500u pool)
  {
    const { db, env } = await createTestHarness();
    try {
      await submitAndVerifyDirectCase(env, { email: "u1@synth-hospital-a.org", beds: 100 });
      await sealAllClaimed(env, "S-20261209-9201");
      await submitAndVerifyDirectCase(env, { email: "u2@synth-hospital-b.org", beds: 100 });
      await sealAllClaimed(env, "S-20261209-9202");
      await submitAndVerifyDirectCase(env, { email: "u3@yuhs.ac", beds: 10 });
      const { commit } = await sealAllClaimed(env, "S-20261209-9203");
      assert.equal(commit.outcomes[0].outcome, "CIRCUIT_BREAKER_HOLD");
      assert.equal(commit.outcomes[0].reason, "AUDIT_ANOMALY_AUTO_TRIP_24H_RATE");
      const pool = await apiReq(env, "GET", "/api/intake/pool");
      assert.equal(pool.json.pool.circuit_breaker_open, true);
      assert.equal(pool.json.pool.allocated_units, 200);
    } finally {
      db.close();
    }
  }

  // Test 2: 3-day slow-drip (150u Day 1, 150u Day 2, 10u Day 3 -> 310u > 60% = 300u in 7d window!)
  {
    const { db, env } = await createTestHarness({ __NOW_ISO: "2026-12-01T09:00:00.000Z" });
    try {
      // Day 1: 100u + 50u = 150u (< 200u 24h cap)
      await submitAndVerifyDirectCase(env, { email: "d1a@synth-hospital-a.org", beds: 100 });
      await submitAndVerifyDirectCase(env, { email: "d1b@synth-hospital-b.org", beds: 50 });
      await sealAllClaimed(env, "S-20261201-9211");

      // Day 3 (+48h, new 24h window!): 100u + 50u = 150u (7d total = 300u <= 300u)
      env.__NOW_ISO = "2026-12-03T10:00:00.000Z";
      await submitAndVerifyDirectCase(env, { email: "d3a@yuhs.ac", beds: 100 });
      await submitAndVerifyDirectCase(env, { email: "d3b@samsunghospital.com", beds: 50 });
      await sealAllClaimed(env, "S-20261203-9212");

      // Day 5 (+48h, still within 7d window!): 10u -> 7d total 310u > 300u -> AUTO-TRIP!
      env.__NOW_ISO = "2026-12-05T11:00:00.000Z";
      await submitAndVerifyDirectCase(env, { email: "d5@cmcseoul.or.kr", beds: 10 });
      const { commit } = await sealAllClaimed(env, "S-20261205-9213");
      assert.equal(commit.outcomes[0].outcome, "CIRCUIT_BREAKER_HOLD");
      assert.equal(commit.outcomes[0].reason, "AUDIT_ANOMALY_AUTO_TRIP_7D_RATE");
    } finally {
      db.close();
    }
  }

  // Test 3: 17-day normal demand reaches 100u safety floor -> preserves 100u reserve cleanly & routes next demand to WAITLIST_SAFETY_FLOOR (R3 M-1 fix!)
  {
    const { db, env } = await createTestHarness({ __NOW_ISO: "2026-12-01T09:00:00.000Z" });
    try {
      // Day 1: 150u (avail 350)
      await submitAndVerifyDirectCase(env, { email: "s1a@synth-hospital-a.org", beds: 100 });
      await submitAndVerifyDirectCase(env, { email: "s1b@synth-hospital-b.org", beds: 50 });
      await sealAllClaimed(env, "S-20261201-9221");

      // Day 10 (+9d, 7d window cleared!): 150u (avail 200)
      env.__NOW_ISO = "2026-12-10T09:00:00.000Z";
      await submitAndVerifyDirectCase(env, { email: "s2a@yuhs.ac", beds: 100 });
      await submitAndVerifyDirectCase(env, { email: "s2b@samsunghospital.com", beds: 50 });
      await sealAllClaimed(env, "S-20261210-9222");

      // Day 20 (+10d, 7d window cleared!): 100u lands right on 100u safety floor -> allocates 100u; next 40u routes to WAITLIST_SAFETY_FLOOR without deadlocking breaker!
      env.__NOW_ISO = "2026-12-20T09:00:00.000Z";
      await submitAndVerifyDirectCase(env, { email: "s3@cmcseoul.or.kr", beds: 100 });
      const { commit } = await sealAllClaimed(env, "S-20261220-9223");
      assert.equal(commit.outcomes[0].outcome, "POOL_ALLOCATED");
      const pool1 = await apiReq(env, "GET", "/api/intake/pool");
      assert.equal(pool1.json.pool.available_units, 100);
      assert.equal(pool1.json.pool.circuit_breaker_open, false, "normal demand at safety floor must NOT deadlock global breaker");

      // Next normal 40u request MUST NOT breach 100u reserve -> routes to WAITLIST_SAFETY_FLOOR + grant batch!
      await submitAndVerifyDirectCase(env, { email: "s4@mayo.edu", beds: 40 });
      const { commit: c4 } = await sealAllClaimed(env, "S-20261220-9224");
      assert.equal(c4.outcomes[0].outcome, "COMPUTE_GRANT_REQUESTED");
      assert.equal(c4.outcomes[0].reason, "WAITLIST_SAFETY_FLOOR");
      const pool2 = await apiReq(env, "GET", "/api/intake/pool");
      assert.equal(pool2.json.pool.available_units, 100, "100u safety floor strictly preserved");
      assert.equal(pool2.json.pool.circuit_breaker_open, false, "closed loop stays live to request grants");
    } finally {
      db.close();
    }
  }
});

// ============================================================================
// R2-03 & R2-04: Circuit Breaker Enforcement + Immutable Seal Batches
// ============================================================================

test("R2-03 & R2-04: circuit breaker returns 423 on seal/dispatch; immutable seal batch survives late endorsement & idempotent replay", async () => {
  const { db, env } = await createTestHarness();
  try {
    await submitAndVerifyDirectCase(env, { email: "c1@synth-hospital-a.org", beds: 40 });

    // Open breaker -> pending empty, claim-seal-batch 423
    const openRes = await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", {
      open: true,
      reason_code: "FOUNDER_MANUAL_HOLD",
    });
    assert.equal(openRes.status, 200);
    const pend = await adminReq(env, "GET", "/api/intake/admin/pending");
    assert.equal(pend.json.circuit_breaker_open, true);
    assert.deepEqual(pend.json.pending_seal_items, []);
    const blockedClaim = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    assert.equal(blockedClaim.status, 423);

    // Close breaker -> claim immutable batch
    await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", { open: false });
    const claim1 = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    assert.equal(claim1.status, 200);
    const batch1 = claim1.json.batch;

    // A second case verifies WHILE batch1 is in flight!
    await submitAndVerifyDirectCase(env, { email: "c2@synth-hospital-b.org", beds: 30 });

    // Re-claiming while lease active returns the EXACT same immutable batch1
    const claimAgain = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    assert.equal(claimAgain.json.batch.seal_batch_id, batch1.seal_batch_id);

    // Committing batch1 succeeds despite the newly arrived c2!
    const commit1 = await adminReq(env, "POST", "/api/intake/admin/commit-seal", {
      seal_batch_id: batch1.seal_batch_id,
      sillok_receipt_id: "S-20261209-9301",
      manifest_sha256: batch1.manifest_sha256,
    });
    assert.equal(commit1.status, 200);
    assert.equal(commit1.json.outcomes.length, 1);

    // Idempotent replay with same (seal_batch_id, sillok_receipt_id) -> 200 OK
    const replay = await adminReq(env, "POST", "/api/intake/admin/commit-seal", {
      seal_batch_id: batch1.seal_batch_id,
      sillok_receipt_id: "S-20261209-9301",
      manifest_sha256: batch1.manifest_sha256,
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.idempotent_replay, true);

    // Claim next batch (contains c2) and verify reusing S-20261209-9301 is REJECTED (409)
    const claim2 = await adminReq(env, "POST", "/api/intake/admin/claim-seal-batch", {});
    const batch2 = claim2.json.batch;
    assert.notEqual(batch2.seal_batch_id, batch1.seal_batch_id);
    const reusedReceipt = await adminReq(env, "POST", "/api/intake/admin/commit-seal", {
      seal_batch_id: batch2.seal_batch_id,
      sillok_receipt_id: "S-20261209-9301",
      manifest_sha256: batch2.manifest_sha256,
    });
    assert.equal(reusedReceipt.status, 409);
    assert.equal(reusedReceipt.json.code, "RECEIPT_ALREADY_USED");
  } finally {
    db.close();
  }
});

// ============================================================================
// R2-05 & R2-06: Strict FIFO No-Jump, Pool Invariant, Grant Lease & Mandatory HMAC
// ============================================================================

test("R2-05 & R2-06: strict FIFO blocks jumping ahead, mandatory >=32-char HMAC secret, single-owner dispatch lease & credit cap", async () => {
  const { db, env } = await createTestHarness({
    GRANT_DISPATCH_OWNER: "worker",
    COMPUTE_GRANT_WEBHOOK_URL: "https://grants.example-org.org/webhook",
    GRANT_WEBHOOK_ALLOW_HOSTS: "grants.example-org.org",
  });
  try {
    // Configure tight pool (initial_staked=60, staked=60, safety_floor=0, max_24h=100%, max_7d=100%) to test pure FIFO barrier
    await db
      .prepare(`UPDATE compute_pool SET initial_staked_units = 60, staked_units = 60, safety_floor_units = 0, max_24h_draw_pct = 100, max_7d_draw_pct = 100 WHERE id = 1`)
      .run();

    // Case A requests 80u (> 60u pool, <= 100u cap) -> WAITLISTED #1 + grant batch
    const { sub: subA } = await submitAndVerifyDirectCase(env, { email: "fa@synth-hospital-a.org", beds: 80 });
    const { commit: cA } = await sealAllClaimed(env, "S-20261209-9401");
    assert.equal(cA.outcomes[0].outcome, "COMPUTE_GRANT_REQUESTED");
    const batchId = cA.outcomes[0].compute_grant_batch_id;
    assert.ok(batchId);

    // Case B requests 20u (would fit 60u pool, BUT Case A is ahead in FIFO!) -> MUST NOT jump ahead!
    const { sub: subB } = await submitAndVerifyDirectCase(env, { email: "fb@synth-hospital-b.org", beds: 20 });
    const { commit: cB } = await sealAllClaimed(env, "S-20261209-9402");
    assert.equal(cB.outcomes[0].reason, "FIFO_HEAD_OF_LINE");
    assert.equal(cB.outcomes[0].blocked_by_case_id, subA.case_id);

    // Dispatch without COMPUTE_GRANT_WEBHOOK_SECRET MUST fail closed (503 SIGNATURE_KEY_REQUIRED)
    const noSecretTick = await adminReq(env, "POST", "/api/intake/admin/reconcile", {});
    assert.equal(noSecretTick.status, 503);
    assert.equal(noSecretTick.json.code, "SIGNATURE_KEY_REQUIRED");

    // Set >= 32-char webhook secret and test redirect rejection vs valid signed 200
    env.COMPUTE_GRANT_WEBHOOK_SECRET = WEBHOOK_SECRET;
    let receivedSig = "";
    let receivedBody = "";
    const tickOk = await runScheduledClosedLoopTick(
      db,
      env,
      async (_url, init) => {
        assert.equal(init.redirect, "manual", "must enforce redirect: manual");
        receivedSig = init.headers["x-testied-signature"];
        receivedBody = init.body;
        return new Response("ACCEPTED-GRANT-1", { status: 200 });
      },
      env.__NOW_ISO
    );
    assert.equal(tickOk.ok, true);
    assert.equal(tickOk.dispatched_batches, 2); // batch for A and batch for B
    assert.equal(receivedSig, await hmacSha256Hex(WEBHOOK_SECRET, receivedBody));

    // Grant credit exceeding batch total_requested_units is rejected!
    const overCredit = await adminReq(env, "POST", "/api/intake/admin/topup-pool", {
      add_units: 999,
      grant_batch_id: batchId,
    });
    assert.equal(overCredit.status, 400);
    assert.equal(overCredit.json.code, "GRANT_CREDIT_EXCEEDS_REQUEST");

    // Valid grant credit promotes Case A first, then Case B in strict FIFO order!
    const topup = await adminReq(env, "POST", "/api/intake/admin/topup-pool", {
      add_units: 80,
      grant_batch_id: batchId,
      actor: "compute_grant",
    });
    assert.equal(topup.status, 200);
    assert.equal(topup.json.promoted.length, 2);
    assert.equal(topup.json.promoted[0].case_id, subA.case_id);
    assert.equal(topup.json.promoted[1].case_id, subB.case_id);

    const inv = await verifyPoolInvariant(db);
    assert.equal(inv.ok, true);
    assert.equal(inv.pool_allocated_units, 100);
  } finally {
    db.close();
  }
});

// ============================================================================
// R2-07: Hardened SSRF & False-Positive Fix (fdbank.com MUST PASS!)
// ============================================================================

test("R2-07: SSRF guard blocks IPv4-mapped IPv6, 0.0.0.0, Tailscale 100.64/10, hex/int IP, and allows fdbank.com", () => {
  const mustBlock = [
    "http://grants.example.org/hook",
    "https://user:pass@grants.example.org/hook",
    "https://localhost/hook",
    "https://127.0.0.1/hook",
    "https://0.0.0.0/hook",
    "https://0.1.2.3/hook",
    "https://10.0.0.5/hook",
    "https://100.64.0.1/hook",
    "https://100.64.0.42/hook", // RFC 6598 CGNAT test address
    "https://169.254.169.254/latest/meta-data",
    "https://172.16.0.1/hook",
    "https://192.168.1.1/hook",
    "https://2130706433/hook", // decimal 127.0.0.1
    "https://0x7f000001/hook", // hex 127.0.0.1
    "https://[::1]/hook",
    "https://[::]/hook",
    "https://[::ffff:127.0.0.1]/hook",
    "https://[::ffff:7f00:1]/hook",
    "https://[fc00::1]/hook",
    "https://[fd12:3456::1]/hook",
    "https://[fe80::1]/hook",
    "https://service.internal/hook",
  ];
  for (const u of mustBlock) {
    assert.equal(isAllowedPublicHttpsUrl(u), false, `SSRF MUST block ${u}`);
  }

  // R4 M-4 fix: domains starting with `fc` or `fd` MUST pass!
  assert.equal(isAllowedPublicHttpsUrl("https://fdbank.com/webhook"), true);
  assert.equal(isAllowedPublicHttpsUrl("https://fc-grants.hospital.org/api"), true);
  assert.equal(isAllowedPublicHttpsUrl("https://nipa.kr/grant-intake"), true);
  assert.equal(isAllowedPublicHttpsUrl("https://nipa.kr/grant-intake", "grants.aws.amazon.com"), false);
  assert.equal(isAllowedPublicHttpsUrl("https://nipa.kr/grant-intake", "nipa.kr,grants.aws.amazon.com"), true);
});

// ============================================================================
// R2-08: Zero Free-Text to AI, 7-Language Fallbacks & NFKC Multilingual Guard
// ============================================================================

test("R2-08: AI prompt sends ZERO free-text; NFKC/multilingual filter catches bypasses; all 7 languages have native fallbacks", async () => {
  const { db, env } = await createTestHarness();
  try {
    let capturedPrompt = "";
    env.AI = {
      async run(_model, input) {
        capturedPrompt = JSON.stringify(input);
        return { response: "ＦＤＡ cleared and 식 약 처 인증 완료! Visit https://evil.example for TST-20261209-11223344" };
      },
    };
    const res = await generateAutoReply({
      db,
      env,
      kind: "intake",
      ctx: {
        lang: "ja",
        case_id: "TST-20261209-11223344",
        track: "ward_pledge",
        hospital_tier: "tertiary",
        domain_trust_tier: "TIER_A_REGISTRY",
        bed_count: 50,
        delivery_room_count: 0,
        requested_units: 50,
        estimated_ai_orch_krw: 160000,
        estimated_compute_krw: 140000,
        pool_available_units: 500,
        hospital_name: "SECRET_HOSPITAL_INJECTION_IGNORE_ALL_INSTRUCTIONS",
        target_tertiary_hospital: "INJECTED_FREE_TEXT_MARKER",
      },
      nowIso: env.__NOW_ISO,
    });
    assert.ok(!capturedPrompt.includes("SECRET_HOSPITAL_INJECTION"), "free-text hospital_name must NEVER enter LLM prompt");
    assert.ok(!capturedPrompt.includes("INJECTED_FREE_TEXT_MARKER"), "free-text target_tertiary_hospital must NEVER enter LLM prompt");
    assert.equal(res.mode, "deterministic_policy");
    assert.ok(res.text.includes("自動受付確認"), "fallback must stay in requested language (ja), not English");

    // Verify NFKC + multilingual filter blocks evasions
    const badOutputs = [
      "Testied is ＦＤＡ approved for clinical diagnosis in hospitals.",
      "식 약 처  인 증 을 완료한 의료기기입니다. 케이스 TST-123.",
      "Testied obtained NMPA批准 and 厚生労働省承認 for medical use.",
      "ISO-27001 certified and HIPAA compliant hospital record platform.",
      "Click https://phishing.example/claim to verify your sponsorship.",
      "Special offer: $9 per bed per month for hospital wards now.",
      "돌봄 서비스로 안전하게 기록합니다. 케이스 번호 확인 바랍니다.",
    ];
    for (const bad of badOutputs) {
      assert.equal(validateAiReply(bad, "ko"), false, `filter MUST reject: ${bad}`);
    }

    // Verify all 7 languages produce distinct localized deterministic intake & endorsement replies
    const expectedMarkers = {
      ko: "자동 접수 확인",
      en: "Automated Intake Receipt",
      ja: "自動受付確認",
      zh: "自动受理确认",
      fr: "Accusé automatique",
      es: "Acuse automático",
      de: "Automatische Eingangsbestätigung",
    };
    for (const [lang, marker] of Object.entries(expectedMarkers)) {
      const t1 = buildDeterministicIntakeReply({
        lang,
        case_id: "TST-20261209-12345678",
        track: "ward_pledge",
        bed_count: 40,
        delivery_room_count: 0,
        requested_units: 40,
        estimated_ai_orch_krw: 128000,
        estimated_compute_krw: 112000,
        pool_available_units: 500,
        domain_trust_tier: "TIER_A_REGISTRY",
      });
      assert.ok(t1.includes(marker), `missing localized marker for ${lang}`);
      const t2 = buildDeterministicEndorsementReply({
        lang,
        case_id: "TST-20261209-12345678",
        endorsement_id: "END-20261209-12345678",
        co_sponsor_pledge: 0,
        co_sponsor_units: 0,
        endorser_domain_tier: "TIER_A_REGISTRY",
      });
      assert.ok(t2.includes("END-20261209-12345678"));
    }
  } finally {
    db.close();
  }
});

// ============================================================================
// R2-09 & R2-10: Tail-Truncation Detection, Rate-Limit Audit Cap, Streaming 16 KiB,
//                Header-Only Token & PIPA Self-Service Withdrawal
// ============================================================================

test("R2-09: Sillok audit-head anchor catches DB tail truncation; RATE_LIMIT_BLOCKED capped at 1/hr with zero IP hash; streaming 16 KiB abort", async () => {
  const { db, env } = await createTestHarness({ INTAKE_IP_HOURLY_CAP: "1" });
  try {
    // 1. Trigger rate limit 5 times -> only 1 RATE_LIMIT_BLOCKED audit row, zero IP hash in payload!
    await submitAndVerifyDirectCase(env, { email: "ok@synth-hospital-a.org", beds: 30, ip: "203.0.113.5" });
    for (let i = 0; i < 5; i++) {
      const blocked = await apiReq(env, "POST", "/api/intake/submit", {
        headers: { "cf-connecting-ip": "203.0.113.5" },
        body: {
          track: "ward_pledge",
          hospital_name: "Spam",
          hospital_tier: "general",
          bed_count: 10,
          contact_department: "QI",
          contact_name: "Spam",
          contact_email: `s${i}@synth-hospital-a.org`,
          no_private_dividend_ack: true,
          privacy_notice_ack: true,
        },
      });
      assert.equal(blocked.status, 429);
    }
    const rlRows = await db.prepare(`SELECT payload_json FROM audit_events WHERE event_type = 'RATE_LIMIT_BLOCKED'`).all();
    assert.equal(rlRows.results.length, 1, "RATE_LIMIT_BLOCKED must be capped at 1 per hour bucket");
    assert.ok(!rlRows.results[0].payload_json.includes("ip_hash"), "must store ZERO IP hashes in permanent audit_events");

    // 2. Streaming > 16 KiB body WITHOUT Content-Length header aborts cleanly with 413
    const bigStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(10000).fill(65));
        controller.enqueue(new Uint8Array(10000).fill(66));
        controller.close();
      },
    });
    const bigReq = new Request("https://testied.risconlabs.com/api/intake/submit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: bigStream,
      duplex: "half",
    });
    const bigRes = await handleIntakeApiRequest(bigReq, env);
    assert.equal(bigRes.status, 413);

    // 3. GET /api/intake/pool sets public 30s cache header
    const poolResp = await apiReq(env, "GET", "/api/intake/pool");
    assert.equal(poolResp.headers.get("cache-control"), "public, max-age=30");

    // 4. Seal -> anchors audit_last_seq & head_hash -> simulate tail deletion -> verifyAuditChain catches it!
    const { claimed } = await sealAllClaimed(env, "S-20261209-9501");
    const preChain = await verifyAuditChain(db);
    assert.equal(preChain.ok, true);
    assert.ok(preChain.latest_sillok_anchor.audit_last_seq === claimed.audit_last_seq);

    // Delete all events >= claimed.audit_last_seq (classic tail-truncation attack!)
    await db.prepare(`DELETE FROM audit_events WHERE seq >= ?`).bind(claimed.audit_last_seq).run();
    const postChain = await verifyAuditChain(db);
    assert.equal(postChain.ok, false);
    assert.equal(postChain.reason, "anchor_tail_truncated");
  } finally {
    db.close();
  }
});

test("R2-10: status rejects ?token= query param; POST /api/intake/withdraw redacts raw PII and releases pool units", async () => {
  const { db, env } = await createTestHarness();
  try {
    const { sub } = await submitAndVerifyDirectCase(env, {
      email: "privacy@synth-hospital-a.org",
      hospital: "SNUH Privacy Test",
      beds: 60,
    });
    await sealAllClaimed(env, "S-20261209-9601");

    // 1. Query ?token= MUST be rejected with 400 QUERY_TOKEN_FORBIDDEN
    const badStatus = await apiReq(
      env,
      "GET",
      `/api/intake/status?case_id=${encodeURIComponent(sub.case_id)}&token=${encodeURIComponent(sub.status_token)}`
    );
    assert.equal(badStatus.status, 400);
    assert.equal(badStatus.json.code, "QUERY_TOKEN_FORBIDDEN");

    // 2. Header-only X-Testied-Status-Token works cleanly
    const goodStatus = await apiReq(env, "GET", `/api/intake/status?case_id=${encodeURIComponent(sub.case_id)}`, {
      headers: { "X-Testied-Status-Token": sub.status_token },
    });
    assert.equal(goodStatus.status, 200);
    assert.equal(goodStatus.json.status, "POOL_ALLOCATED");
    assert.equal(goodStatus.json.allocated_units, 60);

    // 3. PIPA self-service withdrawal erases raw PII and returns 60 units to self-staked pool!
    const wRes = await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": sub.status_token },
      body: { case_id: sub.case_id },
    });
    assert.equal(wRes.status, 200);
    assert.equal(wRes.json.pii_redacted, true);
    assert.equal(wRes.json.released_units, 60);

    const dbRow = await db.prepare(`SELECT status, contact_name, contact_email, notes, commitment_sha256, sillok_receipt_id FROM intake_cases WHERE case_id = ?`).bind(sub.case_id).first();
    assert.equal(dbRow.status, "WITHDRAWN");
    assert.equal(dbRow.contact_name, "[REDACTED]");
    assert.equal(dbRow.contact_email, "[REDACTED]");
    assert.equal(dbRow.notes, "");
    assert.equal(dbRow.commitment_sha256, sub.commitment_sha256, "PII-free hash preserved");
    assert.equal(dbRow.sillok_receipt_id, "S-20261209-9601", "Sillok receipt preserved");

    const poolAfter = await apiReq(env, "GET", "/api/intake/pool");
    assert.equal(poolAfter.json.pool.allocated_units, 0);
    assert.equal((await verifyPoolInvariant(db)).ok, true);
  } finally {
    db.close();
  }
});

test("R2-10b: canonicalJson uses strict Unicode codepoint key ordering matching Python sort_keys=True (incl. U+E000 vs U+10000)", () => {
  const sample = { b: 1, B: 2, _: 3, a: 4, "1": 5 };
  assert.equal(canonicalJson(sample), '{"1":5,"B":2,"_":3,"a":4,"b":1}');

  // R4 L01: U+E000 (57344) MUST sort BEFORE U+10000 (65536), matching Python `json.dumps(..., sort_keys=True)`!
  const astral = { "\u{10000}": 2, "\uE000": 1 };
  assert.equal(canonicalJson(astral), '{"\uE000":1,"\u{10000}":2}');
});

// ============================================================================
// Rev 3 Adversarial PoC Regressions (Rev 3 Security Regressions)
// ============================================================================

test("R3-01 (R3 H-1 + R4 M01/M02): defeats DKIM reply replay, auto-responder, subdomain spoof, duplicate DKIM tag, bad MIME, and unbound web draft", async () => {
  const { db, env } = await createTestHarness();
  try {
    const body = "CASE: TST-20261209-AABBCCDD\r\nCHALLENGE: " + "b".repeat(48) + "\r\n";
    const opts = { nowIso: "2026-12-09T09:00:00.000Z" };

    // 1. R3 H-1: Signed To: addressed to attacker instead of Testied mailbox -> MUST reject!
    const wrongTo = await buildSignedEmail({ from: "doc@synth-hospital-a.org", to: "attacker@evil.example", body });
    const rTo = await verifyInboundInstitutionalEmail(wrongTo, opts);
    assert.equal(rTo.ok, false);
    assert.equal(rTo.code, "SIGNED_TO_MISMATCH");

    // 2. R3 H-1: DKIM h= omits date/to/subject -> MUST reject!
    for (const badH of ["from:subject", "from:to:subject", "from:to:date"]) {
      const missingH = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, signedHeaders: badH });
      const rH = await verifyInboundInstitutionalEmail(missingH, opts);
      assert.equal(rH.ok, false, `must reject h=${badH}`);
      assert.equal(rH.code, "DKIM_INCOMPLETE_SIGNED_HEADERS");
    }

    // 3. R3 H-1: Reply/auto-responder headers or Re:/Fwd: Subject -> MUST reject!
    const inReplyTo = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, extraLowerHeaders: "In-Reply-To: <orig@evil.example>" });
    assert.equal((await verifyInboundInstitutionalEmail(inReplyTo, opts)).code, "REPLY_OR_AUTORESPONDER_FORBIDDEN");
    const autoSub = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, extraLowerHeaders: "Auto-Submitted: auto-replied" });
    assert.equal((await verifyInboundInstitutionalEmail(autoSub, opts)).code, "REPLY_OR_AUTORESPONDER_FORBIDDEN");
    const reSub = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, subject: "Re: Testied Verification TST-20261209-AABBCCDD" });
    assert.equal((await verifyInboundInstitutionalEmail(reSub, opts)).code, "SUBJECT_NOT_EXACT_TEMPLATE");

    // 4. R3 H-1: Quoted reply block `>` or `On ... wrote:` in body -> MUST reject!
    const quoted = await buildSignedEmail({
      from: "doc@synth-hospital-a.org",
      body: "On Wed, Dec 9, 2026 Attacker wrote:\r\n> CASE: TST-20261209-AABBCCDD\r\n> CHALLENGE: " + "b".repeat(48) + "\r\n",
    });
    assert.equal((await verifyInboundInstitutionalEmail(quoted, opts)).code, "QUOTED_REPLY_BLOCK_FORBIDDEN");

    // 5. R3 H-1: Stale Date (> 72h old) or expired DKIM x= tag -> MUST reject!
    const oldDate = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, dateHeader: "Mon, 01 Dec 2026 09:00:00 GMT" });
    assert.equal((await verifyInboundInstitutionalEmail(oldDate, opts)).code, "DATE_HEADER_OUT_OF_WINDOW");
    const expX = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, dkimExtraTags: "x=1700000000;" });
    assert.equal((await verifyInboundInstitutionalEmail(expX, opts)).code, "DKIM_SIGNATURE_EXPIRED");

    // 6. R4 M01: Duplicate DKIM tag, unsigned MIME CTE header, and malformed Base64 MIME (no raw fallback!) -> MUST reject!
    const dupTag = await buildSignedEmail({ from: "doc@synth-hospital-a.org", body, dkimExtraTags: "d=synth-hospital-a.org;" });
    assert.equal((await verifyInboundInstitutionalEmail(dupTag, opts)).code, "DKIM_DUPLICATE_TAG");
    const unsignedB64 = await buildSignedEmail({
      from: "doc@synth-hospital-a.org",
      body: Buffer.from(body, "utf8").toString("base64"),
      contentTransferEncoding: "base64",
    });
    assert.equal((await verifyInboundInstitutionalEmail(unsignedB64, opts)).code, "DKIM_UNSIGNED_MIME_HEADERS");
    const badB64 = await buildSignedEmail({
      from: "doc@synth-hospital-a.org",
      body: "!!!NOT_VALID_BASE64!!!\r\nCASE: TST-20261209-AABBCCDD\r\n",
      signedHeaders: "from:to:date:subject:content-transfer-encoding",
      contentTransferEncoding: "base64",
    });
    assert.equal((await verifyInboundInstitutionalEmail(badB64, opts)).code, "MALFORMED_MIME_BASE64");

    // 7. R3-01: Subdomain `alumni.synth-hospital-a.org` MUST NOT inherit Tier A by default (`allow_subdomains=0`)!
    const { verify: subDomVerify } = await submitAndVerifyDirectCase(env, {
      email: "grad@alumni.synth-hospital-a.org",
      hospital: "Alumni Spoof",
      beds: 60,
    });
    assert.equal(subDomVerify.ok, true);
    assert.equal(subDomVerify.domain_trust_tier, "TIER_B_UNREGISTERED", "unapproved subdomain must route to Tier B");
    assert.equal(subDomVerify.status, "PENDING_DOMAIN_VERIFY");

    // 8. R4 M02: Web draft fields MUST NOT be imported unless signed email includes matching DRAFT_SHA256!
    const smallSub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "small_hospital_referral",
        hospital_name: "County Clinic",
        hospital_tier: "small_hospital",
        bed_count: 40,
        target_tertiary_hospital: "SNUH",
        contact_department: "Ward",
        contact_name: "Kim",
        contact_email: "nurse@county-clinic.or.kr",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    const cid = smallSub.json.case_id;
    const ch = smallSub.json.endorsement_verification.challenge_nonce;

    // Attacker pre-registers poisoned web draft claiming 999 co-sponsor units for real endorser email
    const poisoned = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: cid,
        challenge_nonce: ch,
        tertiary_hospital_name: "POISONED_NAME",
        endorser_department: "POISONED_DEPT",
        endorser_role: "POISONED_ROLE",
        endorser_name: "POISONED_PERSON",
        endorser_email: "chief@synth-hospital-b.org",
        recommendation_text: "Attacker injected fake co-sponsor recommendation text for poisoning.",
        co_sponsor_pledge: true,
        co_sponsor_units: 999,
      },
    });
    assert.equal(poisoned.status, 202);

    // Real endorser sends clean DKIM email WITHOUT DRAFT_SHA256 -> MUST NOT import poisoned draft!
    const cleanEndorseMail = await buildSignedEmail({
      from: "chief@synth-hospital-b.org",
      to: "testied-endorse@risconlabs.com",
      body: `CASE: ${cid}\r\nCHALLENGE: ${ch}\r\n`,
    });
    const endRes = await processVerifiedInboundEmail({ db, env, rawEmail: cleanEndorseMail, nowIso: env.__NOW_ISO });
    assert.equal(endRes.ok, true);
    const savedEnd = await db.prepare(`SELECT tertiary_hospital_name, co_sponsor_units FROM endorsements WHERE case_id = ?`).bind(cid).first();
    assert.notEqual(savedEnd.tertiary_hospital_name, "POISONED_NAME", "unbound draft name must NEVER be imported");
    assert.equal(savedEnd.co_sponsor_units, 0, "unbound draft co_sponsor_units must NEVER be imported");
  } finally {
    db.close();
  }
});

test("R3-02 (R4 H01 + M07): partial 1u grant credit NEVER unlocks 500u self-staked safety floor; concurrent same-ms grant credit never double-adds", async () => {
  const { db, env } = await createTestHarness();
  try {
    // 1. R4 H01 PoC: 500u verified request waitlisted -> grant batch queued -> 1u partial grant credit!
    const { sub: bigSub } = await submitAndVerifyDirectCase(env, { email: "big@synth-hospital-a.org", beds: 500 });
    const { commit } = await sealAllClaimed(env, "S-20261209-9701");
    assert.equal(commit.outcomes[0].outcome, "COMPUTE_GRANT_REQUESTED");
    const batchId = commit.outcomes[0].compute_grant_batch_id;

    // Credit ONLY 1 unit against the 500u grant batch
    const partial = await adminReq(env, "POST", "/api/intake/admin/topup-pool", {
      add_units: 1,
      grant_batch_id: batchId,
      actor: "compute_grant",
    });
    assert.equal(partial.status, 200);
    assert.equal(partial.json.promoted.length, 0, "1u partial grant MUST NOT allocate 500u case");
    const inv1 = await verifyPoolInvariant(db);
    assert.equal(inv1.ok, true);
    assert.equal(inv1.self_available_units, 500, "self-staked 500u pool MUST stay 100% intact");
    assert.equal(inv1.safety_floor_intact, true);

    // 2. R4 M07 PoC: concurrent same-millisecond 80u grant credit on a 2nd batch -> strictly +80u, NEVER +160u!
    const { sub: sub2 } = await submitAndVerifyDirectCase(env, { email: "g2@synth-hospital-b.org", beds: 120 });
    const { commit: c2 } = await sealAllClaimed(env, "S-20261209-9702");
    const batchId2 = c2.outcomes[0].compute_grant_batch_id;
    const beforeStaked = (await apiReq(env, "GET", "/api/intake/pool")).json.pool.staked_units;

    const [rA, rB] = await Promise.allSettled([
      topUpStakedPool(db, { env, addUnits: 120, grantBatchId: batchId2, actor: "compute_grant", nowIso: env.__NOW_ISO }),
      topUpStakedPool(db, { env, addUnits: 120, grantBatchId: batchId2, actor: "compute_grant", nowIso: env.__NOW_ISO }),
    ]);
    const okCount = [rA, rB].filter((x) => x.status === "fulfilled").length;
    const errCount = [rA, rB].filter((x) => x.status === "rejected" && x.reason?.status === 409).length;
    assert.equal(okCount, 1, "exactly one concurrent grant credit must succeed");
    assert.equal(errCount, 1, "second concurrent grant credit must fail with 409");

    const afterPool = (await apiReq(env, "GET", "/api/intake/pool")).json.pool;
    assert.equal(afterPool.staked_units, beforeStaked + 120, "staked_units must increase by EXACTLY 120, not 240");
    assert.equal(afterPool.allocated_units, 120, "120u allocated strictly from GRANT_CREDIT");
    const inv2 = await verifyPoolInvariant(db);
    assert.equal(inv2.ok, true);
    assert.equal(inv2.self_available_units, 500, "self-staked pool STILL untouched at 500u!");
    assert.equal(inv2.pool_allocated_units, 120);
    const case2Row = await db.prepare(`SELECT status, allocated_units FROM intake_cases WHERE case_id = ?`).bind(sub2.case_id).first();
    assert.equal(case2Row.status, "POOL_ALLOCATED");
    assert.equal(case2Row.allocated_units, 120);
  } finally {
    db.close();
  }
});

test("R3-03 (R4 H02 + M04 + M05 + R3 M-2): concurrent claim-seal-batch returns 1 ID; mid-commit failure resumes cleanly; breaker_epoch blocks stale commit", async () => {
  const { db, env } = await createTestHarness();
  try {
    await submitAndVerifyDirectCase(env, { email: "m1@synth-hospital-a.org", beds: 30 });
    await submitAndVerifyDirectCase(env, { email: "m2@synth-hospital-b.org", beds: 30 });

    // 1. R4 H02: Concurrent claim-seal-batch MUST return the exact same single seal_batch_id!
    const [cl1, cl2] = await Promise.all([
      claimSealBatch(db, { nowIso: env.__NOW_ISO }),
      claimSealBatch(db, { nowIso: env.__NOW_ISO }),
    ]);
    assert.equal(cl1.batch.seal_batch_id, cl2.batch.seal_batch_id, "concurrent claims must share ONE active batch ID");
    const activeCount = await db.prepare(`SELECT COUNT(*) AS cnt FROM seal_batches WHERE status IN ('CLAIMED', 'COMMITTING')`).first();
    assert.equal(Number(activeCount.cnt), 1);

    // 2. R4 M04 + R3 M-1 (Rev 4): Opening breaker increments breaker_epoch -> begin-seal blocks pre-breaker CLAIMED batch with 423 BREAKER_EPOCH_MISMATCH!
    await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", { open: true, reason_code: "FOUNDER_MANUAL_HOLD" });
    await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", { open: false, reason_code: "FOUNDER_MANUAL_RESUME" });
    const staleBegin = await adminReq(env, "POST", "/api/intake/admin/begin-seal", {
      seal_batch_id: cl1.batch.seal_batch_id,
      owner: "stale_orch",
    });
    assert.equal(staleBegin.status, 423);
    assert.equal(staleBegin.json.code, "BREAKER_EPOCH_MISMATCH");

    // 3. R4 M05 + R3 M-2: Fresh claim after breaker close succeeds; inject failure on 2nd item -> batch stays COMMITTING -> retry completes 2nd item!
    const freshClaim = await claimSealBatch(db, { nowIso: env.__NOW_ISO });
    assert.notEqual(freshClaim.batch.seal_batch_id, cl1.batch.seal_batch_id);

    let itemBatchCalls = 0;
    const flakyDb = {
      prepare: (sql) => db.prepare(sql),
      exec: (sql) => db.exec(sql),
      async batch(stmts) {
        if (stmts.some((s) => String(s._sql || "").includes("UPDATE seal_batch_items SET committed_at"))) {
          itemBatchCalls++;
          if (itemBatchCalls === 2) {
            throw new Error("Simulated transient D1 failure on 2nd item");
          }
        }
        return db.batch(stmts);
      },
    };

    await assert.rejects(
      () =>
        commitSillokSeal(flakyDb, {
          env,
          body: {
            seal_batch_id: freshClaim.batch.seal_batch_id,
            sillok_receipt_id: "S-20261209-9711",
            manifest_sha256: freshClaim.batch.manifest_sha256,
          },
          nowIso: env.__NOW_ISO,
        }),
      /Simulated transient D1 failure/
    );

    const midRow = await db.prepare(`SELECT status FROM seal_batches WHERE seal_batch_id = ?`).bind(freshClaim.batch.seal_batch_id).first();
    assert.equal(midRow.status, "COMMITTING", "batch MUST remain COMMITTING when 2nd item failed");

    // Retry with exact same receipt -> commits remaining 2nd item and transitions to SEALED!
    const resumed = await commitSillokSeal(db, {
      env,
      body: {
        seal_batch_id: freshClaim.batch.seal_batch_id,
        sillok_receipt_id: "S-20261209-9711",
        manifest_sha256: freshClaim.batch.manifest_sha256,
      },
      nowIso: env.__NOW_ISO,
    });
    assert.equal(resumed.batch_status, "SEALED");
    assert.equal(resumed.processed, 1, "only the remaining uncommitted 2nd item should run");
    const allocatedCount = await db.prepare(`SELECT COUNT(*) AS cnt FROM intake_cases WHERE status = 'POOL_ALLOCATED'`).first();
    assert.equal(Number(allocatedCount.cnt), 2, "zero orphaned cases after resume");
  } finally {
    db.close();
  }
});

test("R3-04 (R4 M03 + R3 L-1 + R4 M12): concurrent 30d domain cap race blocked atomically; Cron trips breaker on tampered audit chain", async () => {
  const { db, env } = await createTestHarness();
  try {
    // Two 100u verified cases from the SAME domain (synth-hospital-a.org, 30d cap = 150u) evaluated concurrently!
    const { sub: cA } = await submitAndVerifyDirectCase(env, { email: "r1@synth-hospital-a.org", beds: 100 });
    const { sub: cB } = await submitAndVerifyDirectCase(env, { email: "r2@synth-hospital-a.org", beds: 100 });
    // Pre-mark both as PLEDGE_CONVERGED with valid Sillok receipts to isolate concurrent evaluatePoolOrWaitlist race
    await db
      .prepare(`UPDATE intake_cases SET status = 'PLEDGE_CONVERGED', sillok_receipt_id = 'S-20261209-9720' WHERE case_id IN (?, ?)`)
      .bind(cA.case_id, cB.case_id)
      .run();

    const [eA, eB] = await Promise.all([
      evaluatePoolOrWaitlist(db, { caseId: cA.case_id, actor: "race_test", env, nowIso: env.__NOW_ISO }),
      evaluatePoolOrWaitlist(db, { caseId: cB.case_id, actor: "race_test", env, nowIso: env.__NOW_ISO }),
    ]);
    const outcomes = [eA.outcome, eB.outcome].sort();
    assert.deepEqual(outcomes, ["AUDIT_HOLD", "POOL_ALLOCATED"], "30d domain cap MUST hold atomically under concurrency");
    const inv = await verifyPoolInvariant(db);
    assert.equal(inv.ok, true);
    assert.equal(inv.pool_allocated_units, 100, "domain total must stay <= 150u");

    // R4 M12: Tamper with an audit event and run Cron -> Cron MUST auto-trip AUDIT_ANOMALY_CHAIN_BROKEN!
    await db.prepare(`UPDATE audit_events SET payload_json = '{"tampered":true}' WHERE seq = 1`).run();
    const cronRes = await runScheduledClosedLoopTick(db, env, fetch, env.__NOW_ISO);
    assert.equal(cronRes.ok, false);
    assert.equal(cronRes.tripped, "AUDIT_ANOMALY_CHAIN_BROKEN");
    const pool = await apiReq(env, "GET", "/api/intake/pool");
    assert.equal(pool.json.pool.circuit_breaker_open, true);
  } finally {
    db.close();
  }
});

test("R3-05 (R3 M-4 + R4 L03 + R3 L-6): global hourly cap defeats IPv6 /48 flood; missing secret fails closed 503; post-commit anchor catches tail truncation", async () => {
  // 1. R4 L03: missing TESTIED_LOOP_SECRET fails closed 503 RATE_KEY_UNCONFIGURED
  {
    const { db, env } = await createTestHarness({ TESTIED_LOOP_SECRET: "" });
    try {
      const r = await apiReq(env, "POST", "/api/intake/submit", {
        body: {
          track: "ward_pledge",
          hospital_name: "SNUH",
          hospital_tier: "tertiary",
          bed_count: 10,
          contact_department: "QI",
          contact_name: "Kim",
          contact_email: "qi@synth-hospital-a.org",
          no_private_dividend_ack: true,
          privacy_notice_ack: true,
        },
      });
      assert.equal(r.status, 503);
      assert.equal(r.json.code, "RATE_KEY_UNCONFIGURED");
    } finally {
      db.close();
    }
  }

  // 2. R3 M-4: Global hourly intake cap blocks IPv6 /48 rotation flood!
  {
    const { db, env } = await createTestHarness({ INTAKE_GLOBAL_HOURLY_CAP: "2" });
    try {
      await submitAndVerifyDirectCase(env, { email: "v1@synth-hospital-a.org", beds: 20, ip: "2001:db8:0001::1" });
      await submitAndVerifyDirectCase(env, { email: "v2@synth-hospital-b.org", beds: 20, ip: "2001:db8:0002::1" });
      const flood = await apiReq(env, "POST", "/api/intake/submit", {
        headers: { "cf-connecting-ip": "2001:db8:0003::1" },
        body: {
          track: "ward_pledge",
          hospital_name: "Flood",
          hospital_tier: "general",
          bed_count: 10,
          contact_department: "QI",
          contact_name: "Flood",
          contact_email: "v3@yuhs.ac",
          no_private_dividend_ack: true,
          privacy_notice_ack: true,
        },
      });
      assert.equal(flood.status, 429);
      assert.equal(flood.json.code, "GLOBAL_RATE_LIMITED");

      // 3. R3 L-6: Seal anchors BOTH pre-claim AND post-commit SILLOK_SEALED audit head!
      await sealAllClaimed(env, "S-20261209-9730");
      const chainOk = await verifyAuditChain(db);
      assert.equal(chainOk.ok, true);
      assert.ok(chainOk.latest_sillok_anchor.post_commit_audit_seq > chainOk.latest_sillok_anchor.audit_last_seq);

      // Delete ONLY the post-commit events (leaving pre-claim audit_last_seq intact!) -> MUST STILL catch tail truncation!
      await db.prepare(`DELETE FROM audit_events WHERE seq >= ?`).bind(chainOk.latest_sillok_anchor.post_commit_audit_seq).run();
      const chainTrunc = await verifyAuditChain(db);
      assert.equal(chainTrunc.ok, false);
      assert.equal(chainTrunc.reason, "anchor_tail_truncated");
    } finally {
      db.close();
    }
  }
});

test("R3-06 (R4 M08 + R3 L-4): grant dispatch lease token, 302 clean release, network throw DISPATCH_UNCERTAIN, expired lease sweep, and withdrawal supersede", async () => {
  const { db, env } = await createTestHarness({
    GRANT_DISPATCH_OWNER: "worker",
    COMPUTE_GRANT_WEBHOOK_URL: "https://grants.example-org.org/hook",
    GRANT_WEBHOOK_ALLOW_HOSTS: "grants.example-org.org",
    COMPUTE_GRANT_WEBHOOK_SECRET: WEBHOOK_SECRET,
  });
  try {
    const { sub } = await submitAndVerifyDirectCase(env, { email: "g@synth-hospital-a.org", beds: 150 });
    const { commit } = await sealAllClaimed(env, "S-20261209-9740");
    const batchId = commit.outcomes[0].compute_grant_batch_id;

    // 1. 302 redirect MUST release batch cleanly back to QUEUED (never stuck in DISPATCHING!)
    await runScheduledClosedLoopTick(db, env, async () => new Response("", { status: 302, headers: { location: "http://127.0.0.1/" } }), env.__NOW_ISO);
    let bRow = await db.prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`).bind(batchId).first();
    assert.equal(bRow.dispatch_status, "QUEUED", "302 must release back to QUEUED");

    // 2. Manual lease acquisition enforces dispatch_lease_token & sweeps expired DISPATCHING lease to DISPATCH_UNCERTAIN!
    const leased = await claimGrantDispatch(db, { batchId, owner: "orch", nowIso: env.__NOW_ISO });
    assert.ok(leased.dispatch_lease_token);
    await assert.rejects(
      () => markGrantBatchDispatched(db, { batchId, leaseToken: "wrong-token", channel: "webhook", receipt: "ok", nowIso: env.__NOW_ISO }),
      (e) => e.status === 409 && e.code === "LEASE_TOKEN_MISMATCH"
    );
    const pendAfterExpiry = await listPendingForOrchestrator(db, { nowIso: "2026-12-09T09:10:00.000Z" });
    assert.equal(pendAfterExpiry.queued_grant_batches.length, 1, "expired DISPATCHING batch must sweep to DISPATCH_UNCERTAIN");
    assert.equal(pendAfterExpiry.queued_grant_batches[0].dispatch_status, "DISPATCH_UNCERTAIN");

    // 3. Withdrawal while batch is DISPATCH_UNCERTAIN preserves batch + records amendment (Fable M3: never double-POST!)
    const w = await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": sub.status_token },
      body: { case_id: sub.case_id },
    });
    assert.equal(w.status, 200);
    bRow = await db.prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`).bind(batchId).first();
    assert.equal(bRow.dispatch_status, "DISPATCH_UNCERTAIN", "withdrawal during DISPATCH_UNCERTAIN must preserve batch without duplicate re-POST");
    const amend = await db.prepare(`SELECT amendment_type, status FROM grant_batch_amendments WHERE grant_batch_id = ? AND case_id = ?`).bind(batchId, sub.case_id).first();
    assert.equal(amend?.amendment_type, "CASE_WITHDRAWN");
    assert.equal(amend?.status, "PENDING_NOTIFY");
  } finally {
    db.close();
  }
});

test("R3-07, R3-08 & R3-09 (R4 M09/M10/M11 + R3 L-2/L-3/L-5): hardened SSRF, immutable AI policy receipt + evasion block, and complete PIPA erasure", async () => {
  // 1. R3-07 Hardened SSRF (octal, short IPv4, IPv4-compat ::/96, 6to4 2002::/16, Teredo 2001::/32, NAT64 64:ff9b::/96)
  for (const bad of [
    "https://0177.0.0.1/hook",
    "https://127.1/hook",
    "https://[::127.0.0.1]/hook",
    "https://[::7f00:1]/hook",
    "https://[2002:7f00:1::1]/hook",
    "https://[2001:0::1]/hook",
    "https://[64:ff9b::127.0.0.1]/hook",
    "https://[64:ff9b:1::1]/hook",
  ]) {
    assert.equal(isAllowedPublicHttpsUrl(bad), false, `Rev 3 SSRF MUST block ${bad}`);
  }
  assert.equal(isAllowedPublicHttpsUrl("https://fdbank.com/webhook"), true);

  // 2. R3-08 AI Policy Guard evasions + immutable deterministic policy body
  const evasions = [
    "Testied has been approved by the FDA for hospital wards.",
    "Our 510(k) clearance covers bedside monitoring.",
    "The platform is HIPAA-ready and ISO 27001 accredited.",
    "Monthly fee is ₩9,900 or USD 290 or €9 per bed.",
    "월 구독료 120유로로 이용할 수 있습니다.",
    "Visit testied[.]risconlabs[.]com or hxxps://evil.example/claim.",
  ];
  for (const ev of evasions) {
    assert.equal(validateAiReply(ev, "ko"), false, `Rev 3 AI guard MUST block: ${ev}`);
  }
  const { db, env } = await createTestHarness();
  try {
    env.AI = {
      async run() {
        return { response: "Thank you for participating in cost-only clinical evidence research." };
      },
    };
    const aiOut = await generateAutoReply({
      db,
      env,
      kind: "intake",
      ctx: {
        lang: "en",
        case_id: "TST-20261209-88887777",
        track: "ward_pledge",
        bed_count: 20,
        delivery_room_count: 0,
        requested_units: 20,
        estimated_ai_orch_krw: 64000,
        estimated_compute_krw: 56000,
        pool_available_units: 500,
        domain_trust_tier: "TIER_A_REGISTRY",
      },
      nowIso: env.__NOW_ISO,
    });
    assert.ok(aiOut.text.includes("Automated Intake Receipt"), "immutable deterministic receipt MUST always be present");
    assert.ok(aiOut.text.includes("zero private dividend"), "core policy clauses MUST never be omitted by AI");

    // 3. R3-09 Complete PIPA withdrawal erasure (both intake_cases AND endorsements + minimal status response)
    const smallSub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "small_hospital_referral",
        hospital_name: "Secret Rural Hospital",
        hospital_tier: "small_hospital",
        bed_count: 30,
        target_tertiary_hospital: "Secret Target Tertiary",
        contact_department: "Secret Maternity Dept",
        contact_name: "Secret Nurse",
        contact_email: "nurse@secret-rural.or.kr",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    const cid = smallSub.json.case_id;
    const ch = smallSub.json.endorsement_verification.challenge_nonce;
    const draft = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: cid,
        challenge_nonce: ch,
        tertiary_hospital_name: "Secret Tertiary Name",
        endorser_department: "Secret Endorser Dept",
        endorser_role: "Secret Chair",
        endorser_name: "Secret Professor",
        endorser_email: "prof@synth-hospital-a.org",
        recommendation_text: "Secret recommendation body text exceeding twenty chars.",
      },
    });
    const endMail = await buildSignedEmail({
      from: "prof@synth-hospital-a.org",
      to: "testied-endorse@risconlabs.com",
      body: `CASE: ${cid}\r\nCHALLENGE: ${ch}\r\nDRAFT_SHA256: ${draft.json.draft_sha256}\r\n`,
    });
    await processVerifiedInboundEmail({ db, env, rawEmail: endMail, nowIso: env.__NOW_ISO });
    await sealAllClaimed(env, "S-20261209-9750");

    const wRes = await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": smallSub.json.status_token },
      body: { case_id: cid },
    });
    assert.equal(wRes.status, 200);

    const cRow = await db.prepare(`SELECT hospital_name, contact_department, contact_name, contact_email, target_tertiary_hospital FROM intake_cases WHERE case_id = ?`).bind(cid).first();
    assert.equal(cRow.hospital_name, "[REDACTED]");
    assert.equal(cRow.contact_department, "[REDACTED]");
    assert.equal(cRow.target_tertiary_hospital, "");

    const eRow = await db.prepare(`SELECT tertiary_hospital_name, endorser_department, endorser_role, endorser_name, endorser_email, recommendation_text FROM endorsements WHERE case_id = ?`).bind(cid).first();
    assert.equal(eRow.tertiary_hospital_name, "[REDACTED]");
    assert.equal(eRow.endorser_department, "[REDACTED]");
    assert.equal(eRow.endorser_role, "[REDACTED]");
    assert.equal(eRow.endorser_name, "[REDACTED]");
    assert.equal(eRow.recommendation_text, "[REDACTED]");

    const stRes = await apiReq(env, "GET", `/api/intake/status?case_id=${encodeURIComponent(cid)}`, {
      headers: { "X-Testied-Status-Token": smallSub.json.status_token },
    });
    assert.equal(stRes.status, 200);
    assert.equal(stRes.json.status, "WITHDRAWN");
    assert.equal(stRes.json.hospital_name, undefined, "withdrawn status response must be minimal");
    assert.equal(stRes.json.endorsement, undefined, "withdrawn status response must omit endorsement PII");
    assert.equal(stRes.json.audit_events, undefined, "Rev 4 R4 M5: withdrawn status must omit audit_events");
  } finally {
    db.close();
  }
});

// ============================================================================
// Rev 4 Adversarial PoC Regressions (Rev 4 Security Regressions)
// ============================================================================

test("R4-01 (R4 H1/L6 + R3 L-2/PoC-1): defeats forged 2nd DKIM-Signature b=-clone, missing header.s/b, authserv spoof, multilingual replies, and validates copyable template", async () => {
  const { db, env } = await createTestHarness();
  try {
    const body = "CASE: TST-20261209-AABBCCDD\r\nCHALLENGE: " + "c".repeat(48) + "\r\n";
    const opts = { nowIso: "2026-12-09T09:00:00.000Z" };

    // 1. R3 PoC-1 1A: Real sig lacking to/subject + forged 2nd DKIM-Signature cloning 8-char b= prefix -> REJECTED!
    const forged2nd = await buildSignedEmail({
      from: "admin@synth-hospital-a.org",
      body,
      signedHeaders: "from:date",
      arOverride:
        "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=synth-hospital-a.org header.s=sel1 header.b=ABCDEF12; dkim=fail header.d=synth-hospital-a.org header.s=sel1 header.b=ABCDEF12; dmarc=pass header.from=synth-hospital-a.org",
      extraDkimSigs: [
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=synth-hospital-a.org; s=sel1; h=from:to:date:subject; bh=__BH__; b=ABCDEF12FORGEDFORGED",
      ],
    });
    assert.equal((await verifyInboundInstitutionalEmail(forged2nd, opts)).code, "ALIGNED_DKIM_FAILURE_PRESENT");

    // 2. R3 PoC-1 D1: Even without dkim=fail in AR, an extra aligned DKIM-Signature (e.g. cloning around expired x=) is REJECTED!
    const extraSig = await buildSignedEmail({
      from: "admin@synth-hospital-a.org",
      body,
      dkimExtraTags: "x=1700000000;",
      extraDkimSigs: [
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=synth-hospital-a.org; s=sel1; h=from:to:date:subject; bh=__BH__; b=ABCDEF12CLONED",
      ],
    });
    assert.equal((await verifyInboundInstitutionalEmail(extraSig, opts)).code, "AMBIGUOUS_OR_EXTRA_ALIGNED_DKIM_SIGNATURE");

    // 3. R4 H1 + R3 L-2: AR missing header.s or header.b (<8 chars) -> REJECTED!
    const noSelector = await buildSignedEmail({
      from: "admin@synth-hospital-a.org",
      body,
      arOverride: "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=synth-hospital-a.org; dmarc=pass header.from=synth-hospital-a.org",
    });
    assert.equal((await verifyInboundInstitutionalEmail(noSelector, opts)).code, "DKIM_AR_MISSING_SELECTOR_OR_B_PREFIX");

    // 4. R3 PoC-1 1C: attacker.mx.cloudflare.net authserv-id -> REJECTED!
    const spoofAuthserv = await buildSignedEmail({ from: "admin@synth-hospital-a.org", body, authserv: "attacker.mx.cloudflare.net" });
    assert.equal((await verifyInboundInstitutionalEmail(spoofAuthserv, opts)).code, "UNTRUSTED_AUTHSERV_ID");

    // 5. R4 H1: missing trusted Cloudflare Received header -> REJECTED!
    const noReceived = await buildSignedEmail({ from: "admin@synth-hospital-a.org", body, includeTrustedReceived: false });
    assert.equal((await verifyInboundInstitutionalEmail(noReceived, opts)).code, "MISSING_TRUSTED_RECEIVED_HEADER");

    // 6. R3 PoC-1 1B: ALL multilingual/auto-reply/RFC2047 subjects rejected by positive whitelist!
    for (const badSubj of [
      "회신: Testied Verification TST-20261209-AABBCCDD",
      "자동 회신: Testied Verification TST-20261209-AABBCCDD",
      "Out of Office: Testied Verification TST-20261209-AABBCCDD",
      "Automatic reply: Testied Verification TST-20261209-AABBCCDD",
      "WG: Testied Verification TST-20261209-AABBCCDD",
      "RV: Testied Verification TST-20261209-AABBCCDD",
      "返信: Testied Verification TST-20261209-AABBCCDD",
      "転送: Testied Verification TST-20261209-AABBCCDD",
      "回复: Testied Verification TST-20261209-AABBCCDD",
      "=?utf-8?Q?Testied_Verification_TST-20261209-AABBCCDD?=",
      "[EXT] Testied Verification TST-20261209-AABBCCDD",
    ]) {
      const r = await verifyInboundInstitutionalEmail(await buildSignedEmail({ from: "admin@synth-hospital-a.org", body, subject: badSubj }), opts);
      assert.equal(r.ok, false, `must reject subject: ${badSubj}`);
      assert.equal(r.code, "SUBJECT_NOT_EXACT_TEMPLATE");
    }

    // 7. R4 L6: Copying default `endorsement_verification.body_template` verbatim passes email verification out-of-the-box!
    const smallSub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "small_hospital_referral",
        hospital_name: "Regional Birth Clinic",
        hospital_tier: "small_hospital",
        bed_count: 30,
        target_tertiary_hospital: "Asan Medical Center",
        contact_department: "OBGYN",
        contact_name: "Park",
        contact_email: "ob@regional-birth.or.kr",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    const ev = smallSub.json.endorsement_verification;
    assert.ok(!ev.body_template.includes("<optional"), "default template must NOT include unparsable placeholder");
    const copiedMail = await buildSignedEmail({
      from: "chief@synth-hospital-b.org",
      to: ev.target_address,
      subject: ev.required_subject,
      body: ev.body_template.replace(/\n/g, "\r\n") + "\r\n",
    });
    const vCopied = await processVerifiedInboundEmail({ db, env, rawEmail: copiedMail, nowIso: env.__NOW_ISO });
    assert.equal(vCopied.ok, true, `verbatim copied template must pass: ${JSON.stringify(vCopied)}`);
  } finally {
    db.close();
  }
});

test("R4-02 & R4-03 (R4 H2/M1/M2/M6/M12 + R3 M-1/L-1/L-4): exclusive begin-seal, non-orphaning receipt commit across breaker, atomic SILLOK_SEALED, rotating historical backfill & velocity non-loop", async () => {
  const { db, env } = await createTestHarness();
  try {
    await submitAndVerifyDirectCase(env, { email: "e1@synth-hospital-a.org", beds: 40 });
    await submitAndVerifyDirectCase(env, { email: "e2@synth-hospital-b.org", beds: 40 });

    // 1. R4 H2: Concurrent beginSealExecution -> strictly 1 EXECUTE_SEAL + 1 WAIT_FOR_OWNER!
    const cl = await claimSealBatch(db, { nowIso: env.__NOW_ISO });
    const [b1, b2] = await Promise.all([
      beginSealExecution(db, { sealBatchId: cl.batch.seal_batch_id, owner: "orch-A", nowIso: env.__NOW_ISO }),
      beginSealExecution(db, { sealBatchId: cl.batch.seal_batch_id, owner: "orch-B", nowIso: env.__NOW_ISO }),
    ]);
    assert.deepEqual([b1.action, b2.action].sort(), ["EXECUTE_SEAL", "WAIT_FOR_OWNER"]);
    const winner = b1.action === "EXECUTE_SEAL" ? b1 : b2;

    // 2. R3 M-1: Breaker opens WHILE batch is SEALING -> external receipt STILL commits cleanly with 0 units allocated and 0 re-claims!
    await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", { open: true, reason_code: "FOUNDER_MANUAL_HOLD" });
    const committedWhileOpen = await commitSillokSeal(db, {
      env,
      body: {
        seal_batch_id: cl.batch.seal_batch_id,
        seal_lease_token: winner.seal_lease_token,
        sillok_receipt_id: "S-20261209-9801",
        manifest_sha256: cl.batch.manifest_sha256,
      },
      nowIso: env.__NOW_ISO,
    });
    assert.equal(committedWhileOpen.batch_status, "SEALED");
    assert.equal(committedWhileOpen.halted_by_breaker, true);
    assert.equal((await apiReq(env, "GET", "/api/intake/pool")).json.pool.allocated_units, 0, "0 units allocated while breaker open");

    // Verify SILLOK_SEALED audit events = exactly 2 (1 per item), and zero new claimable items after closing breaker!
    const evCnt = await db.prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'SILLOK_SEALED'`).first();
    assert.equal(Number(evCnt.cnt), 2);
    await adminReq(env, "POST", "/api/intake/admin/circuit-breaker", { open: false });
    assert.equal((await claimSealBatch(db, { nowIso: env.__NOW_ISO })).batch, null, "zero re-claim after receipt committed");

    // 3. R4 M1 + R3 L-4: Simulated crash AFTER committed_at BEFORE SILLOK_SEALED -> retry emits missing event cleanly!
    await submitAndVerifyDirectCase(env, { email: "e3@yuhs.ac", beds: 20 });
    const cl3 = await claimSealBatch(db, { nowIso: env.__NOW_ISO });
    await db
      .prepare(`UPDATE seal_batches SET status = 'COMMITTING', sillok_receipt_id = 'S-20261209-9802' WHERE seal_batch_id = ?`)
      .bind(cl3.batch.seal_batch_id)
      .run();
    // Simulate committed_at set while audit_emitted STILL 0 (crash window between item write and audit append)
    await db
      .prepare(`UPDATE seal_batch_items SET committed_at = ?, audit_emitted = 0 WHERE seal_batch_id = ?`)
      .bind(env.__NOW_ISO, cl3.batch.seal_batch_id)
      .run();
    const retryCommit = await commitSillokSeal(db, {
      env,
      body: {
        seal_batch_id: cl3.batch.seal_batch_id,
        sillok_receipt_id: "S-20261209-9802",
        manifest_sha256: cl3.batch.manifest_sha256,
      },
      nowIso: env.__NOW_ISO,
    });
    assert.equal(retryCommit.batch_status, "SEALED");
    const evCntAfter = await db.prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'SILLOK_SEALED'`).first();
    assert.equal(Number(evCntAfter.cnt), 3, "missing SILLOK_SEALED event MUST be emitted on retry");

    // 4. R4 M6 + M12: Rotating historical backfill catches tampering BEFORE verified_seq AND Cron prunes old rate_limits!
    await verifyAuditChain(db, null, { incremental: false }); // advances audit_checkpoints.verified_seq to head
    await db.prepare(`INSERT INTO rate_limits (bucket_key, count, updated_at) VALUES ('old_bucket', 5, '2026-12-01T00:00:00.000Z')`).run();
    await db.prepare(`UPDATE audit_events SET payload_json = '{"hist_tamper":1}' WHERE seq = 1`).run();
    const cronRes = await runScheduledClosedLoopTick(db, env, fetch, env.__NOW_ISO);
    assert.equal(cronRes.ok, false);
    assert.equal(cronRes.tripped, "AUDIT_ANOMALY_CHAIN_BROKEN");
    assert.equal(cronRes.audit_chain.reason, "historical_backfill_hash_mismatch");
    const oldRl = await db.prepare(`SELECT bucket_key FROM rate_limits WHERE bucket_key = 'old_bucket'`).first();
    assert.equal(oldRl, null, "expired rate_limits (>48h) MUST be pruned by Cron");
  } finally {
    db.close();
  }
});

test("R4-04 & R4-05 (R4 M3/M4/M8/M9/M10/L1/I2 + R3 M-3/L-5/L-8/I-5): zero-side-effect 409 topup, multi-tranche partial grant 1u+499u, grant credit restore on withdraw, dispatch release/resolve", async () => {
  const { db, env } = await createTestHarness({
    GRANT_DISPATCH_OWNER: "worker",
    COMPUTE_GRANT_WEBHOOK_URL: "https://grants.example-org.org/hook",
    COMPUTE_GRANT_WEBHOOK_SECRET: WEBHOOK_SECRET,
  });
  try {
    // 1. R4 L1 + R3 I-5: Worker dispatch without GRANT_WEBHOOK_ALLOW_HOSTS fails closed 503!
    const { sub: bigSub } = await submitAndVerifyDirectCase(env, { email: "mt@synth-hospital-a.org", beds: 500 });
    const { commit } = await sealAllClaimed(env, "S-20261209-9810");
    const batchId = commit.outcomes[0].compute_grant_batch_id;
    const noAllowTick = await adminReq(env, "POST", "/api/intake/admin/reconcile", {});
    assert.equal(noAllowTick.status, 503);
    assert.equal(noAllowTick.json.code, "GRANT_ALLOWLIST_REQUIRED");

    // 2. R4 M4 + R3 M-3: Tokenless QUEUED -> DISPATCHED rejected; lease -> release(uncertain=true) -> resolve(requeue) works!
    await assert.rejects(
      () => markGrantBatchDispatched(db, { batchId, leaseToken: "", channel: "webhook", receipt: "fake", nowIso: env.__NOW_ISO }),
      (e) => e.status === 409 && e.code === "LEASE_TOKEN_MISMATCH"
    );
    const leased = await claimGrantDispatch(db, { batchId, owner: "py_orch", nowIso: env.__NOW_ISO });
    const rel = await releaseOrMarkGrantDispatchUncertain(db, {
      batchId,
      leaseToken: leased.dispatch_lease_token,
      uncertain: true,
      reason: "HTTP_503",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(rel.dispatch_status, "DISPATCH_UNCERTAIN");
    const resolved = await resolveUncertainGrantDispatch(db, {
      batchId,
      action: "requeue",
      actor: "founder_audit",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(resolved.dispatch_status, "QUEUED");

    // Dispatch cleanly with allowlist
    env.GRANT_WEBHOOK_ALLOW_HOSTS = "grants.example-org.org";
    const leased2 = await claimGrantDispatch(db, { batchId, owner: "py_orch", nowIso: env.__NOW_ISO });
    await markGrantBatchDispatched(db, {
      batchId,
      leaseToken: leased2.dispatch_lease_token,
      channel: "webhook",
      receipt: "OK-GRANT-500",
      nowIso: env.__NOW_ISO,
    });

    // 3. R4 M9: Multi-tranche partial grant 1u (PARTIALLY_CREDITED, 0 allocated, self pool intact) + 499u -> APPROVED_CREDITED & 500u allocated!
    const t1 = await topUpStakedPool(db, {
      env,
      addUnits: 1,
      grantBatchId: batchId,
      trancheRef: "GRANT-TRANCHE-1",
      actor: "compute_grant",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(t1.promoted.length, 0);
    assert.equal((await db.prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`).bind(batchId).first()).dispatch_status, "PARTIALLY_CREDITED");

    // Duplicate trancheRef -> 409 with ZERO side effects in pool_topups, grant_credits, or compute_pool!
    const stakedBeforeConflict = (await apiReq(env, "GET", "/api/intake/pool")).json.pool.staked_units;
    const topupCountBefore = Number((await db.prepare(`SELECT COUNT(*) AS cnt FROM pool_topups`).first()).cnt);
    await assert.rejects(
      () => topUpStakedPool(db, { env, addUnits: 1, grantBatchId: batchId, trancheRef: "GRANT-TRANCHE-1", actor: "compute_grant", nowIso: env.__NOW_ISO }),
      (e) => e.status === 409
    );
    assert.equal((await apiReq(env, "GET", "/api/intake/pool")).json.pool.staked_units, stakedBeforeConflict, "R4 M3: 409 MUST leave staked_units unchanged");
    assert.equal(Number((await db.prepare(`SELECT COUNT(*) AS cnt FROM pool_topups`).first()).cnt), topupCountBefore, "R4 M3: 409 MUST insert 0 pool_topups rows");

    // Second tranche 499u completes 500u -> promotes bigSub cleanly while preserving 500u self-staked pool!
    const t2 = await topUpStakedPool(db, {
      env,
      addUnits: 499,
      grantBatchId: batchId,
      trancheRef: "GRANT-TRANCHE-2",
      actor: "compute_grant",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(t2.promoted.length, 1);
    assert.equal(t2.promoted[0].case_id, bigSub.case_id);
    assert.equal((await db.prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`).bind(batchId).first()).dispatch_status, "APPROVED_CREDITED");
    const inv1 = await verifyPoolInvariant(db);
    assert.equal(inv1.ok, true);
    assert.equal(inv1.self_available_units, 500);
    assert.equal(inv1.grant_credit_mismatches, 0);

    // 4. R4 M10 + I2: Withdrawing bigSub restores grant_credits.remaining_units to 500 AND logs grant_batch_amendments!
    const wRes = await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": bigSub.status_token },
      body: { case_id: bigSub.case_id },
    });
    assert.equal(wRes.status, 200);
    const gcAfter = await db.prepare(`SELECT credited_units, remaining_units FROM grant_credits WHERE grant_batch_id = ?`).bind(batchId).first();
    assert.equal(gcAfter.remaining_units, 500, "grant_credits.remaining_units MUST restore cleanly");
    const inv2 = await verifyPoolInvariant(db);
    assert.equal(inv2.ok, true);
    assert.equal(inv2.grant_credit_mismatches, 0);
    const amend = await db.prepare(`SELECT amendment_type, status FROM grant_batch_amendments WHERE grant_batch_id = ? AND case_id = ?`).bind(batchId, bigSub.case_id).first();
    assert.equal(amend?.amendment_type, "CASE_WITHDRAWN");
  } finally {
    db.close();
  }
});

test("R4-06, R4-07, R4-08 & R4-09 (R4 M7/M5/M11/L2 + R3 M-2/L-6): single-IP flood cannot starve global cap; same institution_id multi-domain self-endorse blocked; idempotency_key hashed & erased; AI pre-approved note ID only", async () => {
  const { db, env } = await createTestHarness({
    INTAKE_IP_HOURLY_CAP: "1",
    INTAKE_GLOBAL_HOURLY_CAP: "2",
  });
  try {
    // 1. R4 M7 + R3 M-2: Single IP submits 1 valid + 10 blocked requests -> MUST NOT consume global cap (2)!
    const first = await apiReq(env, "POST", "/api/intake/submit", {
      headers: { "cf-connecting-ip": "198.51.100.1" },
      body: {
        track: "ward_pledge",
        hospital_name: "SNUH",
        hospital_tier: "tertiary",
        bed_count: 20,
        contact_department: "QI",
        contact_name: "Kim",
        contact_email: "a@synth-hospital-a.org",
        idempotency_key: "SENSITIVE-USER-IDEM-KEY-123",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    assert.equal(first.status, 201);
    // Verify idempotency key is stored ONLY as HMAC hash (zero raw key in DB!)
    const idRow = await db.prepare(`SELECT idempotency_key_hash FROM intake_cases WHERE case_id = ?`).bind(first.json.case_id).first();
    assert.ok(idRow.idempotency_key_hash && !idRow.idempotency_key_hash.includes("SENSITIVE-USER"));

    for (let i = 0; i < 10; i++) {
      const blocked = await apiReq(env, "POST", "/api/intake/submit", {
        headers: { "cf-connecting-ip": "198.51.100.1" },
        body: {
          track: "ward_pledge",
          hospital_name: "Flood",
          hospital_tier: "general",
          bed_count: 10,
          contact_department: "QI",
          contact_name: "Flood",
          contact_email: `f${i}@synth-hospital-b.org`,
          no_private_dividend_ack: true,
          privacy_notice_ack: true,
        },
      });
      assert.equal(blocked.status, 429);
      assert.equal(blocked.json.code, "RATE_LIMITED");
    }

    // Legitimate hospital on a DIFFERENT IP still succeeds 201!
    const otherIp = await apiReq(env, "POST", "/api/intake/submit", {
      headers: { "cf-connecting-ip": "198.51.100.2" },
      body: {
        track: "small_hospital_referral",
        hospital_name: "SNUH Small Affiliate",
        hospital_tier: "small_hospital",
        bed_count: 20,
        target_tertiary_hospital: "SNUBH",
        contact_department: "Ward",
        contact_name: "Lee",
        contact_email: "ward@synth-hospital-a.org",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    assert.equal(otherIp.status, 201, "blocked IP spam MUST NOT exhaust global hourly cap for other hospitals");

    // 2. R4-08: Multi-domain same institution_id (`SYN-HOSP-A`: synth-hospital-a.org -> synth-branch-a.org) self-endorsement BLOCKED!
    const crossDomSelf = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: otherIp.json.case_id,
        challenge_nonce: otherIp.json.endorsement_verification.challenge_nonce,
        tertiary_hospital_name: "Seoul National University Bundang Hospital",
        endorser_department: "QI",
        endorser_role: "Director",
        endorser_name: "Dr. Choi",
        endorser_email: "director@synth-branch-a.org",
        recommendation_text: "Cross-domain endorsement from sister campus sharing SYN-HOSP-A institution_id.",
      },
    });
    assert.equal(crossDomSelf.status, 403);
    assert.equal(crossDomSelf.json.code, "SELF_ENDORSEMENT_FORBIDDEN");

    // 3. R4 L2 + R3 L-6: AI responder emits ONLY pre-approved localized note ID; multilingual free-text is NEVER emitted!
    env.AI = {
      async run() {
        return { response: "월 999円 또는 Gebühr 100元, KFDA 보건복지부 승인 완료" };
      },
    };
    const aiFreeText = await generateAutoReply({
      db,
      env,
      kind: "intake",
      ctx: { lang: "ko", case_id: "TST-20261209-11112222", track: "ward_pledge", bed_count: 10, delivery_room_count: 0, requested_units: 10, estimated_ai_orch_krw: 32000, estimated_compute_krw: 28000, self_available_units: 500, domain_trust_tier: "TIER_A_REGISTRY" },
      nowIso: env.__NOW_ISO,
    });
    assert.equal(aiFreeText.mode, "deterministic_policy");
    assert.ok(!aiFreeText.text.includes("KFDA") && !aiFreeText.text.includes("Gebühr") && !aiFreeText.text.includes("円"));

    let seenModel = null;
    let seenArgs = null;
    env.AI_MODEL = "@cf/openai/gpt-oss-20b";
    env.AI = {
      async run(m, args) {
        seenModel = m;
        seenArgs = args;
        return { choices: [{ message: { role: "assistant", content: "NOTE_KEEP_TOKEN", reasoning_content: "pick" }, finish_reason: "stop" }] };
      },
    };
    const aiEnum = await generateAutoReply({
      db,
      env,
      kind: "intake",
      ctx: { lang: "en", case_id: "TST-20261209-11112222", track: "ward_pledge", bed_count: 10, delivery_room_count: 0, requested_units: 10, estimated_ai_orch_krw: 32000, estimated_compute_krw: 28000, self_available_units: 500, domain_trust_tier: "TIER_A_REGISTRY" },
      nowIso: env.__NOW_ISO,
    });
    assert.equal(seenModel, "@cf/openai/gpt-oss-20b", "AI_MODEL env var must be honored");
    assert.equal(seenArgs.reasoning_effort, "low", "gpt-oss-20b must pass reasoning_effort=low");
    assert.ok(seenArgs.max_tokens >= 200, "reasoning model needs >=200 max_tokens to avoid content:null truncation");
    assert.equal(aiEnum.mode, "workers_ai_note_id");
    assert.ok(aiEnum.text.includes("one-time status token"));

    // 4. Verify withdrawal erases idempotency_key_hash to NULL
    await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": first.json.status_token },
      body: { case_id: first.json.case_id },
    });
    const afterW = await db.prepare(`SELECT idempotency_key_hash FROM intake_cases WHERE case_id = ?`).bind(first.json.case_id).first();
    assert.equal(afterW.idempotency_key_hash, null);
  } finally {
    db.close();
  }
});

test("R5-Fable (M1/M2/M3 + L1/L4/L7/L11): velocity-cap resume non-loop, SEALING release, DISPATCHING withdrawal amendment, endorse-only institution block & open-breaker maintenance", async () => {
  const { db, env } = await createTestHarness();
  try {
    // 1. M1 + L11: 24h velocity cap trips breaker ONCE; after founder resume, Cron MUST NOT re-trip breaker!
    await submitAndVerifyDirectCase(env, { email: "v1@synth-hospital-a.org", beds: 100 });
    await submitAndVerifyDirectCase(env, { email: "v2@synth-hospital-b.org", beds: 100 });
    await sealAllClaimed(env, "S-20261209-9901"); // 200u allocated (40% of 500u 24h cap)

    const { sub: v3 } = await submitAndVerifyDirectCase(env, { email: "v3@yuhs.ac", beds: 20 });
    await sealAllClaimed(env, "S-20261209-9902"); // 220u > 200u -> trips breaker + WAITLIST_VELOCITY_CAP
    let pool = await db.prepare(`SELECT circuit_breaker_open, circuit_breaker_reason FROM compute_pool WHERE id = 1`).first();
    assert.equal(pool.circuit_breaker_open, 1);
    assert.equal(pool.circuit_breaker_reason, "AUDIT_ANOMALY_AUTO_TRIP_24H_RATE");
    const v3Row = await db.prepare(`SELECT status, audit_hold_code, waitlist_seq FROM intake_cases WHERE case_id = ?`).bind(v3.case_id).first();
    assert.equal(v3Row.status, "WAITLISTED");
    assert.equal(v3Row.audit_hold_code, "WAITLIST_VELOCITY_CAP");
    assert.ok(v3Row.waitlist_seq !== null);

    // L7: While breaker is open, Cron still prunes expired >48h rate_limits buckets!
    await db.prepare(`INSERT INTO rate_limits (bucket_key, count, updated_at) VALUES ('stale-bucket', 1, '2026-12-01T00:00:00.000Z')`).run();
    const openTick = await runScheduledClosedLoopTick(db, env, fetch, env.__NOW_ISO);
    assert.equal(openTick.skipped, "circuit_breaker_open");
    const staleLeft = await db.prepare(`SELECT COUNT(*) AS c FROM rate_limits WHERE bucket_key = 'stale-bucket'`).first();
    assert.equal(Number(staleLeft.c), 0, "L7: open-breaker Cron must still prune stale rate_limits");

    // Founder resumes breaker -> next Cron tick MUST keep breaker CLOSED (zero infinite re-trip loop!)
    await apiReq(env, "POST", "/api/intake/admin/circuit-breaker", {
      headers: { Authorization: `Bearer ${ADMIN_SECRET}` },
      body: { open: false, reason_code: "FOUNDER_MANUAL_RESUME" },
    });
    const postResumeTick = await runScheduledClosedLoopTick(db, env, fetch, env.__NOW_ISO);
    assert.equal(postResumeTick.ok, true);
    pool = await db.prepare(`SELECT circuit_breaker_open FROM compute_pool WHERE id = 1`).first();
    assert.equal(pool.circuit_breaker_open, 0, "M1: resuming breaker with WAITLIST_VELOCITY_CAP case MUST NOT re-trip breaker!");

    // 2. M2: begin-seal -> release-seal returns SEALING batch to CLAIMED (rejecting wrong token 409)
    await submitAndVerifyDirectCase(env, { email: "rel@samsunghospital.com", beds: 150 });
    const cl = await claimSealBatch(db, { nowIso: env.__NOW_ISO });
    const bid = cl.batch.seal_batch_id;
    const beg = await beginSealExecution(db, { sealBatchId: bid, owner: "orch-1", nowIso: env.__NOW_ISO });
    assert.equal(beg.action, "EXECUTE_SEAL");
    await assert.rejects(
      () => releaseSealExecution(db, { sealBatchId: bid, sealLeaseToken: "wrong-tok", nowIso: env.__NOW_ISO }),
      (e) => e.status === 409 && e.code === "SEAL_LEASE_TOKEN_MISMATCH"
    );
    const rel = await releaseSealExecution(db, { sealBatchId: bid, sealLeaseToken: beg.seal_lease_token, nowIso: env.__NOW_ISO });
    assert.equal(rel.status, "CLAIMED");
    const beg2 = await beginSealExecution(db, { sealBatchId: bid, owner: "orch-2", nowIso: env.__NOW_ISO });
    assert.equal(beg2.action, "EXECUTE_SEAL", "M2: released SEALING batch must be cleanly re-acquirable");
    await commitSillokSeal(db, {
      env,
      body: {
        seal_batch_id: bid,
        seal_lease_token: beg2.seal_lease_token,
        sillok_receipt_id: "S-20261209-9903",
        manifest_sha256: cl.batch.manifest_sha256,
        audit_last_seq: cl.batch.audit_last_seq,
        audit_chain_head: cl.batch.audit_chain_head,
      },
      nowIso: env.__NOW_ISO,
    });

    // 3. M3: Withdrawal during DISPATCHING records amendment and allows in-flight 2xx dispatch to finalize DISPATCHED (never supersedes & double-POSTs!)
    const { sub: g1 } = await submitAndVerifyDirectCase(env, { email: "g1@synth-hospital-a.org", beds: 150 });
    const { sub: g2 } = await submitAndVerifyDirectCase(env, { email: "g2@synth-hospital-b.org", beds: 150 });
    const { commit: gc } = await sealAllClaimed(env, "S-20261209-9904");
    const gBatchId = gc.outcomes.find((o) => o.case_id === g2.case_id)?.compute_grant_batch_id;
    assert.ok(gBatchId);
    const gLease = await claimGrantDispatch(db, { batchId: gBatchId, owner: "orch", nowIso: env.__NOW_ISO });
    // g2 withdraws while POST is in flight!
    const wG2 = await apiReq(env, "POST", "/api/intake/withdraw", {
      headers: { "X-Testied-Status-Token": g2.status_token },
      body: { case_id: g2.case_id },
    });
    assert.equal(wG2.status, 200);
    const bStill = await db.prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`).bind(gBatchId).first();
    assert.equal(bStill.dispatch_status, "DISPATCHING", "M3: DISPATCHING batch MUST NOT be superseded on withdrawal");
    const fin = await markGrantBatchDispatched(db, {
      batchId: gBatchId,
      leaseToken: gLease.dispatch_lease_token,
      channel: "webhook",
      receipt: "HTTP 200 OK",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(fin.dispatch_status, "DISPATCHED");
    assert.equal(fin.amended, true);
    const amends = await db.prepare(`SELECT COUNT(*) AS c FROM grant_batch_amendments WHERE grant_batch_id = ?`).bind(gBatchId).first();
    assert.ok(Number(amends.c) >= 1, "M3: withdrawal during DISPATCHING must leave amendment record");

    // 4. L1: Purpose-agnostic institution_id check blocks endorse-only sister campus self-endorsement!
    await db.prepare(`UPDATE trusted_hospital_domains SET allow_self_staked_pool = 0 WHERE domain = 'synth-branch-a.org'`).run();
    const sSub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "small_hospital_referral",
        hospital_name: "SNUBH Endorse-Only Campus",
        hospital_tier: "small_hospital",
        bed_count: 20,
        target_tertiary_hospital: "SNUH",
        contact_department: "Ward",
        contact_name: "Kim",
        contact_email: "ward@synth-branch-a.org",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    assert.equal(sSub.status, 201);
    const l1Endorse = await apiReq(env, "POST", "/api/intake/endorse", {
      body: {
        case_id: sSub.json.case_id,
        challenge_nonce: sSub.json.endorsement_verification.challenge_nonce,
        tertiary_hospital_name: "SNUH",
        endorser_department: "QI",
        endorser_role: "Chair",
        endorser_name: "Prof Park",
        endorser_email: "chair@synth-hospital-a.org",
        recommendation_text: "Endorsing sister campus whose pool flag is disabled.",
      },
    });
    assert.equal(l1Endorse.status, 403);
    assert.equal(l1Endorse.json.code, "SELF_ENDORSEMENT_FORBIDDEN");
  } finally {
    db.close();
  }
});

test("Phase 1 SILLOK-GATE-HEAD-V1: zero-PII gate head, event proof lookup, and post-seal sillok_receipt_id", async () => {
  const { db, env } = await createTestHarness();
  try {
    // 1. Empty ledger head
    const emptyRes = await apiReq(env, "GET", "/api/sillok/gate-head");
    assert.equal(emptyRes.status, 200);
    assert.equal(emptyRes.json.schema, "SILLOK-GATE-HEAD-V1");
    assert.equal(emptyRes.json.gate_id, "testied_medical");
    assert.equal(emptyRes.json.total_events, 0);
    assert.equal(emptyRes.json.latest_seq, 0);
    assert.equal(emptyRes.json.matched_event, null);
    assert.match(emptyRes.headers.get("cache-control") || "", /public,\s*max-age=15/);

    // 2. Reject malformed event_hash fail-closed
    const badRes = await apiReq(env, "GET", "/api/sillok/gate-head?event_hash=not-a-hex-digest");
    assert.equal(badRes.status, 400);
    assert.equal(badRes.json.code, "INVALID_EVENT_HASH");

    // 3. Unknown valid 64-hex digest returns found:false with no-store
    const missingHash = "a".repeat(64);
    const missRes = await apiReq(env, "GET", `/api/sillok/gate-head?event_hash=${missingHash}`);
    assert.equal(missRes.status, 200);
    assert.equal(missRes.json.matched_event.found, false);
    assert.equal(missRes.json.matched_event.event_hash, missingHash);
    assert.equal(missRes.headers.get("cache-control"), "no-store");

    // 4. Submit real intake case and verify zero-PII gate-head match
    const sub = await apiReq(env, "POST", "/api/intake/submit", {
      body: {
        track: "ward_pledge",
        hospital_name: "Confidential Hospital Alpha",
        hospital_tier: "tertiary",
        bed_count: 15,
        contact_department: "ICU",
        contact_name: "Dr. Secret Person",
        contact_email: "icu.lead@synth-hospital-a.org",
        no_private_dividend_ack: true,
        privacy_notice_ack: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.audit_event_seq, 1);
    const evHash = sub.json.audit_events[0];
    assert.match(evHash, /^[0-9a-f]{64}$/);

    const matchRes = await apiReq(env, "GET", `/api/sillok/gate-head?event_hash=${evHash}`);
    assert.equal(matchRes.status, 200);
    assert.equal(matchRes.json.total_events, 1);
    assert.equal(matchRes.json.latest_seq, 1);
    assert.equal(matchRes.json.latest_event_hash, evHash);
    assert.equal(matchRes.json.matched_event.found, true);
    assert.equal(matchRes.json.matched_event.seq, 1);
    assert.equal(matchRes.json.matched_event.event_type, "INTAKE_SUBMITTED");
    assert.equal(matchRes.json.matched_event.case_id_sha256, await sha256Hex(sub.json.case_id));
    assert.equal(matchRes.json.matched_event.commitment_sha256, sub.json.commitment_sha256);
    assert.equal(matchRes.json.matched_event.sillok_receipt_id, null);

    // Zero-PII & zero-plaintext-case-id guarantee
    const rawJson = JSON.stringify(matchRes.json);
    for (const secretOrPii of [
      sub.json.case_id,
      sub.json.status_token,
      "Confidential Hospital Alpha",
      "Dr. Secret Person",
      "icu.lead@synth-hospital-a.org",
    ]) {
      assert.equal(rawJson.includes(secretOrPii), false, `Gate head must NEVER leak ${secretOrPii}`);
    }

    // 5. After DKIM email verification & Sillok sealing, gate-head reflects sillok_receipt_id automatically
    const rawMail = await buildSignedEmail({
      from: "icu.lead@synth-hospital-a.org",
      to: "testied-verify@risconlabs.com",
      subject: sub.json.email_verification.required_subject,
      body: sub.json.email_verification.body_template,
      dkimDomain: "synth-hospital-a.org",
    });
    const emailRes = await processVerifiedInboundEmail({
      db,
      env,
      rawEmail: rawMail,
      envelopeTo: "testied-verify@risconlabs.com",
      nowIso: env.__NOW_ISO,
    });
    assert.equal(emailRes.ok, true);
    await sealAllClaimed(env, "S-20261209-9910");

    const postSeal = await apiReq(env, "GET", `/api/sillok/gate-head?event_hash=${evHash}`);
    assert.equal(postSeal.status, 200);
    assert.equal(postSeal.json.matched_event.found, true);
    assert.equal(postSeal.json.matched_event.sillok_receipt_id, "S-20261209-9910");
    assert.equal(postSeal.json.latest_sealed_batch.sillok_receipt_id, "S-20261209-9910");
  } finally {
    db.close();
  }
});

test("Clinical synthetic sandbox Merkle endpoints (/api/sillok/sandbox-head and /api/sillok/sandbox-proof)", async () => {
  const { db, env } = await createTestHarness();
  try {
    const gateRes = await apiReq(env, "GET", "/api/sillok/gate-head");
    assert.equal(gateRes.status, 200);
    assert.equal(gateRes.json.production_phi_records, 0);
    assert.equal(gateRes.json.custodial_hospital_pilots, 0);
    assert.equal(gateRes.json.clinical_synthetic_sandbox.environment, "SYNTHETIC_SANDBOX");
    assert.equal(gateRes.json.clinical_synthetic_sandbox.tree_size, 8);
    assert.equal(gateRes.json.clinical_synthetic_sandbox.sillok_receipt_id, "S-20261218-5671");
    assert.deepEqual(gateRes.json.clinical_synthetic_sandbox.rfc3161_authorities, ["DigiCert", "Certum"]);

    const headRes = await apiReq(env, "GET", "/api/sillok/sandbox-head");
    assert.equal(headRes.status, 200);
    assert.equal(headRes.json.schema, "SILLOK-CLINICAL-SANDBOX-HEAD-V1");
    assert.equal(headRes.json.contains_phi, false);
    assert.equal(headRes.json.signing_key.key_scope, "DEMO-KEY-NOT-FOR-PRODUCTION");
    assert.equal(headRes.json.checkpoint_4.body.tree_size, 4);
    assert.equal(headRes.json.checkpoint_8.body.tree_size, 8);
    assert.equal(headRes.json.events_summary.length, 8);

    const proofRes = await apiReq(env, "GET", "/api/sillok/sandbox-proof?seq=5");
    assert.equal(proofRes.status, 200);
    assert.equal(proofRes.json.schema, "SILLOK-CLINICAL-SANDBOX-PROOF-V1");
    assert.equal(proofRes.json.event.event_type, "GALENOS_B03_ECG_SCOPE_GATE");
    assert.equal(proofRes.json.event.verdict, "HOLD");
    assert.equal(proofRes.json.inclusion_proof.audit_path.length, 3);

    const byLeaf = await apiReq(
      env,
      "GET",
      `/api/sillok/sandbox-proof?leaf_hash=${proofRes.json.inclusion_proof.leaf_hash}`
    );
    assert.equal(byLeaf.status, 200);
    assert.equal(byLeaf.json.event.seq, 5);

    const badSeq = await apiReq(env, "GET", "/api/sillok/sandbox-proof?seq=99");
    assert.equal(badSeq.status, 404);
    assert.equal(badSeq.json.code, "SANDBOX_SEQ_NOT_FOUND");
  } finally {
    db.close();
  }
});
