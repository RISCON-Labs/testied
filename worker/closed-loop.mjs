/**
 * Testied Cost-Only Compute Sponsorship & Endorsement Closed-Loop Engine (Rev 3).
 *
 * Rev 3 Hardening (closes Opus 5.5 S-20261209-3662 + Astra 6.2 S-20261209-3661):
 *   - R3-01: Defeats DKIM reply/auto-responder replay (strict signed To/Date/Subject/h=, exact
 *     domain matching by default `allow_subdomains=0`, org-level self-endorsement check, and
 *     cryptographic `DRAFT_SHA256` binding when confirming web endorsement drafts).
 *   - R3-02: Separate `pool_topups` (`UNIQUE(grant_batch_id)`) + `grant_credits` (`remaining_units`)
 *     accounting — partial grants NEVER unlock self-staked safety floor and concurrent credits
 *     NEVER double-add pool units.
 *   - R3-03: Single active `seal_batches` partial UNIQUE constraint + per-item `seal_batch_items`
 *     (`COMMITTING` -> `SEALED` only when all items commit) + `breaker_epoch` binding.
 *   - R3-04: Normal safety-floor boundary routes cleanly to `WAITLIST_SAFETY_FLOOR` without locking
 *     the global breaker; ALL 30d/24h/7d/FIFO/safety-floor invariants enforced atomically inside SQL
 *     `db.batch` `UPDATE` `WHERE` clauses; Cron runs incremental audit-chain verification.
 *   - R3-05: Global hourly intake cap (`INTAKE_GLOBAL_HOURLY_CAP`), fail-closed rate secret,
 *     paginated/incremental `verifyAuditChain` + post-commit Sillok audit anchor.
 *   - R3-06: `dispatch_lease_token` + expired lease recovery / `DISPATCH_UNCERTAIN` + supersede on
 *     `QUEUED`/`DISPATCHING` withdrawal or allocation.
 *   - R3-07: Syntax-level rejection of octal/short/non-canonical numeric hosts, IPv4-compatible IPv6
 *     `::/96`, 6to4 `2002::/16`, Teredo `2001::/32`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`.
 *   - R3-08: Immutable 7-language deterministic policy body with strict optional AI note guard.
 *   - R3-09: Complete PIPA withdrawal erasure across all free-text fields + minimal withdrawn status
 *     response + true Unicode codepoint comparator (`U+E000` < `U+10000` matching Python identically).
 */

import { generateAutoReply } from "./ai-responder.mjs";
import { verifyInboundInstitutionalEmail } from "./email-verify.mjs";
import { CLINICAL_SANDBOX_BUNDLE } from "./clinical-sandbox-data.mjs";

export const AUDIT_DOMAIN_PREFIX = "TESTIED-LOOP-V2";
export const GENESIS_PREV_HASH = "0".repeat(64);

const VALID_TRACKS = new Set([
  "ward_pledge",
  "delivery_pledge",
  "small_hospital_referral",
  "tertiary_sponsor",
]);
const VALID_TIERS = new Set(["tertiary", "general", "ltc", "clinic", "small_hospital"]);
const VALID_LANGS = new Set(["en", "ko", "fr", "es", "de", "zh", "ja"]);
const VALID_INSTITUTIONS = new Set([
  "AWS_HEALTHCARE_CREDITS",
  "AZURE_RESEARCH_HEALTH",
  "GCP_RESEARCH_CREDITS",
  "NIPA_KOREA_PUBLIC_COMPUTE",
]);
const VALID_POOL_SOURCE_CODES = new Set([
  "SELF_STAKED_INITIAL",
  "FOUNDER_TOPUP",
  "COMPUTE_GRANT_CREDITED",
  "POOL_ADJUSTMENT",
]);
const VALID_BREAKER_REASONS = new Set([
  "",
  "FOUNDER_MANUAL_HOLD",
  "FOUNDER_MANUAL_RESUME",
  "AUDIT_ANOMALY_AUTO_TRIP_24H_RATE",
  "AUDIT_ANOMALY_AUTO_TRIP_7D_RATE",
  "AUDIT_ANOMALY_AUTO_TRIP_SAFETY_FLOOR",
  "AUDIT_ANOMALY_POOL_DRIFT",
  "AUDIT_ANOMALY_CHAIN_BROKEN",
]);

const POOL_SOURCE_LABELS = Object.freeze({
  SELF_STAKED_INITIAL: "RISCON Labs self-staked compute pool (cost-only allocation, zero private dividend)",
  FOUNDER_TOPUP: "RISCON Labs founder self-staked pool replenishment",
  COMPUTE_GRANT_CREDITED: "Institutional public compute grant credited to pool",
  POOL_ADJUSTMENT: "Audited compute pool adjustment",
});

export const BLOCKED_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "naver.com",
  "daum.net",
  "hanmail.net",
  "kakao.com",
  "nate.com",
  "yahoo.com",
  "yahoo.co.jp",
  "yahoo.co.kr",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "proton.me",
  "protonmail.com",
  "tutanota.com",
  "tuta.io",
  "aol.com",
  "zoho.com",
  "yandex.com",
  "yandex.ru",
  "mail.ru",
  "qq.com",
  "163.com",
  "126.com",
  "sina.com",
  "gmx.com",
  "gmx.de",
  "web.de",
  "free.fr",
  "orange.fr",
  "mailinator.com",
  "guerrillamail.com",
  "guerrillamail.org",
  "sharklasers.com",
  "tempmail.com",
  "temp-mail.org",
  "10minutemail.com",
  "yopmail.com",
  "discard.email",
  "trashmail.com",
  "example.com",
  "example.org",
  "example.net",
  "test.com",
  "localhost",
]);

const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const CANONICAL_IPV4_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;
const NUMERIC_HOST_LABEL_RE = /^(?:0x[0-9a-f]+|\d+)$/i;
const HEX64_RE = /^[0-9a-f]{64}$/;
const SILLOK_ID_RE = /^S-\d{8}-\d{4,}$/;
const COUNTRY_RE = /^[A-Z]{2}$/;

const SMALL_HOSPITAL_MAX_BEDS = 300;
const MAX_BEDS = 20000;
const MAX_DELIVERY_ROOMS = 500;
const MAX_UNITS = 25000;
const CHALLENGE_TTL_HOURS = 72;
const SEAL_LEASE_MINUTES = 15;
const DISPATCH_LEASE_MINUTES = 5;

/**
 * True Unicode code-point string comparator (fixes UTF-16 surrogate ordering mismatch
 * between U+E000 and U+10000 so JS matches Python `sort_keys=True` across all Unicode planes).
 */
export function compareCodePoints(a, b) {
  const sa = String(a);
  const sb = String(b);
  let i = 0;
  let j = 0;
  while (i < sa.length && j < sb.length) {
    const ca = sa.codePointAt(i);
    const cb = sb.codePointAt(j);
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  return i < sa.length ? 1 : j < sb.length ? -1 : 0;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort(compareCodePoints);
  return (
    "{" +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k]))
      .join(",") +
    "}"
  );
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomHex(byteLen) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function maskEmail(email) {
  if (!email || email === "[REDACTED]") return "[REDACTED]";
  const [local, domain] = String(email).split("@");
  if (!local || !domain) return "***";
  const prefix = local.slice(0, Math.min(2, local.length));
  return `${prefix}***@${domain}`;
}

function addMsIso(baseIso, deltaMs) {
  return new Date(Date.parse(baseIso) + deltaMs).toISOString();
}

function cleanText(raw, maxLen) {
  if (typeof raw !== "string") return "";
  return raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .trim()
    .slice(0, maxLen);
}

function parseIntStrict(raw, min, max, fieldName) {
  if (raw === undefined || raw === null || raw === "") return 0;
  const n = typeof raw === "number" ? raw : Number.parseInt(String(raw), 10);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new HttpError(400, `Invalid integer for ${fieldName} (${min}..${max})`);
  }
  return n;
}

export class HttpError extends Error {
  constructor(status, message, code = "BAD_REQUEST") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function extractEmailDomain(email) {
  const lower = String(email || "").trim().toLowerCase();
  const at = lower.lastIndexOf("@");
  if (at <= 0) return "";
  return lower.slice(at + 1).replace(/\.$/, "");
}

export function isBlockedWebmailDomain(domain) {
  const d = String(domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!d || !DOMAIN_RE.test(d)) return true;
  if (BLOCKED_WEBMAIL_DOMAINS.has(d)) return true;
  if (
    d.endsWith(".local") ||
    d.endsWith(".internal") ||
    d.endsWith(".localhost") ||
    d.endsWith(".example") ||
    d.endsWith(".invalid") ||
    d.endsWith(".test")
  ) {
    return true;
  }
  for (const blocked of BLOCKED_WEBMAIL_DOMAINS) {
    if (d.endsWith("." + blocked)) return true;
  }
  return false;
}

/**
 * Look up an institutional email domain in `trusted_hospital_domains`.
 * Rev 3: Exact match by default; parent-domain matching ONLY if `allow_subdomains = 1`!
 */
export async function lookupTrustedHospitalDomain(db, domain, purpose = "pool") {
  const clean = String(domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isBlockedWebmailDomain(clean)) return null;
  const col = purpose === "endorse" ? "allow_endorse" : "allow_self_staked_pool";

  const exact = await db
    .prepare(`SELECT * FROM trusted_hospital_domains WHERE domain = ? AND ${col} = 1`)
    .bind(clean)
    .first();
  if (exact) return exact;

  const parts = clean.split(".");
  for (let i = 1; i <= parts.length - 2; i++) {
    const parent = parts.slice(i).join(".");
    const row = await db
      .prepare(`SELECT * FROM trusted_hospital_domains WHERE domain = ? AND ${col} = 1 AND allow_subdomains = 1`)
      .bind(parent)
      .first();
    if (row) return row;
  }
  return null;
}

export async function lookupInstitutionForDomain(db, domain) {
  const clean = String(domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isBlockedWebmailDomain(clean)) return null;

  const exact = await db
    .prepare(`SELECT domain, institution_id FROM trusted_hospital_domains WHERE domain = ?`)
    .bind(clean)
    .first();
  if (exact) return exact;

  const parts = clean.split(".");
  for (let i = 1; i <= parts.length - 2; i++) {
    const parent = parts.slice(i).join(".");
    const row = await db
      .prepare(`SELECT domain, institution_id FROM trusted_hospital_domains WHERE domain = ? AND allow_subdomains = 1`)
      .bind(parent)
      .first();
    if (row) return row;
  }
  return null;
}

function isSameOrganizationDomain(domainA, domainB, orgA = "", orgB = "") {
  const a = String(domainA || "").toLowerCase().replace(/\.$/, "");
  const b = String(domainB || "").toLowerCase().replace(/\.$/, "");
  if (!a || !b) return false;
  if (a === b || a.endsWith("." + b) || b.endsWith("." + a)) return true;
  if (orgA && orgB && String(orgA).toLowerCase() === String(orgB).toLowerCase()) return true;
  return false;
}

function getOrgIdentifier(trustedRow) {
  if (!trustedRow) return "";
  return String(trustedRow.institution_id || trustedRow.domain || "").trim().toLowerCase();
}

export function normalizeClientIpForRateLimit(rawIp) {
  const ip = String(rawIp || "unknown").trim().toLowerCase();
  if (!ip.includes(":")) return ip;
  const stripped = ip.replace(/^\[|\]$/g, "").split("%")[0];
  const halves = stripped.split("::");
  if (halves.length > 2) return stripped;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return stripped;
  const full = [...left, ...Array(missing).fill("0"), ...right].map((g) => g.padStart(4, "0"));
  return full.slice(0, 4).join(":") + "::/64";
}

function requireRateLimitSecret(env, scope = "general") {
  const scoped =
    scope === "rate"
      ? env?.TESTIED_RATE_HMAC_SECRET
      : scope === "email"
        ? env?.TESTIED_EMAIL_HMAC_SECRET
        : "";
  if (typeof scoped === "string" && scoped.length >= 32) return scoped;
  const secret = typeof env?.TESTIED_LOOP_SECRET === "string" ? env.TESTIED_LOOP_SECRET : "";
  if (secret.length >= 32) return secret;
  if (String(env?.ALLOW_DEV_FALLBACK_RATE_KEY || "") === "1") {
    return "testied-dev-explicit-fallback-rate-key-0123456789";
  }
  throw new HttpError(
    503,
    "TESTIED_LOOP_SECRET (>= 32 chars) must be provisioned before accepting intake traffic",
    "RATE_KEY_UNCONFIGURED"
  );
}

async function computeKeyedRateBucket(env, scope, identity, windowStr) {
  const secret = requireRateLimitSecret(env, "rate");
  const dailyKey = `${secret}:${windowStr.slice(0, 10)}`;
  const tag = (await hmacSha256Hex(dailyKey, `${scope}:${identity}`)).slice(0, 24);
  return `${scope}:${tag}:${windowStr}`;
}

async function computeKeyedEmailHash(env, tagPrefix, caseId, email) {
  const secret = requireRateLimitSecret(env, "email");
  return hmacSha256Hex(secret, `${tagPrefix}:${caseId}:${email}`);
}

function extractRawAuthorityHost(rawUrl) {
  const m = /^https:\/\/([^/?#]+)/i.exec(String(rawUrl || "").trim());
  if (!m) return "";
  let authority = m[1];
  if (authority.includes("@")) return ""; // credentials forbidden
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    return end === -1 ? "" : authority.slice(0, end + 1).toLowerCase();
  }
  const colon = authority.lastIndexOf(":");
  if (colon !== -1) authority = authority.slice(0, colon);
  return authority.toLowerCase().replace(/\.$/, "");
}

function parseIpv4Octets(host) {
  if (!CANONICAL_IPV4_RE.test(host)) return null;
  const nums = host.split(".").map((x) => Number.parseInt(x, 10));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function isNonPublicIpv4(octets) {
  const [a, b, c] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isNonPublicIpv6(rawHost) {
  const h = rawHost.replace(/^\[|\]$/g, "").toLowerCase();
  if (!h.includes(":")) return false;
  if (h === "::" || h === "::1") return true;
  if (h.startsWith("::ffff:")) return true;
  const halves = h.split("::");
  if (halves.length > 2) return true;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  if (right.length > 0 && right[right.length - 1].includes(".")) return true;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return true;
  const full = [...left, ...Array(missing).fill("0"), ...right].map((g) => Number.parseInt(g, 16));
  if (full.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return true;
  const first = full[0];
  // Unspecified ::, loopback ::1, and ALL deprecated IPv4-compatible IPv6 ::/96 (e.g. ::127.0.0.1 -> ::7f00:1)
  if (full.slice(0, 6).every((x) => x === 0)) return true;
  // IPv4-mapped ::ffff:0:0/96
  if (full.slice(0, 5).every((x) => x === 0) && full[5] === 0xffff) return true;
  // NAT64 64:ff9b::/96 and local-use NAT64 64:ff9b:1::/48
  if (full[0] === 0x0064 && full[1] === 0xff9b) return true;
  // 6to4 2002::/16 (embeds arbitrary IPv4)
  if (full[0] === 0x2002) return true;
  // Teredo 2001:0000::/32 and documentation 2001:db8::/32
  if (full[0] === 0x2001 && (full[1] === 0x0000 || full[1] === 0x0db8)) return true;
  // Unique local fc00::/7
  if ((first & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10 & deprecated site-local fec0::/10
  if ((first & 0xffc0) === 0xfe80 || (first & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((first & 0xff00) === 0xff00) return true;
  return false;
}

/**
 * Hardened public HTTPS URL validator (Rev 3: syntactic rejection of octal/short/hex numeric hosts,
 * IPv4-compatible ::/96, 6to4 2002::/16, Teredo 2001::/32, NAT64 64:ff9b::/96; allows fdbank.com).
 */
export function isAllowedPublicHttpsUrl(rawUrl, allowHostsEnv = "") {
  const rawHost = extractRawAuthorityHost(rawUrl);
  if (!rawHost) return false;

  // Reject non-canonical numeric hosts before URL normalization (e.g. 0177.0.0.1, 127.1, 0x7f000001)
  if (!rawHost.startsWith("[")) {
    const labels = rawHost.split(".");
    if (labels.every((lbl) => NUMERIC_HOST_LABEL_RE.test(lbl))) {
      if (!CANONICAL_IPV4_RE.test(rawHost)) return false;
    }
  }

  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return false;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    return false;
  }

  if (host.includes(":")) {
    if (isNonPublicIpv6(host)) return false;
  } else {
    const ipv4 = parseIpv4Octets(host);
    if (ipv4) {
      if (isNonPublicIpv4(ipv4)) return false;
    } else if (!DOMAIN_RE.test(host)) {
      return false;
    }
  }

  const allowRaw = String(allowHostsEnv || "").trim();
  if (allowRaw) {
    const allowed = new Set(
      allowRaw
        .split(",")
        .map((s) => s.trim().toLowerCase().replace(/\.$/, ""))
        .filter(Boolean)
    );
    if (!allowed.has(host)) return false;
  }
  return true;
}

export async function consumeRateLimit(db, bucketKey, maxCount, nowIso) {
  await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, count, updated_at) VALUES (?, 0, ?)
       ON CONFLICT(bucket_key) DO NOTHING`
    )
    .bind(bucketKey, nowIso)
    .run();
  const res = await db
    .prepare(
      `UPDATE rate_limits SET count = count + 1, updated_at = ?
       WHERE bucket_key = ? AND count < ?`
    )
    .bind(nowIso, bucketKey, maxCount)
    .run();
  return Number(res?.meta?.changes ?? 0) === 1;
}

export async function computeAuditEventHash({
  seq,
  prev_hash,
  event_type,
  case_id,
  actor,
  created_at,
  payload_json,
}) {
  const preimage = [
    AUDIT_DOMAIN_PREFIX,
    String(seq),
    prev_hash,
    event_type,
    case_id,
    actor,
    created_at,
    payload_json,
  ].join("\n");
  return sha256Hex(preimage);
}

export async function appendAuditEvent(db, { eventType, caseId = "", actor, payload, nowIso }) {
  const payloadJson = canonicalJson(payload ?? {});
  for (let attempt = 0; attempt < 8; attempt++) {
    const head = await db
      .prepare(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`)
      .first();
    const nextSeq = Number(head?.seq ?? 0) + 1;
    const prevHash = head?.event_hash || GENESIS_PREV_HASH;
    const eventHash = await computeAuditEventHash({
      seq: nextSeq,
      prev_hash: prevHash,
      event_type: eventType,
      case_id: caseId,
      actor,
      created_at: nowIso,
      payload_json: payloadJson,
    });
    try {
      await db
        .prepare(
          `INSERT INTO audit_events (seq, event_type, case_id, actor, payload_json, prev_hash, event_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(nextSeq, eventType, caseId, actor, payloadJson, prevHash, eventHash, nowIso)
        .run();
      return { seq: nextSeq, prev_hash: prevHash, event_hash: eventHash };
    } catch (err) {
      if (attempt === 7) throw err;
    }
  }
  throw new Error("Audit chain append retry exhausted");
}

async function fetchAuditAnchors(db, expectedAnchor) {
  const anchors = [];
  const dbAnchor = await db
    .prepare(
      `SELECT seal_batch_id, sillok_receipt_id, audit_last_seq, audit_chain_head,
              post_commit_audit_seq, post_commit_audit_hash
       FROM seal_batches
       WHERE status = 'SEALED'
       ORDER BY COALESCE(post_commit_audit_seq, audit_last_seq) DESC LIMIT 1`
    )
    .first();

  if (dbAnchor) {
    if (Number(dbAnchor.audit_last_seq) > 0) {
      anchors.push({
        source: `sillok:${dbAnchor.sillok_receipt_id}`,
        last_seq: Number(dbAnchor.audit_last_seq),
        head_hash: dbAnchor.audit_chain_head,
      });
    }
    if (Number(dbAnchor.post_commit_audit_seq) > 0 && dbAnchor.post_commit_audit_hash) {
      anchors.push({
        source: `sillok-post:${dbAnchor.sillok_receipt_id}`,
        last_seq: Number(dbAnchor.post_commit_audit_seq),
        head_hash: dbAnchor.post_commit_audit_hash,
      });
    }
  }
  if (expectedAnchor && Number(expectedAnchor.last_seq) > 0 && expectedAnchor.head_hash) {
    anchors.push({
      source: "external_anchor",
      last_seq: Number(expectedAnchor.last_seq),
      head_hash: String(expectedAnchor.head_hash),
    });
  }
  return { anchors, dbAnchor };
}

/**
 * Paginated & optionally incremental hash-chain verification (Rev 3: bounded 500-row pages
 * prevent O(N) D1 result-size exhaustion; checks pre-seal, post-commit, and external anchors).
 */
/**
 * Paginated, budget-bounded & incrementally checkpointed hash-chain verification (Rev 4).
 *   - Supports rotating historical backfill (`verifyBackfillSlice: true`) so tampering BEFORE
 *     `audit_checkpoints.verified_seq` is detected autonomously within O(1) cost per Cron tick!
 *   - In full mode (`incremental: false`), cross-checks `audit_checkpoints` against the verified chain.
 */
export async function verifyAuditChain(
  db,
  expectedAnchor = null,
  { incremental = false, pageSize = 500, maxPages = 40, verifyBackfillSlice = false } = {}
) {
  const { anchors, dbAnchor } = await fetchAuditAnchors(db, expectedAnchor);
  const cp = await db
    .prepare(`SELECT verified_seq, verified_hash, backfill_cursor_seq FROM audit_checkpoints WHERE id = 1`)
    .first();

  let cursorSeq = 0;
  let expectedPrev = GENESIS_PREV_HASH;
  let expectedSeq = 1;

  if (incremental && cp && Number(cp.verified_seq) > 0) {
    const cpRow = await db
      .prepare(`SELECT seq, event_hash FROM audit_events WHERE seq = ?`)
      .bind(cp.verified_seq)
      .first();
    if (!cpRow || cpRow.event_hash !== cp.verified_hash) {
      return {
        ok: false,
        count: 0,
        last_seq: 0,
        head_hash: GENESIS_PREV_HASH,
        broken_at_seq: Number(cp.verified_seq),
        reason: "checkpoint_truncated_or_diverged",
      };
    }
    cursorSeq = Number(cp.verified_seq);
    expectedPrev = cp.verified_hash;
    expectedSeq = cursorSeq + 1;

    // Rotating bounded historical backfill (Astra M6 + M12): re-hash 1 page of historical rows <= verified_seq!
    if (verifyBackfillSlice && Number(cp.verified_seq) >= 1) {
      const startHist = Number(cp.backfill_cursor_seq || 0) >= Number(cp.verified_seq) ? 1 : Number(cp.backfill_cursor_seq || 0) + 1;
      const endHist = Math.min(Number(cp.verified_seq), startHist + pageSize - 1);
      let prevHistHash = GENESIS_PREV_HASH;
      if (startHist > 1) {
        const priorRow = await db.prepare(`SELECT event_hash FROM audit_events WHERE seq = ?`).bind(startHist - 1).first();
        if (!priorRow) {
          return {
            ok: false,
            count: cursorSeq,
            last_seq: cursorSeq,
            head_hash: expectedPrev,
            broken_at_seq: startHist - 1,
            reason: "historical_backfill_seq_missing",
          };
        }
        prevHistHash = priorRow.event_hash;
      }
      const { results: histRows } = await db
        .prepare(
          `SELECT seq, event_type, case_id, actor, payload_json, prev_hash, event_hash, created_at
           FROM audit_events WHERE seq >= ? AND seq <= ? ORDER BY seq ASC`
        )
        .bind(startHist, endHist)
        .all();
      let expHistSeq = startHist;
      for (const hRow of histRows) {
        if (Number(hRow.seq) !== expHistSeq || hRow.prev_hash !== prevHistHash) {
          return {
            ok: false,
            count: cursorSeq,
            last_seq: cursorSeq,
            head_hash: expectedPrev,
            broken_at_seq: Number(hRow.seq),
            reason: "historical_backfill_link_mismatch",
          };
        }
        const recomputed = await computeAuditEventHash({
          seq: hRow.seq,
          prev_hash: hRow.prev_hash,
          event_type: hRow.event_type,
          case_id: hRow.case_id,
          actor: hRow.actor,
          created_at: hRow.created_at,
          payload_json: hRow.payload_json,
        });
        if (recomputed !== hRow.event_hash) {
          return {
            ok: false,
            count: cursorSeq,
            last_seq: cursorSeq,
            head_hash: expectedPrev,
            broken_at_seq: Number(hRow.seq),
            reason: "historical_backfill_hash_mismatch",
          };
        }
        prevHistHash = hRow.event_hash;
        expHistSeq++;
      }
      if (expHistSeq - 1 !== endHist) {
        return {
          ok: false,
          count: cursorSeq,
          last_seq: cursorSeq,
          head_hash: expectedPrev,
          broken_at_seq: expHistSeq,
          reason: "historical_backfill_truncated",
        };
      }
      const nextBackfillCursor = endHist >= Number(cp.verified_seq) ? 0 : endHist;
      await db
        .prepare(`UPDATE audit_checkpoints SET backfill_cursor_seq = ?, updated_at = ? WHERE id = 1`)
        .bind(nextBackfillCursor, new Date().toISOString())
        .run();
    }
  }

  let verifiedCount = cursorSeq;
  let pagesScanned = 0;
  let truncatedByBudget = false;
  let fullSawCheckpointHash = null;

  while (pagesScanned < maxPages) {
    pagesScanned++;
    const { results } = await db
      .prepare(
        `SELECT seq, event_type, case_id, actor, payload_json, prev_hash, event_hash, created_at
         FROM audit_events WHERE seq > ? ORDER BY seq ASC LIMIT ?`
      )
      .bind(cursorSeq, pageSize)
      .all();
    if (results.length === 0) break;

    for (const row of results) {
      if (Number(row.seq) !== expectedSeq) {
        return {
          ok: false,
          count: verifiedCount,
          last_seq: expectedSeq - 1,
          head_hash: expectedPrev,
          broken_at_seq: row.seq,
          reason: "seq_discontinuity",
        };
      }
      if (row.prev_hash !== expectedPrev) {
        return {
          ok: false,
          count: verifiedCount,
          last_seq: expectedSeq - 1,
          head_hash: expectedPrev,
          broken_at_seq: row.seq,
          reason: "prev_hash_mismatch",
        };
      }
      const recomputed = await computeAuditEventHash({
        seq: row.seq,
        prev_hash: row.prev_hash,
        event_type: row.event_type,
        case_id: row.case_id,
        actor: row.actor,
        created_at: row.created_at,
        payload_json: row.payload_json,
      });
      if (recomputed !== row.event_hash) {
        return {
          ok: false,
          count: verifiedCount,
          last_seq: expectedSeq - 1,
          head_hash: expectedPrev,
          broken_at_seq: row.seq,
          reason: "event_hash_mismatch",
        };
      }
      if (!incremental && cp && Number(cp.verified_seq) > 0 && Number(row.seq) === Number(cp.verified_seq)) {
        fullSawCheckpointHash = row.event_hash;
      }
      expectedPrev = row.event_hash;
      cursorSeq = Number(row.seq);
      expectedSeq++;
      verifiedCount++;
    }
    if (results.length < pageSize) break;
    if (pagesScanned >= maxPages) {
      const more = await db.prepare(`SELECT 1 AS m FROM audit_events WHERE seq > ? LIMIT 1`).bind(cursorSeq).first();
      if (more) truncatedByBudget = true;
    }
  }

  // Verify ALL anchors via direct indexed lookup first (only when not budget-truncated before anchor seq)
  for (const anchor of anchors) {
    if (truncatedByBudget && verifiedCount < anchor.last_seq) continue;
    if (verifiedCount < anchor.last_seq) {
      return {
        ok: false,
        count: verifiedCount,
        last_seq: verifiedCount,
        head_hash: expectedPrev,
        broken_at_seq: anchor.last_seq,
        reason: "anchor_tail_truncated",
        anchor_source: anchor.source,
      };
    }
    const anchorRow = await db
      .prepare(`SELECT event_hash FROM audit_events WHERE seq = ?`)
      .bind(anchor.last_seq)
      .first();
    if (!anchorRow || anchorRow.event_hash !== anchor.head_hash) {
      return {
        ok: false,
        count: verifiedCount,
        last_seq: verifiedCount,
        head_hash: expectedPrev,
        broken_at_seq: anchor.last_seq,
        reason: "anchor_hash_diverged",
        anchor_source: anchor.source,
      };
    }
  }

  // Full mode cross-checks checkpoint consistency after Sillok/external anchors (Opus L-7)
  if (!incremental && !truncatedByBudget && cp && Number(cp.verified_seq) > 0) {
    if (verifiedCount < Number(cp.verified_seq) || fullSawCheckpointHash !== cp.verified_hash) {
      return {
        ok: false,
        count: verifiedCount,
        last_seq: verifiedCount,
        head_hash: expectedPrev,
        broken_at_seq: Number(cp.verified_seq),
        reason: "checkpoint_diverged_from_full_chain",
      };
    }
  }

  if (verifiedCount > 0) {
    await db
      .prepare(
        `UPDATE audit_checkpoints SET verified_seq = ?, verified_hash = ?, updated_at = ?
         WHERE id = 1 AND verified_seq <= ?`
      )
      .bind(verifiedCount, expectedPrev, new Date().toISOString(), verifiedCount)
      .run();
  }

  return {
    ok: true,
    count: verifiedCount,
    last_seq: verifiedCount,
    head_hash: expectedPrev,
    truncated_by_budget: truncatedByBudget,
    latest_sillok_anchor: dbAnchor
      ? {
          seal_batch_id: dbAnchor.seal_batch_id,
          sillok_receipt_id: dbAnchor.sillok_receipt_id,
          audit_last_seq: Number(dbAnchor.audit_last_seq),
          audit_chain_head: dbAnchor.audit_chain_head,
          post_commit_audit_seq: dbAnchor.post_commit_audit_seq ? Number(dbAnchor.post_commit_audit_seq) : null,
          post_commit_audit_hash: dbAnchor.post_commit_audit_hash || null,
        }
      : null,
    broken_at_seq: null,
    reason: null,
  };
}

export async function getPoolAccounting(db) {
  const row = await db
    .prepare(
      `SELECT
         p.*,
         COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NULL), 0) AS topup_self,
         COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NOT NULL), 0) AS topup_grant,
         COALESCE((SELECT SUM(units) FROM pool_allocations WHERE released_at IS NULL AND credit_source = 'SELF_STAKED'), 0) AS alloc_self,
         COALESCE((SELECT SUM(units) FROM pool_allocations WHERE released_at IS NULL AND credit_source = 'GRANT_CREDIT'), 0) AS alloc_grant
       FROM compute_pool p WHERE p.id = 1`
    )
    .first();
  if (!row) {
    throw new HttpError(503, "Compute pool not initialized", "POOL_UNINITIALIZED");
  }

  const selfStaked = Number(row.initial_staked_units) + Number(row.topup_self);
  const grantCredited = Number(row.topup_grant);
  const selfAllocated = Number(row.alloc_self);
  const grantAllocated = Number(row.alloc_grant);
  const selfAvailable = selfStaked - selfAllocated - Number(row.reserved_units);

  return {
    pool: row,
    self_staked_units: selfStaked,
    grant_credited_units: grantCredited,
    self_allocated_units: selfAllocated,
    grant_allocated_units: grantAllocated,
    self_available_units: selfAvailable,
  };
}

/**
 * Rev 4 Single-SQL Snapshot Pool & Grant Invariant Check (closes Astra M8 + M10):
 *   - Evaluates ALL aggregates (pool, cases, ledger, topups, safety floor, AND per-batch grant_credits
 *     equation `credited_units = remaining_units + active_grant_allocations`) inside ONE atomic SQL query!
 */
export async function verifyPoolInvariant(db) {
  const snap = await db
    .prepare(
      `SELECT
         p.initial_staked_units,
         p.staked_units,
         p.allocated_units,
         p.reserved_units,
         p.safety_floor_units,
         COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NULL), 0) AS topup_self,
         COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NOT NULL), 0) AS topup_grant,
         COALESCE((SELECT SUM(units) FROM pool_allocations WHERE released_at IS NULL AND credit_source = 'SELF_STAKED'), 0) AS alloc_self,
         COALESCE((SELECT SUM(units) FROM pool_allocations WHERE released_at IS NULL), 0) AS alloc_all,
         COALESCE((SELECT SUM(allocated_units) FROM intake_cases WHERE status = 'POOL_ALLOCATED'), 0) AS case_alloc_sum,
         (SELECT COUNT(*) FROM grant_credits gc
          WHERE gc.credited_units != gc.remaining_units + COALESCE(
            (SELECT SUM(pa.units) FROM pool_allocations pa
             WHERE pa.grant_batch_id = gc.grant_batch_id
               AND pa.credit_source = 'GRANT_CREDIT'
               AND pa.released_at IS NULL), 0
          )) AS grant_credit_mismatches
       FROM compute_pool p WHERE p.id = 1`
    )
    .first();
  if (!snap) {
    throw new HttpError(503, "Compute pool not initialized", "POOL_UNINITIALIZED");
  }

  const selfStaked = Number(snap.initial_staked_units) + Number(snap.topup_self);
  const grantCredited = Number(snap.topup_grant);
  const selfAllocated = Number(snap.alloc_self);
  const selfAvailable = selfStaked - selfAllocated - Number(snap.reserved_units);
  const poolAlloc = Number(snap.allocated_units);
  const caseSum = Number(snap.case_alloc_sum);
  const allocSum = Number(snap.alloc_all);
  const expectedStaked = selfStaked + grantCredited;
  const grantCreditMismatches = Number(snap.grant_credit_mismatches);
  const safetyFloorIntact =
    selfAllocated === 0 ||
    Number(snap.safety_floor_units) === 0 ||
    selfAvailable >= Number(snap.safety_floor_units);

  const ok =
    caseSum === poolAlloc &&
    allocSum === poolAlloc &&
    Number(snap.staked_units) === expectedStaked &&
    safetyFloorIntact &&
    grantCreditMismatches === 0;

  return {
    ok,
    pool_staked_units: Number(snap.staked_units),
    expected_staked_units: expectedStaked,
    pool_allocated_units: poolAlloc,
    sum_cases_allocated: caseSum,
    sum_ledger_active: allocSum,
    self_staked_units: selfStaked,
    self_allocated_units: selfAllocated,
    self_available_units: selfAvailable,
    safety_floor_units: Number(snap.safety_floor_units),
    safety_floor_intact: safetyFloorIntact,
    grant_credit_mismatches: grantCreditMismatches,
  };
}

export async function getPoolRow(db) {
  const row = await db.prepare(`SELECT * FROM compute_pool WHERE id = 1`).first();
  if (!row) {
    throw new HttpError(503, "Compute pool not initialized", "POOL_UNINITIALIZED");
  }
  return row;
}

async function autoTripCircuitBreaker(db, { reasonCode, caseId = "", actor = "pool_guard", details = {}, nowIso }) {
  const safeReason = VALID_BREAKER_REASONS.has(reasonCode) ? reasonCode : "AUDIT_ANOMALY_POOL_DRIFT";
  await db
    .prepare(
      `UPDATE compute_pool
       SET circuit_breaker_open = 1,
           circuit_breaker_reason = ?,
           breaker_epoch = breaker_epoch + 1,
           updated_at = ?
       WHERE id = 1`
    )
    .bind(safeReason, nowIso)
    .run();
  const audit = await appendAuditEvent(db, {
    eventType: "AUDIT_ANOMALY_AUTO_TRIP",
    caseId,
    actor,
    payload: { reason_code: safeReason, ...details },
    nowIso,
  });
  return { tripped: true, reason_code: safeReason, audit_event_hash: audit.event_hash };
}

export async function getPublicPoolTelemetry(db) {
  const acct = await getPoolAccounting(db);
  const pool = acct.pool;
  const stats = await db
    .prepare(
      `SELECT
         COUNT(*) AS total_cases,
         SUM(CASE WHEN sillok_receipt_id IS NOT NULL THEN 1 ELSE 0 END) AS sealed_cases,
         SUM(CASE WHEN status = 'POOL_ALLOCATED' THEN 1 ELSE 0 END) AS allocated_cases,
         SUM(CASE WHEN status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED') THEN 1 ELSE 0 END) AS waitlisted_cases,
         COALESCE(SUM(CASE WHEN status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED') THEN requested_units ELSE 0 END), 0) AS waitlisted_units,
         SUM(CASE WHEN status = 'PENDING_DOMAIN_VERIFY' THEN 1 ELSE 0 END) AS pending_domain_verify_cases,
         SUM(CASE WHEN track = 'small_hospital_referral' THEN 1 ELSE 0 END) AS small_hospital_cases
       FROM intake_cases
       WHERE status != 'WITHDRAWN'`
    )
    .first();
  const endorseCount = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM endorsements WHERE withdraw_redacted_at IS NULL`)
    .first();
  const batches = await db
    .prepare(
      `SELECT
         SUM(CASE WHEN dispatch_status IN ('QUEUED', 'DISPATCHING', 'DISPATCH_UNCERTAIN') THEN 1 ELSE 0 END) AS queued,
         SUM(CASE WHEN dispatch_status IN ('DISPATCHED', 'APPROVED_CREDITED') THEN 1 ELSE 0 END) AS dispatched
       FROM compute_grant_batches`
    )
    .first();
  const chainHead = await db
    .prepare(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`)
    .first();

  const availableUnits = Math.max(0, pool.staked_units - pool.allocated_units - pool.reserved_units);
  return {
    model: "cost_only_compute_sponsorship",
    zero_private_dividend: true,
    zero_commercial_billing: true,
    staked_units: pool.staked_units,
    allocated_units: pool.allocated_units,
    reserved_units: pool.reserved_units,
    available_units: availableUnits,
    self_staked_units: acct.self_staked_units,
    self_available_units: Math.max(0, acct.self_available_units),
    safety_floor_units: pool.safety_floor_units,
    max_single_auto_units: pool.max_single_auto_units,
    unit_ai_orch_krw: pool.unit_ai_orch_krw,
    unit_compute_krw: pool.unit_compute_krw,
    delivery_room_unit_factor: pool.delivery_room_unit_factor,
    pool_source_code: pool.pool_source_code,
    pool_source_note: POOL_SOURCE_LABELS[pool.pool_source_code] || POOL_SOURCE_LABELS.SELF_STAKED_INITIAL,
    circuit_breaker_open: Boolean(pool.circuit_breaker_open),
    breaker_epoch: Number(pool.breaker_epoch),
    total_cases: Number(stats?.total_cases ?? 0),
    sealed_cases: Number(stats?.sealed_cases ?? 0),
    allocated_cases: Number(stats?.allocated_cases ?? 0),
    waitlisted_cases: Number(stats?.waitlisted_cases ?? 0),
    waitlisted_units: Number(stats?.waitlisted_units ?? 0),
    pending_domain_verify_cases: Number(stats?.pending_domain_verify_cases ?? 0),
    small_hospital_cases: Number(stats?.small_hospital_cases ?? 0),
    endorsements_collected: Number(endorseCount?.cnt ?? 0),
    grant_batches_queued: Number(batches?.queued ?? 0),
    grant_batches_dispatched: Number(batches?.dispatched ?? 0),
    audit_event_count: Number(chainHead?.seq ?? 0),
    audit_chain_head: chainHead?.event_hash || GENESIS_PREV_HASH,
    updated_at: pool.updated_at,
  };
}

export async function buildSealManifestV2({ sealBatchId, auditAnchor, items }) {
  const normalized = [...items]
    .map((x) => ({
      ai_reply_sha256: String(x.ai_reply_sha256 || ""),
      bed_count: Number(x.bed_count),
      case_id: String(x.case_id),
      commitment_sha256: String(x.commitment_sha256),
      country_code: String(x.country_code),
      delivery_room_count: Number(x.delivery_room_count),
      domain_trust_tier: String(x.domain_trust_tier || "TIER_A_REGISTRY"),
      endorsement_sha256: String(x.endorsement_sha256 || ""),
      hospital_tier: String(x.hospital_tier),
      letter_file_sha256: String(x.letter_file_sha256 || ""),
      requested_units: Number(x.requested_units),
      track: String(x.track),
    }))
    .sort((a, b) => compareCodePoints(a.case_id, b.case_id));

  const payload = {
    audit_anchor: {
      event_count: Number(auditAnchor.event_count),
      head_hash: String(auditAnchor.head_hash),
      last_seq: Number(auditAnchor.last_seq),
    },
    items: normalized,
    schema: "riscon.testied.sillok-manifest.v2",
    seal_batch_id: String(sealBatchId),
  };
  const manifestJson = canonicalJson(payload);
  const manifestSha256 = await sha256Hex(manifestJson);
  return { manifestJson, manifestSha256, normalizedItems: normalized };
}

export async function submitIntake({ db, env, body, clientIp, nowIso = new Date().toISOString() }) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "JSON object body required");
  }
  if (typeof body.website_url === "string" && body.website_url.trim().length > 0) {
    throw new HttpError(400, "Submission rejected");
  }

  // Verify rate-limit secret provisioned before any DB write (fail-closed)
  requireRateLimitSecret(env);

  const track = cleanText(body.track, 40);
  if (!VALID_TRACKS.has(track)) throw new HttpError(400, "Invalid track");
  const hospitalName = cleanText(body.hospital_name, 140);
  if (hospitalName.length < 2) throw new HttpError(400, "Hospital name is required (at least 2 characters)");
  const hospitalTier = cleanText(body.hospital_tier, 32);
  if (!VALID_TIERS.has(hospitalTier)) throw new HttpError(400, "Invalid hospital_tier");
  const countryCode = cleanText(body.country_code || "KR", 4).toUpperCase();
  if (!COUNTRY_RE.test(countryCode)) throw new HttpError(400, "Invalid ISO-2 country_code");
  const lang = VALID_LANGS.has(body.lang) ? body.lang : "ko";

  const bedCount = parseIntStrict(body.bed_count, 0, MAX_BEDS, "bed_count");
  const deliveryRoomCount = parseIntStrict(body.delivery_room_count, 0, MAX_DELIVERY_ROOMS, "delivery_room_count");

  if (track === "ward_pledge" && bedCount < 1) throw new HttpError(400, "Care Ledger pledge requires at least 1 bed");
  if (track === "delivery_pledge" && deliveryRoomCount < 1) {
    throw new HttpError(400, "Delivery Ledger pledge requires at least 1 delivery room");
  }
  if (track === "small_hospital_referral") {
    if (bedCount < 1) throw new HttpError(400, "Small-hospital referral requires at least 1 bed");
    if (bedCount > SMALL_HOSPITAL_MAX_BEDS) {
      throw new HttpError(
        400,
        `Small-hospital referral track applies up to ${SMALL_HOSPITAL_MAX_BEDS} beds; larger hospitals use direct cost-only pledge`
      );
    }
  }
  if (track === "tertiary_sponsor" && bedCount < 1 && deliveryRoomCount < 1) {
    throw new HttpError(400, "Tertiary sponsor pledge requires bed_count or delivery_room_count >= 1");
  }

  const contactDepartment = cleanText(body.contact_department, 100);
  const contactName = cleanText(body.contact_name, 80);
  const contactEmail = cleanText(body.contact_email, 200).toLowerCase();
  if (contactDepartment.length < 2) throw new HttpError(400, "Contact department is required");
  if (contactName.length < 2) throw new HttpError(400, "Contact name is required");
  if (!EMAIL_RE.test(contactEmail)) throw new HttpError(400, "Valid hospital email address is required");

  const contactDomain = extractEmailDomain(contactEmail);
  if (isBlockedWebmailDomain(contactDomain)) {
    throw new HttpError(
      400,
      "Institutional hospital email domain is required; free or disposable webmail addresses are not accepted",
      "WEBMAIL_REJECTED"
    );
  }

  const targetTertiary = cleanText(body.target_tertiary_hospital || "", 140);
  if (track === "small_hospital_referral" && targetTertiary.length < 2) {
    throw new HttpError(400, "Target tertiary hospital name is required for small-hospital referral");
  }

  const notes = cleanText(body.notes || "", 1000);
  if (body.no_private_dividend_ack !== true) {
    throw new HttpError(400, "Acknowledgement of cost-only, zero-private-dividend terms is required");
  }
  if (body.privacy_notice_ack !== true) {
    throw new HttpError(400, "Acknowledgement of PIPA privacy collection, retention, and withdrawal notice is required");
  }

  const idempotencyKey = cleanText(body.idempotency_key || "", 80) || null;
  const idempotencyKeyHash = idempotencyKey
    ? await computeKeyedEmailHash(env, "TESTIED-IDEM-V4", "global", idempotencyKey)
    : null;
  if (idempotencyKeyHash) {
    const existing = await db
      .prepare(`SELECT case_id FROM intake_cases WHERE idempotency_key_hash = ?`)
      .bind(idempotencyKeyHash)
      .first();
    if (existing) {
      throw new HttpError(
        409,
        `Duplicate submission for idempotency_key (existing case ${existing.case_id})`,
        "DUPLICATE_IDEMPOTENCY_KEY"
      );
    }
  }

  // Rev 4 (Astra M7 + Opus M-2): Enforce per-IP -> per-email -> global cap ORDER so a single blocked IP
  // NEVER burns the shared global hourly intake quota for legitimate hospitals!
  const hourStr = nowIso.slice(0, 13);
  const dayStr = nowIso.slice(0, 10);
  const ipSubnet = normalizeClientIpForRateLimit(clientIp);
  const hourBucket = await computeKeyedRateBucket(env, "intake_ip", ipSubnet, hourStr);
  const dayBucket = await computeKeyedRateBucket(env, "intake_email", contactEmail, dayStr);
  const ipMax = Number.parseInt(String(env?.INTAKE_IP_HOURLY_CAP ?? 12), 10) || 12;
  const emailMax = Number.parseInt(String(env?.INTAKE_EMAIL_DAILY_CAP ?? 5), 10) || 5;
  const globalMax = Number.parseInt(String(env?.INTAKE_GLOBAL_HOURLY_CAP ?? 120), 10) || 120;

  if (!(await consumeRateLimit(db, hourBucket, ipMax, nowIso))) {
    if (await consumeRateLimit(db, `rl_audit_once:intake_ip:${hourStr}`, 1, nowIso)) {
      await appendAuditEvent(db, {
        eventType: "RATE_LIMIT_BLOCKED",
        actor: "worker_edge",
        payload: { scope: "intake_ip", hour_bucket: hourStr },
        nowIso,
      });
    }
    throw new HttpError(429, "Too many submissions from this network; please retry later", "RATE_LIMITED");
  }
  if (!(await consumeRateLimit(db, dayBucket, emailMax, nowIso))) {
    throw new HttpError(429, "Daily submission limit reached for this contact address", "RATE_LIMITED");
  }
  if (!(await consumeRateLimit(db, `intake_global:${hourStr}`, globalMax, nowIso))) {
    if (await consumeRateLimit(db, `rl_audit_once:intake_global:${hourStr}`, 1, nowIso)) {
      await appendAuditEvent(db, {
        eventType: "RATE_LIMIT_BLOCKED",
        actor: "worker_edge",
        payload: { scope: "intake_global", hour_bucket: hourStr },
        nowIso,
      });
    }
    throw new HttpError(429, "Global hourly intake ceiling reached; please retry next hour", "GLOBAL_RATE_LIMITED");
  }

  const acct = await getPoolAccounting(db);
  const pool = acct.pool;
  const requestedUnits = bedCount + deliveryRoomCount * pool.delivery_room_unit_factor;
  if (requestedUnits < 1 || requestedUnits > MAX_UNITS) {
    throw new HttpError(400, `Requested compute units must be between 1 and ${MAX_UNITS}`);
  }
  const estimatedAiOrchKrw = requestedUnits * pool.unit_ai_orch_krw;
  const estimatedComputeKrw = requestedUnits * pool.unit_compute_krw;

  const dateStamp = nowIso.slice(0, 10).replace(/-/g, "");
  const caseId = `TST-${dateStamp}-${randomHex(4).toUpperCase()}`;
  const statusToken = randomHex(24);
  const statusTokenHash = await sha256Hex(statusToken);
  const contactEmailHash = await computeKeyedEmailHash(env, "TESTIED-EMAIL-V3", caseId, contactEmail);

  const trustedContactRow =
    track === "small_hospital_referral"
      ? null
      : await lookupTrustedHospitalDomain(db, contactDomain, "pool");
  const initialDomainTier = trustedContactRow ? "TIER_A_REGISTRY" : "TIER_B_UNREGISTERED";
  const challengeExpiresAt = addMsIso(nowIso, CHALLENGE_TTL_HOURS * 3600 * 1000);

  let verifyChallengeNonce = null;
  let verifyChallengeHash = null;
  let endorseChallengeNonce = null;
  let endorseChallengeHash = null;

  if (track === "small_hospital_referral") {
    endorseChallengeNonce = randomHex(24);
    endorseChallengeHash = await sha256Hex(endorseChallengeNonce);
  } else {
    verifyChallengeNonce = randomHex(24);
    verifyChallengeHash = await sha256Hex(verifyChallengeNonce);
  }

  const commitmentPayload = {
    schema: "riscon.testied.intake-commitment.v3",
    case_id: caseId,
    track,
    hospital_tier: hospitalTier,
    country_code: countryCode,
    bed_count: bedCount,
    delivery_room_count: deliveryRoomCount,
    requested_units: requestedUnits,
    estimated_ai_orch_krw: estimatedAiOrchKrw,
    estimated_compute_krw: estimatedComputeKrw,
    hospital_name_sha256: await computeKeyedEmailHash(env, "TESTIED-HOSP-V3", caseId, hospitalName.toLowerCase()),
    contact_email_hash: contactEmailHash,
    target_tertiary_sha256: targetTertiary
      ? await computeKeyedEmailHash(env, "TESTIED-TERT-V3", caseId, targetTertiary.toLowerCase())
      : "",
    no_private_dividend_ack: 1,
    privacy_notice_ack: 1,
    created_at: nowIso,
  };
  const commitmentSha256 = await sha256Hex(canonicalJson(commitmentPayload));

  const selfAvailable = Math.max(0, acct.self_available_units);
  const aiResult = await generateAutoReply({
    db,
    env,
    kind: "intake",
    ctx: {
      lang,
      case_id: caseId,
      track,
      hospital_tier: hospitalTier,
      domain_trust_tier: initialDomainTier,
      bed_count: bedCount,
      delivery_room_count: deliveryRoomCount,
      requested_units: requestedUnits,
      estimated_ai_orch_krw: estimatedAiOrchKrw,
      estimated_compute_krw: estimatedComputeKrw,
      self_available_units: selfAvailable,
      pool_available_units: selfAvailable,
      safety_floor_units: pool.safety_floor_units,
      max_single_auto_units: pool.max_single_auto_units,
    },
    nowIso,
  });
  const aiReplySha256 = await sha256Hex(aiResult.text);
  const initialStatus =
    track === "small_hospital_referral" ? "AWAITING_ENDORSEMENT" : "AWAITING_EMAIL_VERIFY";

  await db
    .prepare(
      `INSERT INTO intake_cases (
        case_id, track, status, hospital_name, hospital_tier, country_code,
        bed_count, delivery_room_count, requested_units,
        estimated_ai_orch_krw, estimated_compute_krw,
        contact_department, contact_name, contact_email, contact_domain, contact_email_hash,
        domain_trust_tier, authorizing_domain,
        verify_challenge_hash, verify_challenge_expires_at, verify_challenge_used,
        target_tertiary_hospital, notes, no_private_dividend_ack, privacy_notice_ack, lang,
        commitment_sha256, status_token_hash,
        endorsement_challenge_hash, endorsement_challenge_expires_at, endorsement_challenge_used,
        ai_reply_mode, ai_reply_model, ai_reply_text, ai_reply_sha256,
        idempotency_key_hash, created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?,
        ?, ?, 0,
        ?, ?, 1, 1, ?,
        ?, ?,
        ?, ?, 0,
        ?, ?, ?, ?,
        ?, ?, ?
      )`
    )
    .bind(
      caseId, track, initialStatus, hospitalName, hospitalTier, countryCode,
      bedCount, deliveryRoomCount, requestedUnits,
      estimatedAiOrchKrw, estimatedComputeKrw,
      contactDepartment, contactName, contactEmail, contactDomain, contactEmailHash,
      initialDomainTier, trustedContactRow ? trustedContactRow.domain : contactDomain,
      verifyChallengeHash, verifyChallengeNonce ? challengeExpiresAt : null,
      targetTertiary, notes, lang,
      commitmentSha256, statusTokenHash,
      endorseChallengeHash, endorseChallengeNonce ? challengeExpiresAt : null,
      aiResult.mode, aiResult.model, aiResult.text, aiReplySha256,
      idempotencyKeyHash, nowIso, nowIso
    )
    .run();

  // Single compact audit event on unauthenticated submission (reduces audit bloat 50%)
  const auditIntake = await appendAuditEvent(db, {
    eventType: "INTAKE_SUBMITTED",
    caseId,
    actor: "worker_edge",
    payload: {
      track,
      hospital_tier: hospitalTier,
      domain_trust_tier: initialDomainTier,
      country_code: countryCode,
      bed_count: bedCount,
      delivery_room_count: deliveryRoomCount,
      requested_units: requestedUnits,
      commitment_sha256: commitmentSha256,
      ai_reply_mode: aiResult.mode,
      ai_reply_sha256: aiReplySha256,
    },
    nowIso,
  });

  const verifyAddress = String(env?.VERIFY_EMAIL_ADDRESS || "testied-verify@risconlabs.com").toLowerCase();
  const endorseAddress = String(env?.ENDORSE_EMAIL_ADDRESS || "testied-endorse@risconlabs.com").toLowerCase();

  return {
    ok: true,
    case_id: caseId,
    track,
    status: initialStatus,
    domain_trust_tier: initialDomainTier,
    requested_units: requestedUnits,
    estimated_ai_orch_krw: estimatedAiOrchKrw,
    estimated_compute_krw: estimatedComputeKrw,
    estimated_total_monthly_krw: estimatedAiOrchKrw + estimatedComputeKrw,
    commitment_sha256: commitmentSha256,
    status_token: statusToken,
    email_verification: verifyChallengeNonce
      ? {
          required: true,
          target_address: verifyAddress,
          required_subject: `Testied Verification ${caseId}`,
          sender_required_masked: maskEmail(contactEmail),
          challenge_nonce: verifyChallengeNonce,
          expires_at: challengeExpiresAt,
          body_template: `CASE: ${caseId}\nCHALLENGE: ${verifyChallengeNonce}`,
        }
      : null,
    endorsement_verification: endorseChallengeNonce
      ? {
          required: true,
          target_address: endorseAddress,
          required_subject: `Testied Endorsement ${caseId}`,
          challenge_nonce: endorseChallengeNonce,
          expires_at: challengeExpiresAt,
          // Rev 4 (Astra L6): omit placeholder hash line so copying & sending works out-of-the-box!
          body_template: `CASE: ${caseId}\nCHALLENGE: ${endorseChallengeNonce}`,
        }
      : null,
    ai_reply: {
      mode: aiResult.mode,
      model: aiResult.model,
      text: aiResult.text,
      sha256: aiReplySha256,
    },
    pool_snapshot: {
      self_available_units: selfAvailable,
      available_units: selfAvailable,
      safety_floor_units: pool.safety_floor_units,
      max_single_auto_units: pool.max_single_auto_units,
      is_estimate_only: true,
      projected_outcome:
        track === "small_hospital_referral"
          ? "AWAITING_TERTIARY_DKIM_ENDORSEMENT"
          : initialDomainTier !== "TIER_A_REGISTRY"
            ? "PENDING_DOMAIN_VERIFY_AFTER_EMAIL"
            : requestedUnits > pool.max_single_auto_units
              ? "WAITLIST_AND_GRANT_AFTER_SEAL"
              : selfAvailable - requestedUnits >= pool.safety_floor_units
                ? "POOL_ALLOCATED_AFTER_EMAIL_AND_SEAL"
                : "WAITLIST_SAFETY_FLOOR_AFTER_SEAL",
    },
    audit_event_seq: auditIntake.seq,
    audit_events: [auditIntake.event_hash],
    created_at: nowIso,
  };
}

/**
 * Optional web pre-registration of a tertiary-hospital recommendation draft.
 * Computes `draft_sha256` over ALL draft fields so the tertiary hospital's DKIM-signed
 * email explicitly binds the entire draft (`DRAFT_SHA256: <hex>`).
 */
export async function submitEndorsementDraft({ db, env, body, clientIp, nowIso = new Date().toISOString() }) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "JSON object body required");
  }
  if (typeof body.website_url === "string" && body.website_url.trim().length > 0) {
    throw new HttpError(400, "Submission rejected");
  }

  requireRateLimitSecret(env);

  const caseId = cleanText(body.case_id, 40).toUpperCase();
  const challengeNonce = cleanText(body.challenge_nonce || body.endorsement_challenge, 128).toLowerCase();
  if (!caseId || !challengeNonce) {
    throw new HttpError(400, "case_id and challenge_nonce are required");
  }

  const ipSubnet = normalizeClientIpForRateLimit(clientIp);
  const hourBucket = await computeKeyedRateBucket(env, "endorse_draft_ip", ipSubnet, nowIso.slice(0, 13));
  if (!(await consumeRateLimit(db, hourBucket, 20, nowIso))) {
    throw new HttpError(429, "Too many endorsement draft attempts; please retry later", "RATE_LIMITED");
  }

  const row = await db.prepare(`SELECT * FROM intake_cases WHERE case_id = ?`).bind(caseId).first();
  const nonceHash = await sha256Hex(challengeNonce);
  if (
    !row ||
    row.track !== "small_hospital_referral" ||
    row.status === "WITHDRAWN" ||
    !row.endorsement_challenge_hash ||
    !timingSafeEqualStr(nonceHash, row.endorsement_challenge_hash)
  ) {
    throw new HttpError(403, "Invalid case_id or challenge_nonce", "FORBIDDEN");
  }
  if (row.endorsement_challenge_used === 1) {
    throw new HttpError(409, "Endorsement has already been cryptographically verified for this case", "ENDORSEMENT_ALREADY_VERIFIED");
  }
  if (row.endorsement_challenge_expires_at && nowIso > row.endorsement_challenge_expires_at) {
    throw new HttpError(410, "Endorsement challenge has expired (72h TTL)", "CHALLENGE_EXPIRED");
  }

  const tertiaryName = cleanText(body.tertiary_hospital_name, 140);
  const endorserDept = cleanText(body.endorser_department, 100);
  const endorserRole = cleanText(body.endorser_role, 80);
  const endorserName = cleanText(body.endorser_name, 80);
  const endorserEmail = cleanText(body.endorser_email, 200).toLowerCase();
  const recommendationText = cleanText(body.recommendation_text, 2000);
  const letterFileSha256 = cleanText(body.letter_file_sha256 || "", 64).toLowerCase();

  if (tertiaryName.length < 2) throw new HttpError(400, "Tertiary hospital name is required");
  if (endorserDept.length < 2) throw new HttpError(400, "Endorser department is required");
  if (endorserRole.length < 2) throw new HttpError(400, "Endorser role is required");
  if (endorserName.length < 2) throw new HttpError(400, "Endorser name is required");
  if (!EMAIL_RE.test(endorserEmail)) throw new HttpError(400, "Valid institutional endorser email is required");
  if (recommendationText.length < 20) {
    throw new HttpError(400, "Recommendation statement must be at least 20 characters");
  }
  if (letterFileSha256 && !HEX64_RE.test(letterFileSha256)) {
    throw new HttpError(400, "letter_file_sha256 must be a 64-character lowercase hex SHA-256");
  }

  const endorserDomain = extractEmailDomain(endorserEmail);
  if (isBlockedWebmailDomain(endorserDomain)) {
    throw new HttpError(400, "Official tertiary hospital email domain is required; webmail rejected", "WEBMAIL_REJECTED");
  }

  const reqOrg = getOrgIdentifier(await lookupInstitutionForDomain(db, row.contact_domain));
  const endOrg = getOrgIdentifier(await lookupInstitutionForDomain(db, endorserDomain));
  if (
    endorserEmail === row.contact_email ||
    isSameOrganizationDomain(endorserDomain, row.contact_domain, endOrg, reqOrg)
  ) {
    throw new HttpError(
      403,
      "Self-endorsement from the requesting hospital's own email or organization domain is forbidden",
      "SELF_ENDORSEMENT_FORBIDDEN"
    );
  }

  const existingDrafts = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM endorsement_drafts WHERE case_id = ?`)
    .bind(caseId)
    .first();
  if (Number(existingDrafts?.cnt ?? 0) >= 5) {
    throw new HttpError(429, "Maximum pending endorsement drafts reached for this case", "DRAFT_LIMIT_REACHED");
  }

  const coSponsorPledge = body.co_sponsor_pledge === true ? 1 : 0;
  const coSponsorUnits = coSponsorPledge
    ? parseIntStrict(body.co_sponsor_units ?? row.requested_units, 1, MAX_UNITS, "co_sponsor_units")
    : 0;

  const dateStamp = nowIso.slice(0, 10).replace(/-/g, "");
  const draftId = `DRF-${dateStamp}-${randomHex(4).toUpperCase()}`;
  const endorserEmailHash = await computeKeyedEmailHash(env, "TESTIED-ENDORSER-V3", caseId, endorserEmail);

  const draftSha256 = await sha256Hex(
    canonicalJson({
      case_id: caseId,
      co_sponsor_pledge: coSponsorPledge,
      co_sponsor_units: coSponsorUnits,
      endorser_department: endorserDept,
      endorser_email: endorserEmail,
      endorser_name: endorserName,
      endorser_role: endorserRole,
      letter_file_sha256: letterFileSha256,
      recommendation_text: recommendationText,
      tertiary_hospital_name: tertiaryName,
    })
  );

  const trustedRow = await lookupTrustedHospitalDomain(db, endorserDomain, "endorse");
  const expectedTier = trustedRow ? "TIER_A_REGISTRY" : "TIER_B_UNREGISTERED";

  // Rev 4 (Astra M5): Conditional INSERT guarded by active non-WITHDRAWN case state defeats withdraw-vs-draft race!
  const draftBatchRes = await db.batch([
    db
      .prepare(`DELETE FROM endorsement_drafts WHERE case_id = ? AND endorser_email_hash = ?`)
      .bind(caseId, endorserEmailHash),
    db
      .prepare(
        `INSERT INTO endorsement_drafts (
          draft_id, case_id, tertiary_hospital_name, endorser_department, endorser_role,
          endorser_name, endorser_email, endorser_domain, endorser_email_hash,
          co_sponsor_pledge, co_sponsor_units, recommendation_text, letter_file_sha256, draft_sha256, created_at
        )
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        WHERE EXISTS (
          SELECT 1 FROM intake_cases
          WHERE case_id = ? AND status != 'WITHDRAWN' AND endorsement_challenge_used = 0
        )`
      )
      .bind(
        draftId, caseId, tertiaryName, endorserDept, endorserRole,
        endorserName, endorserEmail, endorserDomain, endorserEmailHash,
        coSponsorPledge, coSponsorUnits, recommendationText, letterFileSha256, draftSha256, nowIso,
        caseId
      ),
    db
      .prepare(
        `UPDATE intake_cases
         SET status = 'ENDORSEMENT_PENDING_EMAIL_VERIFY', updated_at = ?
         WHERE case_id = ? AND status = 'AWAITING_ENDORSEMENT'`
      )
      .bind(nowIso, caseId),
  ]);
  if (Number(draftBatchRes[1]?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, "Case is withdrawn or endorsement already verified", "CASE_WITHDRAWN_OR_VERIFIED");
  }

  const endorseAddress = String(env?.ENDORSE_EMAIL_ADDRESS || "testied-endorse@risconlabs.com").toLowerCase();
  const templateLines = [
    `CASE: ${caseId}`,
    `CHALLENGE: ${challengeNonce}`,
    `DRAFT_SHA256: ${draftSha256}`,
    ...(letterFileSha256 ? [`LETTER_SHA256: ${letterFileSha256}`] : []),
    ...(coSponsorPledge ? [`CO_SPONSOR_UNITS: ${coSponsorUnits}`] : []),
  ];

  return {
    ok: true,
    draft_id: draftId,
    draft_sha256: draftSha256,
    case_id: caseId,
    status: "ENDORSEMENT_PENDING_EMAIL_VERIFY",
    verified: false,
    expected_domain_trust_tier: expectedTier,
    letter_file_sha256: letterFileSha256 || null,
    email_confirmation_required: {
      target_address: endorseAddress,
      required_subject: `Testied Endorsement ${caseId}`,
      required_sender_masked: maskEmail(endorserEmail),
      expires_at: row.endorsement_challenge_expires_at,
      body_template: templateLines.join("\n"),
    },
    created_at: nowIso,
  };
}

/**
 * Cryptographic Cloudflare Email Routing handler (`email()`).
 * Enforces signed `To:` mailbox match, anti-reply/anti-autoresponder rules, exact Tier A registry
 * match (`allow_subdomains=0` default), org-level self-endorsement check, and `DRAFT_SHA256` binding.
 */
export async function processVerifiedInboundEmail({
  db,
  env,
  rawEmail,
  envelopeTo = "",
  nowIso = new Date().toISOString(),
}) {
  const verifyAddress = String(env?.VERIFY_EMAIL_ADDRESS || "testied-verify@risconlabs.com").toLowerCase();
  const endorseAddress = String(env?.ENDORSE_EMAIL_ADDRESS || "testied-endorse@risconlabs.com").toLowerCase();

  const verified = await verifyInboundInstitutionalEmail(rawEmail, {
    trustedAuthservId: env?.TRUSTED_AUTHSERV_ID || "mx.cloudflare.net",
    allowedToAddresses: [verifyAddress, endorseAddress],
    nowIso,
  });
  if (!verified.ok) {
    const hourStr = nowIso.slice(0, 13);
    if (await consumeRateLimit(db, `email_rej_audit:${verified.code}:${hourStr}`, 1, nowIso)) {
      await appendAuditEvent(db, {
        eventType: "EMAIL_VERIFY_REJECTED",
        actor: "email_worker",
        payload: { code: verified.code, hour_bucket: hourStr },
        nowIso,
      });
    }
    return { ok: false, code: verified.code };
  }

  const cleanEnvTo = String(envelopeTo || "").trim().toLowerCase();
  if (cleanEnvTo && cleanEnvTo !== verified.to_email) {
    return { ok: false, code: "ENVELOPE_TO_MISMATCH" };
  }

  if (isBlockedWebmailDomain(verified.from_domain)) {
    return { ok: false, code: "WEBMAIL_REJECTED" };
  }

  const row = await db
    .prepare(`SELECT * FROM intake_cases WHERE case_id = ?`)
    .bind(verified.case_id)
    .first();
  if (!row || row.status === "WITHDRAWN") {
    return { ok: false, code: "CASE_NOT_FOUND_OR_WITHDRAWN" };
  }

  const nonceHash = await sha256Hex(verified.challenge_nonce);

  // Branch A: Direct pledge tracks (`ward_pledge`, `delivery_pledge`, `tertiary_sponsor`)
  if (row.track !== "small_hospital_referral") {
    if (verified.to_email !== verifyAddress) {
      return { ok: false, code: "WRONG_VERIFICATION_MAILBOX" };
    }
    if (verified.subject_kind !== "verification") {
      return { ok: false, code: "WRONG_SUBJECT_KIND" };
    }
    if (!timingSafeEqualStr(verified.from_email, row.contact_email)) {
      return { ok: false, code: "SENDER_EMAIL_MISMATCH" };
    }
    if (!row.verify_challenge_hash || !timingSafeEqualStr(nonceHash, row.verify_challenge_hash)) {
      return { ok: false, code: "CHALLENGE_NONCE_MISMATCH" };
    }
    if (row.verify_challenge_used === 1) {
      return { ok: false, code: "CHALLENGE_ALREADY_USED" };
    }
    if (row.verify_challenge_expires_at && nowIso > row.verify_challenge_expires_at) {
      return { ok: false, code: "CHALLENGE_EXPIRED" };
    }

    const trustedRow = await lookupTrustedHospitalDomain(db, verified.from_domain, "pool");
    const trustTier = trustedRow ? "TIER_A_REGISTRY" : "TIER_B_UNREGISTERED";
    const authorizingDomain = trustedRow ? trustedRow.domain : verified.from_domain;
    const nextStatus = trustTier === "TIER_A_REGISTRY" ? "EMAIL_VERIFIED" : "PENDING_DOMAIN_VERIFY";

    const upd = await db
      .prepare(
        `UPDATE intake_cases
         SET verify_challenge_used = 1,
             contact_verified_at = ?,
             domain_trust_tier = ?,
             authorizing_domain = ?,
             status = ?,
             updated_at = ?
         WHERE case_id = ?
           AND verify_challenge_used = 0
           AND (verify_challenge_expires_at IS NULL OR verify_challenge_expires_at >= ?)
           AND status = 'AWAITING_EMAIL_VERIFY'`
      )
      .bind(nowIso, trustTier, authorizingDomain, nextStatus, nowIso, row.case_id, nowIso)
      .run();

    if (Number(upd?.meta?.changes ?? 0) !== 1) {
      return { ok: false, code: "CHALLENGE_ALREADY_USED_OR_EXPIRED" };
    }

    const audit = await appendAuditEvent(db, {
      eventType: trustTier === "TIER_A_REGISTRY" ? "EMAIL_VERIFIED" : "PENDING_DOMAIN_VERIFY_ROUTED",
      caseId: row.case_id,
      actor: "email_worker",
      payload: {
        domain_trust_tier: trustTier,
        authorizing_domain: authorizingDomain,
        dkim_domain: verified.dkim_domain,
        dkim_body_sha256_b64: verified.dkim_body_sha256_b64,
      },
      nowIso,
    });

    return {
      ok: true,
      mode: "direct_email_verify",
      case_id: row.case_id,
      status: nextStatus,
      domain_trust_tier: trustTier,
      authorizing_domain: authorizingDomain,
      audit_event_hash: audit.event_hash,
    };
  }

  // Branch B: Small-hospital referral tertiary endorsement
  if (verified.to_email !== endorseAddress) {
    return { ok: false, code: "WRONG_ENDORSEMENT_MAILBOX" };
  }
  if (verified.subject_kind !== "endorsement") {
    return { ok: false, code: "WRONG_SUBJECT_KIND" };
  }
  const reqOrg = getOrgIdentifier(await lookupInstitutionForDomain(db, row.contact_domain));
  const trustedEndorser = await lookupTrustedHospitalDomain(db, verified.from_domain, "endorse");
  const endOrg = getOrgIdentifier(trustedEndorser || (await lookupInstitutionForDomain(db, verified.from_domain)));
  if (
    verified.from_email === row.contact_email ||
    isSameOrganizationDomain(verified.from_domain, row.contact_domain, endOrg, reqOrg)
  ) {
    return { ok: false, code: "SELF_ENDORSEMENT_FORBIDDEN" };
  }
  if (!row.endorsement_challenge_hash || !timingSafeEqualStr(nonceHash, row.endorsement_challenge_hash)) {
    return { ok: false, code: "CHALLENGE_NONCE_MISMATCH" };
  }
  if (row.endorsement_challenge_used === 1) {
    return { ok: false, code: "CHALLENGE_ALREADY_USED" };
  }
  if (row.endorsement_challenge_expires_at && nowIso > row.endorsement_challenge_expires_at) {
    return { ok: false, code: "CHALLENGE_EXPIRED" };
  }

  const endorserEmailHash = await computeKeyedEmailHash(env, "TESTIED-ENDORSER-V3", row.case_id, verified.from_email);

  // Rev 3 (Astra M02): ONLY bind a web draft if the DKIM-signed email explicitly provides matching DRAFT_SHA256!
  let boundDraft = null;
  if (verified.draft_sha256) {
    boundDraft = await db
      .prepare(
        `SELECT * FROM endorsement_drafts
         WHERE case_id = ? AND endorser_email_hash = ? AND draft_sha256 = ?
         ORDER BY created_at DESC LIMIT 1`
      )
      .bind(row.case_id, endorserEmailHash, verified.draft_sha256)
      .first();
    if (!boundDraft) {
      return { ok: false, code: "DRAFT_SHA256_MISMATCH" };
    }
    if (boundDraft.letter_file_sha256 && verified.letter_file_sha256 !== boundDraft.letter_file_sha256) {
      return { ok: false, code: "LETTER_SHA256_NOT_CONFIRMED_IN_SIGNED_BODY" };
    }
  } else {
    // Check if an unverified draft with a PDF hash exists for this exact sender — require DRAFT_SHA256 or matching LETTER_SHA256
    const existingSenderDraft = await db
      .prepare(
        `SELECT letter_file_sha256 FROM endorsement_drafts
         WHERE case_id = ? AND endorser_email_hash = ?
         ORDER BY created_at DESC LIMIT 1`
      )
      .bind(row.case_id, endorserEmailHash)
      .first();
    if (existingSenderDraft?.letter_file_sha256 && verified.letter_file_sha256 !== existingSenderDraft.letter_file_sha256) {
      return { ok: false, code: "LETTER_SHA256_NOT_CONFIRMED_IN_SIGNED_BODY" };
    }
  }

  const endorserTier = trustedEndorser ? "TIER_A_REGISTRY" : "TIER_B_UNREGISTERED";
  const authorizingDomain = trustedEndorser ? trustedEndorser.domain : verified.from_domain;
  const nextCaseStatus =
    endorserTier === "TIER_A_REGISTRY" ? "ENDORSEMENT_VERIFIED" : "PENDING_DOMAIN_VERIFY";

  const tertiaryName =
    boundDraft?.tertiary_hospital_name ||
    verified.tertiary_hospital_name ||
    trustedEndorser?.institution_label ||
    verified.from_domain;
  const endorserDept = boundDraft?.endorser_department || verified.endorser_department || "Medical Administration";
  const endorserRole = boundDraft?.endorser_role || verified.endorser_role || "Institutional Endorser";
  const endorserName = boundDraft?.endorser_name || verified.endorser_name || "Verified Official";
  const coSponsorUnits = boundDraft ? Number(boundDraft.co_sponsor_units) : Number(verified.co_sponsor_units || 0);
  const coSponsorPledge = coSponsorUnits > 0 ? 1 : 0;
  const recommendationText =
    boundDraft?.recommendation_text ||
    verified.recommendation_text ||
    `DKIM/DMARC institutional endorsement confirmed via ${verified.from_domain}.`;
  const letterFileSha256 = verified.letter_file_sha256 || "";

  const dateStamp = nowIso.slice(0, 10).replace(/-/g, "");
  const endorsementId = `END-${dateStamp}-${randomHex(4).toUpperCase()}`;

  const endorsementCommitment = {
    schema: "riscon.testied.endorsement-commitment.v3",
    endorsement_id: endorsementId,
    case_id: row.case_id,
    authorizing_domain: authorizingDomain,
    endorser_domain_tier: endorserTier,
    endorser_email_hash: endorserEmailHash,
    dkim_domain: verified.dkim_domain,
    dkim_body_sha256_b64: verified.dkim_body_sha256_b64,
    draft_sha256: boundDraft?.draft_sha256 || "",
    co_sponsor_pledge: coSponsorPledge,
    co_sponsor_units: coSponsorUnits,
    recommendation_sha256: await sha256Hex(recommendationText),
    letter_file_sha256: letterFileSha256,
    created_at: nowIso,
  };
  const endorsementSha256 = await sha256Hex(canonicalJson(endorsementCommitment));

  const aiResult = await generateAutoReply({
    db,
    env,
    kind: "endorsement",
    ctx: {
      lang: row.lang || "ko",
      case_id: row.case_id,
      endorsement_id: endorsementId,
      endorser_domain_tier: endorserTier,
      co_sponsor_pledge: coSponsorPledge,
      co_sponsor_units: coSponsorUnits,
    },
    nowIso,
  });

  const batchRes = await db.batch([
    db
      .prepare(
        `UPDATE intake_cases
         SET endorsement_challenge_used = 1,
             domain_trust_tier = ?,
             authorizing_domain = ?,
             status = ?,
             updated_at = ?
         WHERE case_id = ?
           AND endorsement_challenge_used = 0
           AND (endorsement_challenge_expires_at IS NULL OR endorsement_challenge_expires_at >= ?)
           AND track = 'small_hospital_referral'
           AND status IN ('AWAITING_ENDORSEMENT', 'ENDORSEMENT_PENDING_EMAIL_VERIFY')`
      )
      .bind(endorserTier, authorizingDomain, nextCaseStatus, nowIso, row.case_id, nowIso),
    db
      .prepare(
        `INSERT INTO endorsements (
          endorsement_id, case_id, tertiary_hospital_name,
          endorser_department, endorser_role, endorser_name,
          endorser_email, endorser_domain, endorser_email_hash, endorser_domain_tier,
          email_verified_at, dkim_domain, dkim_body_sha256,
          co_sponsor_pledge, co_sponsor_units,
          recommendation_text, letter_file_sha256,
          endorsement_sha256, ai_reply_mode, ai_reply_text, created_at
        )
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        WHERE EXISTS (
          SELECT 1 FROM intake_cases
          WHERE case_id = ? AND endorsement_challenge_used = 1 AND status = ?
        )
        AND NOT EXISTS (SELECT 1 FROM endorsements WHERE case_id = ?)`
      )
      .bind(
        endorsementId, row.case_id, tertiaryName,
        endorserDept, endorserRole, endorserName,
        verified.from_email, verified.from_domain, endorserEmailHash, endorserTier,
        nowIso, verified.dkim_domain, verified.dkim_body_sha256_b64,
        coSponsorPledge, coSponsorUnits,
        recommendationText, letterFileSha256,
        endorsementSha256, aiResult.mode, aiResult.text, nowIso,
        row.case_id, nextCaseStatus, row.case_id
      ),
    db.prepare(`DELETE FROM endorsement_drafts WHERE case_id = ?`).bind(row.case_id),
  ]);

  if (Number(batchRes[0]?.meta?.changes ?? 0) !== 1 || Number(batchRes[1]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, code: "CHALLENGE_ALREADY_USED_OR_EXPIRED" };
  }

  const audit = await appendAuditEvent(db, {
    eventType:
      endorserTier === "TIER_A_REGISTRY"
        ? "ENDORSEMENT_VERIFIED"
        : "ENDORSEMENT_PENDING_DOMAIN_VERIFY",
    caseId: row.case_id,
    actor: "email_worker",
    payload: {
      endorsement_id: endorsementId,
      endorsement_sha256: endorsementSha256,
      letter_file_sha256: letterFileSha256,
      endorser_domain_tier: endorserTier,
      authorizing_domain: authorizingDomain,
      dkim_domain: verified.dkim_domain,
      dkim_body_sha256_b64: verified.dkim_body_sha256_b64,
      co_sponsor_pledge: coSponsorPledge,
      co_sponsor_units: coSponsorUnits,
    },
    nowIso,
  });

  return {
    ok: true,
    mode: "tertiary_endorsement_verify",
    case_id: row.case_id,
    endorsement_id: endorsementId,
    status: nextCaseStatus,
    endorser_domain_tier: endorserTier,
    authorizing_domain: authorizingDomain,
    endorsement_sha256: endorsementSha256,
    letter_file_sha256: letterFileSha256 || null,
    audit_event_hash: audit.event_hash,
  };
}

export async function addTrustedHospitalDomain(
  db,
  {
    domain,
    institutionId = "",
    institutionLabel,
    countryCode = "KR",
    tier = "TERTIARY_REGISTRY",
    allowPool = true,
    allowEndorse = true,
    allowSubdomains = false,
    actor = "founder_audit",
    nowIso = new Date().toISOString(),
  }
) {
  const cleanDomain = cleanText(domain, 120).toLowerCase().replace(/\.$/, "");
  if (isBlockedWebmailDomain(cleanDomain)) {
    throw new HttpError(400, "Cannot register webmail, disposable, or invalid domain");
  }
  const cleanLabel = cleanText(institutionLabel, 140);
  if (cleanLabel.length < 2) throw new HttpError(400, "institution_label is required");
  const cleanCountry = cleanText(countryCode, 4).toUpperCase();
  if (!COUNTRY_RE.test(cleanCountry)) throw new HttpError(400, "Invalid country_code");
  const cleanInstId = cleanText(institutionId, 60).toUpperCase() || `${cleanCountry}-${cleanDomain.toUpperCase()}`;
  const cleanTier = tier === "PUBLIC_HOSPITAL_REGISTRY" ? "PUBLIC_HOSPITAL_REGISTRY" : "TERTIARY_REGISTRY";
  const allowPoolInt = allowPool ? 1 : 0;
  const allowEndorseInt = allowEndorse ? 1 : 0;
  const allowSubInt = allowSubdomains ? 1 : 0;

  await db
    .prepare(
      `INSERT INTO trusted_hospital_domains (
        domain, institution_id, institution_label, country_code, tier, allow_self_staked_pool, allow_endorse, allow_subdomains, verified_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(domain) DO UPDATE SET
        institution_id = excluded.institution_id,
        institution_label = excluded.institution_label,
        country_code = excluded.country_code,
        tier = excluded.tier,
        allow_self_staked_pool = excluded.allow_self_staked_pool,
        allow_endorse = excluded.allow_endorse,
        allow_subdomains = excluded.allow_subdomains,
        verified_by = excluded.verified_by`
    )
    .bind(cleanDomain, cleanInstId, cleanLabel, cleanCountry, cleanTier, allowPoolInt, allowEndorseInt, allowSubInt, actor, nowIso)
    .run();

  const { results: waiting } = await db
    .prepare(
      `SELECT case_id, track, authorizing_domain FROM intake_cases
       WHERE status = 'PENDING_DOMAIN_VERIFY'`
    )
    .all();

  const promotedCases = [];
  for (const c of waiting) {
    const d = String(c.authorizing_domain || "").toLowerCase();
    const matches = d === cleanDomain || (allowSubInt === 1 && d.endsWith("." + cleanDomain));
    if (!matches) continue;
    if (c.track === "small_hospital_referral" && allowEndorseInt === 1) {
      await db.batch([
        db
          .prepare(
            `UPDATE intake_cases
             SET domain_trust_tier = 'TIER_A_REGISTRY', authorizing_domain = ?, status = 'ENDORSEMENT_VERIFIED', updated_at = ?
             WHERE case_id = ? AND status = 'PENDING_DOMAIN_VERIFY'`
          )
          .bind(cleanDomain, nowIso, c.case_id),
        db
          .prepare(`UPDATE endorsements SET endorser_domain_tier = 'TIER_A_REGISTRY' WHERE case_id = ?`)
          .bind(c.case_id),
      ]);
      promotedCases.push(c.case_id);
    } else if (c.track !== "small_hospital_referral" && allowPoolInt === 1) {
      await db
        .prepare(
          `UPDATE intake_cases
           SET domain_trust_tier = 'TIER_A_REGISTRY', authorizing_domain = ?, status = 'EMAIL_VERIFIED', updated_at = ?
           WHERE case_id = ? AND status = 'PENDING_DOMAIN_VERIFY'`
        )
        .bind(cleanDomain, nowIso, c.case_id)
        .run();
      promotedCases.push(c.case_id);
    }
  }

  const audit = await appendAuditEvent(db, {
    eventType: "TRUSTED_DOMAIN_REGISTERED",
    actor,
    payload: {
      domain: cleanDomain,
      tier: cleanTier,
      country_code: cleanCountry,
      allow_subdomains: Boolean(allowSubInt),
      promoted_cases_count: promotedCases.length,
    },
    nowIso,
  });

  return {
    ok: true,
    domain: cleanDomain,
    promoted_cases: promotedCases,
    audit_event_hash: audit.event_hash,
  };
}

export async function lookupCaseStatus({ db, env, caseId, statusToken, clientIp, nowIso = new Date().toISOString() }) {
  const cleanId = cleanText(caseId, 40).toUpperCase();
  const cleanToken = cleanText(statusToken, 128);
  if (!cleanId || !cleanToken) {
    throw new HttpError(400, "case_id and X-Testied-Status-Token header are required");
  }

  const ipSubnet = normalizeClientIpForRateLimit(clientIp);
  const bucket = await computeKeyedRateBucket(env, "status_ip", ipSubnet, nowIso.slice(0, 13));
  if (!(await consumeRateLimit(db, bucket, 60, nowIso))) {
    throw new HttpError(429, "Too many status queries; please retry later", "RATE_LIMITED");
  }

  const row = await db.prepare(`SELECT * FROM intake_cases WHERE case_id = ?`).bind(cleanId).first();
  const tokenHash = await sha256Hex(cleanToken);
  if (!row || !timingSafeEqualStr(tokenHash, row.status_token_hash)) {
    throw new HttpError(403, "Invalid case_id or status token", "FORBIDDEN");
  }

  const { results: events } = await db
    .prepare(
      `SELECT seq, event_type, actor, payload_json, prev_hash, event_hash, created_at
       FROM audit_events WHERE case_id = ? ORDER BY seq ASC`
    )
    .bind(cleanId)
    .all();

  // Rev 4 (Astra M5): Withdrawn case returns ONLY minimal 6 cryptographic proof fields (zero audit_events or PII!)
  if (row.status === "WITHDRAWN") {
    return {
      ok: true,
      case_id: row.case_id,
      status: "WITHDRAWN",
      withdraw_redacted_at: row.withdraw_redacted_at,
      commitment_sha256: row.commitment_sha256,
      sillok_receipt_id: row.sillok_receipt_id,
    };
  }

  const endorsement = await db
    .prepare(
      `SELECT endorsement_id, tertiary_hospital_name, endorser_department, endorser_domain_tier,
              email_verified_at, dkim_domain, co_sponsor_pledge, co_sponsor_units,
              letter_file_sha256, endorsement_sha256, sillok_receipt_id, sillok_sealed_at, ai_reply_text, created_at
       FROM endorsements WHERE case_id = ?`
    )
    .bind(cleanId)
    .first();

  let grantBatch = null;
  if (row.compute_grant_batch_id) {
    grantBatch = await db
      .prepare(
        `SELECT batch_id, target_institution, dispatch_status, dispatch_channel,
                packet_sha256, total_waitlisted_cases, total_requested_units, dispatched_at, created_at
         FROM compute_grant_batches WHERE batch_id = ?`
      )
      .bind(row.compute_grant_batch_id)
      .first();
  }

  let waitlistPosition = null;
  if (row.waitlist_seq !== null && (row.status === "WAITLISTED" || row.status === "COMPUTE_GRANT_REQUESTED")) {
    const posRow = await db
      .prepare(
        `SELECT COUNT(*) AS pos FROM intake_cases
         WHERE status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED') AND waitlist_seq <= ?`
      )
      .bind(row.waitlist_seq)
      .first();
    waitlistPosition = Number(posRow?.pos ?? 1);
  }

  const stages = {
    intake_received: true,
    ai_replied: Boolean(row.ai_reply_text),
    dkim_email_verified:
      row.track === "small_hospital_referral"
        ? Boolean(endorsement && endorsement.email_verified_at)
        : Boolean(row.contact_verified_at),
    domain_tier: row.domain_trust_tier,
    sillok_sealed: Boolean(row.sillok_receipt_id),
    pledge_or_endorsement_ready:
      row.track === "small_hospital_referral"
        ? Boolean(endorsement && endorsement.sillok_receipt_id)
        : Boolean(row.pledge_converged_at),
    pool_decision:
      row.status === "PENDING_DOMAIN_VERIFY"
        ? "pending_domain_verify"
        : row.status === "AUDIT_HOLD"
          ? "audit_hold"
          : row.status === "POOL_ALLOCATED"
            ? "allocated"
            : row.status === "WAITLISTED" || row.status === "COMPUTE_GRANT_REQUESTED"
              ? "waitlisted"
              : "pending",
    compute_institution_request: grantBatch ? grantBatch.dispatch_status.toLowerCase() : "not_needed",
  };

  return {
    ok: true,
    case_id: row.case_id,
    track: row.track,
    status: row.status,
    domain_trust_tier: row.domain_trust_tier,
    audit_hold_code: row.audit_hold_code || null,
    hospital_name: row.hospital_name,
    hospital_tier: row.hospital_tier,
    country_code: row.country_code,
    bed_count: row.bed_count,
    delivery_room_count: row.delivery_room_count,
    requested_units: row.requested_units,
    allocated_units: row.allocated_units,
    estimated_ai_orch_krw: row.estimated_ai_orch_krw,
    estimated_compute_krw: row.estimated_compute_krw,
    contact_department: row.contact_department,
    contact_email_masked: maskEmail(row.contact_email),
    contact_verified_at: row.contact_verified_at || null,
    target_tertiary_hospital: row.target_tertiary_hospital || null,
    commitment_sha256: row.commitment_sha256,
    ai_reply: {
      mode: row.ai_reply_mode,
      model: row.ai_reply_model,
      text: row.ai_reply_text,
      sha256: row.ai_reply_sha256,
    },
    sillok_receipt_id: row.sillok_receipt_id,
    sillok_manifest_sha256: row.sillok_manifest_sha256,
    sillok_sealed_at: row.sillok_sealed_at,
    pledge_converged_at: row.pledge_converged_at,
    waitlist_position: waitlistPosition,
    withdraw_redacted_at: row.withdraw_redacted_at || null,
    endorsement: endorsement
      ? {
          endorsement_id: endorsement.endorsement_id,
          tertiary_hospital_name: endorsement.tertiary_hospital_name,
          endorser_department: endorsement.endorser_department,
          endorser_domain_tier: endorsement.endorser_domain_tier,
          email_verified_at: endorsement.email_verified_at,
          dkim_domain: endorsement.dkim_domain,
          co_sponsor_pledge: Boolean(endorsement.co_sponsor_pledge),
          co_sponsor_units: endorsement.co_sponsor_units,
          letter_file_sha256: endorsement.letter_file_sha256 || null,
          endorsement_sha256: endorsement.endorsement_sha256,
          sillok_receipt_id: endorsement.sillok_receipt_id,
          ai_reply_text: endorsement.ai_reply_text,
          created_at: endorsement.created_at,
        }
      : null,
    compute_grant_batch: grantBatch || null,
    stages,
    audit_events: events,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

/**
 * Rev 3 PIPA self-service withdrawal: erases ALL raw free-text fields (hospital_name, contact_department,
 * contact_name, contact_email, target_tertiary_hospital, notes, and ALL endorsement free-text),
 * supersedes QUEUED/DISPATCHING grant batches, restores grant_credits & compute_pool atomically.
 */
export async function withdrawCase({ db, env, caseId, statusToken, clientIp, nowIso = new Date().toISOString() }) {
  const cleanId = cleanText(caseId, 40).toUpperCase();
  const cleanToken = cleanText(statusToken, 128);
  if (!cleanId || !cleanToken) {
    throw new HttpError(400, "case_id and X-Testied-Status-Token header are required");
  }
  const ipSubnet = normalizeClientIpForRateLimit(clientIp);
  const bucket = await computeKeyedRateBucket(env, "withdraw_ip", ipSubnet, nowIso.slice(0, 13));
  if (!(await consumeRateLimit(db, bucket, 20, nowIso))) {
    throw new HttpError(429, "Too many withdrawal attempts", "RATE_LIMITED");
  }

  const row = await db.prepare(`SELECT * FROM intake_cases WHERE case_id = ?`).bind(cleanId).first();
  const tokenHash = await sha256Hex(cleanToken);
  if (!row || !timingSafeEqualStr(tokenHash, row.status_token_hash)) {
    throw new HttpError(403, "Invalid case_id or status token", "FORBIDDEN");
  }
  if (row.status === "WITHDRAWN") {
    // Rev 4 (Astra M5): Idempotent replay still purges any stray drafts or keys
    await db.batch([
      db.prepare(`DELETE FROM endorsement_drafts WHERE case_id = ?`).bind(cleanId),
      db.prepare(`UPDATE intake_cases SET idempotency_key_hash = NULL WHERE case_id = ?`).bind(cleanId),
    ]);
    return { ok: true, case_id: cleanId, status: "WITHDRAWN", already_withdrawn: true, released_units: 0 };
  }

  const previouslyAllocated = Number(row.allocated_units || 0);
  const priorBatchId = row.compute_grant_batch_id;

  // Rev 4 (Astra M5 + M10 + Opus L-8): Erase idempotency_key_hash AND recalculate grant_credits unconditionally inside the SAME transaction!
  await db.batch([
    db
      .prepare(
        `UPDATE intake_cases
         SET status = 'WITHDRAWN',
             allocated_units = 0,
             hospital_name = '[REDACTED]',
             contact_department = '[REDACTED]',
             contact_name = '[REDACTED]',
             contact_email = '[REDACTED]',
             target_tertiary_hospital = '',
             notes = '',
             idempotency_key_hash = NULL,
             verify_challenge_used = 1,
             endorsement_challenge_used = 1,
             withdraw_redacted_at = ?,
             updated_at = ?
         WHERE case_id = ? AND status != 'WITHDRAWN'`
      )
      .bind(nowIso, nowIso, cleanId),
    db
      .prepare(
        `UPDATE endorsements
         SET tertiary_hospital_name = '[REDACTED]',
             endorser_department = '[REDACTED]',
             endorser_role = '[REDACTED]',
             endorser_name = '[REDACTED]',
             endorser_email = '[REDACTED]',
             recommendation_text = '[REDACTED]',
             withdraw_redacted_at = ?
         WHERE case_id = ?`
      )
      .bind(nowIso, cleanId),
    db.prepare(`DELETE FROM endorsement_drafts WHERE case_id = ?`).bind(cleanId),
    db
      .prepare(`UPDATE pool_allocations SET released_at = ? WHERE case_id = ? AND released_at IS NULL`)
      .bind(nowIso, cleanId),
    db
      .prepare(
        `UPDATE grant_credits
         SET remaining_units = credited_units - COALESCE(
               (SELECT SUM(units) FROM pool_allocations
                WHERE grant_batch_id = grant_credits.grant_batch_id
                  AND credit_source = 'GRANT_CREDIT'
                  AND released_at IS NULL), 0
             ),
             updated_at = ?
         WHERE grant_batch_id IN (
           SELECT DISTINCT grant_batch_id FROM pool_allocations
           WHERE case_id = ? AND credit_source = 'GRANT_CREDIT' AND grant_batch_id IS NOT NULL
         )`
      )
      .bind(nowIso, cleanId),
    db
      .prepare(
        `UPDATE compute_pool
         SET allocated_units = (SELECT COALESCE(SUM(units), 0) FROM pool_allocations WHERE released_at IS NULL),
             updated_at = ?
         WHERE id = 1`
      )
      .bind(nowIso),
  ]);

  // Supersede ONLY QUEUED batches; record amendment for in-flight/uncertain/dispatched batches (Fable M3: never double-POST!)
  if (priorBatchId) {
    const superseded = await supersedeStaleGrantBatch(db, priorBatchId, nowIso);
    if (!superseded) {
      const priorBatch = await db
        .prepare(`SELECT dispatch_status FROM compute_grant_batches WHERE batch_id = ?`)
        .bind(priorBatchId)
        .first();
      if (
        priorBatch &&
        ["DISPATCHING", "DISPATCH_UNCERTAIN", "DISPATCHED", "PARTIALLY_CREDITED", "APPROVED_CREDITED"].includes(
          priorBatch.dispatch_status
        )
      ) {
        const amendId = `AMD-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;
        await db
          .prepare(
            `INSERT INTO grant_batch_amendments (amendment_id, grant_batch_id, case_id, amendment_type, status, created_at)
             VALUES (?, ?, ?, 'CASE_WITHDRAWN', 'PENDING_NOTIFY', ?)`
          )
          .bind(amendId, priorBatchId, cleanId, nowIso)
          .run();
      }
    }
  }

  const audit = await appendAuditEvent(db, {
    eventType: "CASE_WITHDRAWN_PII_REDACTED",
    caseId: cleanId,
    actor: "requester_pipa",
    payload: { released_units: previouslyAllocated, commitment_sha256: row.commitment_sha256 },
    nowIso,
  });

  if (previouslyAllocated > 0) {
    await reconcileWaitlist(db, { env, actor: "withdrawal_reconcile", nowIso });
  }

  return {
    ok: true,
    case_id: cleanId,
    status: "WITHDRAWN",
    pii_redacted: true,
    released_units: previouslyAllocated,
    audit_event_hash: audit.event_hash,
  };
}

async function supersedeStaleGrantBatch(db, batchId, nowIso) {
  const b = await db
    .prepare(`SELECT batch_id, dispatch_status FROM compute_grant_batches WHERE batch_id = ?`)
    .bind(batchId)
    .first();
  if (!b || b.dispatch_status !== "QUEUED") return false;
  const res = await db.batch([
    db
      .prepare(
        `UPDATE compute_grant_batches
         SET dispatch_status = 'SUPERSEDED', dispatch_lease_token = '', dispatch_lease_until = NULL, updated_at = ?
         WHERE batch_id = ? AND dispatch_status = 'QUEUED'`
      )
      .bind(nowIso, batchId),
    db
      .prepare(
        `UPDATE intake_cases
         SET status = 'WAITLISTED', compute_grant_batch_id = NULL, updated_at = ?
         WHERE compute_grant_batch_id = ? AND status = 'COMPUTE_GRANT_REQUESTED'
           AND EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND dispatch_status = 'SUPERSEDED')`
      )
      .bind(nowIso, batchId, batchId),
  ]);
  return Number(res[0]?.meta?.changes ?? 0) === 1;
}

async function enqueueIntoWaitlistAtomic(db, { caseId, actor, holdCode = "", nowIso }) {
  const existing = await db
    .prepare(`SELECT waitlist_seq, requested_units FROM intake_cases WHERE case_id = ?`)
    .bind(caseId)
    .first();
  if (existing && existing.waitlist_seq !== null) {
    return Number(existing.waitlist_seq);
  }

  await db.batch([
    db
      .prepare(`INSERT OR IGNORE INTO waitlist_queue (case_id, created_at) VALUES (?, ?)`)
      .bind(caseId, nowIso),
    db
      .prepare(
        `UPDATE intake_cases
         SET status = 'WAITLISTED',
             waitlist_seq = (SELECT waitlist_seq FROM waitlist_queue WHERE case_id = ?),
             audit_hold_code = CASE WHEN ? != '' THEN ? ELSE audit_hold_code END,
             updated_at = ?
         WHERE case_id = ? AND status = 'PLEDGE_CONVERGED'`
      )
      .bind(caseId, holdCode, holdCode, nowIso, caseId),
  ]);

  const updated = await db
    .prepare(`SELECT waitlist_seq, requested_units FROM intake_cases WHERE case_id = ?`)
    .bind(caseId)
    .first();
  const wlSeq = Number(updated?.waitlist_seq ?? 0);
  const acct = await getPoolAccounting(db);

  await appendAuditEvent(db, {
    eventType: "CASE_WAITLISTED",
    caseId,
    actor,
    payload: {
      waitlist_seq: wlSeq,
      requested_units: Number(updated?.requested_units ?? 0),
      reason_code: holdCode || "INSUFFICIENT_STAKED_POOL",
      self_pool_available: Math.max(0, acct.self_available_units),
    },
    nowIso,
  });
  return wlSeq;
}

/**
 * Rev 3 Unified Allocation Engine:
 *   - Path 1 (GRANT_CREDIT): funded strictly from `grant_credits.remaining_units >= reqUnits`
 *     (partial 1u grant NEVER unlocks self-staked safety floor!).
 *   - Path 2 (SELF_STAKED): embeds ALL FIVE checks (self-available - safety_floor, 30d domain cap,
 *     24h cap, 7d cap, FIFO barrier) atomically inside the `db.batch` `UPDATE` `WHERE` clause!
 *     Normal demand hitting the 100u safety floor routes to `WAITLIST_SAFETY_FLOOR` + grant batch
 *     (NEVER freezes global breaker in an infinite loop!).
 */
export async function evaluatePoolOrWaitlist(
  db,
  { caseId, actor, env, nowIso = new Date().toISOString(), creditedGrantBatchId = null }
) {
  const acct = await getPoolAccounting(db);
  const pool = acct.pool;
  if (pool.circuit_breaker_open === 1) {
    return { outcome: "CIRCUIT_BREAKER_HOLD", case_id: caseId, reason: pool.circuit_breaker_reason };
  }

  const row = await db.prepare(`SELECT * FROM intake_cases WHERE case_id = ?`).bind(caseId).first();
  if (!row) throw new HttpError(404, `Case ${caseId} not found`);
  if (row.status === "POOL_ALLOCATED") {
    return { outcome: "ALREADY_ALLOCATED", case_id: caseId, allocated_units: row.allocated_units };
  }
  if (row.domain_trust_tier !== "TIER_A_REGISTRY") {
    return { outcome: "PENDING_DOMAIN_VERIFY", case_id: caseId };
  }
  if (!row.sillok_receipt_id || !SILLOK_ID_RE.test(row.sillok_receipt_id)) {
    return { outcome: "AWAITING_SILLOK_SEAL", case_id: caseId };
  }
  if (row.track === "small_hospital_referral") {
    const end = await db
      .prepare(`SELECT endorsement_id, sillok_receipt_id, endorser_domain_tier FROM endorsements WHERE case_id = ?`)
      .bind(caseId)
      .first();
    if (!end || !end.sillok_receipt_id || !SILLOK_ID_RE.test(end.sillok_receipt_id)) {
      return { outcome: "AWAITING_SEALED_ENDORSEMENT", case_id: caseId };
    }
    if (end.endorser_domain_tier !== "TIER_A_REGISTRY") {
      return { outcome: "PENDING_DOMAIN_VERIFY", case_id: caseId };
    }
  }
  if (!["PLEDGE_CONVERGED", "WAITLISTED", "COMPUTE_GRANT_REQUESTED"].includes(row.status)) {
    return { outcome: "NOT_ELIGIBLE", case_id: caseId, status: row.status };
  }

  const reqUnits = Number(row.requested_units);

  // PATH 1: Externally funded GRANT_CREDIT allocation (ONLY when grant_credits.remaining_units >= reqUnits!)
  const targetGrantId = creditedGrantBatchId || row.compute_grant_batch_id;
  if (targetGrantId && row.compute_grant_batch_id === targetGrantId) {
    const gc = await db
      .prepare(`SELECT grant_batch_id, remaining_units FROM grant_credits WHERE grant_batch_id = ?`)
      .bind(targetGrantId)
      .first();
    if (gc && Number(gc.remaining_units) >= reqUnits) {
      const allocationId = `ALC-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;
      const batchRes = await db.batch([
        db
          .prepare(
            `UPDATE intake_cases
             SET status = 'POOL_ALLOCATED', allocated_units = ?, audit_hold_code = '', updated_at = ?
             WHERE case_id = ?
               AND allocated_units = 0
               AND status IN ('PLEDGE_CONVERGED', 'WAITLISTED', 'COMPUTE_GRANT_REQUESTED')
               AND (SELECT circuit_breaker_open FROM compute_pool WHERE id = 1) = 0
               AND (SELECT remaining_units FROM grant_credits WHERE grant_batch_id = ?) >= ?`
          )
          .bind(reqUnits, nowIso, caseId, targetGrantId, reqUnits),
        db
          .prepare(
            `INSERT INTO pool_allocations (allocation_id, case_id, authorizing_domain, units, credit_source, grant_batch_id, created_at)
             SELECT ?, case_id, authorizing_domain, allocated_units, 'GRANT_CREDIT', ?, ?
             FROM intake_cases
             WHERE case_id = ? AND status = 'POOL_ALLOCATED' AND allocated_units = ?
               AND NOT EXISTS (SELECT 1 FROM pool_allocations WHERE case_id = ?)`
          )
          .bind(allocationId, targetGrantId, nowIso, caseId, reqUnits, caseId),
        db
          .prepare(
            `UPDATE grant_credits
             SET remaining_units = credited_units - (
                   SELECT COALESCE(SUM(units), 0) FROM pool_allocations
                   WHERE grant_batch_id = ? AND credit_source = 'GRANT_CREDIT' AND released_at IS NULL
                 ),
                 updated_at = ?
             WHERE grant_batch_id = ?`
          )
          .bind(targetGrantId, nowIso, targetGrantId),
        db
          .prepare(
            `UPDATE compute_pool
             SET allocated_units = (SELECT COALESCE(SUM(units), 0) FROM pool_allocations WHERE released_at IS NULL),
                 updated_at = ?
             WHERE id = 1`
          )
          .bind(nowIso),
      ]);

      if (Number(batchRes[0]?.meta?.changes ?? 0) === 1 && Number(batchRes[1]?.meta?.changes ?? 0) === 1) {
        const updatedAcct = await getPoolAccounting(db);
        const audit = await appendAuditEvent(db, {
          eventType: "WAITLIST_PROMOTED",
          caseId,
          actor,
          payload: {
            allocation_id: allocationId,
            credit_source: "GRANT_CREDIT",
            grant_batch_id: targetGrantId,
            allocated_units: reqUnits,
            authorizing_domain: row.authorizing_domain,
            sillok_receipt_id: row.sillok_receipt_id,
            pool_allocated_after: updatedAcct.pool.allocated_units,
            self_available_after: updatedAcct.self_available_units,
          },
          nowIso,
        });
        return {
          outcome: "POOL_ALLOCATED",
          credit_source: "GRANT_CREDIT",
          case_id: caseId,
          allocation_id: allocationId,
          allocated_units: reqUnits,
          audit_event_hash: audit.event_hash,
        };
      }
    }
  }

  // PATH 2: SELF_STAKED pool allocation (strict caps + atomic SQL concurrency guard!)
  // 2a. Single-case cap (> 100u) -> institutional grant waitlist (0 self-staked units drawn)
  if (reqUnits > Number(pool.max_single_auto_units)) {
    const wlSeq = await enqueueIntoWaitlistAtomic(db, {
      caseId,
      actor,
      holdCode: "EXCEEDS_SINGLE_AUTO_CAP",
      nowIso,
    });
    const batch = await buildComputeGrantBatch(db, { actor, env, nowIso });
    return {
      outcome: batch ? "COMPUTE_GRANT_REQUESTED" : "WAITLISTED",
      reason: "EXCEEDS_SINGLE_AUTO_CAP",
      case_id: caseId,
      waitlist_seq: wlSeq,
      compute_grant_batch_id: batch?.batch_id || row.compute_grant_batch_id || null,
    };
  }

  const since30d = addMsIso(nowIso, -30 * 24 * 3600 * 1000);
  const since24h = addMsIso(nowIso, -24 * 3600 * 1000);
  const since7d = addMsIso(nowIso, -7 * 24 * 3600 * 1000);
  const allocationId = `ALC-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;

  // Atomic `db.batch` embedding ALL 5 invariants directly inside SQL WHERE (eliminates Astra M03 / Opus L-1 race!)
  const batchRes = await db.batch([
    db
      .prepare(
        `UPDATE intake_cases
         SET status = 'POOL_ALLOCATED', allocated_units = ?, audit_hold_code = '', updated_at = ?
         WHERE case_id = ?
           AND allocated_units = 0
           AND status IN ('PLEDGE_CONVERGED', 'WAITLISTED', 'COMPUTE_GRANT_REQUESTED')
           AND (SELECT circuit_breaker_open FROM compute_pool WHERE id = 1) = 0
           AND (
             (SELECT initial_staked_units
                     + COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NULL), 0)
                     - COALESCE((SELECT SUM(units) FROM pool_allocations WHERE released_at IS NULL AND credit_source = 'SELF_STAKED'), 0)
                     - reserved_units - safety_floor_units
              FROM compute_pool WHERE id = 1) >= ?
           )
           AND (
             COALESCE((SELECT SUM(units) FROM pool_allocations
                       WHERE authorizing_domain = intake_cases.authorizing_domain
                         AND credit_source = 'SELF_STAKED'
                         AND created_at >= ? AND released_at IS NULL), 0) + ?
             <= (SELECT max_domain_30d_units FROM compute_pool WHERE id = 1)
           )
           AND (
             COALESCE((SELECT SUM(units) FROM pool_allocations
                       WHERE credit_source = 'SELF_STAKED'
                         AND created_at >= ? AND released_at IS NULL), 0) + ?
             <= CAST((
               (SELECT initial_staked_units + COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NULL), 0) FROM compute_pool WHERE id = 1)
               * (SELECT max_24h_draw_pct FROM compute_pool WHERE id = 1)
             ) / 100 AS INTEGER)
           )
           AND (
             COALESCE((SELECT SUM(units) FROM pool_allocations
                       WHERE credit_source = 'SELF_STAKED'
                         AND created_at >= ? AND released_at IS NULL), 0) + ?
             <= CAST((
               (SELECT initial_staked_units + COALESCE((SELECT SUM(units) FROM pool_topups WHERE grant_batch_id IS NULL), 0) FROM compute_pool WHERE id = 1)
               * (SELECT max_7d_draw_pct FROM compute_pool WHERE id = 1)
             ) / 100 AS INTEGER)
           )
           AND NOT EXISTS (
             SELECT 1 FROM intake_cases w
             WHERE w.status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED')
               AND w.domain_trust_tier = 'TIER_A_REGISTRY'
               AND w.sillok_receipt_id IS NOT NULL
               AND w.requested_units <= (SELECT max_single_auto_units FROM compute_pool WHERE id = 1)
               AND w.waitlist_seq IS NOT NULL
               AND w.case_id != intake_cases.case_id
               AND (intake_cases.waitlist_seq IS NULL OR w.waitlist_seq < intake_cases.waitlist_seq)
           )`
      )
      .bind(
        reqUnits, nowIso, caseId,
        reqUnits,
        since30d, reqUnits,
        since24h, reqUnits,
        since7d, reqUnits
      ),
    db
      .prepare(
        `INSERT INTO pool_allocations (allocation_id, case_id, authorizing_domain, units, credit_source, grant_batch_id, created_at)
         SELECT ?, case_id, authorizing_domain, allocated_units, 'SELF_STAKED', NULL, ?
         FROM intake_cases
         WHERE case_id = ? AND status = 'POOL_ALLOCATED' AND allocated_units = ?
           AND NOT EXISTS (SELECT 1 FROM pool_allocations WHERE case_id = ?)`
      )
      .bind(allocationId, nowIso, caseId, reqUnits, caseId),
    db
      .prepare(
        `UPDATE compute_pool
         SET allocated_units = (SELECT COALESCE(SUM(units), 0) FROM pool_allocations WHERE released_at IS NULL),
             updated_at = ?
         WHERE id = 1`
      )
      .bind(nowIso),
  ]);

  if (Number(batchRes[0]?.meta?.changes ?? 0) === 1 && Number(batchRes[1]?.meta?.changes ?? 0) === 1) {
    if (row.compute_grant_batch_id) {
      await supersedeStaleGrantBatch(db, row.compute_grant_batch_id, nowIso);
    }
    const updatedAcct = await getPoolAccounting(db);
    const audit = await appendAuditEvent(db, {
      eventType: row.waitlist_seq !== null ? "WAITLIST_PROMOTED" : "POOL_ALLOCATED",
      caseId,
      actor,
      payload: {
        allocation_id: allocationId,
        credit_source: "SELF_STAKED",
        allocated_units: reqUnits,
        authorizing_domain: row.authorizing_domain,
        sillok_receipt_id: row.sillok_receipt_id,
        pool_allocated_after: updatedAcct.pool.allocated_units,
        self_available_after: updatedAcct.self_available_units,
      },
      nowIso,
    });
    return {
      outcome: "POOL_ALLOCATED",
      credit_source: "SELF_STAKED",
      case_id: caseId,
      allocation_id: allocationId,
      allocated_units: reqUnits,
      audit_event_hash: audit.event_hash,
    };
  }

  // Atomic allocation declined — inspect fresh DB state to classify exact reason!
  const freshAcct = await getPoolAccounting(db);
  const freshPool = freshAcct.pool;
  if (freshPool.circuit_breaker_open === 1) {
    return { outcome: "CIRCUIT_BREAKER_HOLD", case_id: caseId, reason: freshPool.circuit_breaker_reason };
  }

  // Re-check if already allocated concurrently
  const freshCase = await db.prepare(`SELECT status, allocated_units, waitlist_seq, compute_grant_batch_id FROM intake_cases WHERE case_id = ?`).bind(caseId).first();
  if (freshCase?.status === "POOL_ALLOCATED") {
    return { outcome: "ALREADY_ALLOCATED", case_id: caseId, allocated_units: freshCase.allocated_units };
  }

  // 1. Check strict FIFO barrier first
  const earlierWaiter = await db
    .prepare(
      `SELECT case_id, waitlist_seq FROM intake_cases
       WHERE status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED')
         AND domain_trust_tier = 'TIER_A_REGISTRY'
         AND sillok_receipt_id IS NOT NULL
         AND requested_units <= ?
         AND waitlist_seq IS NOT NULL
         AND case_id != ?
         AND (? IS NULL OR waitlist_seq < ?)
       ORDER BY waitlist_seq ASC LIMIT 1`
    )
    .bind(Number(freshPool.max_single_auto_units), caseId, freshCase.waitlist_seq, freshCase.waitlist_seq)
    .first();

  if (earlierWaiter) {
    const wlSeq = await enqueueIntoWaitlistAtomic(db, {
      caseId,
      actor,
      holdCode: "FIFO_HEAD_OF_LINE",
      nowIso,
    });
    const batch = await buildComputeGrantBatch(db, { actor, env, nowIso });
    return {
      outcome: batch ? "COMPUTE_GRANT_REQUESTED" : "WAITLISTED",
      reason: "FIFO_HEAD_OF_LINE",
      case_id: caseId,
      waitlist_seq: wlSeq,
      blocked_by_case_id: earlierWaiter.case_id,
      compute_grant_batch_id: batch?.batch_id || freshCase.compute_grant_batch_id || null,
    };
  }

  // 2. Check spendable self-staked capacity above 100u safety floor (Opus M-1: waitlist cleanly, NEVER deadlock breaker!)
  const spendableSelf = freshAcct.self_available_units - Number(freshPool.safety_floor_units);
  if (spendableSelf < reqUnits) {
    const holdCode =
      freshAcct.self_available_units >= reqUnits && Number(freshPool.safety_floor_units) > 0
        ? "WAITLIST_SAFETY_FLOOR"
        : "INSUFFICIENT_STAKED_POOL";
    const wlSeq = await enqueueIntoWaitlistAtomic(db, { caseId, actor, holdCode, nowIso });
    const batch = await buildComputeGrantBatch(db, { actor, env, nowIso });
    return {
      outcome: batch ? "COMPUTE_GRANT_REQUESTED" : "WAITLISTED",
      reason: holdCode,
      case_id: caseId,
      waitlist_seq: wlSeq,
      compute_grant_batch_id: batch?.batch_id || freshCase.compute_grant_batch_id || null,
    };
  }

  // 3. Check 30-day per-domain cap
  const domRow = await db
    .prepare(
      `SELECT COALESCE(SUM(units), 0) AS s FROM pool_allocations
       WHERE authorizing_domain = ? AND credit_source = 'SELF_STAKED' AND created_at >= ? AND released_at IS NULL`
    )
    .bind(row.authorizing_domain, since30d)
    .first();
  const dom30d = Number(domRow?.s ?? 0);
  if (dom30d + reqUnits > Number(freshPool.max_domain_30d_units)) {
    await db
      .prepare(
        `UPDATE intake_cases SET status = 'AUDIT_HOLD', audit_hold_code = 'DOMAIN_30D_CAP_EXCEEDED', updated_at = ?
         WHERE case_id = ? AND status != 'POOL_ALLOCATED'`
      )
      .bind(nowIso, caseId)
      .run();
    await appendAuditEvent(db, {
      eventType: "AUDIT_HOLD_TRIGGERED",
      caseId,
      actor,
      payload: {
        reason_code: "DOMAIN_30D_CAP_EXCEEDED",
        authorizing_domain: row.authorizing_domain,
        domain_30d_units: dom30d,
        requested_units: reqUnits,
        max_domain_30d_units: Number(freshPool.max_domain_30d_units),
      },
      nowIso,
    });
    return { outcome: "AUDIT_HOLD", reason: "DOMAIN_30D_CAP_EXCEEDED", case_id: caseId };
  }

  // 4. Check 24h (>40%) and 7d (>60%) velocity anomalies -> auto-trip circuit breaker!
  const draw24hRow = await db
    .prepare(`SELECT COALESCE(SUM(units), 0) AS s FROM pool_allocations WHERE credit_source = 'SELF_STAKED' AND created_at >= ? AND released_at IS NULL`)
    .bind(since24h)
    .first();
  const draw7dRow = await db
    .prepare(`SELECT COALESCE(SUM(units), 0) AS s FROM pool_allocations WHERE credit_source = 'SELF_STAKED' AND created_at >= ? AND released_at IS NULL`)
    .bind(since7d)
    .first();
  const draw24h = Number(draw24hRow?.s ?? 0);
  const draw7d = Number(draw7dRow?.s ?? 0);
  const cap24h = Math.floor((freshAcct.self_staked_units * Number(freshPool.max_24h_draw_pct)) / 100);
  const cap7d = Math.floor((freshAcct.self_staked_units * Number(freshPool.max_7d_draw_pct)) / 100);

  if (draw24h + reqUnits > cap24h) {
    // Fable M1: If already waitlisted, keep waiting without re-tripping breaker on every founder resume!
    if (freshCase.waitlist_seq !== null) {
      return {
        outcome: "WAITLISTED",
        reason: "WAITLIST_VELOCITY_CAP",
        case_id: caseId,
        waitlist_seq: Number(freshCase.waitlist_seq),
      };
    }
    await enqueueIntoWaitlistAtomic(db, { caseId, actor, holdCode: "WAITLIST_VELOCITY_CAP", nowIso });
    await autoTripCircuitBreaker(db, {
      reasonCode: "AUDIT_ANOMALY_AUTO_TRIP_24H_RATE",
      caseId,
      actor,
      details: { draw_24h: draw24h, requested_units: reqUnits, cap_24h: cap24h },
      nowIso,
    });
    return { outcome: "CIRCUIT_BREAKER_HOLD", reason: "AUDIT_ANOMALY_AUTO_TRIP_24H_RATE", case_id: caseId };
  }
  if (draw7d + reqUnits > cap7d) {
    if (freshCase.waitlist_seq !== null) {
      return {
        outcome: "WAITLISTED",
        reason: "WAITLIST_VELOCITY_CAP",
        case_id: caseId,
        waitlist_seq: Number(freshCase.waitlist_seq),
      };
    }
    await enqueueIntoWaitlistAtomic(db, { caseId, actor, holdCode: "WAITLIST_VELOCITY_CAP", nowIso });
    await autoTripCircuitBreaker(db, {
      reasonCode: "AUDIT_ANOMALY_AUTO_TRIP_7D_RATE",
      caseId,
      actor,
      details: { draw_7d: draw7d, requested_units: reqUnits, cap_7d: cap7d },
      nowIso,
    });
    return { outcome: "CIRCUIT_BREAKER_HOLD", reason: "AUDIT_ANOMALY_AUTO_TRIP_7D_RATE", case_id: caseId };
  }

  // Fallback waitlist
  const wlSeq = await enqueueIntoWaitlistAtomic(db, { caseId, actor, nowIso });
  const batch = await buildComputeGrantBatch(db, { actor, env, nowIso });
  return {
    outcome: batch ? "COMPUTE_GRANT_REQUESTED" : "WAITLISTED",
    case_id: caseId,
    waitlist_seq: wlSeq,
    compute_grant_batch_id: batch?.batch_id || freshCase.compute_grant_batch_id || null,
  };
}

export async function buildComputeGrantBatch(db, { actor, env, targetInstitution, nowIso = new Date().toISOString() }) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) return null;

  const { results: waiting } = await db
    .prepare(
      `SELECT c.case_id, c.track, c.hospital_tier, c.country_code, c.bed_count,
              c.delivery_room_count, c.requested_units, c.estimated_ai_orch_krw,
              c.estimated_compute_krw, c.commitment_sha256, c.sillok_receipt_id,
              e.endorsement_sha256, e.letter_file_sha256, e.sillok_receipt_id AS endorsement_sillok_receipt_id
       FROM intake_cases c
       LEFT JOIN endorsements e ON e.case_id = c.case_id
       WHERE c.status = 'WAITLISTED'
         AND c.domain_trust_tier = 'TIER_A_REGISTRY'
         AND c.compute_grant_batch_id IS NULL
         AND c.sillok_receipt_id IS NOT NULL
         AND (c.track != 'small_hospital_referral' OR (e.sillok_receipt_id IS NOT NULL AND e.endorser_domain_tier = 'TIER_A_REGISTRY'))
       ORDER BY c.waitlist_seq ASC`
    )
    .all();

  if (waiting.length === 0) return null;

  const chosen =
    targetInstitution && VALID_INSTITUTIONS.has(targetInstitution)
      ? targetInstitution
      : env?.DEFAULT_GRANT_INSTITUTION && VALID_INSTITUTIONS.has(env.DEFAULT_GRANT_INSTITUTION)
        ? env.DEFAULT_GRANT_INSTITUTION
        : waiting.every((w) => w.country_code === "KR")
          ? "NIPA_KOREA_PUBLIC_COMPUTE"
          : "AWS_HEALTHCARE_CREDITS";

  const head = await db.prepare(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).first();
  const totalUnits = waiting.reduce((s, r) => s + Number(r.requested_units), 0);
  const totalAiKrw = waiting.reduce((s, r) => s + Number(r.estimated_ai_orch_krw), 0);
  const totalComputeKrw = waiting.reduce((s, r) => s + Number(r.estimated_compute_krw), 0);
  const endorsedSmall = waiting.filter((r) => r.track === "small_hospital_referral").length;
  const receipts = [
    ...new Set(waiting.flatMap((r) => [r.sillok_receipt_id, r.endorsement_sillok_receipt_id].filter(Boolean))),
  ].sort(compareCodePoints);

  const dateStamp = nowIso.slice(0, 10).replace(/-/g, "");
  const batchId = `CGR-${dateStamp}-${randomHex(3).toUpperCase()}`;

  const packetObj = {
    schema: "riscon.testied.compute-grant-request.v2",
    batch_id: batchId,
    target_institution: chosen,
    generated_at: nowIso,
    governance: {
      zero_private_dividend: true,
      zero_commercial_billing: true,
      model: "per_bed_at_cost_compute_sponsorship_with_tertiary_referral_for_small_hospitals",
      contracting_entity: "RISCON Co., Ltd. (Business Registration No. 578-88-03643)",
      audit_chain_head: head?.event_hash || GENESIS_PREV_HASH,
      audit_last_seq: Number(head?.seq ?? 0),
    },
    pool_deficit: {
      staked_units: pool.staked_units,
      allocated_units: pool.allocated_units,
      available_units: Math.max(0, pool.staked_units - pool.allocated_units - pool.reserved_units),
      waitlisted_cases: waiting.length,
      requested_units: totalUnits,
      endorsed_small_hospitals: endorsedSmall,
      estimated_monthly_ai_orch_krw: totalAiKrw,
      estimated_monthly_compute_krw: totalComputeKrw,
      estimated_monthly_total_krw: totalAiKrw + totalComputeKrw,
    },
    sillok_receipt_ids: receipts,
    sealed_demand_proofs: waiting.map((r) => ({
      case_id: r.case_id,
      track: r.track,
      hospital_tier: r.hospital_tier,
      country_code: r.country_code,
      bed_count: Number(r.bed_count),
      delivery_room_count: Number(r.delivery_room_count),
      requested_units: Number(r.requested_units),
      commitment_sha256: r.commitment_sha256,
      sillok_receipt_id: r.sillok_receipt_id,
      endorsement_sha256: r.endorsement_sha256 || null,
      endorsement_sillok_receipt_id: r.endorsement_sillok_receipt_id || null,
      letter_file_sha256: r.letter_file_sha256 || null,
    })),
  };

  const packetJson = canonicalJson(packetObj);
  const packetSha256 = await sha256Hex(packetJson);

  const stmts = [
    db
      .prepare(
        `INSERT INTO compute_grant_batches (
          batch_id, target_institution, total_waitlisted_cases, total_requested_units,
          total_estimated_monthly_krw, endorsed_small_hospitals,
          sillok_receipt_ids_json, packet_sha256, packet_json,
          dispatch_status, dispatch_channel, breaker_epoch, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', 'portal_packet', ?, ?, ?)`
      )
      .bind(
        batchId, chosen, waiting.length, totalUnits, totalAiKrw + totalComputeKrw,
        endorsedSmall, canonicalJson(receipts), packetSha256, packetJson,
        Number(pool.breaker_epoch), nowIso, nowIso
      ),
    ...waiting.map((r) =>
      db
        .prepare(
          `UPDATE intake_cases
           SET status = 'COMPUTE_GRANT_REQUESTED', compute_grant_batch_id = ?, updated_at = ?
           WHERE case_id = ? AND status = 'WAITLISTED' AND compute_grant_batch_id IS NULL`
        )
        .bind(batchId, nowIso, r.case_id)
    ),
  ];

  const batchResults = await db.batch(stmts);
  const claimedCount = batchResults.slice(1).reduce((s, r) => s + Number(r?.meta?.changes ?? 0), 0);
  if (claimedCount !== waiting.length) {
    await supersedeStaleGrantBatch(db, batchId, nowIso);
    return null;
  }

  await appendAuditEvent(db, {
    eventType: "COMPUTE_GRANT_QUEUED",
    caseId: batchId,
    actor,
    payload: {
      batch_id: batchId,
      target_institution: chosen,
      total_waitlisted_cases: waiting.length,
      total_requested_units: totalUnits,
      endorsed_small_hospitals: endorsedSmall,
      sillok_receipt_ids: receipts,
      packet_sha256: packetSha256,
    },
    nowIso,
  });

  return { batch_id: batchId, target_institution: chosen, packet_sha256: packetSha256, packet_json: packetJson };
}

/**
 * Atomically acquire a single-owner `DISPATCHING` lease with unique `dispatch_lease_token`
 * and `breaker_epoch` binding (closes Astra M04 + M08 + Opus L-4).
 */
export async function claimGrantDispatch(db, { batchId, owner = "sillok_bridge", nowIso = new Date().toISOString() }) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    throw new HttpError(423, "Circuit breaker is open; grant dispatch halted", "CIRCUIT_BREAKER_OPEN");
  }
  const cleanBatch = cleanText(batchId, 40);
  if (!cleanBatch) throw new HttpError(400, "batch_id is required");

  const batch = await db
    .prepare(`SELECT * FROM compute_grant_batches WHERE batch_id = ?`)
    .bind(cleanBatch)
    .first();
  if (!batch) throw new HttpError(404, `Grant batch ${cleanBatch} not found`);

  const activeCountRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM intake_cases
       WHERE compute_grant_batch_id = ? AND status = 'COMPUTE_GRANT_REQUESTED'`
    )
    .bind(cleanBatch)
    .first();
  if (Number(activeCountRow?.cnt ?? 0) !== Number(batch.total_waitlisted_cases)) {
    await supersedeStaleGrantBatch(db, cleanBatch, nowIso);
    throw new HttpError(409, "Grant batch superseded because underlying cases changed state", "BATCH_SUPERSEDED");
  }

  // Rev 4 (Opus M-3): NEVER silently re-lease expired DISPATCHING rows (Cron/pending sweeps them to DISPATCH_UNCERTAIN!)
  const leaseToken = randomHex(16);
  const leaseUntil = addMsIso(nowIso, DISPATCH_LEASE_MINUTES * 60 * 1000);
  const res = await db
    .prepare(
      `UPDATE compute_grant_batches
       SET dispatch_status = 'DISPATCHING',
           dispatch_owner = ?,
           dispatch_lease_token = ?,
           dispatch_lease_until = ?,
           dispatch_attempts = dispatch_attempts + 1,
           breaker_epoch = ?,
           updated_at = ?
       WHERE batch_id = ?
         AND (SELECT circuit_breaker_open FROM compute_pool WHERE id = 1) = 0
         AND dispatch_status = 'QUEUED'`
    )
    .bind(cleanText(owner, 40), leaseToken, leaseUntil, Number(pool.breaker_epoch), nowIso, cleanBatch)
    .run();

  if (Number(res?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, `Grant batch ${cleanBatch} is already leased, uncertain, or dispatched`, "GRANT_DISPATCH_CONFLICT");
  }

  return {
    ok: true,
    batch_id: cleanBatch,
    dispatch_lease_token: leaseToken,
    breaker_epoch: Number(pool.breaker_epoch),
    target_institution: batch.target_institution,
    packet_sha256: batch.packet_sha256,
    packet_json: batch.packet_json,
    lease_until: leaseUntil,
  };
}

const MAX_GRANT_DISPATCH_ATTEMPTS = 5;

export async function releaseOrMarkGrantDispatchUncertain(
  db,
  { batchId, leaseToken, uncertain = false, reason = "", nowIso = new Date().toISOString() }
) {
  const cleanBatch = cleanText(batchId, 40);
  const cleanToken = cleanText(leaseToken, 64);
  if (!cleanBatch || !cleanToken) {
    throw new HttpError(400, "batch_id and dispatch_lease_token are required");
  }
  const batch = await db
    .prepare(`SELECT dispatch_status, dispatch_lease_token, dispatch_attempts FROM compute_grant_batches WHERE batch_id = ?`)
    .bind(cleanBatch)
    .first();
  if (!batch) throw new HttpError(404, `Grant batch ${cleanBatch} not found`);
  if (batch.dispatch_status !== "DISPATCHING" || !timingSafeEqualStr(cleanToken, batch.dispatch_lease_token)) {
    throw new HttpError(409, "Invalid or stale dispatch_lease_token", "LEASE_TOKEN_MISMATCH");
  }
  const nextStatus = uncertain
    ? "DISPATCH_UNCERTAIN"
    : Number(batch.dispatch_attempts || 0) >= MAX_GRANT_DISPATCH_ATTEMPTS
      ? "FAILED_RETRY_EXHAUSTED"
      : "QUEUED";

  const res = await db
    .prepare(
      `UPDATE compute_grant_batches
       SET dispatch_status = ?,
           dispatch_lease_token = '',
           dispatch_lease_until = NULL,
           dispatch_receipt = CASE WHEN ? != '' THEN ? ELSE dispatch_receipt END,
           updated_at = ?
       WHERE batch_id = ? AND dispatch_status = 'DISPATCHING' AND dispatch_lease_token = ?`
    )
    .bind(nextStatus, cleanText(reason, 280), cleanText(reason, 280), nowIso, cleanBatch, cleanToken)
    .run();
  if (Number(res?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, "Grant dispatch release conflict", "GRANT_DISPATCH_CONFLICT");
  }
  await appendAuditEvent(db, {
    eventType: "COMPUTE_GRANT_DISPATCH_RELEASED",
    caseId: cleanBatch,
    actor: "sillok_bridge",
    payload: { batch_id: cleanBatch, next_status: nextStatus, uncertain: Boolean(uncertain) },
    nowIso,
  });
  return { ok: true, batch_id: cleanBatch, dispatch_status: nextStatus };
}

/**
 * Founder audit resolution for `DISPATCH_UNCERTAIN` or `FAILED_RETRY_EXHAUSTED` batches (Opus M-3 + Astra M4).
 */
export async function resolveUncertainGrantDispatch(
  db,
  { batchId, action, receipt = "", actor = "founder_audit", nowIso = new Date().toISOString() }
) {
  const cleanBatch = cleanText(batchId, 40);
  if (!cleanBatch || !["confirm_dispatched", "requeue"].includes(action)) {
    throw new HttpError(400, "batch_id and action ('confirm_dispatched' | 'requeue') are required");
  }
  const batch = await db
    .prepare(`SELECT batch_id, dispatch_status FROM compute_grant_batches WHERE batch_id = ?`)
    .bind(cleanBatch)
    .first();
  if (!batch) throw new HttpError(404, `Grant batch ${cleanBatch} not found`);
  if (!["DISPATCH_UNCERTAIN", "FAILED_RETRY_EXHAUSTED"].includes(batch.dispatch_status)) {
    throw new HttpError(409, `Grant batch ${cleanBatch} is in state ${batch.dispatch_status}, not uncertain/failed`, "INVALID_STATE");
  }

  const nextStatus = action === "confirm_dispatched" ? "DISPATCHED" : "QUEUED";
  const cleanReceipt = cleanText(receipt, 280);
  const res = await db
    .prepare(
      `UPDATE compute_grant_batches
       SET dispatch_status = ?,
           dispatch_lease_token = '',
           dispatch_lease_until = NULL,
           dispatch_attempts = CASE WHEN ? = 'QUEUED' THEN 0 ELSE dispatch_attempts END,
           dispatch_receipt = CASE WHEN ? != '' THEN ? ELSE dispatch_receipt END,
           dispatched_at = CASE WHEN ? = 'DISPATCHED' THEN ? ELSE dispatched_at END,
           updated_at = ?
       WHERE batch_id = ?
         AND dispatch_status IN ('DISPATCH_UNCERTAIN', 'FAILED_RETRY_EXHAUSTED')`
    )
    .bind(nextStatus, nextStatus, cleanReceipt, cleanReceipt, nextStatus, nowIso, nowIso, cleanBatch)
    .run();
  if (Number(res?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, `Grant batch ${cleanBatch} state changed concurrently`, "INVALID_STATE");
  }
  await appendAuditEvent(db, {
    eventType: "COMPUTE_GRANT_UNCERTAIN_RESOLVED",
    caseId: cleanBatch,
    actor,
    payload: { batch_id: cleanBatch, action, next_status: nextStatus },
    nowIso,
  });
  return { ok: true, batch_id: cleanBatch, dispatch_status: nextStatus };
}

async function readResponseTextBounded(resp, maxBytes = 4096) {
  if (!resp || !resp.body || typeof resp.body.getReader !== "function") {
    const txt = resp && typeof resp.text === "function" ? await resp.text() : "";
    return cleanText(txt, 300);
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
      const take = Math.min(u8.byteLength, maxBytes - total);
      if (take > 0) {
        chunks.push(take === u8.byteLength ? u8 : u8.slice(0, take));
        total += take;
      }
      if (total >= maxBytes) {
        await reader.cancel("RESPONSE_BOUNDED");
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return cleanText(new TextDecoder("utf-8", { fatal: false }).decode(merged), 300);
}

export async function dispatchQueuedGrantBatches(
  db,
  { env, actor = "worker_cron", fetchImpl = fetch, nowIso = new Date().toISOString() }
) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    return { dispatched: 0, skipped: "circuit_breaker_open" };
  }
  const dispatchOwner = String(env?.GRANT_DISPATCH_OWNER || "orchestrator").trim().toLowerCase();
  if (dispatchOwner !== "worker") {
    return { dispatched: 0, skipped: `delegated_to_${dispatchOwner}` };
  }
  const webhookUrl = cleanText(env?.COMPUTE_GRANT_WEBHOOK_URL || "", 500);
  if (!webhookUrl) return { dispatched: 0, skipped: "no_webhook_configured" };
  const allowHosts = String(env?.GRANT_WEBHOOK_ALLOW_HOSTS || "").trim();
  // Rev 4 (Astra L1 + Opus I-5): Mandatory explicit host allowlist in Worker dispatch mode!
  if (!allowHosts) {
    throw new HttpError(
      503,
      "GRANT_WEBHOOK_ALLOW_HOSTS is mandatory in Worker dispatch mode",
      "GRANT_ALLOWLIST_REQUIRED"
    );
  }
  if (!isAllowedPublicHttpsUrl(webhookUrl, allowHosts)) {
    throw new HttpError(400, "COMPUTE_GRANT_WEBHOOK_URL rejected by SSRF/HTTPS policy", "SSRF_REJECTED");
  }
  const webhookSecret = typeof env?.COMPUTE_GRANT_WEBHOOK_SECRET === "string" ? env.COMPUTE_GRANT_WEBHOOK_SECRET : "";
  if (webhookSecret.length < 32) {
    throw new HttpError(
      503,
      "COMPUTE_GRANT_WEBHOOK_SECRET (>= 32 chars) is mandatory before external grant dispatch",
      "SIGNATURE_KEY_REQUIRED"
    );
  }

  const { results: candidates } = await db
    .prepare(
      `SELECT batch_id FROM compute_grant_batches
       WHERE dispatch_status = 'QUEUED'
       ORDER BY created_at ASC LIMIT 10`
    )
    .all();

  let dispatched = 0;
  for (const c of candidates) {
    let leased;
    try {
      leased = await claimGrantDispatch(db, { batchId: c.batch_id, owner: actor, nowIso });
    } catch {
      continue;
    }

    const sig = await hmacSha256Hex(webhookSecret, leased.packet_json);
    const headers = {
      "content-type": "application/json; charset=utf-8",
      "idempotency-key": leased.batch_id,
      "x-testied-packet-sha256": leased.packet_sha256,
      "x-testied-signature": sig,
    };

    try {
      const resp = await fetchImpl(webhookUrl, {
        method: "POST",
        headers,
        body: leased.packet_json,
        redirect: "manual",
      });
      if (resp.status >= 300 && resp.status < 400) {
        // Redirect blocked before delivery: release cleanly to QUEUED
        await releaseOrMarkGrantDispatchUncertain(db, {
          batchId: leased.batch_id,
          leaseToken: leased.dispatch_lease_token,
          uncertain: false,
          reason: `HTTP_${resp.status}_REDIRECT_BLOCKED`,
          nowIso,
        });
        continue;
      }
      if (resp.ok) {
        const receipt = (await readResponseTextBounded(resp, 4096)) || `HTTP ${resp.status}`;
        await markGrantBatchDispatched(db, {
          batchId: leased.batch_id,
          leaseToken: leased.dispatch_lease_token,
          channel: "webhook",
          receipt,
          actor,
          nowIso,
        });
        dispatched++;
      } else {
        // Non-2xx response after POST: mark DISPATCH_UNCERTAIN unless clearly pre-delivery client rejection (400/401/403/404)
        const clearlyUnaccepted = [400, 401, 403, 404, 422].includes(resp.status);
        await releaseOrMarkGrantDispatchUncertain(db, {
          batchId: leased.batch_id,
          leaseToken: leased.dispatch_lease_token,
          uncertain: !clearlyUnaccepted,
          reason: `HTTP_${resp.status}`,
          nowIso,
        });
      }
    } catch {
      // Network timeout/error after POST may have reached peer: mark DISPATCH_UNCERTAIN!
      try {
        await releaseOrMarkGrantDispatchUncertain(db, {
          batchId: leased.batch_id,
          leaseToken: leased.dispatch_lease_token,
          uncertain: true,
          reason: "NETWORK_ERROR_AFTER_POST",
          nowIso,
        });
      } catch {
        // Never abort remaining Cron dispatch loop if lease expired/changed concurrently (Fable M3)
      }
    }
  }
  return { dispatched };
}

async function sweepExpiredDispatchesToUncertain(db, nowIso) {
  await db
    .prepare(
      `UPDATE compute_grant_batches
       SET dispatch_status = 'DISPATCH_UNCERTAIN',
           dispatch_lease_token = '',
           dispatch_lease_until = NULL,
           updated_at = ?
       WHERE dispatch_status = 'DISPATCHING'
         AND (dispatch_lease_until IS NULL OR dispatch_lease_until <= ?)`
    )
    .bind(nowIso, nowIso)
    .run();
}

/**
 * List pending seal items + queued/expired-lease grant batches for orchestrator.
 */
export async function listPendingForOrchestrator(db, { nowIso = new Date().toISOString() } = {}) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    return {
      circuit_breaker_open: true,
      circuit_breaker_reason: pool.circuit_breaker_reason,
      breaker_epoch: Number(pool.breaker_epoch),
      pending_seal_items: [],
      queued_grant_batches: [],
    };
  }

  const { results: pendingCases } = await db
    .prepare(
      `SELECT c.case_id, c.track, c.status, c.hospital_tier, c.domain_trust_tier, c.country_code,
              c.bed_count, c.delivery_room_count, c.requested_units,
              c.estimated_ai_orch_krw, c.estimated_compute_krw,
              c.commitment_sha256, c.ai_reply_sha256, c.sillok_receipt_id,
              e.endorsement_id, e.endorsement_sha256, e.letter_file_sha256,
              e.sillok_receipt_id AS endorsement_sillok_receipt_id
       FROM intake_cases c
       LEFT JOIN endorsements e ON e.case_id = c.case_id
       WHERE c.domain_trust_tier = 'TIER_A_REGISTRY'
         AND c.status != 'WITHDRAWN'
         AND (
           (c.track != 'small_hospital_referral' AND c.contact_verified_at IS NOT NULL AND c.sillok_receipt_id IS NULL AND c.status = 'EMAIL_VERIFIED')
           OR
           (c.track = 'small_hospital_referral' AND e.endorsement_id IS NOT NULL AND e.email_verified_at IS NOT NULL AND e.endorser_domain_tier = 'TIER_A_REGISTRY' AND (c.sillok_receipt_id IS NULL OR e.sillok_receipt_id IS NULL))
         )
       ORDER BY c.created_at ASC
       LIMIT 100`
    )
    .all();

  // Sweep expired DISPATCHING leases into DISPATCH_UNCERTAIN so no silent duplicate POST can ever occur!
  await sweepExpiredDispatchesToUncertain(db, nowIso);

  const { results: queuedBatches } = await db
    .prepare(
      `SELECT batch_id, target_institution, total_waitlisted_cases, total_requested_units,
              credited_units, total_estimated_monthly_krw, endorsed_small_hospitals,
              sillok_receipt_ids_json, packet_sha256, packet_json,
              dispatch_status, dispatch_attempts, dispatch_lease_until, created_at
       FROM compute_grant_batches
       WHERE dispatch_status IN ('QUEUED', 'DISPATCH_UNCERTAIN')
       ORDER BY created_at ASC`
    )
    .all();

  return {
    circuit_breaker_open: false,
    circuit_breaker_reason: "",
    breaker_epoch: Number(pool.breaker_epoch),
    pending_seal_items: pendingCases,
    queued_grant_batches: queuedBatches,
  };
}

function formatSealBatchRow(row) {
  const caseIds = JSON.parse(row.case_ids_json);
  return {
    seal_batch_id: row.seal_batch_id,
    status: row.status,
    breaker_epoch: Number(row.breaker_epoch),
    seal_owner: row.seal_owner || "",
    case_ids: caseIds,
    item_count: caseIds.length,
    manifest_json: row.manifest_json,
    manifest_sha256: row.manifest_sha256,
    audit_chain_head: row.audit_chain_head,
    audit_last_seq: Number(row.audit_last_seq),
    audit_event_count: Number(row.audit_event_count),
    sillok_receipt_id: row.sillok_receipt_id || null,
    lease_until: row.lease_until,
  };
}

/**
 * Rev 4 Single-Active Immutable Seal Batch Claim:
 *   - Partial UNIQUE index guarantees at most ONE active `CLAIMED`/`SEALING`/`COMMITTING` batch.
 *   - NEVER expires `SEALING` or `COMMITTING` batches (prevents orphaning/double-sealing!).
 */
export async function claimSealBatch(db, { nowIso = new Date().toISOString() } = {}) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    throw new HttpError(423, "Circuit breaker is open; Sillok seal claim halted", "CIRCUIT_BREAKER_OPEN");
  }

  // Expire ONLY stale unsealed CLAIMED batches (NEVER expire SEALING or COMMITTING batches!)
  await db
    .prepare(
      `UPDATE seal_batches SET status = 'EXPIRED'
       WHERE status = 'CLAIMED' AND (lease_until <= ? OR breaker_epoch < ?)`
    )
    .bind(nowIso, Number(pool.breaker_epoch))
    .run();

  const active = await db
    .prepare(`SELECT * FROM seal_batches WHERE status IN ('CLAIMED', 'SEALING', 'COMMITTING') LIMIT 1`)
    .first();
  if (active) {
    return { ok: true, batch: formatSealBatchRow(active) };
  }

  const pending = await listPendingForOrchestrator(db, { nowIso });
  if (pending.pending_seal_items.length === 0) {
    return { ok: true, batch: null };
  }

  const chainHead = await db
    .prepare(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`)
    .first();
  const auditAnchor = {
    head_hash: chainHead?.event_hash || GENESIS_PREV_HASH,
    last_seq: Number(chainHead?.seq ?? 0),
    event_count: Number(chainHead?.seq ?? 0),
  };

  const sealBatchId = `SLB-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;
  const { manifestJson, manifestSha256 } = await buildSealManifestV2({
    sealBatchId,
    auditAnchor,
    items: pending.pending_seal_items,
  });

  const itemSnapshot = pending.pending_seal_items.map((x) => ({
    case_id: x.case_id,
    track: x.track,
    requested_units: Number(x.requested_units),
    endorsement_id: x.endorsement_id || null,
    seal_case: !x.sillok_receipt_id,
    seal_endorsement: Boolean(x.endorsement_id && !x.endorsement_sillok_receipt_id),
  }));
  const caseIds = itemSnapshot.map((x) => x.case_id);
  const leaseUntil = addMsIso(nowIso, SEAL_LEASE_MINUTES * 60 * 1000);

  const stmts = [
    db
      .prepare(
        `INSERT INTO seal_batches (
          seal_batch_id, active_slot, status, breaker_epoch, case_ids_json, item_snapshot_json,
          manifest_json, manifest_sha256, audit_chain_head, audit_last_seq, audit_event_count,
          lease_until, claimed_at
        ) VALUES (?, 1, 'CLAIMED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        sealBatchId,
        Number(pool.breaker_epoch),
        canonicalJson(caseIds),
        canonicalJson(itemSnapshot),
        manifestJson,
        manifestSha256,
        auditAnchor.head_hash,
        auditAnchor.last_seq,
        auditAnchor.event_count,
        leaseUntil,
        nowIso
      ),
    ...itemSnapshot.map((it) =>
      db
        .prepare(
          `INSERT INTO seal_batch_items (seal_batch_id, case_id, endorsement_id, seal_case, seal_endorsement, audit_emitted)
           VALUES (?, ?, ?, ?, ?, 0)`
        )
        .bind(sealBatchId, it.case_id, it.endorsement_id, it.seal_case ? 1 : 0, it.seal_endorsement ? 1 : 0)
    ),
  ];

  try {
    await db.batch(stmts);
  } catch (err) {
    const winner = await db
      .prepare(`SELECT * FROM seal_batches WHERE status IN ('CLAIMED', 'SEALING', 'COMMITTING') LIMIT 1`)
      .first();
    if (winner) {
      return { ok: true, batch: formatSealBatchRow(winner) };
    }
    throw err;
  }

  const created = await db.prepare(`SELECT * FROM seal_batches WHERE seal_batch_id = ?`).bind(sealBatchId).first();
  return { ok: true, batch: formatSealBatchRow(created) };
}

/**
 * Rev 4 Exclusive Single-Owner External Seal Gate (`CLAIMED -> SEALING`, closes Astra H2 + Opus M-1):
 *   - Enforces `circuit_breaker_open === 0` AND `breaker_epoch` match RIGHT BEFORE starting `seal.py add`!
 *   - Among N concurrent orchestrators holding the same `seal_batch_id`, EXACTLY ONE receives
 *     `action: "EXECUTE_SEAL"` with a unique `seal_lease_token`; all others receive `WAIT_FOR_OWNER`!
 */
export async function beginSealExecution(
  db,
  { sealBatchId, owner = "sillok_bridge", nowIso = new Date().toISOString() }
) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    throw new HttpError(423, "Circuit breaker is open; external seal start halted", "CIRCUIT_BREAKER_OPEN");
  }
  const cleanBatch = cleanText(sealBatchId, 40);
  if (!cleanBatch) throw new HttpError(400, "seal_batch_id is required");

  const batch = await db.prepare(`SELECT * FROM seal_batches WHERE seal_batch_id = ?`).bind(cleanBatch).first();
  if (!batch) throw new HttpError(404, `Seal batch ${cleanBatch} not found`, "SEAL_BATCH_NOT_FOUND");
  if (batch.status === "CLAIMED" && Number(batch.breaker_epoch) !== Number(pool.breaker_epoch)) {
    throw new HttpError(
      423,
      "Circuit breaker tripped after seal batch was claimed; re-claim before sealing",
      "BREAKER_EPOCH_MISMATCH"
    );
  }

  const sealToken = randomHex(16);
  const res = await db
    .prepare(
      `UPDATE seal_batches
       SET status = 'SEALING',
           seal_owner = ?,
           seal_lease_token = ?,
           sealing_started_at = ?
       WHERE seal_batch_id = ?
         AND status = 'CLAIMED'
         AND breaker_epoch = ?
         AND (SELECT circuit_breaker_open FROM compute_pool WHERE id = 1) = 0`
    )
    .bind(cleanText(owner, 64), sealToken, nowIso, cleanBatch, Number(pool.breaker_epoch))
    .run();

  if (Number(res?.meta?.changes ?? 0) === 1) {
    return {
      ok: true,
      action: "EXECUTE_SEAL",
      seal_batch_id: cleanBatch,
      seal_lease_token: sealToken,
      breaker_epoch: Number(pool.breaker_epoch),
      manifest_sha256: batch.manifest_sha256,
    };
  }

  const fresh = await db.prepare(`SELECT * FROM seal_batches WHERE seal_batch_id = ?`).bind(cleanBatch).first();
  return {
    ok: true,
    action: "WAIT_FOR_OWNER",
    seal_batch_id: cleanBatch,
    status: fresh?.status || "UNKNOWN",
    seal_owner: fresh?.seal_owner || "",
    sillok_receipt_id: fresh?.sillok_receipt_id || null,
  };
}

/**
 * Release a `SEALING` batch back to `CLAIMED` when external `seal.py add` failed/crashed BEFORE
 * creating any Sillok receipt (Fable M2: prevents permanent single-slot deadlock!).
 */
export async function releaseSealExecution(
  db,
  { sealBatchId, sealLeaseToken = "", force = false, actor = "sillok_bridge", nowIso = new Date().toISOString() }
) {
  const cleanBatch = cleanText(sealBatchId, 40);
  const cleanToken = cleanText(sealLeaseToken, 64);
  if (!cleanBatch) throw new HttpError(400, "seal_batch_id is required");
  if (!cleanToken && !force) {
    throw new HttpError(409, "seal_lease_token is required unless force=true audit recovery", "SEAL_LEASE_TOKEN_REQUIRED");
  }
  const batch = await db.prepare(`SELECT * FROM seal_batches WHERE seal_batch_id = ?`).bind(cleanBatch).first();
  if (!batch) throw new HttpError(404, `Seal batch ${cleanBatch} not found`, "SEAL_BATCH_NOT_FOUND");
  if (batch.status !== "SEALING" || batch.sillok_receipt_id) {
    throw new HttpError(409, `Seal batch ${cleanBatch} is in state ${batch.status} and cannot be released`, "INVALID_SEAL_STATE");
  }
  if (!force && !timingSafeEqualStr(cleanToken, batch.seal_lease_token || "")) {
    throw new HttpError(409, "Invalid seal_lease_token", "SEAL_LEASE_TOKEN_MISMATCH");
  }
  const res = force
    ? await db
        .prepare(
          `UPDATE seal_batches
           SET status = 'CLAIMED', seal_lease_token = '', seal_owner = '', sealing_started_at = NULL
           WHERE seal_batch_id = ? AND status = 'SEALING' AND sillok_receipt_id IS NULL`
        )
        .bind(cleanBatch)
        .run()
    : await db
        .prepare(
          `UPDATE seal_batches
           SET status = 'CLAIMED', seal_lease_token = '', seal_owner = '', sealing_started_at = NULL
           WHERE seal_batch_id = ? AND status = 'SEALING' AND seal_lease_token = ? AND sillok_receipt_id IS NULL`
        )
        .bind(cleanBatch, cleanToken)
        .run();
  if (Number(res?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, `Seal batch ${cleanBatch} could not be released`, "SEAL_RELEASE_CONFLICT");
  }
  await appendAuditEvent(db, {
    eventType: "SEAL_BATCH_RELEASED",
    caseId: cleanBatch,
    actor,
    payload: { seal_batch_id: cleanBatch, force: Boolean(force) },
    nowIso,
  });
  return { ok: true, seal_batch_id: cleanBatch, status: "CLAIMED" };
}

/**
 * Rev 4 Non-Orphaning, Audit-Atomic Resumable `commitSillokSeal` (closes Astra M1/M2 + Opus M-1/L-4):
 *   - NEVER rejects an already-issued external Sillok receipt due to `breaker_epoch` change!
 *     (Receipt recording into D1 + `SILLOK_SEALED` audit event ALWAYS finishes; pool allocation is skipped
 *      whenever `circuit_breaker_open === 1` so ZERO units leave the pool while breaker is open AND ZERO
 *      external Sillok receipts are orphaned or double-sealed!)
 *   - Tracks BOTH `committed_at` AND `audit_emitted` per item so mid-item crashes NEVER drop `SILLOK_SEALED`!
 */
export async function commitSillokSeal(db, { env, body, actor = "sillok_bridge", nowIso = new Date().toISOString() }) {
  const sealBatchId = cleanText(body?.seal_batch_id, 40);
  const receiptId = cleanText(body?.sillok_receipt_id, 40);
  const manifestSha256 = cleanText(body?.manifest_sha256, 64).toLowerCase();
  const sealLeaseToken = cleanText(body?.seal_lease_token || "", 64);

  if (!sealBatchId) throw new HttpError(400, "seal_batch_id is required");
  if (!SILLOK_ID_RE.test(receiptId)) {
    throw new HttpError(400, "Invalid sillok_receipt_id format (expected S-YYYYMMDD-NNNN)");
  }
  if (!HEX64_RE.test(manifestSha256)) {
    throw new HttpError(400, "Invalid manifest_sha256 (expected 64-char hex)");
  }

  const batch = await db
    .prepare(`SELECT * FROM seal_batches WHERE seal_batch_id = ?`)
    .bind(sealBatchId)
    .first();
  if (!batch) {
    throw new HttpError(404, `Seal batch ${sealBatchId} not found`, "SEAL_BATCH_NOT_FOUND");
  }
  if (!timingSafeEqualStr(manifestSha256, batch.manifest_sha256)) {
    throw new HttpError(
      400,
      `Manifest SHA-256 mismatch (expected ${batch.manifest_sha256}, got ${manifestSha256})`,
      "MANIFEST_HASH_MISMATCH"
    );
  }

  // If still SEALING and caller provided a mismatched lease token, reject (if omitted, allow crash-recovery commit by matching receipt)
  if (batch.status === "SEALING" && sealLeaseToken && batch.seal_lease_token && !timingSafeEqualStr(sealLeaseToken, batch.seal_lease_token)) {
    throw new HttpError(409, "Invalid seal_lease_token for SEALING batch", "SEAL_LEASE_MISMATCH");
  }

  // Idempotent replay ONLY when batch is fully SEALED with 0 uncommitted/unaudited items
  if (batch.status === "SEALED") {
    if (batch.sillok_receipt_id === receiptId) {
      return {
        ok: true,
        idempotent_replay: true,
        seal_batch_id: sealBatchId,
        batch_status: "SEALED",
        sillok_receipt_id: receiptId,
        manifest_sha256: manifestSha256,
        processed: 0,
        outcomes: [],
      };
    }
    throw new HttpError(409, `Seal batch ${sealBatchId} already sealed with different receipt`, "SEAL_BATCH_CONFLICT");
  }

  if (batch.status === "COMMITTING" && batch.sillok_receipt_id && batch.sillok_receipt_id !== receiptId) {
    throw new HttpError(409, `Seal batch ${sealBatchId} already committing with different receipt`, "SEAL_BATCH_CONFLICT");
  }

  const existingReceipt = await db
    .prepare(`SELECT seal_batch_id FROM seal_batches WHERE sillok_receipt_id = ?`)
    .bind(receiptId)
    .first();
  if (existingReceipt && existingReceipt.seal_batch_id !== sealBatchId) {
    throw new HttpError(
      409,
      `Sillok receipt ${receiptId} is already bound to batch ${existingReceipt.seal_batch_id}`,
      "RECEIPT_ALREADY_USED"
    );
  }

  // Phase 1: enter COMMITTING (binds external receipt permanently even if breaker tripped mid-seal!)
  if (batch.status !== "COMMITTING") {
    try {
      const enterCommit = await db
        .prepare(
          `UPDATE seal_batches
           SET status = 'COMMITTING', sillok_receipt_id = ?
           WHERE seal_batch_id = ? AND status IN ('CLAIMED', 'SEALING', 'EXPIRED')`
        )
        .bind(receiptId, sealBatchId)
        .run();
      if (Number(enterCommit?.meta?.changes ?? 0) !== 1) {
        throw new HttpError(409, `Seal batch ${sealBatchId} could not enter COMMITTING state`, "SEAL_BATCH_CONFLICT");
      }
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(409, `Seal batch ${sealBatchId} conflicts with another active seal batch`, "SEAL_BATCH_CONFLICT");
    }
  }

  // Phase 2: commit ALL items missing either `committed_at` OR `audit_emitted = 1`!
  const { results: remainingItems } = await db
    .prepare(
      `SELECT seal_batch_id, case_id, endorsement_id, seal_case, seal_endorsement, committed_at, audit_emitted
       FROM seal_batch_items
       WHERE seal_batch_id = ? AND (committed_at IS NULL OR audit_emitted = 0)
       ORDER BY case_id ASC`
    )
    .bind(sealBatchId)
    .all();

  const outcomes = [];
  let haltedByBreaker = false;

  for (const item of remainingItems) {
    const current = await db
      .prepare(`SELECT case_id, track, status, domain_trust_tier, requested_units, sillok_receipt_id FROM intake_cases WHERE case_id = ?`)
      .bind(item.case_id)
      .first();

    if (!current || current.status === "WITHDRAWN") {
      await db
        .prepare(
          `UPDATE seal_batch_items SET committed_at = COALESCE(committed_at, ?), audit_emitted = 1
           WHERE seal_batch_id = ? AND case_id = ?`
        )
        .bind(nowIso, sealBatchId, item.case_id)
        .run();
      outcomes.push({ outcome: "SKIPPED_WITHDRAWN", case_id: item.case_id });
      continue;
    }

    const readyToConverge =
      current.domain_trust_tier === "TIER_A_REGISTRY" &&
      (current.track === "small_hospital_referral" ? Boolean(item.endorsement_id) : true);

    if (!item.committed_at) {
      const itemStmts = [];
      if (item.seal_case === 1 && !current.sillok_receipt_id) {
        itemStmts.push(
          db
            .prepare(
              `UPDATE intake_cases
               SET sillok_receipt_id = ?, sillok_manifest_sha256 = ?, sillok_sealed_at = ?, updated_at = ?
               WHERE case_id = ? AND sillok_receipt_id IS NULL`
            )
            .bind(receiptId, manifestSha256, nowIso, nowIso, item.case_id)
        );
      }
      if (item.endorsement_id && item.seal_endorsement === 1) {
        itemStmts.push(
          db
            .prepare(
              `UPDATE endorsements
               SET sillok_receipt_id = ?, sillok_sealed_at = ?
               WHERE endorsement_id = ? AND sillok_receipt_id IS NULL`
            )
            .bind(receiptId, nowIso, item.endorsement_id)
        );
      }
      if (readyToConverge) {
        itemStmts.push(
          db
            .prepare(
              `UPDATE intake_cases
               SET status = 'PLEDGE_CONVERGED', pledge_converged_at = COALESCE(pledge_converged_at, ?), updated_at = ?
               WHERE case_id = ? AND status IN ('EMAIL_VERIFIED', 'ENDORSEMENT_VERIFIED', 'SILLOK_SEALED')`
            )
            .bind(nowIso, nowIso, item.case_id)
        );
      }
      itemStmts.push(
        db
          .prepare(`UPDATE seal_batch_items SET committed_at = ? WHERE seal_batch_id = ? AND case_id = ?`)
          .bind(nowIso, sealBatchId, item.case_id)
      );
      await db.batch(itemStmts);
    }

    // Step 2b (Astra M1 + Opus L-4): Guarantee EXACTLY ONE `SILLOK_SEALED` audit event per committed item!
    if (Number(item.audit_emitted) === 0) {
      const existingEv = await db
        .prepare(
          `SELECT seq FROM audit_events
           WHERE event_type = 'SILLOK_SEALED' AND case_id = ? AND payload_json LIKE ?
           LIMIT 1`
        )
        .bind(item.case_id, `%"seal_batch_id":"${sealBatchId}"%`)
        .first();
      if (!existingEv) {
        await appendAuditEvent(db, {
          eventType: "SILLOK_SEALED",
          caseId: item.case_id,
          actor,
          payload: {
            seal_batch_id: sealBatchId,
            sillok_receipt_id: receiptId,
            manifest_sha256: manifestSha256,
            endorsement_id: item.endorsement_id || null,
            converged: readyToConverge,
          },
          nowIso,
        });
      }
      await db
        .prepare(`UPDATE seal_batch_items SET audit_emitted = 1 WHERE seal_batch_id = ? AND case_id = ?`)
        .bind(sealBatchId, item.case_id)
        .run();
    }

    // Step 2c: Pool allocation runs ONLY if circuit breaker is closed! (If open, receipt is still safely sealed!)
    const livePool = await getPoolRow(db);
    if (livePool.circuit_breaker_open === 1) {
      haltedByBreaker = true;
      outcomes.push({ outcome: "SEALED_BREAKER_HOLD", case_id: item.case_id, sillok_receipt_id: receiptId });
    } else if (readyToConverge) {
      const decision = await evaluatePoolOrWaitlist(db, { caseId: item.case_id, actor, env, nowIso });
      outcomes.push(decision);
    } else {
      outcomes.push({ outcome: "SEALED_PENDING_GATE", case_id: item.case_id, sillok_receipt_id: receiptId });
    }
  }

  // Phase 3: transition COMMITTING -> SEALED ONLY when 0 items lack committed_at OR audit_emitted!
  const remRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM seal_batch_items
       WHERE seal_batch_id = ? AND (committed_at IS NULL OR audit_emitted = 0)`
    )
    .bind(sealBatchId)
    .first();
  const remainingCount = Number(remRow?.cnt ?? 0);

  if (remainingCount === 0) {
    const postHead = await db
      .prepare(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`)
      .first();
    await db
      .prepare(
        `UPDATE seal_batches
         SET status = 'SEALED',
             sealed_at = ?,
             post_commit_audit_seq = ?,
             post_commit_audit_hash = ?
         WHERE seal_batch_id = ? AND status = 'COMMITTING'`
      )
      .bind(nowIso, Number(postHead?.seq ?? 0), postHead?.event_hash || GENESIS_PREV_HASH, sealBatchId)
      .run();
  }

  return {
    ok: true,
    seal_batch_id: sealBatchId,
    batch_status: remainingCount === 0 ? "SEALED" : "COMMITTING",
    halted_by_breaker: haltedByBreaker,
    remaining_items: remainingCount,
    sillok_receipt_id: receiptId,
    manifest_sha256: manifestSha256,
    processed: outcomes.length,
    outcomes,
  };
}

export async function reconcileWaitlist(
  db,
  { env, actor = "worker_cron", nowIso = new Date().toISOString(), creditedGrantBatchId = null }
) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    return { promoted: [], stopped_reason: "circuit_breaker_open" };
  }

  const { results: converged } = await db
    .prepare(
      `SELECT case_id FROM intake_cases
       WHERE status = 'PLEDGE_CONVERGED' AND domain_trust_tier = 'TIER_A_REGISTRY'
       ORDER BY created_at ASC LIMIT 50`
    )
    .all();
  for (const c of converged) {
    await evaluatePoolOrWaitlist(db, { caseId: c.case_id, actor, env, nowIso, creditedGrantBatchId });
  }

  const { results: queued } = await db
    .prepare(
      `SELECT case_id, requested_units, waitlist_seq, compute_grant_batch_id
       FROM intake_cases
       WHERE status IN ('WAITLISTED', 'COMPUTE_GRANT_REQUESTED')
         AND domain_trust_tier = 'TIER_A_REGISTRY'
         AND sillok_receipt_id IS NOT NULL
       ORDER BY waitlist_seq ASC
       LIMIT 100`
    )
    .all();

  const promoted = [];
  for (const item of queued) {
    const latestAcct = await getPoolAccounting(db);
    const latestPool = latestAcct.pool;
    if (latestPool.circuit_breaker_open === 1) {
      return { promoted, stopped_reason: "circuit_breaker_open" };
    }

    // Check if this specific case can be funded by an active grant_credits balance
    let hasGrantCredit = false;
    const gId = creditedGrantBatchId || item.compute_grant_batch_id;
    if (gId && item.compute_grant_batch_id === gId) {
      const gc = await db
        .prepare(`SELECT remaining_units FROM grant_credits WHERE grant_batch_id = ?`)
        .bind(gId)
        .first();
      if (gc && Number(gc.remaining_units) >= Number(item.requested_units)) {
        hasGrantCredit = true;
      }
    }

    if (!hasGrantCredit) {
      if (Number(item.requested_units) > Number(latestPool.max_single_auto_units)) {
        continue;
      }
      if (latestAcct.self_available_units - Number(latestPool.safety_floor_units) < Number(item.requested_units)) {
        return { promoted, stopped_reason: "insufficient_pool_for_fifo_head", blocked_case_id: item.case_id };
      }
    }

    const res = await evaluatePoolOrWaitlist(db, {
      caseId: item.case_id,
      actor,
      env,
      nowIso,
      creditedGrantBatchId: hasGrantCredit ? gId : null,
    });
    if (res.outcome === "POOL_ALLOCATED") {
      promoted.push(res);
    } else if (res.reason === "WAITLIST_VELOCITY_CAP") {
      continue;
    } else if (res.outcome === "CIRCUIT_BREAKER_HOLD") {
      return { promoted, stopped_reason: res.reason || "circuit_breaker_open", blocked_case_id: item.case_id };
    }
  }
  return { promoted, stopped_reason: null };
}

/**
 * Rev 4 Zero-Side-Effect Atomic Pool Top-Up & Multi-Tranche Grant Credit (closes Astra M3/M9 + Opus L-5):
 *   - Transitions `compute_grant_batches` FIRST with unique `last_tranche_id` inside ONE `db.batch`;
 *     ALL downstream inserts (`grant_credit_tranches`, `pool_topups`, `grant_credits`, `compute_pool`)
 *     gate on `WHERE EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?)`.
 *     On ANY 409 conflict: ZERO rows modified in ANY table or audit log!
 *   - Partial grants enter `PARTIALLY_CREDITED` so subsequent tranches (`trancheRef`) can fund remaining
 *     demand without ever stranding cases OR unlocking the self-staked 100u safety floor!
 */
export async function topUpStakedPool(
  db,
  { env, addUnits, sourceCode, grantBatchId, trancheRef = "", actor = "founder_audit", nowIso = new Date().toISOString() }
) {
  const delta = parseIntStrict(addUnits, 1, 500000, "add_units");
  const cleanGrantBatch = grantBatchId ? cleanText(grantBatchId, 40) : null;
  const resolvedSourceCode =
    sourceCode && VALID_POOL_SOURCE_CODES.has(sourceCode) && sourceCode !== "SELF_STAKED_INITIAL"
      ? sourceCode
      : cleanGrantBatch
        ? "COMPUTE_GRANT_CREDITED"
        : "FOUNDER_TOPUP";
  const topupId = `TOP-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;

  if (cleanGrantBatch) {
    const batch = await db
      .prepare(`SELECT batch_id, dispatch_status, total_requested_units, credited_units FROM compute_grant_batches WHERE batch_id = ?`)
      .bind(cleanGrantBatch)
      .first();
    if (!batch || !["QUEUED", "DISPATCHED", "DISPATCH_UNCERTAIN", "PARTIALLY_CREDITED"].includes(batch.dispatch_status)) {
      throw new HttpError(409, `Grant batch ${cleanGrantBatch} not found or already credited/superseded`, "GRANT_ALREADY_CREDITED");
    }
    const remainingDeficit = Number(batch.total_requested_units) - Number(batch.credited_units || 0);
    if (delta > remainingDeficit) {
      throw new HttpError(
        400,
        `add_units (${delta}) exceeds remaining grant batch deficit (${remainingDeficit})`,
        "GRANT_CREDIT_EXCEEDS_REQUEST"
      );
    }

    const cleanTrancheRef = cleanText(trancheRef, 80) || cleanGrantBatch;
    const trancheId = `TRN-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;

    const res = await db.batch([
      db
        .prepare(
          `UPDATE compute_grant_batches
           SET credited_units = credited_units + ?,
               dispatch_status = CASE
                 WHEN credited_units + ? >= total_requested_units THEN 'APPROVED_CREDITED'
                 ELSE 'PARTIALLY_CREDITED'
               END,
               last_tranche_id = ?,
               dispatch_lease_token = '',
               dispatch_lease_until = NULL,
               updated_at = ?
           WHERE batch_id = ?
             AND dispatch_status IN ('QUEUED', 'DISPATCHED', 'DISPATCH_UNCERTAIN', 'PARTIALLY_CREDITED')
             AND credited_units + ? <= total_requested_units
             AND NOT EXISTS (SELECT 1 FROM grant_credit_tranches WHERE tranche_ref = ?)`
        )
        .bind(delta, delta, trancheId, nowIso, cleanGrantBatch, delta, cleanTrancheRef),
      db
        .prepare(
          `INSERT INTO grant_credit_tranches (tranche_id, grant_batch_id, tranche_ref, units, source_code, created_at)
           SELECT ?, ?, ?, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?)`
        )
        .bind(trancheId, cleanGrantBatch, cleanTrancheRef, delta, resolvedSourceCode, nowIso, cleanGrantBatch, trancheId),
      db
        .prepare(
          `INSERT INTO pool_topups (topup_id, grant_batch_id, tranche_ref, units, source_code, created_at)
           SELECT ?, ?, ?, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?)`
        )
        .bind(topupId, cleanGrantBatch, cleanTrancheRef, delta, resolvedSourceCode, nowIso, cleanGrantBatch, trancheId),
      db
        .prepare(
          `INSERT INTO grant_credits (grant_batch_id, credited_units, remaining_units, source_code, created_at, updated_at)
           SELECT ?, ?, ?, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?)
           ON CONFLICT(grant_batch_id) DO UPDATE SET
             credited_units = credited_units + excluded.credited_units,
             remaining_units = remaining_units + excluded.remaining_units,
             updated_at = excluded.updated_at`
        )
        .bind(cleanGrantBatch, delta, delta, resolvedSourceCode, nowIso, nowIso, cleanGrantBatch, trancheId),
      db
        .prepare(
          `UPDATE compute_pool
           SET staked_units = initial_staked_units + (SELECT COALESCE(SUM(units), 0) FROM pool_topups),
               pool_source_code = CASE
                 WHEN EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?) THEN ?
                 ELSE pool_source_code
               END,
               updated_at = CASE
                 WHEN EXISTS (SELECT 1 FROM compute_grant_batches WHERE batch_id = ? AND last_tranche_id = ?) THEN ?
                 ELSE updated_at
               END
           WHERE id = 1`
        )
        .bind(cleanGrantBatch, trancheId, resolvedSourceCode, cleanGrantBatch, trancheId, nowIso),
    ]);

    if (Number(res[0]?.meta?.changes ?? 0) !== 1 || Number(res[1]?.meta?.changes ?? 0) !== 1) {
      throw new HttpError(409, `Grant batch ${cleanGrantBatch} tranche already credited or state changed`, "GRANT_ALREADY_CREDITED");
    }
  } else {
    const cleanRef = cleanText(trancheRef, 80) || topupId;
    await db.batch([
      db
        .prepare(
          `INSERT INTO pool_topups (topup_id, grant_batch_id, tranche_ref, units, source_code, created_at)
           VALUES (?, NULL, ?, ?, ?, ?)`
        )
        .bind(topupId, cleanRef, delta, resolvedSourceCode, nowIso),
      db
        .prepare(
          `UPDATE compute_pool
           SET staked_units = initial_staked_units + (SELECT COALESCE(SUM(units), 0) FROM pool_topups),
               pool_source_code = ?,
               updated_at = ?
           WHERE id = 1`
        )
        .bind(resolvedSourceCode, nowIso),
    ]);
  }

  const pool = await getPoolRow(db);
  await appendAuditEvent(db, {
    eventType: "POOL_TOPPED_UP",
    caseId: cleanGrantBatch || "",
    actor,
    payload: {
      topup_id: topupId,
      add_units: delta,
      source_code: resolvedSourceCode,
      staked_units_after: pool.staked_units,
      grant_batch_id: cleanGrantBatch,
    },
    nowIso,
  });

  const promotion = await reconcileWaitlist(db, {
    env,
    actor,
    nowIso,
    creditedGrantBatchId: cleanGrantBatch,
  });
  const poolAfter = await getPoolRow(db);
  return {
    ok: true,
    topup_id: topupId,
    staked_units: poolAfter.staked_units,
    allocated_units: poolAfter.allocated_units,
    available_units: poolAfter.staked_units - poolAfter.allocated_units - poolAfter.reserved_units,
    promoted: promotion.promoted,
  };
}

export async function markGrantBatchDispatched(
  db,
  { batchId, leaseToken = "", channel, receipt, actor = "sillok_bridge", nowIso = new Date().toISOString() }
) {
  const pool = await getPoolRow(db);
  if (pool.circuit_breaker_open === 1) {
    throw new HttpError(423, "Circuit breaker is open; grant dispatch commit halted", "CIRCUIT_BREAKER_OPEN");
  }
  const cleanBatch = cleanText(batchId, 40);
  const cleanToken = cleanText(leaseToken, 64);
  const cleanChannel = cleanText(channel || "webhook", 40);
  const cleanReceipt = cleanText(receipt || "", 300);

  if (!cleanBatch || !cleanToken) {
    throw new HttpError(409, "Valid dispatch_lease_token is required to finalize grant dispatch", "LEASE_TOKEN_MISMATCH");
  }

  const batch = await db
    .prepare(`SELECT * FROM compute_grant_batches WHERE batch_id = ?`)
    .bind(cleanBatch)
    .first();
  if (!batch) throw new HttpError(404, `Grant batch ${cleanBatch} not found`);

  if (batch.dispatch_status !== "DISPATCHING" || !timingSafeEqualStr(cleanToken, batch.dispatch_lease_token)) {
    throw new HttpError(409, "Invalid or stale dispatch_lease_token", "LEASE_TOKEN_MISMATCH");
  }
  if (Number(batch.breaker_epoch) !== Number(pool.breaker_epoch)) {
    throw new HttpError(423, "Circuit breaker tripped after grant dispatch lease", "BREAKER_EPOCH_MISMATCH");
  }

  const activeCountRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM intake_cases
       WHERE compute_grant_batch_id = ? AND status = 'COMPUTE_GRANT_REQUESTED'`
    )
    .bind(cleanBatch)
    .first();
  const countChangedInFlight = Number(activeCountRow?.cnt ?? 0) !== Number(batch.total_waitlisted_cases);

  // Rev 4/Final (Astra M4 + Fable M3): STRICTLY require DISPATCHING + matching lease token.
  // If a case withdrew/changed while POST was in-flight and succeeded, finalize DISPATCHED + record amendment (NEVER supersede & double-POST!).
  const res = await db
    .prepare(
      `UPDATE compute_grant_batches
       SET dispatch_status = 'DISPATCHED', dispatch_channel = ?, dispatch_receipt = ?,
           dispatch_lease_token = '', dispatch_lease_until = NULL, dispatched_at = ?, updated_at = ?
       WHERE batch_id = ? AND dispatch_status = 'DISPATCHING' AND dispatch_lease_token = ?`
    )
    .bind(cleanChannel, cleanReceipt, nowIso, nowIso, cleanBatch, cleanToken)
    .run();
  if (Number(res?.meta?.changes ?? 0) !== 1) {
    throw new HttpError(409, `Grant batch ${cleanBatch} lease lost or already finalized`);
  }
  if (countChangedInFlight) {
    const existingAmend = await db
      .prepare(`SELECT COUNT(*) AS c FROM grant_batch_amendments WHERE grant_batch_id = ?`)
      .bind(cleanBatch)
      .first();
    if (Number(existingAmend?.c ?? 0) === 0) {
      let refCaseId = null;
      const anyCase = await db
        .prepare(`SELECT case_id FROM intake_cases WHERE compute_grant_batch_id = ? LIMIT 1`)
        .bind(cleanBatch)
        .first();
      refCaseId = anyCase?.case_id || null;
      if (!refCaseId && batch.packet_json) {
        try {
          const parsed = JSON.parse(batch.packet_json);
          const candidate = parsed?.cases?.[0]?.case_id || parsed?.case_ids?.[0] || null;
          if (candidate) {
            const exists = await db.prepare(`SELECT case_id FROM intake_cases WHERE case_id = ?`).bind(candidate).first();
            refCaseId = exists?.case_id || null;
          }
        } catch {
          // ignore malformed packet json
        }
      }
      if (refCaseId) {
        const amendId = `AMD-${nowIso.slice(0, 10).replace(/-/g, "")}-${randomHex(4).toUpperCase()}`;
        await db
          .prepare(
            `INSERT INTO grant_batch_amendments (amendment_id, grant_batch_id, case_id, amendment_type, status, created_at)
             VALUES (?, ?, ?, 'BATCH_COUNT_CHANGED_IN_FLIGHT', 'PENDING_NOTIFY', ?)`
          )
          .bind(amendId, cleanBatch, refCaseId, nowIso)
          .run();
      }
    }
  }
  await appendAuditEvent(db, {
    eventType: "COMPUTE_GRANT_DISPATCHED",
    caseId: cleanBatch,
    actor,
    payload: {
      batch_id: cleanBatch,
      channel: cleanChannel,
      receipt_sha256: await sha256Hex(cleanReceipt),
      amended_in_flight: countChangedInFlight,
    },
    nowIso,
  });
  return { ok: true, batch_id: cleanBatch, dispatch_status: "DISPATCHED", amended: countChangedInFlight };
}

export async function setAuditCircuitBreaker(
  db,
  { open, reasonCode, actor = "founder_audit", nowIso = new Date().toISOString() }
) {
  const flag = open ? 1 : 0;
  const fallbackCode = flag ? "FOUNDER_MANUAL_HOLD" : "FOUNDER_MANUAL_RESUME";
  const safeReason = reasonCode && VALID_BREAKER_REASONS.has(reasonCode) ? reasonCode : fallbackCode;
  await db
    .prepare(
      `UPDATE compute_pool
       SET circuit_breaker_open = ?,
           circuit_breaker_reason = ?,
           breaker_epoch = CASE WHEN ? = 1 THEN breaker_epoch + 1 ELSE breaker_epoch END,
           updated_at = ?
       WHERE id = 1`
    )
    .bind(flag, flag ? safeReason : "", flag, nowIso)
    .run();
  const updated = await getPoolRow(db);
  const audit = await appendAuditEvent(db, {
    eventType: "AUDIT_CIRCUIT_BREAKER",
    actor,
    payload: { circuit_breaker_open: Boolean(flag), reason_code: safeReason, breaker_epoch: Number(updated.breaker_epoch) },
    nowIso,
  });
  return {
    ok: true,
    circuit_breaker_open: Boolean(flag),
    breaker_epoch: Number(updated.breaker_epoch),
    reason_code: safeReason,
    audit_event_hash: audit.event_hash,
  };
}

export async function getFounderAuditSummary(
  db,
  expectedAnchor = null,
  { incremental = false, verifyBackfillSlice = false } = {}
) {
  const telemetry = await getPublicPoolTelemetry(db);
  const chain = await verifyAuditChain(db, expectedAnchor, { incremental, verifyBackfillSlice });
  const poolInvariant = await verifyPoolInvariant(db);
  const { results: recentEvents } = await db
    .prepare(
      `SELECT seq, event_type, case_id, actor, payload_json, event_hash, created_at
       FROM audit_events ORDER BY seq DESC LIMIT 30`
    )
    .all();
  const { results: batches } = await db
    .prepare(
      `SELECT batch_id, target_institution, total_waitlisted_cases, total_requested_units,
              credited_units, total_estimated_monthly_krw, endorsed_small_hospitals, dispatch_status,
              dispatch_channel, dispatch_attempts, packet_sha256, dispatched_at, created_at
       FROM compute_grant_batches ORDER BY created_at DESC LIMIT 20`
    )
    .all();
  const { results: pendingDomains } = await db
    .prepare(
      `SELECT case_id, track, authorizing_domain, requested_units, country_code, created_at
       FROM intake_cases
       WHERE status = 'PENDING_DOMAIN_VERIFY'
       ORDER BY created_at ASC LIMIT 50`
    )
    .all();
  const { results: pendingAmendments } = await db
    .prepare(
      `SELECT amendment_id, grant_batch_id, case_id, amendment_type, status, created_at
       FROM grant_batch_amendments
       WHERE status = 'PENDING_NOTIFY'
       ORDER BY created_at ASC LIMIT 50`
    )
    .all();
  return {
    ok: true,
    audit_chain_verified: chain.ok,
    audit_chain: chain,
    pool_invariant_verified: poolInvariant.ok,
    pool_invariant: poolInvariant,
    telemetry,
    pending_domain_verify: pendingDomains,
    pending_amendments: pendingAmendments,
    recent_events: recentEvents,
    compute_grant_batches: batches,
  };
}

export async function runScheduledClosedLoopTick(db, env, fetchImpl = fetch, nowIso = new Date().toISOString()) {
  // Fable L7: Always prune expired rate_limits, sweep expired DISPATCHING leases, and verify audit chain even during breaker hold!
  const pruneBefore = addMsIso(nowIso, -48 * 3600 * 1000);
  await db.prepare(`DELETE FROM rate_limits WHERE updated_at < ?`).bind(pruneBefore).run();
  await sweepExpiredDispatchesToUncertain(db, nowIso);

  const pool = await getPoolRow(db);

  // Bounded incremental + rotating historical backfill audit-chain verification
  const chain = await verifyAuditChain(db, null, {
    incremental: true,
    maxPages: 4,
    verifyBackfillSlice: true,
  });
  if (!chain.ok) {
    if (pool.circuit_breaker_open === 0) {
      await autoTripCircuitBreaker(db, {
        reasonCode: "AUDIT_ANOMALY_CHAIN_BROKEN",
        actor: "worker_cron",
        details: { broken_at_seq: chain.broken_at_seq, reason: chain.reason },
        nowIso,
      });
    }
    return { ok: false, tripped: "AUDIT_ANOMALY_CHAIN_BROKEN", audit_chain: chain };
  }

  if (pool.circuit_breaker_open === 1) {
    return { ok: true, skipped: "circuit_breaker_open", reason: pool.circuit_breaker_reason };
  }

  const inv = await verifyPoolInvariant(db);
  if (!inv.ok) {
    await autoTripCircuitBreaker(db, {
      reasonCode: "AUDIT_ANOMALY_POOL_DRIFT",
      actor: "worker_cron",
      details: inv,
      nowIso,
    });
    return { ok: false, tripped: "AUDIT_ANOMALY_POOL_DRIFT", pool_invariant: inv };
  }

  const promotion = await reconcileWaitlist(db, { env, actor: "worker_cron", nowIso });
  const batch = await buildComputeGrantBatch(db, { actor: "worker_cron", env, nowIso });
  const dispatch = await dispatchQueuedGrantBatches(db, { env, actor: "worker_cron", fetchImpl, nowIso });
  return {
    ok: true,
    promoted_count: promotion.promoted.length,
    new_grant_batch_id: batch?.batch_id || null,
    dispatched_batches: dispatch.dispatched,
    dispatch_skipped: dispatch.skipped || null,
  };
}

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;

/**
 * Public read-only SILLOK-GATE-HEAD-V1 verification endpoint for the `testied_medical` gate.
 * Exposes ONLY hash-chain head state and (when queried by 64-hex `event_hash`) a zero-PII
 * cryptographic existence proof with `case_id_sha256` (never plaintext `case_id` or hospital PII).
 */
export async function getSillokGateHead(
  db,
  { origin = "https://testied.risconlabs.com", eventHash = "", nowIso = new Date().toISOString() } = {}
) {
  const cleanHash = typeof eventHash === "string" ? eventHash.trim() : "";
  if (cleanHash && !HEX64_LOWER_RE.test(cleanHash)) {
    throw new HttpError(400, "event_hash must be 64 lowercase hex characters", "INVALID_EVENT_HASH");
  }

  const countRow = await db
    .prepare(`SELECT COUNT(*) AS total_events, COALESCE(MAX(seq), 0) AS latest_seq FROM audit_events`)
    .first();
  const latestEvent = await db
    .prepare(`SELECT seq, event_hash, prev_hash, created_at FROM audit_events ORDER BY seq DESC LIMIT 1`)
    .first();
  const checkpoint = await db
    .prepare(`SELECT verified_seq, verified_hash, updated_at FROM audit_checkpoints WHERE id = 1`)
    .first();
  const latestSeal = await db
    .prepare(
      `SELECT seal_batch_id, sillok_receipt_id, post_commit_audit_seq, post_commit_audit_hash, sealed_at
       FROM seal_batches
       WHERE status = 'SEALED'
       ORDER BY sealed_at DESC
       LIMIT 1`
    )
    .first();

  let matchedEvent = null;
  if (cleanHash) {
    const ev = await db
      .prepare(
        `SELECT seq, event_type, case_id, payload_json, prev_hash, event_hash, created_at
         FROM audit_events
         WHERE event_hash = ?`
      )
      .bind(cleanHash)
      .first();

    if (!ev) {
      matchedEvent = { found: false, event_hash: cleanHash };
    } else {
      let parsedPayload = null;
      try {
        parsedPayload = JSON.parse(ev.payload_json || "{}");
      } catch {
        parsedPayload = null;
      }
      const extractHex64 = (val) =>
        typeof val === "string" && HEX64_LOWER_RE.test(val) ? val : null;

      let caseRow = null;
      let endorsementRow = null;
      if (ev.case_id) {
        caseRow = await db
          .prepare(
            `SELECT status, commitment_sha256, sillok_receipt_id, sillok_sealed_at
             FROM intake_cases
             WHERE case_id = ?`
          )
          .bind(ev.case_id)
          .first();
        endorsementRow = await db
          .prepare(
            `SELECT letter_file_sha256, endorsement_sha256, sillok_receipt_id
             FROM endorsements
             WHERE case_id = ?
             ORDER BY created_at DESC
             LIMIT 1`
          )
          .bind(ev.case_id)
          .first();
      }

      const commitmentSha256 =
        extractHex64(parsedPayload?.commitment_sha256) ||
        extractHex64(caseRow?.commitment_sha256) ||
        null;
      const letterFileSha256 =
        extractHex64(parsedPayload?.letter_file_sha256) ||
        extractHex64(endorsementRow?.letter_file_sha256) ||
        null;
      const endorsementSha256 =
        extractHex64(parsedPayload?.endorsement_sha256) ||
        extractHex64(endorsementRow?.endorsement_sha256) ||
        null;

      matchedEvent = {
        found: true,
        seq: Number(ev.seq),
        event_type: ev.event_type,
        created_at: ev.created_at,
        prev_hash: ev.prev_hash,
        event_hash: ev.event_hash,
        case_id_sha256: ev.case_id ? await sha256Hex(ev.case_id) : null,
        commitment_sha256: commitmentSha256,
        letter_file_sha256: letterFileSha256,
        endorsement_sha256: endorsementSha256,
        case_status: caseRow?.status || null,
        sillok_receipt_id: caseRow?.sillok_receipt_id || endorsementRow?.sillok_receipt_id || null,
        sillok_sealed_at: caseRow?.sillok_sealed_at || null,
      };
    }
  }

  return {
    ok: true,
    schema: "SILLOK-GATE-HEAD-V1",
    gate_id: "testied_medical",
    origin,
    checked_at: nowIso,
    production_phi_records: 0,
    custodial_hospital_pilots: 0,
    total_events: Number(countRow?.total_events ?? 0),
    latest_seq: Number(latestEvent?.seq ?? countRow?.latest_seq ?? 0),
    latest_event_hash: latestEvent?.event_hash || GENESIS_PREV_HASH,
    latest_checkpoint: checkpoint
      ? {
          verified_seq: Number(checkpoint.verified_seq ?? 0),
          verified_hash: checkpoint.verified_hash || GENESIS_PREV_HASH,
          updated_at: checkpoint.updated_at || null,
        }
      : null,
    latest_sealed_batch: latestSeal
      ? {
          seal_batch_id: latestSeal.seal_batch_id,
          sillok_receipt_id: latestSeal.sillok_receipt_id || null,
          post_commit_audit_seq:
            latestSeal.post_commit_audit_seq !== null ? Number(latestSeal.post_commit_audit_seq) : null,
          post_commit_audit_hash: latestSeal.post_commit_audit_hash || null,
          sealed_at: latestSeal.sealed_at || null,
        }
      : null,
    clinical_synthetic_sandbox: {
      environment: "SYNTHETIC_SANDBOX",
      contains_phi: false,
      merkle_algorithm: "RFC6962-SHA256",
      tree_size: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_8.body.tree_size,
      root_hash: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_8.body.root_hash,
      prior_tree_size: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_4.body.tree_size,
      prior_root_hash: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_4.body.root_hash,
      key_scope: CLINICAL_SANDBOX_BUNDLE.root_statement.signing_key.key_scope,
      sillok_receipt_id: CLINICAL_SANDBOX_BUNDLE.dual_tsa_anchor.sillok_receipt_id,
      rfc3161_authorities: CLINICAL_SANDBOX_BUNDLE.dual_tsa_anchor.rfc3161_authorities,
      head_endpoint: `${origin}/api/sillok/sandbox-head`,
      proof_endpoint: `${origin}/api/sillok/sandbox-proof?seq=5`,
      bundle_url: `${origin}/data/clinical-sandbox-checkpoint.json`,
      verifier_url: `${origin}/verifier/`,
    },
    matched_event: matchedEvent,
  };
}

export function getClinicalSandboxHead({ origin = "https://testied.risconlabs.com", nowIso = new Date().toISOString() } = {}) {
  const rs = CLINICAL_SANDBOX_BUNDLE.root_statement;
  return {
    ok: true,
    schema: "SILLOK-CLINICAL-SANDBOX-HEAD-V1",
    environment: "SYNTHETIC_SANDBOX",
    synthetic_only: true,
    contains_phi: false,
    production_phi_records: 0,
    origin,
    checked_at: nowIso,
    regulatory_and_evidentiary_boundary: CLINICAL_SANDBOX_BUNDLE.regulatory_and_evidentiary_boundary,
    root_statement_sha256: CLINICAL_SANDBOX_BUNDLE.root_statement_sha256,
    dual_tsa_anchor: CLINICAL_SANDBOX_BUNDLE.dual_tsa_anchor,
    signing_key: rs.signing_key,
    checkpoint_4: rs.checkpoint_4,
    checkpoint_8: rs.checkpoint_8,
    consistency_proof_4_to_8: rs.consistency_proof_4_to_8,
    events_summary: CLINICAL_SANDBOX_BUNDLE.events.map((ev, i) => ({
      seq: ev.seq,
      stream_id: ev.stream_id,
      event_type: ev.event_type,
      verdict: ev.verdict,
      recorded_at_utc: ev.recorded_at_utc,
      leaf_hash: CLINICAL_SANDBOX_BUNDLE.inclusion_proofs[i].leaf_hash,
    })),
    verifier_url: `${origin}/verifier/`,
    bundle_url: `${origin}/data/clinical-sandbox-checkpoint.json`,
  };
}

export function getClinicalSandboxProof({ seqParam = "", leafHashParam = "", origin = "https://testied.risconlabs.com" } = {}) {
  const cleanLeaf = typeof leafHashParam === "string" ? leafHashParam.trim() : "";
  const cleanSeq = typeof seqParam === "string" ? seqParam.trim() : "";
  if (!cleanSeq && !cleanLeaf) {
    throw new HttpError(400, "Provide ?seq=1..8 or ?leaf_hash=<64 lowercase hex>", "MISSING_PROOF_SELECTOR");
  }
  let idx = -1;
  if (cleanSeq) {
    if (!/^[1-9]\d*$/.test(cleanSeq)) {
      throw new HttpError(400, "seq must be a positive integer between 1 and 8", "INVALID_SEQ");
    }
    const seqNum = Number.parseInt(cleanSeq, 10);
    idx = CLINICAL_SANDBOX_BUNDLE.events.findIndex((e) => e.seq === seqNum);
    if (idx < 0) {
      throw new HttpError(404, `Synthetic sandbox event seq=${seqNum} not found (valid range: 1..8)`, "SANDBOX_SEQ_NOT_FOUND");
    }
  }
  if (cleanLeaf) {
    if (!HEX64_LOWER_RE.test(cleanLeaf)) {
      throw new HttpError(400, "leaf_hash must be 64 lowercase hex characters", "INVALID_LEAF_HASH");
    }
    const leafIdx = CLINICAL_SANDBOX_BUNDLE.inclusion_proofs.findIndex((p) => p.leaf_hash === cleanLeaf);
    if (leafIdx < 0) {
      throw new HttpError(404, "Synthetic sandbox leaf_hash not found", "SANDBOX_LEAF_NOT_FOUND");
    }
    if (idx >= 0 && idx !== leafIdx) {
      throw new HttpError(400, "seq and leaf_hash refer to different sandbox events", "SELECTOR_MISMATCH");
    }
    idx = leafIdx;
  }

  return {
    ok: true,
    schema: "SILLOK-CLINICAL-SANDBOX-PROOF-V1",
    environment: "SYNTHETIC_SANDBOX",
    contains_phi: false,
    origin,
    leaf_domain: CLINICAL_SANDBOX_BUNDLE.root_statement.leaf_domain,
    checkpoint_signature_domain: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_signature_domain,
    signing_key: CLINICAL_SANDBOX_BUNDLE.root_statement.signing_key,
    dual_tsa_anchor: CLINICAL_SANDBOX_BUNDLE.dual_tsa_anchor,
    event: CLINICAL_SANDBOX_BUNDLE.events[idx],
    inclusion_proof: CLINICAL_SANDBOX_BUNDLE.inclusion_proofs[idx],
    checkpoint_8: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_8,
    checkpoint_4: CLINICAL_SANDBOX_BUNDLE.root_statement.checkpoint_4,
    consistency_proof_4_to_8: CLINICAL_SANDBOX_BUNDLE.root_statement.consistency_proof_4_to_8,
  };
}
