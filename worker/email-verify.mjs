/**
 * Cryptographic Institutional Email Verifier Rev 4 for Cloudflare Email Routing (`email()` handler).
 *
 * Rev 4 Hardening (closes Astra H1/L6 + Opus L-2/L-3 + Opus PoC-1 1A/1B/1C):
 *   1. Strict 1:1 DKIM Signature Binding (defeats forged 2nd `DKIM-Signature` `b=`-prefix clone bypass!):
 *        - Exact `authserv-id` match (`authserv === trustedLower`, NO wildcard `*.mx.cloudflare.net`!).
 *        - Requires at least one trusted Cloudflare `Received: ... by <host>.mx.cloudflare.net` header
 *          above topmost `Authentication-Results` (unless explicitly disabled by test option).
 *        - Rejects IMMEDIATELY if topmost `Authentication-Results` contains ANY aligned `dkim != pass`
 *          (e.g. `dkim=fail`, `permerror`, `temperror`, `neutral`, `policy`).
 *        - Requires BOTH `header.s` (non-empty) AND `header.b` (>= 8 chars) on EVERY aligned `dkim=pass`.
 *        - Enforces 1-to-1 bijection between aligned `DKIM-Signature` headers and aligned `dkim=pass` entries:
 *          EVERY aligned `DKIM-Signature` in the message MUST pass ALL checks (no duplicate tags, no `l=`,
 *          strong SHA-256 algo, non-expired `x=`, `h=` covers `from:to:date:subject` [+ MIME headers if needed],
 *          and exact computed `bh=`). A single failing or extra aligned signature rejects the whole email!
 *        - Cross-checks `ARC-Authentication-Results` domain, `header.from`, and aligned `dkim=pass` match.
 *   2. Strict Positive Whitelist on DKIM-Signed `Subject:` (defeats ALL multilingual reply/auto-reply variants!):
 *        - Rejects RFC 2047 encoded-words (`=?...?=`) in `Subject:`.
 *        - Requires anchored exact format `^Testied (Verification|Endorsement) (TST-YYYYMMDD-XXXXXXXX)$`
 *          matching `directives.case_id` identically — blocks `Re:`, `회신:`, `자동 회신:`, `Out of Office:`,
 *          `Automatic reply:`, `WG:`, `RV:`, `返信:`, `転送:`, `回复:`, `[EXT] RE:` with zero blocklist gaps!
 *   3. Strict MIME Framing Integrity:
 *        - Rejects duplicate `Content-Type` / `Content-Transfer-Encoding` at both top-level and part-level.
 *        - Requires explicit multipart closing delimiter `--boundary--` (`MALFORMED_MULTIPART_MISSING_CLOSE`).
 *        - Rejects malformed Base64 / Quoted-Printable with ZERO raw fallback.
 */

const MAX_RAW_EMAIL_BYTES = 262144; // 256 KiB hard ceiling
const HEX64_RE = /^[0-9a-f]{64}$/;
const CASE_ID_RE = /^TST-\d{8}-[0-9A-F]{8}$/;
const CHALLENGE_RE = /^[0-9a-f]{32,128}$/;
const EMAIL_ADDR_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const POSITIVE_SUBJECT_RE = /^Testied\s+(Verification|Endorsement)\s+(TST-\d{8}-[0-9A-F]{8})$/i;
const QUOTED_BLOCK_RE = /^(?:>|on .+ wrote:|----+ ?original message|from:\s*.*@|보낸\s*사람\s*:|발신\s*:)/i;
const MAX_DATE_AGE_MS = 72 * 3600 * 1000;
const MAX_FUTURE_SKEW_MS = 15 * 60 * 1000;

function timingSafeEqualStr(a, b) {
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

async function sha256Base64(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const arr = new Uint8Array(digest);
  let bin = "";
  for (let i = 0; i < arr.length; i++) {
    bin += String.fromCharCode(arr[i]);
  }
  return btoa(bin);
}

export async function readEmailStreamBounded(raw, maxBytes = MAX_RAW_EMAIL_BYTES) {
  if (typeof raw === "string") {
    const bytes = new TextEncoder().encode(raw);
    if (bytes.byteLength > maxBytes) {
      throw new Error(`EMAIL_TOO_LARGE:${bytes.byteLength}`);
    }
    return raw;
  }
  if (raw instanceof Uint8Array) {
    if (raw.byteLength > maxBytes) {
      throw new Error(`EMAIL_TOO_LARGE:${raw.byteLength}`);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(raw);
  }
  if (raw && typeof raw.getReader === "function") {
    const reader = raw.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += u8.byteLength;
        if (total > maxBytes) {
          await reader.cancel("EMAIL_TOO_LARGE");
          throw new Error(`EMAIL_TOO_LARGE:${total}`);
        }
        chunks.push(u8);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(merged);
  }
  throw new Error("INVALID_EMAIL_STREAM");
}

export function parseRawRfc5322(rawText) {
  if (typeof rawText !== "string" || rawText.length === 0) {
    return { headers: [], body: "" };
  }
  let sepIdx = rawText.indexOf("\r\n\r\n");
  let sepLen = 4;
  const lfIdx = rawText.indexOf("\n\n");
  if (lfIdx !== -1 && (sepIdx === -1 || lfIdx < sepIdx)) {
    sepIdx = lfIdx;
    sepLen = 2;
  }
  const headerBlock = sepIdx === -1 ? rawText : rawText.slice(0, sepIdx);
  const body = sepIdx === -1 ? "" : rawText.slice(sepIdx + sepLen);

  const rawLines = headerBlock.split(/\r?\n/);
  const headers = [];
  for (const line of rawLines) {
    if (!line) continue;
    if (/^[ \t]/.test(line)) {
      if (headers.length > 0) {
        headers[headers.length - 1].rawValue += "\r\n" + line;
        headers[headers.length - 1].value += " " + line.trim();
      }
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const rawVal = line.slice(colon + 1);
    headers.push({
      name,
      rawValue: rawVal,
      value: rawVal.trim(),
    });
  }
  return { headers, body };
}

export function extractSingleAddress(headerVal) {
  if (typeof headerVal !== "string") return null;
  const cleaned = headerVal.replace(/"[^"]*"/g, " ").replace(/\([^)]*\)/g, " ").trim();
  if (cleaned.includes(",")) return null;
  const angleMatches = [...cleaned.matchAll(/<([^<>@\s]+@[^<>@\s]+)>/g)];
  let addr = "";
  if (angleMatches.length > 1) return null;
  if (angleMatches.length === 1) {
    addr = angleMatches[0][1].trim().toLowerCase();
  } else {
    const bareMatches = cleaned.match(/[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/g);
    if (!bareMatches || bareMatches.length !== 1) return null;
    addr = bareMatches[0].toLowerCase();
  }
  if (!EMAIL_ADDR_RE.test(addr)) return null;
  const at = addr.lastIndexOf("@");
  return { email: addr, domain: addr.slice(at + 1) };
}

export function isDomainAligned(fromDomain, signingDomain) {
  const f = String(fromDomain || "").toLowerCase().replace(/\.$/, "");
  const s = String(signingDomain || "").toLowerCase().replace(/\.$/, "");
  if (!f || !s) return false;
  return f === s || f.endsWith("." + s);
}

function parseAuthResultsSegments(val, trustedAuthservId) {
  const trustedLower = trustedAuthservId.toLowerCase();
  const stripped = String(val || "").replace(/\([^)]*\)/g, " ").replace(/\s+/g, " ").trim();
  const segments = stripped.split(";").map((s) => s.trim()).filter(Boolean);
  if (segments.length < 2) {
    return { ok: false, code: "MALFORMED_AUTH_RESULTS" };
  }
  const authserv = segments[0].trim().toLowerCase();
  // Rev 4 (Opus PoC-1 1C): EXACT authserv-id equality ONLY (no *.mx.cloudflare.net wildcard!)
  if (authserv !== trustedLower) {
    return { ok: false, code: "UNTRUSTED_AUTHSERV_ID", authserv };
  }

  const dkimPasses = [];
  const dkimFailures = [];
  let dmarcPass = null;
  let dmarcFail = false;

  for (const seg of segments.slice(1)) {
    const dkimM = /^dkim\s*=\s*([a-z0-9_-]+)/i.exec(seg);
    if (dkimM) {
      const result = dkimM[1].toLowerCase();
      const dMatch = /\bheader\.d\s*=\s*([a-z0-9.-]+)/i.exec(seg);
      const sMatch = /\bheader\.s\s*=\s*([a-z0-9._-]+)/i.exec(seg);
      const bMatch = /\bheader\.b\s*=\s*([a-z0-9+/=_-]+)/i.exec(seg);
      const entry = {
        result,
        domain: dMatch ? dMatch[1].toLowerCase().replace(/\.$/, "") : "",
        selector: sMatch ? sMatch[1].toLowerCase() : "",
        sigPrefix: bMatch ? bMatch[1].replace(/\s+/g, "") : "",
      };
      if (result === "pass") {
        if (!entry.domain) return { ok: false, code: "MALFORMED_AUTH_RESULTS" };
        dkimPasses.push(entry);
      } else {
        dkimFailures.push(entry);
      }
      continue;
    }
    const dmarcM = /^dmarc\s*=\s*([a-z0-9_-]+)/i.exec(seg);
    if (dmarcM) {
      const result = dmarcM[1].toLowerCase();
      const hfMatch = /\bheader\.from\s*=\s*([a-z0-9.-]+)/i.exec(seg);
      if (result === "pass") {
        dmarcPass = {
          headerFrom: hfMatch ? hfMatch[1].toLowerCase().replace(/\.$/, "") : "",
        };
      } else {
        dmarcFail = true;
      }
    }
  }

  if (dmarcFail || !dmarcPass) {
    return { ok: false, code: "DMARC_NOT_PASS" };
  }
  if (dkimPasses.length === 0) {
    return { ok: false, code: "DKIM_NOT_PASS" };
  }
  return { ok: true, authserv, dmarcPass, dkimPasses, dkimFailures };
}

export function parseTopmostAuthResults(headers, trustedAuthservId = "mx.cloudflare.net", requireReceived = true) {
  const arIdx = headers.findIndex((h) => h.name === "authentication-results");
  if (arIdx === -1) {
    return { ok: false, code: "MISSING_AUTH_RESULTS" };
  }

  // Strict check on Received headers sitting above topmost Authentication-Results
  const trustedEsc = trustedAuthservId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const cfReceivedRe = new RegExp(`\\bby\\s+(?:[a-z0-9-]+\\.)*${trustedEsc}\\b`, "i");
  let trustedReceivedCount = 0;
  for (let i = 0; i < arIdx; i++) {
    if (headers[i].name === "received") {
      if (!cfReceivedRe.test(headers[i].value)) {
        return { ok: false, code: "UNTRUSTED_HEADER_ABOVE_AUTH_RESULTS" };
      }
      trustedReceivedCount++;
    }
  }
  if (requireReceived && trustedReceivedCount === 0) {
    return { ok: false, code: "MISSING_TRUSTED_RECEIVED_HEADER" };
  }

  const parsed = parseAuthResultsSegments(headers[arIdx].value, trustedAuthservId);
  if (!parsed.ok) return parsed;

  // Cross-check topmost ARC-Authentication-Results from the same authserv if present
  const arcHdr = headers.find((h) => h.name === "arc-authentication-results");
  if (arcHdr) {
    const valNoI = arcHdr.value.replace(/^i\s*=\s*\d+\s*;\s*/i, "");
    const firstPart = valNoI.split(";")[0]?.trim().toLowerCase() || "";
    if (firstPart === trustedAuthservId.toLowerCase()) {
      const arcParsed = parseAuthResultsSegments(valNoI, trustedAuthservId);
      if (!arcParsed.ok) {
        return { ok: false, code: "ARC_AUTH_RESULTS_MISMATCH" };
      }
      if (arcParsed.dmarcPass.headerFrom !== parsed.dmarcPass.headerFrom) {
        return { ok: false, code: "ARC_AUTH_RESULTS_MISMATCH" };
      }
      const arcAlignedMatch = arcParsed.dkimPasses.some((ap) =>
        parsed.dkimPasses.some((p) => p.domain === ap.domain && p.selector === ap.selector)
      );
      if (!arcAlignedMatch) {
        return { ok: false, code: "ARC_AUTH_RESULTS_MISMATCH" };
      }
    }
  }

  return parsed;
}

/**
 * Parse a `DKIM-Signature` header's tag=value list per RFC 6376 §3.2, rejecting duplicate tags.
 */
export function parseDkimSignatureHeader(value) {
  const tags = {};
  const parts = String(value || "").split(";");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) return { ok: false, code: "MALFORMED_DKIM_TAG" };
    const k = trimmed.slice(0, eq).trim().toLowerCase();
    const v = trimmed.slice(eq + 1).trim();
    if (Object.hasOwn(tags, k)) {
      return { ok: false, code: "DKIM_DUPLICATE_TAG" };
    }
    tags[k] = v;
  }
  return { ok: true, tags };
}

export function canonicalizeDkimBody(rawBody, mode = "simple") {
  const crlf = String(rawBody || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\n/g, "\r\n");

  if (mode === "relaxed") {
    if (crlf.length === 0) return "";
    const lines = crlf.split("\r\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    const reduced = lines.map((line) => line.replace(/[ \t]+$/g, "").replace(/[ \t]+/g, " "));
    while (reduced.length > 0 && reduced[reduced.length - 1] === "") reduced.pop();
    if (reduced.length === 0) return "";
    return reduced.join("\r\n") + "\r\n";
  }

  if (crlf.length === 0) return "\r\n";
  const lines = crlf.split("\r\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length === 0) return "\r\n";
  return lines.join("\r\n") + "\r\n";
}

function decodeStrictBase64Utf8(raw) {
  const cleaned = String(raw || "").replace(/\s+/g, "");
  if (!cleaned || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    return null;
  }
  try {
    const bin = atob(cleaned);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function decodeStrictQuotedPrintable(input) {
  const s = String(input || "");
  if (/=(?!\r?\n|[0-9A-Fa-f]{2})/.test(s)) {
    return null;
  }
  const bytes = [];
  const unfolded = s.replace(/=\r?\n/g, "");
  for (let i = 0; i < unfolded.length; i++) {
    if (unfolded[i] === "=") {
      bytes.push(Number.parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = unfolded.charCodeAt(i);
      if (code > 127) {
        for (const b of new TextEncoder().encode(unfolded[i])) bytes.push(b);
      } else {
        bytes.push(code);
      }
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

/**
 * Strictly extract plain text from a `bh=`-verified body (NO silent fallback, strict closing boundary & part headers).
 */
function extractPlainTextStrict(headers, rawBody) {
  const ctHeader = headers.find((h) => h.name === "content-type")?.value || "text/plain";
  const cteHeader = (headers.find((h) => h.name === "content-transfer-encoding")?.value || "7bit")
    .toLowerCase()
    .trim();

  if (/multipart\//i.test(ctHeader)) {
    const bMatch = /boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(ctHeader);
    if (!bMatch) return { ok: false, code: "MALFORMED_MULTIPART_BOUNDARY" };
    const boundary = bMatch[1] || bMatch[2];
    const closeToken = `--${boundary}--`;
    if (!rawBody.includes(closeToken)) {
      return { ok: false, code: "MALFORMED_MULTIPART_MISSING_CLOSE" };
    }
    const parts = rawBody.split(`--${boundary}`);
    if (parts.length < 3) return { ok: false, code: "MALFORMED_MULTIPART_STRUCTURE" };

    const plainParts = [];
    for (const part of parts.slice(1)) {
      if (part.startsWith("--")) break;
      const parsed = parseRawRfc5322(part.replace(/^\r?\n/, ""));
      if (
        parsed.headers.filter((h) => h.name === "content-type").length > 1 ||
        parsed.headers.filter((h) => h.name === "content-transfer-encoding").length > 1
      ) {
        return { ok: false, code: "DUPLICATE_MIME_HEADER" };
      }
      const partCt = (parsed.headers.find((h) => h.name === "content-type")?.value || "text/plain").trim();
      if (/^text\/plain/i.test(partCt)) {
        const partCte = (parsed.headers.find((h) => h.name === "content-transfer-encoding")?.value || "7bit")
          .toLowerCase()
          .trim();
        let decoded;
        if (partCte === "base64") {
          decoded = decodeStrictBase64Utf8(parsed.body);
          if (decoded === null) return { ok: false, code: "MALFORMED_MIME_BASE64" };
        } else if (partCte === "quoted-printable") {
          decoded = decodeStrictQuotedPrintable(parsed.body);
          if (decoded === null) return { ok: false, code: "MALFORMED_MIME_QP" };
        } else if (partCte === "7bit" || partCte === "8bit" || partCte === "binary") {
          decoded = parsed.body;
        } else {
          return { ok: false, code: "UNSUPPORTED_MIME_ENCODING" };
        }
        plainParts.push(decoded);
      }
    }
    if (plainParts.length !== 1) {
      return { ok: false, code: "AMBIGUOUS_OR_MISSING_TEXT_PLAIN_PART" };
    }
    return { ok: true, text: plainParts[0] };
  }

  if (!/^text\/plain/i.test(ctHeader.trim())) {
    return { ok: false, code: "UNSUPPORTED_CONTENT_TYPE" };
  }
  if (cteHeader === "base64") {
    const decoded = decodeStrictBase64Utf8(rawBody);
    if (decoded === null) return { ok: false, code: "MALFORMED_MIME_BASE64" };
    return { ok: true, text: decoded };
  }
  if (cteHeader === "quoted-printable") {
    const decoded = decodeStrictQuotedPrintable(rawBody);
    if (decoded === null) return { ok: false, code: "MALFORMED_MIME_QP" };
    return { ok: true, text: decoded };
  }
  if (cteHeader === "7bit" || cteHeader === "8bit" || cteHeader === "binary") {
    return { ok: true, text: rawBody };
  }
  return { ok: false, code: "UNSUPPORTED_MIME_ENCODING" };
}

/**
 * Parse directives strictly from the TOP of the verified plain-text body (first 12 non-empty lines).
 */
export function parseChallengeDirectivesStrict(bodyText) {
  const lines = String(bodyText || "").split(/\r?\n/);
  let caseId = "";
  let challengeNonce = "";
  let letterFileSha256 = "";
  let draftSha256 = "";
  let coSponsorUnits = 0;
  let tertiaryHospitalName = "";
  let endorserDepartment = "";
  let endorserRole = "";
  let endorserName = "";
  let recommendationText = "";

  let nonEmptySeen = 0;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    nonEmptySeen++;
    if (QUOTED_BLOCK_RE.test(line)) {
      return { ok: false, code: "QUOTED_REPLY_BLOCK_FORBIDDEN" };
    }
    if (nonEmptySeen > 12) break;

    const m = /^([A-Z0-9_]{3,28})\s*:\s*(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1];
    const val = m[2].trim();
    if (key === "CASE" && !caseId) caseId = val.toUpperCase();
    else if (key === "CHALLENGE" && !challengeNonce) challengeNonce = val.toLowerCase();
    else if (key === "LETTER_SHA256" && !letterFileSha256) letterFileSha256 = val.toLowerCase();
    else if (key === "DRAFT_SHA256" && !draftSha256) draftSha256 = val.toLowerCase();
    else if (key === "CO_SPONSOR_UNITS") {
      const parsed = Number.parseInt(val, 10);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 25000) coSponsorUnits = parsed;
    } else if (key === "TERTIARY_HOSPITAL" && !tertiaryHospitalName) {
      tertiaryHospitalName = val.slice(0, 140);
    } else if (key === "DEPARTMENT" && !endorserDepartment) {
      endorserDepartment = val.slice(0, 100);
    } else if (key === "ROLE" && !endorserRole) {
      endorserRole = val.slice(0, 80);
    } else if (key === "NAME" && !endorserName) {
      endorserName = val.slice(0, 80);
    } else if (key === "RECOMMENDATION" && !recommendationText) {
      recommendationText = val.slice(0, 2000);
    }
  }

  return {
    ok: true,
    case_id: caseId,
    challenge_nonce: challengeNonce,
    letter_file_sha256: letterFileSha256,
    draft_sha256: draftSha256,
    co_sponsor_units: coSponsorUnits,
    tertiary_hospital_name: tertiaryHospitalName,
    endorser_department: endorserDepartment,
    endorser_role: endorserRole,
    endorser_name: endorserName,
    recommendation_text: recommendationText,
  };
}

/**
 * Full cryptographic verification of an inbound institutional verification/endorsement email (Rev 4).
 */
export async function verifyInboundInstitutionalEmail(rawEmailInput, options = {}) {
  const trustedAuthservId = options.trustedAuthservId || "mx.cloudflare.net";
  const requireReceived = options.requireTrustedReceived !== false;
  const nowMs = Date.parse(options.nowIso || new Date().toISOString());
  const allowedToSet = new Set(
    (options.allowedToAddresses || ["testied-verify@risconlabs.com", "testied-endorse@risconlabs.com"]).map((a) =>
      String(a).trim().toLowerCase()
    )
  );

  let rawText;
  try {
    rawText = await readEmailStreamBounded(rawEmailInput, options.maxBytes || MAX_RAW_EMAIL_BYTES);
  } catch (err) {
    return { ok: false, code: err.message.startsWith("EMAIL_TOO_LARGE") ? "EMAIL_TOO_LARGE" : "INVALID_EMAIL" };
  }

  const { headers, body } = parseRawRfc5322(rawText);

  // 1. Strict single From:, To:, Date:, Subject: headers
  const fromHeaders = headers.filter((h) => h.name === "from");
  if (fromHeaders.length !== 1) return { ok: false, code: "DUPLICATE_OR_MISSING_FROM" };
  const fromParsed = extractSingleAddress(fromHeaders[0].value);
  if (!fromParsed) return { ok: false, code: "INVALID_FROM_ADDRESS" };

  const toHeaders = headers.filter((h) => h.name === "to");
  if (toHeaders.length !== 1) return { ok: false, code: "DUPLICATE_OR_MISSING_TO" };
  const toParsed = extractSingleAddress(toHeaders[0].value);
  if (!toParsed || !allowedToSet.has(toParsed.email)) {
    return { ok: false, code: "SIGNED_TO_MISMATCH" };
  }

  const dateHeaders = headers.filter((h) => h.name === "date");
  if (dateHeaders.length !== 1) return { ok: false, code: "DUPLICATE_OR_MISSING_DATE" };
  const dateMs = Date.parse(dateHeaders[0].value);
  if (!Number.isFinite(dateMs)) return { ok: false, code: "INVALID_DATE_HEADER" };
  if (nowMs - dateMs > MAX_DATE_AGE_MS || dateMs - nowMs > MAX_FUTURE_SKEW_MS) {
    return { ok: false, code: "DATE_HEADER_OUT_OF_WINDOW" };
  }

  const subjectHeaders = headers.filter((h) => h.name === "subject");
  if (subjectHeaders.length !== 1) return { ok: false, code: "DUPLICATE_OR_MISSING_SUBJECT" };
  const subjectVal = subjectHeaders[0].value.replace(/\s+/g, " ").trim();
  if (!subjectVal || /=\?[^?]+\?[bqBQ]\?/.test(subjectVal)) {
    return { ok: false, code: "SUBJECT_NOT_EXACT_TEMPLATE" };
  }
  const subjMatch = POSITIVE_SUBJECT_RE.exec(subjectVal);
  if (!subjMatch) {
    return { ok: false, code: "SUBJECT_NOT_EXACT_TEMPLATE" };
  }
  const subjectKind = subjMatch[1].toLowerCase(); // "verification" | "endorsement"
  const subjectCaseId = subjMatch[2].toUpperCase();

  // 2. Reject replies, threads, auto-responders, and duplicate MIME headers across ALL occurrences
  if (headers.some((h) => h.name === "in-reply-to" || h.name === "references" || h.name === "x-auto-response-suppress")) {
    return { ok: false, code: "REPLY_OR_AUTORESPONDER_FORBIDDEN" };
  }
  if (headers.some((h) => h.name === "auto-submitted" && h.value.trim().toLowerCase() !== "no")) {
    return { ok: false, code: "REPLY_OR_AUTORESPONDER_FORBIDDEN" };
  }
  if (headers.some((h) => h.name === "precedence" && /^(?:bulk|junk|list|auto_reply)$/i.test(h.value.trim()))) {
    return { ok: false, code: "REPLY_OR_AUTORESPONDER_FORBIDDEN" };
  }
  if (headers.filter((h) => h.name === "content-type").length > 1) {
    return { ok: false, code: "DUPLICATE_MIME_HEADER" };
  }
  if (headers.filter((h) => h.name === "content-transfer-encoding").length > 1) {
    return { ok: false, code: "DUPLICATE_MIME_HEADER" };
  }

  // 3. Topmost Cloudflare Authentication-Results (+ mandatory trusted Received + ARC cross-check)
  const ar = parseTopmostAuthResults(headers, trustedAuthservId, requireReceived);
  if (!ar.ok) return { ok: false, code: ar.code };

  // 4. DMARC alignment with From: domain
  if (!ar.dmarcPass.headerFrom || ar.dmarcPass.headerFrom !== fromParsed.domain) {
    return { ok: false, code: "DMARC_DOMAIN_MISMATCH" };
  }

  // 5. Reject IMMEDIATELY if ANY aligned DKIM result in AR is not `pass` (defeats forged 2nd DKIM-Signature!)
  if (ar.dkimFailures.some((f) => !f.domain || isDomainAligned(fromParsed.domain, f.domain))) {
    return { ok: false, code: "ALIGNED_DKIM_FAILURE_PRESENT" };
  }

  const alignedPasses = ar.dkimPasses.filter((p) => isDomainAligned(fromParsed.domain, p.domain));
  if (alignedPasses.length === 0) {
    return { ok: false, code: "DKIM_DOMAIN_NOT_ALIGNED" };
  }
  // Require BOTH header.s AND header.b (>= 8 chars) on EVERY aligned pass (closes Astra H1 + Opus L-2!)
  for (const p of alignedPasses) {
    if (!p.selector || p.sigPrefix.length < 8) {
      return { ok: false, code: "DKIM_AR_MISSING_SELECTOR_OR_B_PREFIX" };
    }
  }

  // 6. Strict 1-to-1 verification of ALL aligned DKIM-Signature headers (ZERO skipped/failing aligned sigs!)
  const dkimSigHeaders = headers.filter((h) => h.name === "dkim-signature");
  if (dkimSigHeaders.length === 0) return { ok: false, code: "MISSING_DKIM_SIGNATURE" };

  const ctVal = (headers.find((h) => h.name === "content-type")?.value || "text/plain").trim();
  const cteVal = (headers.find((h) => h.name === "content-transfer-encoding")?.value || "7bit").toLowerCase().trim();

  const alignedSigParsed = [];
  for (const sigHdr of dkimSigHeaders) {
    const parsedTags = parseDkimSignatureHeader(sigHdr.value);
    if (!parsedTags.ok) return { ok: false, code: parsedTags.code };
    const sigD = (parsedTags.tags.d || "").toLowerCase().replace(/\.$/, "");
    if (isDomainAligned(fromParsed.domain, sigD)) {
      alignedSigParsed.push(parsedTags.tags);
    }
  }

  // Exact count match prevents injecting extra/cloned aligned DKIM-Signature headers!
  if (alignedSigParsed.length === 0) {
    return { ok: false, code: "NO_VERIFIED_ALIGNED_DKIM_SIGNATURE" };
  }
  if (alignedSigParsed.length !== alignedPasses.length) {
    return { ok: false, code: "AMBIGUOUS_OR_EXTRA_ALIGNED_DKIM_SIGNATURE" };
  }

  const matchedPassIndices = new Set();
  const verifiedMatches = [];

  for (const tags of alignedSigParsed) {
    if (Object.hasOwn(tags, "l")) {
      return { ok: false, code: "DKIM_BODY_LENGTH_TAG_FORBIDDEN" };
    }

    const sigD = (tags.d || "").toLowerCase().replace(/\.$/, "");
    const sigS = (tags.s || "").toLowerCase();
    const sigB = (tags.b || "").replace(/\s+/g, "");

    const passIdx = alignedPasses.findIndex(
      (p, idx) =>
        !matchedPassIndices.has(idx) &&
        p.domain === sigD &&
        p.selector === sigS &&
        sigB.startsWith(p.sigPrefix)
    );
    if (passIdx === -1) {
      return { ok: false, code: "DKIM_SIGNATURE_NOT_MATCHED_BY_AR" };
    }
    matchedPassIndices.add(passIdx);

    const algo = (tags.a || "").toLowerCase();
    if (algo !== "rsa-sha256" && algo !== "ed25519-sha256") {
      return { ok: false, code: "DKIM_UNSUPPORTED_ALGORITHM" };
    }

    if (Object.hasOwn(tags, "x")) {
      const expSec = Number.parseInt(tags.x, 10);
      if (!Number.isFinite(expSec) || nowMs / 1000 > expSec) {
        return { ok: false, code: "DKIM_SIGNATURE_EXPIRED" };
      }
    }

    const signedHdrs = new Set(
      String(tags.h || "")
        .split(":")
        .map((x) => x.trim().toLowerCase())
        .filter(Boolean)
    );
    if (!signedHdrs.has("from") || !signedHdrs.has("to") || !signedHdrs.has("date") || !signedHdrs.has("subject")) {
      return { ok: false, code: "DKIM_INCOMPLETE_SIGNED_HEADERS" };
    }
    if (/multipart\//i.test(ctVal) && !signedHdrs.has("content-type")) {
      return { ok: false, code: "DKIM_UNSIGNED_MIME_HEADERS" };
    }
    if ((cteVal === "base64" || cteVal === "quoted-printable") && !signedHdrs.has("content-transfer-encoding")) {
      return { ok: false, code: "DKIM_UNSIGNED_MIME_HEADERS" };
    }

    const bhExpected = (tags.bh || "").replace(/\s+/g, "");
    if (!bhExpected) return { ok: false, code: "MISSING_DKIM_BH" };

    const cTag = (tags.c || "simple/simple").toLowerCase();
    const cParts = cTag.split("/");
    const bodyMode = cParts.length >= 2 ? cParts[1] : "simple";
    if (bodyMode !== "simple" && bodyMode !== "relaxed") {
      return { ok: false, code: "UNSUPPORTED_DKIM_CANON" };
    }

    const canonBody = canonicalizeDkimBody(body, bodyMode);
    const computedBh = await sha256Base64(canonBody);
    if (!timingSafeEqualStr(computedBh, bhExpected)) {
      return { ok: false, code: "DKIM_BODY_HASH_MISMATCH" };
    }

    verifiedMatches.push({
      dkim_domain: sigD,
      dkim_selector: sigS,
      dkim_algo: algo,
      dkim_body_canon: bodyMode,
      dkim_body_sha256_b64: computedBh,
    });
  }

  const uniqueBodyHashes = new Set(verifiedMatches.map((m) => m.dkim_body_sha256_b64));
  if (uniqueBodyHashes.size !== 1) {
    return { ok: false, code: "AMBIGUOUS_DKIM_SIGNATURES" };
  }
  const verifiedSig = verifiedMatches[0];

  // 7. Strict MIME extraction (zero raw fallback on malformed MIME)
  const extracted = extractPlainTextStrict(headers, body);
  if (!extracted.ok) return { ok: false, code: extracted.code };

  // 8. Parse directives strictly from top of body (rejecting quoted blocks)
  const directives = parseChallengeDirectivesStrict(extracted.text);
  if (!directives.ok) return { ok: false, code: directives.code };

  if (!CASE_ID_RE.test(directives.case_id)) {
    return { ok: false, code: "MISSING_OR_INVALID_CASE_ID" };
  }
  if (!CHALLENGE_RE.test(directives.challenge_nonce)) {
    return { ok: false, code: "MISSING_OR_INVALID_CHALLENGE_NONCE" };
  }
  if (subjectCaseId !== directives.case_id) {
    return { ok: false, code: "SIGNED_SUBJECT_MISSING_CASE_ID" };
  }
  if (directives.letter_file_sha256 && !HEX64_RE.test(directives.letter_file_sha256)) {
    return { ok: false, code: "INVALID_LETTER_SHA256" };
  }
  if (directives.draft_sha256 && !HEX64_RE.test(directives.draft_sha256)) {
    return { ok: false, code: "INVALID_DRAFT_SHA256" };
  }

  return {
    ok: true,
    from_email: fromParsed.email,
    from_domain: fromParsed.domain,
    to_email: toParsed.email,
    subject: subjectVal,
    subject_kind: subjectKind,
    date_iso: new Date(dateMs).toISOString(),
    ...verifiedSig,
    case_id: directives.case_id,
    challenge_nonce: directives.challenge_nonce,
    letter_file_sha256: directives.letter_file_sha256,
    draft_sha256: directives.draft_sha256,
    co_sponsor_units: directives.co_sponsor_units,
    tertiary_hospital_name: directives.tertiary_hospital_name,
    endorser_department: directives.endorser_department,
    endorser_role: directives.endorser_role,
    endorser_name: directives.endorser_name,
    recommendation_text: directives.recommendation_text,
  };
}
