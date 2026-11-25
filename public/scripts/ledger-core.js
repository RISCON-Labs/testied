// The verification half of the RISCON sealing core (evidence_seal.py, record format RISCON-EVIDENCE-V3),
// for browsers and Node >= 20. No DOM, no globals, nothing runs at import.
//
// What it checks, as EvidenceChain.verify() does: the SHA-256 record hash, the link to the previous record,
// seq continuity, the signer key against a key pinned by the caller (never the key inside the file), the
// Ed25519 signature, that each RFC 3161 token names this record, the stamp lag and ingest lag windows, and
// the signed checkpoint. What it does not check: the TSA's CMS signature and certificate chain. Those stay
// with `openssl ts -verify` offline; here a token is only read (a bounded DER walk) for what it names.
//
// Tested against golden vectors written by the Python core: tests/vectors/v3, tests/ledger-core.test.mjs.

export const RECORD_DOMAIN = "RISCON-EVIDENCE-V3";
export const GENESIS_HASH = "0".repeat(64);
// EvidenceChain defaults max_stamp_lag_sec=300 and max_ingest_lag_sec=120, and CLOCK_SKEW_TOLERANCE_MS.
export const DEFAULT_LIMITS = Object.freeze({ maxStampLagMs: 300_000, maxIngestLagMs: 120_000, clockSkewMs: 120_000 });

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const RFC8032_TEST_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ED25519 = { name: "Ed25519" };

const subtle = () => globalThis.crypto?.subtle;

// Match complete JSON strings and any numeric member value immediately after a key.
// This keeps nonce-like text inside signed payload_json strings out of the rewrite.
// Consume an unterminated string once so JSON.parse can reject it without rescanning its escapes.
const JSON_STRING_WITH_NUMBER = /("(?:[^"\\]|\\[\s\S])*(?:"|\\?$))(?:([ \t\r\n]*:[ \t\r\n]*)(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(?=[ \t\r\n]*[,}]))?/g;

export function parseLedgerJson(text) {
  // Legacy exports use JSON numbers for TSA nonces. Keep their source digits before
  // JSON.parse rounds them. The native parser still validates the entire input.
  return JSON.parse(text.replace(JSON_STRING_WITH_NUMBER, (match, key, colon, number) => {
    if (number === undefined || JSON.parse(key) !== "tsa_nonce") return match;
    return `${key}${colon}"${number}"`;
  }));
}

// ------------------------------------------------------------------------------------------ canon

// canon(v) equals Python json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
// allow_nan=False), i.e. evidence_seal.canonical_json, for null, booleans, well-formed strings, integers
// within +/-(2^53 - 1), BigInt, non-integer finite numbers, arrays and plain objects.
// It is exact for everything the core canonicalises: record headers and checkpoint bodies (strings and
// integers). It is NOT exact for re-parsed payloads: a Python float such as 4.0 arrives in JS as 4 and comes
// out "4", where Python writes "4.0". That is why payload_json is hashed as the stored text, never re-encoded.
// Throws on NaN and +/-Infinity, on integers beyond the safe range (JSON.parse has already rounded them),
// on lone surrogates (Python cannot UTF-8 encode them, so the core could never have hashed them), and on any
// other type (undefined, functions, Dates, Maps, sparse array holes).
export function canon(v) {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "string":
      return quote(v);
    case "bigint":
      return v.toString();
    case "number":
      return number(v);
    case "object": {
      if (Array.isArray(v)) return "[" + Array.from(v, canon).join(",") + "]";
      const proto = Object.getPrototypeOf(v);
      if (proto === Object.prototype || proto === null) {
        return "{" + Object.keys(v).sort(byCodePoint).map((k) => quote(k) + ":" + canon(v[k])).join(",") + "}";
      }
    }
  }
  throw new TypeError(`canon: ${Object.prototype.toString.call(v)} has no Python JSON form`);
}

function quote(s) {
  if (/[\uD800-\uDFFF]/u.test(s)) throw new TypeError("canon: lone surrogate in string");
  // JSON.stringify escapes exactly what Python's encoder escapes with ensure_ascii=False:
  // " \ \b \f \n \r \t as short escapes, other U+0000-U+001F as \u00xx (lower case), nothing else.
  return JSON.stringify(s);
}

// Python sorts keys by code point; Array.prototype.sort compares UTF-16 units, which puts U+10000 and above
// (surrogate pairs, D800-DFFF) before U+E000-U+FFFF. Shifting the unit ranges at the first difference fixes it.
function byCodePoint(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x !== y) return unitRank(x) - unitRank(y);
  }
  return a.length - b.length;
}
const unitRank = (u) => (u >= 0xe000 ? u - 0x800 : u >= 0xd800 ? u + 0x2000 : u);

function number(x) {
  if (!Number.isFinite(x)) throw new RangeError("canon: NaN and Infinity are not JSON (allow_nan=False)");
  if (Number.isInteger(x)) {
    if (!Number.isSafeInteger(x)) throw new RangeError("canon: integer beyond +/-(2^53 - 1); pass it as a BigInt");
    return String(x); // -0 becomes "0", as JSON.parse("-0") is Python int 0
  }
  return pythonFloatRepr(x);
}

// Python's repr(float) uses the same shortest round-trip digits as JS but switches to exponent form when the
// decimal point would sit at or before -4 or after 16 digits, and writes the exponent as e-05 / e+16.
function pythonFloatRepr(x) {
  const [mantissa, e = "0"] = String(Math.abs(x)).split("e");
  const [ip, fp = ""] = mantissa.split(".");
  const raw = (ip + fp).replace(/^0+/, "");
  const digits = raw.replace(/0+$/, "");
  const point = Number(e) - fp.length + raw.length; // value = 0.<digits> x 10^point
  let out;
  if (point <= -4 || point > 16) {
    const exp = point - 1;
    out = digits[0] + (digits.length > 1 ? "." + digits.slice(1) : "") +
      "e" + (exp < 0 ? "-" : "+") + String(Math.abs(exp)).padStart(2, "0");
  } else if (point <= 0) {
    out = "0." + "0".repeat(-point) + digits;
  } else if (point >= digits.length) {
    out = digits + "0".repeat(point - digits.length) + ".0";
  } else {
    out = digits.slice(0, point) + "." + digits.slice(point);
  }
  return (x < 0 ? "-" : "") + out;
}

// ------------------------------------------------------------------------------------------ bytes and hashes

function bytesOf(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  throw new TypeError("expected bytes (Uint8Array, ArrayBuffer or a typed-array view)");
}

export function hex(bytes) {
  let s = "";
  for (const b of bytesOf(bytes)) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(s) {
  if (typeof s !== "string" || s.length % 2 !== 0 || /[^0-9a-fA-F]/.test(s)) {
    throw new TypeError("fromHex: expected an even-length hex string");
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// Strings are hashed as UTF-8, like Python's str.encode("utf-8"). Resolves to the 32-byte digest.
export async function sha256(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : bytesOf(data);
  return new Uint8Array(await subtle().digest("SHA-256", bytes));
}

// record_digest(build_header(...), payload_json): the header is canonical JSON, the payload the stored text.
export function recordDigest(r) {
  if (typeof r.payload_json !== "string") throw new TypeError("recordDigest: payload_json must be the stored text");
  const header = {
    seq: r.seq,
    prev_hash: r.prev_hash,
    stream_id: r.stream_id,
    record_type: r.record_type,
    subject_id: r.subject_id,
    event_time_ms: r.event_time_ms,
    recorded_time_ms: r.recorded_time_ms,
    signer_pubkey_hex: r.signer_pubkey_hex,
  };
  return sha256(`${RECORD_DOMAIN}\n${canon(header)}\n${r.payload_json}`);
}

// The checkpoint is signed and stamped over SHA-256 of its canonical body, with no domain line.
export function checkpointDigest(cp) {
  const body = {};
  for (const k of ["schema", "head_seq", "head_hash", "created_ms", "signer_pubkey_hex"]) {
    if (!(k in cp)) throw new TypeError(`checkpoint is missing field ${k}`);
    body[k] = cp[k];
  }
  return sha256(canon(body));
}

// key_fingerprint(): SHA-256 of the 32 raw key bytes, as lower-case hex.
export async function fingerprint(pubkeyHex) {
  return hex(await sha256(fromHex(pubkeyHex)));
}

// supported is false only when this WebCrypto has no Ed25519. A malformed key on a capable browser gives
// {key: null, supported: true}; a known-good key (RFC 8032 test 1) tells the two cases apart.
export async function importEd25519(pubkeyHex) {
  const s = subtle();
  if (!s) return { key: null, supported: false };
  try {
    return { key: await s.importKey("raw", fromHex(pubkeyHex), ED25519, false, ["verify"]), supported: true };
  } catch {
    // fall through
  }
  try {
    await s.importKey("raw", fromHex(RFC8032_TEST_KEY), ED25519, false, ["verify"]);
    return { key: null, supported: true };
  } catch {
    return { key: null, supported: false };
  }
}

// ------------------------------------------------------------------------------------------ RFC 3161 token

class DerError extends Error {}
const fail = () => {
  throw new DerError("malformed DER");
};

// One TLV inside [pos, end). Single-byte tags only (all these structures use them), definite lengths only.
function tlv(b, pos, end) {
  if (pos + 2 > end) fail();
  const tag = b[pos];
  if ((tag & 0x1f) === 0x1f) fail();
  let len = b[pos + 1];
  let p = pos + 2;
  if (len === 0x80) fail(); // indefinite length is BER, never DER
  if (len > 0x80) {
    const n = len & 0x7f;
    if (n > 4 || p + n > end) fail();
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p++];
  }
  if (len > end - p) fail(); // runs past its parent
  return { tag, start: p, end: p + len };
}

function want(b, pos, end, tag) {
  const node = tlv(b, pos, end);
  if (node.tag !== tag) fail();
  return node;
}

function oid(b, n) {
  if (n.end === n.start || b[n.end - 1] & 0x80) fail();
  const arcs = [];
  let v = 0;
  for (let p = n.start; p < n.end; p++) {
    if (v > 2 ** 45) fail();
    v = v * 128 + (b[p] & 0x7f);
    if (!(b[p] & 0x80)) {
      arcs.push(v);
      v = 0;
    }
  }
  const first = arcs.shift(); // the first subidentifier packs two arcs (X.690 8.19.4)
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...arcs].join(".");
}

function integer(b, n) {
  if (n.end === n.start) fail();
  let v = 0n;
  for (let p = n.start; p < n.end; p++) v = (v << 8n) | BigInt(b[p]);
  if (b[n.start] & 0x80) v -= 1n << BigInt(8 * (n.end - n.start)); // two's complement
  return v;
}

function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
}

// GeneralizedTime as RFC 3161 requires it: YYYYMMDDHHMMSS[.f+]Z. The milliseconds are computed the way the
// core does, int(datetime.timestamp() * 1000) with asn1crypto's rounding of the fraction to microseconds,
// so they agree with tsa_gen_time_ms to the millisecond (exact for years up to 2255).
function generalizedTime(b, n) {
  if (n.end - n.start > 64) fail();
  const text = String.fromCharCode(...b.subarray(n.start, n.end));
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(text);
  if (!m) fail();
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  const monthDays = [31, y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > monthDays[mo - 1] || h > 23 || mi > 59 || s > 59) fail();
  let micros = 0;
  if (m[7]) {
    const num = BigInt(m[7]) * 1_000_000n;
    const den = 10n ** BigInt(m[7].length);
    micros = Number(num / den + (2n * (num % den) > den ? 1n : 0n)); // nearest, ties down (Fraction.limit_denominator)
  }
  const totalMicros = (((daysFromCivil(y, mo, d) * 24 + h) * 60 + mi) * 60 + s) * 1e6 + micros;
  return { text, ms: Math.trunc((totalMicros / 1e6) * 1000) };
}

function bytesFromTokenInput(input) {
  if (typeof input !== "string") return bytesOf(input);
  const bin = atob(input.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Reads what a TimeStampToken names, without judging who signed it:
// ContentInfo -> [0] SignedData -> encapContentInfo (id-ct-TSTInfo) -> [0] OCTET STRING -> TSTInfo.
// Returns null for anything malformed; never throws.
export function parseTimestampToken(base64OrBytes) {
  try {
    const b = bytesFromTokenInput(base64OrBytes);
    const ci = want(b, 0, b.length, 0x30);
    if (ci.end !== b.length) fail();
    const ct = want(b, ci.start, ci.end, 0x06);
    if (oid(b, ct) !== OID_SIGNED_DATA) fail();
    const sdWrap = want(b, ct.end, ci.end, 0xa0);
    const sd = want(b, sdWrap.start, sdWrap.end, 0x30);
    if (sd.end !== sdWrap.end) fail();
    const sdVersion = want(b, sd.start, sd.end, 0x02);
    const digestAlgs = want(b, sdVersion.end, sd.end, 0x31);
    const eci = want(b, digestAlgs.end, sd.end, 0x30);
    const eType = want(b, eci.start, eci.end, 0x06);
    if (oid(b, eType) !== OID_TST_INFO) fail();
    const eWrap = want(b, eType.end, eci.end, 0xa0);
    const octets = want(b, eWrap.start, eWrap.end, 0x04);
    if (octets.end !== eWrap.end) fail();
    const tst = want(b, octets.start, octets.end, 0x30);
    if (tst.end !== octets.end) fail();

    const version = want(b, tst.start, tst.end, 0x02);
    integer(b, version);
    const policy = want(b, version.end, tst.end, 0x06);
    const imprint = want(b, policy.end, tst.end, 0x30);
    const algId = want(b, imprint.start, imprint.end, 0x30);
    const alg = want(b, algId.start, algId.end, 0x06);
    const hashed = want(b, algId.end, imprint.end, 0x04);
    if (hashed.end !== imprint.end) fail();
    const serial = want(b, imprint.end, tst.end, 0x02);
    const genTime = want(b, serial.end, tst.end, 0x18);
    const time = generalizedTime(b, genTime);

    // After genTime: accuracy SEQUENCE?, ordering BOOLEAN?, nonce INTEGER?, then [0] tsa, [1] extensions.
    let nonce = null;
    for (let p = genTime.end; p < tst.end; ) {
      const el = tlv(b, p, tst.end);
      if (el.tag === 0x02) {
        nonce = integer(b, el);
        break;
      }
      if (el.tag !== 0x30 && el.tag !== 0x01) break;
      p = el.end;
    }

    integer(b, serial);
    const serialBytes = b.subarray(serial.start + (serial.end - serial.start > 1 && b[serial.start] === 0 ? 1 : 0), serial.end);
    return {
      hashAlgOid: oid(b, alg),
      imprintHex: hex(b.subarray(hashed.start, hashed.end)),
      genTimeMs: time.ms,
      genTimeText: time.text,
      serialHex: hex(serialBytes),
      policyOid: oid(b, policy),
      nonceDecimal: nonce === null ? null : nonce.toString(),
    };
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------------------------------ chain

const sameKey = (a, pinnedLower) => typeof a === "string" && a.toLowerCase() === pinnedLower;
const within = (lagMs, maxMs, skewMs) => Number.isFinite(lagMs) && lagMs <= maxMs && lagMs >= -skewMs;

// A Number that has already lost precision cannot prove a nonce match.
function sameNonce(tokenDecimal, column) {
  if (tokenDecimal === null) return false;
  const t = BigInt(tokenDecimal);
  if (typeof column === "bigint") return t === column;
  if (typeof column === "string") return /^-?\d+$/.test(column) && t === BigInt(column);
  if (typeof column === "number") return Number.isSafeInteger(column) && t === BigInt(column);
  return false;
}

// What the core's TimestampVerifier.verify() asks of a token, minus OpenSSL: it parses, its imprint is the
// SHA-256 of this record as it is now (not the stored record_hash; the two agree whenever hashOk), and its
// nonce is the one recorded with it. genTimeMs is read from the token, never from tsa_gen_time_ms.
function tokenFacts(b64, digest, nonceColumn, genTimeColumn) {
  const present = b64 !== null && b64 !== undefined;
  const t = present ? parseTimestampToken(b64) : null;
  const bound = !present ? null : Boolean(t && digest && t.hashAlgOid === OID_SHA256 && t.imprintHex === hex(digest));
  return {
    present,
    parsed: t !== null,
    bound,
    nonceOk: t && nonceColumn !== null && nonceColumn !== undefined ? sameNonce(t.nonceDecimal, nonceColumn) : null,
    imprintHex: t ? t.imprintHex : null,
    genTimeMs: t ? t.genTimeMs : null,
    columnAgrees: t && typeof genTimeColumn === "number" ? genTimeColumn === t.genTimeMs : null,
  };
}

const tokenValid = (t) => t.bound === true && t.nonceOk !== false;

// A browser status can only claim the checks it completed. These checks bind the
// token to a digest; the timestamp authority's signature is verified offline.
const tokenChecked = (token) => token.bound === true && token.nonceOk === true && token.columnAgrees !== false;

export function browserRecordState(row) {
  if (!row.ok) return "fail";
  return row.sigOk === true && tokenChecked(row.token) && row.token.stampLagOk === true ? "ok" : "warn";
}

export function browserCheckpointState(checkpoint) {
  if (checkpoint.ok === false) return "fail";
  return checkpoint.sigOk === true && tokenChecked(checkpoint.token) ? "ok" : "warn";
}

// Why a time stamp fails, most basic cause first, so the page can say what happened without
// borrowing another cause's wording. "unreadable": the token cannot be parsed. "other": it names
// different content. "nonce": it names this content, but the nonce stored with it is not the
// token's. "late": it was issued too long after the entry. null: nothing has failed.
export function tokenFailure(token) {
  if (!token.present) return null;
  if (!token.parsed) return "unreadable";
  if (token.bound === false) return "other";
  if (token.nonceOk === false) return "nonce";
  if (token.stampLagOk === false) return "late";
  return null;
}

// Why a checkpoint fails: "key" (signed by a key other than the pinned one), "signature",
// "match" (the chain no longer ends where the checkpoint says), or a time-stamp reason above.
export function checkpointFailure(checkpoint) {
  if (!checkpoint.present || checkpoint.ok !== false) return null;
  if (checkpoint.keyOk === false) return "key";
  if (checkpoint.sigOk === false) return "signature";
  if (checkpoint.match === false) return "match";
  return tokenFailure(checkpoint.token);
}

export function browserLedgerState(result) {
  if (!result.ok) return "fail";
  return browserCheckpointState(result.checkpoint) === "ok" && result.checkpoint.headSeq === result.rows.at(-1).seq &&
    result.rows.every((row) => browserRecordState(row) === "ok") ? "ok" : "warn";
}

/**
 * Verifies an exported ledger against a pinned key. Resolves to
 * {edSupported, pinnedFingerprint, fileKeyMatchesPinned, limits, ok,
 *  rows: [{r, seq, digestHex, hashOk, linkOk, seqOk, keyOk, sigOk,
 *          token: {present, parsed, bound, nonceOk, imprintHex, genTimeMs, columnAgrees, stampLagMs, stampLagOk},
 *          ingestLagMs, ingestOk, ok}],
 *  checkpoint: {present, headSeq, keyOk, sigOk, match, token: {present, parsed, bound, nonceOk, imprintHex, genTimeMs, columnAgrees}, ok},
 *  summary: {valid, fullyTimeAttested, contemporaneouslyRecorded, late, backdated, unstamped}}
 * sigOk is true, false, or null when not checked (no Ed25519 here, or WebCrypto threw).
 * summary mirrors the core's verify() report; rows add the browser's per-record view.
 */
export async function verifyChain({ records, checkpoint = null, pinnedKeyHex, fileKeyHex, limits } = {}) {
  const lim = { ...DEFAULT_LIMITS, ...limits };
  const pinned = String(pinnedKeyHex).toLowerCase();
  const { key, supported } = await importEd25519(pinned);
  let pinnedFingerprint = null;
  try {
    pinnedFingerprint = await fingerprint(pinned);
  } catch {
    // not a hex key; every row then fails keyOk or sigOk
  }

  // verify_signature(): false for a malformed or wrong signature, null when it could not be checked here.
  async function signatureOk(sigHex, digest) {
    if (!supported) return null;
    if (!key || typeof sigHex !== "string" || sigHex.length !== 128 || /[^0-9a-fA-F]/.test(sigHex)) return false;
    try {
      return await subtle().verify(ED25519, key, fromHex(sigHex), digest);
    } catch {
      return null;
    }
  }

  const rows = [];
  let expectedPrev = GENESIS_HASH;
  let prevSeq = null;
  for (const r of records) {
    let digest = null;
    try {
      digest = await recordDigest(r);
    } catch {
      // a header that cannot be canonicalised cannot match its hash
    }
    const digestHex = digest ? hex(digest) : null;
    const hashOk = digestHex !== null && digestHex === r.record_hash;
    const linkOk = r.prev_hash === expectedPrev;
    // Contiguity with the record before; the file decides where the run starts.
    const seqOk = Number.isSafeInteger(r.seq) && (prevSeq === null || r.seq === prevSeq + 1);
    const keyOk = sameKey(r.signer_pubkey_hex, pinned);
    // The core verifies the signature over the recomputed digest, so an edited record fails here too.
    const sigOk = keyOk && digest ? await signatureOk(r.signature_hex, digest) : false;
    const token = tokenFacts(r.tsa_token_b64, digest, r.tsa_nonce, r.tsa_gen_time_ms);
    token.stampLagMs = token.genTimeMs === null ? null : token.genTimeMs - r.recorded_time_ms;
    token.stampLagOk = token.stampLagMs === null ? null : within(token.stampLagMs, lim.maxStampLagMs, lim.clockSkewMs);
    const ingestLagMs = r.recorded_time_ms - r.event_time_ms;
    const ingestOk = within(ingestLagMs, lim.maxIngestLagMs, lim.clockSkewMs);
    const integrityOk = hashOk && linkOk && seqOk && keyOk && sigOk !== false && token.bound !== false && token.nonceOk !== false;
    const timingOk = token.stampLagOk !== false && ingestOk !== false;
    const ok = integrityOk && timingOk;
    rows.push({ r, seq: r.seq, digestHex, hashOk, linkOk, seqOk, keyOk, sigOk, token, ingestLagMs, ingestOk, integrityOk, timingOk, ok });
    expectedPrev = r.record_hash;
    prevSeq = r.seq;
  }

  const cp = { present: Boolean(checkpoint), headSeq: checkpoint?.head_seq ?? null, keyOk: null, sigOk: null, match: null, token: tokenFacts(null), ok: null };
  if (checkpoint) {
    let digest = null;
    try {
      digest = await checkpointDigest(checkpoint);
    } catch {
      // missing field: the core reports it and checks nothing else
    }
    cp.keyOk = sameKey(checkpoint.signer_pubkey_hex, pinned);
    cp.sigOk = cp.keyOk && digest ? await signatureOk(checkpoint.signature_hex, digest) : false;
    cp.token = tokenFacts(checkpoint.tsa_token_b64, digest, checkpoint.tsa_nonce, checkpoint.tsa_gen_time_ms);
    const head = records.find((x) => x.seq === checkpoint.head_seq);
    cp.match = Boolean(head) && head.record_hash === checkpoint.head_hash;
    cp.ok = Boolean(digest) && cp.keyOk && cp.sigOk !== false && cp.token.bound !== false && cp.token.nonceOk !== false && cp.match;
  }

  const signerKeys = [...records.map((x) => x.signer_pubkey_hex), ...(checkpoint ? [checkpoint.signer_pubkey_hex] : [])];
  if (fileKeyHex !== undefined) signerKeys.push(fileKeyHex);
  const fileKeyMatchesPinned = signerKeys.every((k) => sameKey(k, pinned));

  // The core's report: hard errors make it invalid; late stamps, delayed entries and missing stamps do not,
  // they only clear fully_time_attested / contemporaneously_recorded. The core numbers records from 1.
  const hardErrorFree = rows.every((x, i) => x.seq === i + 1 && x.linkOk && x.hashOk && x.keyOk && x.sigOk !== false &&
    (!x.token.present || tokenValid(x.token)));
  const late = rows.filter((x) => tokenValid(x.token) && x.token.stampLagOk === false).map((x) => x.seq);
  const backdated = rows.filter((x) => x.ingestOk === false).map((x) => x.seq);
  const summary = {
    valid: hardErrorFree && (!cp.present || cp.ok),
    fullyTimeAttested: rows.length > 0 &&
      rows.every(({ token }) => token.bound === true && token.nonceOk === true && token.stampLagOk === true) &&
      (!cp.present || cp.token.nonceOk === true),
    contemporaneouslyRecorded: rows.length > 0 && backdated.length === 0,
    late,
    backdated,
    unstamped: rows.filter((x) => !x.token.present).map((x) => x.seq),
  };

  return {
    edSupported: supported,
    pinnedFingerprint,
    fileKeyMatchesPinned,
    limits: lim,
    ok: summary.valid && rows.length > 0 && rows.every((x) => x.ok) && (!cp.present || cp.ok) && fileKeyMatchesPinned,
    rows,
    checkpoint: cp,
    summary,
  };
}

// What an insider without the signing key can do after an edit: recompute every hash and prev link from the
// start so the chain looks whole again. Signatures and tokens stay as they were, which is what gives it away.
export async function resealAsInsider(records) {
  let prev = GENESIS_HASH;
  const out = [];
  for (const r of records) {
    const copy = { ...r, prev_hash: prev };
    copy.record_hash = hex(await recordDigest(copy));
    prev = copy.record_hash;
    out.push(copy);
  }
  return out;
}
