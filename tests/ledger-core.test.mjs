// node --test tests/   (Node >= 20; Ed25519 in WebCrypto)
// ledger-core.js against the golden vectors written by the Python core (tools/make_golden_vectors.py)
// and against the sealed samples served by the site.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "../public/scripts/ledger-core.js";
import { formatRecordNumbers, roomRecordStatus } from "../public/scripts/room-ledger.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..");
const VECTORS = join(HERE, "vectors", "v3");
const PINNED = "8245cf25328591adac95b7cdda76e7d856eada030dab2e9883e3c6e285c34b41";
const OTHER_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const readJson = (path) => core.parseLedgerJson(readFileSync(path, "utf8"));
const chainVectors = readdirSync(VECTORS).filter((f) => /^chain-.*\.json$/.test(f)).sort();
const sample = (name) => {
  const text = readFileSync(join(SITE, "public", "data", name), "utf8");
  return { text, ledger: core.parseLedgerJson(text) };
};
const run = (ledger, pinnedKeyHex, extra = {}) =>
  core.verifyChain({ records: ledger.records, checkpoint: ledger.checkpoint, pinnedKeyHex, fileKeyHex: ledger.trusted_public_key_hex, ...extra });

// The row fields a vector pins down, in the shape ledger-core returns.
function rowView(x) {
  const t = x.token;
  return {
    seq: x.seq, digestHex: x.digestHex, hashOk: x.hashOk, linkOk: x.linkOk, seqOk: x.seqOk, keyOk: x.keyOk, sigOk: x.sigOk,
    token: { present: t.present, parsed: t.parsed, bound: t.bound, nonceOk: t.nonceOk, genTimeMs: t.genTimeMs,
      columnAgrees: t.columnAgrees, stampLagMs: t.stampLagMs, stampLagOk: t.stampLagOk },
    ingestLagMs: x.ingestLagMs, ingestOk: x.ingestOk, ok: x.ok,
  };
}
const cpView = (c) => ({
  present: c.present, keyOk: c.keyOk, sigOk: c.sigOk, match: c.match, ok: c.ok,
  token: { present: c.token.present, parsed: c.token.parsed, bound: c.token.bound, nonceOk: c.token.nonceOk,
    genTimeMs: c.token.genTimeMs, columnAgrees: c.token.columnAgrees },
});
const factsView = (f) => f && {
  hashAlgOid: f.hash_alg_oid, imprintHex: f.imprint_hex, genTimeMs: f.gen_time_ms, genTimeText: f.gen_time_text,
  serialHex: f.serial_hex, policyOid: f.policy_oid, nonceDecimal: f.nonce_decimal,
};

// Temporarily replace one SubtleCrypto method (to simulate an old browser or a throwing WebCrypto).
async function withSubtle(method, impl, fn) {
  const s = globalThis.crypto.subtle;
  Object.defineProperty(s, method, { value: impl, configurable: true, writable: true });
  try {
    return await fn();
  } finally {
    delete s[method];
  }
}

// ------------------------------------------------------------------------------------------ canon

test("canon matches Python canonical_json on every golden case", async () => {
  const v = readJson(join(VECTORS, "canon.json"));
  assert.equal(v.record_domain, core.RECORD_DOMAIN);
  assert.ok(v.cases.length >= 10);
  for (const c of v.cases) {
    assert.equal(core.canon(c.value), c.canonical, c.name);
    assert.equal(core.hex(await core.sha256(core.canon(c.value))), c.sha256, c.name);
  }
});

test("canon sorts keys by code point, not by UTF-16 unit", () => {
  const keys = ["￿", "😀", "", "z"];
  assert.equal(core.canon(Object.fromEntries(keys.map((k) => [k, 0]))), '{"z":0,"":0,"￿":0,"😀":0}');
  assert.deepEqual([...keys].sort(), ["z", "😀", "", "￿"]); // what a naive sort would do
});

test("canon refuses values outside its domain", () => {
  for (const bad of [NaN, Infinity, -Infinity, 2 ** 53, -(2 ** 53), 1e300, undefined, () => 0, new Date(0), new Map(),
    "\ud800", "a\udc00b", { "\ud83d": 1 }, [1, , 2], Symbol("s")]) {
    assert.throws(() => core.canon(bad), String(typeof bad === "symbol" ? "symbol" : bad));
  }
  assert.equal(core.canon(2n ** 64n), "18446744073709551616");
  assert.equal(core.canon(-0), "0");
  assert.equal(core.canon(Object.create(null)), "{}");
});

test("hex, fromHex and fingerprint", async () => {
  const bytes = Uint8Array.from([0, 1, 127, 128, 255]);
  assert.equal(core.hex(bytes), "00017f80ff");
  assert.deepEqual(core.fromHex("00017F80ff"), bytes);
  for (const bad of ["0", "zz", "0x00", 12, null]) assert.throws(() => core.fromHex(bad));
  for (const name of ["sample-ledger.json", "delivery-sample.json", "sample-ledger-keyholder.json"]) {
    assert.equal(await core.fingerprint(PINNED), sample(name).ledger.trusted_key_fingerprint);
  }
  assert.equal(await core.fingerprint(PINNED.toUpperCase()), await core.fingerprint(PINNED));
});

test("importEd25519 never throws and tells a bad key from a missing algorithm", async () => {
  assert.equal((await core.importEd25519(PINNED)).supported, true);
  assert.ok((await core.importEd25519(PINNED)).key);
  for (const bad of ["", "abcd", "zz", null, undefined, 42]) {
    const r = await core.importEd25519(bad);
    assert.deepEqual(r, { key: null, supported: true });
  }
  await withSubtle("importKey", async () => { throw new DOMException("no", "NotSupportedError"); }, async () => {
    assert.deepEqual(await core.importEd25519(PINNED), { key: null, supported: false });
  });
});

// ------------------------------------------------------------------------------------------ golden chains

for (const file of chainVectors) {
  test(`golden vector ${file}`, async () => {
    const v = readJson(join(VECTORS, file));
    assert.equal(v.record_domain, core.RECORD_DOMAIN);
    assert.deepEqual(v.limits, { ...core.DEFAULT_LIMITS }, "the core's thresholds");
    const res = await run(v.ledger, v.pinned_key_hex);
    const exp = v.expected;

    assert.equal(res.edSupported, true);
    assert.equal(res.pinnedFingerprint, v.pinned_fingerprint);
    assert.deepEqual(res.rows.map(rowView), exp.rows);
    assert.deepEqual(res.checkpoint.present ? cpView(res.checkpoint) : null, exp.checkpoint);
    assert.deepEqual(res.summary, exp.summary);
    assert.equal(res.fileKeyMatchesPinned, exp.fileKeyMatchesPinned);
    assert.equal(res.ok, exp.ok);
    res.rows.forEach((x, i) => assert.equal(x.r, v.ledger.records[i], "rows keep the record for render()"));

    // The core's own report, field by field.
    const py = v.python_verify;
    assert.equal(res.summary.valid, py.valid, py.errors.join(" | "));
    assert.equal(res.summary.fullyTimeAttested, py.fully_time_attested);
    assert.equal(res.summary.contemporaneouslyRecorded, py.contemporaneously_recorded);
    assert.deepEqual(res.summary.late, py.time_attestation.late_or_skewed.map((x) => x.seq));
    assert.deepEqual(res.summary.backdated, py.time_attestation.backdated_or_delayed_events.map((x) => x.seq));
    assert.deepEqual(res.summary.unstamped, py.time_attestation.unstamped_seqs);
    assert.ok(py.trusted_key_fingerprints.includes(res.pinnedFingerprint));
    const errorSeqs = new Set(py.errors.map((e) => /^seq (\d+): (?!missing)/.exec(e)).filter(Boolean).map((m) => Number(m[1])));
    for (const x of res.rows) {
      const hard = !x.hashOk || !x.linkOk || !x.keyOk || x.sigOk === false || x.token.bound === false || x.token.nonceOk === false;
      assert.equal(hard, errorSeqs.has(x.seq), `seq ${x.seq}: a failed check is exactly a core error`);
    }

    // What each token names, exactly as asn1crypto and the core's verifier read it.
    v.ledger.records.forEach((r, i) => {
      const parsed = r.tsa_token_b64 === null ? null : core.parseTimestampToken(r.tsa_token_b64);
      assert.deepEqual(parsed, factsView(v.token_facts.records[i]), `token of seq ${r.seq}`);
    });
    if (v.ledger.checkpoint) {
      assert.deepEqual(core.parseTimestampToken(v.ledger.checkpoint.tsa_token_b64), factsView(v.token_facts.checkpoint));
    }
    for (const r of v.ledger.records) assert.equal(core.hex(await core.recordDigest(r)), res.rows.find((x) => x.r === r).digestHex);
  });
}

test("valid vector: pinned key matched case-insensitively, as the core does", async () => {
  const v = readJson(join(VECTORS, "chain-valid.json"));
  assert.equal(v.python_valid_with_uppercase_pinned_key, true);
  const res = await run(v.ledger, v.pinned_key_hex.toUpperCase());
  assert.equal(res.ok, true);
  assert.equal(res.summary.valid, true);
  assert.ok(res.rows.every((x) => x.keyOk && x.sigOk === true));
});

test("resealAsInsider reproduces the core's insider recompute byte for byte", async () => {
  const edited = readJson(join(VECTORS, "chain-payload-edit.json")).ledger.records;
  const insider = readJson(join(VECTORS, "chain-insider-reseal.json")).ledger.records;
  assert.deepEqual(await core.resealAsInsider(edited), insider);
});

// ------------------------------------------------------------------------------------------ real samples

test("ledger parsing preserves nonce lexemes and leaves the stored payload text intact", () => {
  const text = String.raw`{
    "records": [
      {"ts\u0061_nonce": 9223372036854775807, "seq": 1},
      {"tsa_nonce": "0009"},
      {"tsa_nonce": null},
      {"tsa_nonce": 9007199254740991.001},
      {"tsa_nonce": 1e-5000}
    ],
    "checkpoint": {"tsa_nonce": 18446744073709551615},
    "payload_json": "{\"tsa_nonce\":18446744073709551614,\"other\":1}",
    "other": {"count": 18, "signed": false, "note": "literal tsa_nonce"}
  }`;
  const parsed = core.parseLedgerJson(text);
  const ordinary = JSON.parse(text);
  assert.deepEqual(parsed.records.map((record) => record.tsa_nonce),
    ["9223372036854775807", "0009", null, "9007199254740991.001", "1e-5000"]);
  assert.equal(parsed.checkpoint.tsa_nonce, "18446744073709551615");
  assert.equal(parsed.records[0].seq, 1);
  assert.equal(parsed.payload_json, ordinary.payload_json);
  assert.deepEqual(parsed.other, ordinary.other);
  for (const bad of ['{"tsa_nonce":01}', '{"tsa_nonce":1e+}', '{"tsa_nonce":4,}', '{"tsa_nonce":2.}', '{"note":"']) {
    assert.throws(() => core.parseLedgerJson(bad), SyntaxError);
  }
});

test("record and checkpoint nonces do not match after rounding to the same Number", async () => {
  const { text, ledger } = sample("sample-ledger.json");
  const fields = [
    [ledger.records[0].tsa_nonce, (result) => result.rows[0].token],
    [ledger.checkpoint.tsa_nonce, (result) => result.checkpoint.token],
  ];
  for (const [exact, token] of fields) {
    const adjacent = (BigInt(exact) + 1n).toString();
    assert.notEqual(exact, adjacent);
    assert.equal(Number(exact), Number(adjacent));
    const pattern = new RegExp(`("tsa_nonce"\\s*:\\s*)${exact}(?=\\s*[,}])`, "g");
    assert.equal([...text.matchAll(pattern)].length, 1);
    for (const value of [adjacent, `${exact}.0`, `${exact}e0`]) {
      const result = await run(core.parseLedgerJson(text.replace(pattern, (_, key) => key + value)), PINNED);
      assert.equal(token(result).bound, true);
      assert.equal(token(result).nonceOk, false);
      assert.equal(core.browserLedgerState(result), "fail");
      assert.equal(result.summary.fullyTimeAttested, false);
    }
  }
});

test("exact decimal strings and BigInts match while already-rounded Numbers fail", async () => {
  const { ledger } = sample("sample-ledger.json");
  const nonce = ledger.records[0].tsa_nonce;
  const check = async (value) => {
    const records = [{ ...ledger.records[0], tsa_nonce: value }, ...ledger.records.slice(1)];
    return (await run({ ...ledger, records }, PINNED)).rows[0].token.nonceOk;
  };
  assert.equal(await check("00" + nonce), true);
  assert.equal(await check(BigInt(nonce)), true);
  assert.equal(await check(Number(nonce)), false);
});

// Regression: a time stamp whose stored nonce alone differed was explained on the page as
// "Names a different record", the wording for a time stamp bound to other content.
// Found on 2026-11-13 (Codex handoff) and reproduced on the ward table in both languages.
// Value: protects=each failure is reported by its own cause; fails_when=nonce, unreadable-token or
//   unknown-key failures fall back to another cause's wording; why_new=states were tested, not
//   reasons; seam=none; no_claim=the wording itself (tools/check_site.mjs and the browser check).
test("a failed time stamp or checkpoint is explained by its own cause", async () => {
  const { text, ledger } = sample("sample-ledger.json");
  const nonceChanged = (exact) => {
    const pattern = new RegExp(`("tsa_nonce"\\s*:\\s*)${exact}(?=\\s*[,}])`, "g");
    assert.equal([...text.matchAll(pattern)].length, 1);
    return core.parseLedgerJson(text.replace(pattern, (_, key) => key + (BigInt(exact) + 1n).toString()));
  };
  const record2 = (change) => ({ ...ledger, records: ledger.records.map((r) => (r.seq === 2 ? { ...r, ...change(r) } : r)) });
  const checkpoint = (change) => ({ ...ledger, checkpoint: { ...ledger.checkpoint, ...change(ledger.checkpoint) } });
  const edited = record2((r) => ({ payload_json: r.payload_json.replace("19.4", "9.4") }));
  assert.notEqual(edited.records[1].payload_json, ledger.records[1].payload_json);
  const flipped = (hexText) => (hexText[0] === "0" ? "1" : "0") + hexText.slice(1);

  // [what was done to the published sample, the ledger, reason for record 2's stamp, reason for the checkpoint]
  const cases = [
    ["nothing", ledger, null, null],
    ["record 2: stored nonce off by one", nonceChanged(ledger.records[1].tsa_nonce), "nonce", null],
    ["record 2: content edited", edited, "other", null],
    ["record 2: token is not a time stamp", record2(() => ({ tsa_token_b64: "AAAA" })), "unreadable", null],
    ["record 2: no token", record2(() => ({ tsa_token_b64: null, tsa_nonce: null, tsa_gen_time_ms: null })), null, null],
    ["checkpoint: stored nonce off by one", nonceChanged(ledger.checkpoint.tsa_nonce), null, "nonce"],
    ["checkpoint: carries record 1's time stamp", checkpoint(() => ({ tsa_token_b64: ledger.records[0].tsa_token_b64 })), null, "other"],
    ["checkpoint: token is not a time stamp", checkpoint(() => ({ tsa_token_b64: "AAAA" })), null, "unreadable"],
    ["checkpoint: signed by another key", checkpoint(() => ({ signer_pubkey_hex: OTHER_KEY })), null, "key"],
    ["checkpoint: signature altered", checkpoint((c) => ({ signature_hex: flipped(c.signature_hex) })), null, "signature"],
    ["records rehashed without the key", { ...ledger, records: await core.resealAsInsider(edited.records) }, "other", "match"],
  ];
  for (const [what, changed, stamp, cp] of cases) {
    const result = await run(changed, PINNED);
    assert.equal(core.tokenFailure(result.rows[1].token), stamp, `${what}: record 2's time stamp`);
    assert.equal(core.checkpointFailure(result.checkpoint), cp, `${what}: checkpoint`);
  }

  // A nonce-only mismatch still names its own record: that is why it needs its own wording.
  const nonceOnly = (await run(cases[1][1], PINNED)).rows[1];
  assert.deepEqual([nonceOnly.hashOk, nonceOnly.linkOk, nonceOnly.sigOk, nonceOnly.token.bound, nonceOnly.token.nonceOk], [true, true, true, true, false]);

  // A stamp issued too late is its own reason, and a missing checkpoint has none.
  const late = await run(sample("sample-ledger-keyholder.json").ledger, PINNED);
  assert.equal(core.tokenFailure(late.rows.find((x) => x.token.stampLagOk === false).token), "late");
  assert.equal(core.checkpointFailure((await run({ ...ledger, checkpoint: null }, PINNED)).checkpoint), null);
});

const sealedSamples = ["sample-ledger.json", "delivery-sample.json", "ltc-sample.json", "restraint-sample.json", "seclusion-sample.json", "cctv-sample.json"];
for (const name of sealedSamples) {
  test(`real sample ${name} verifies fully against the pinned key`, async () => {
    const { text, ledger } = sample(name);
    const res = await run(ledger, PINNED);
    assert.equal(res.edSupported, true);
    assert.equal(res.fileKeyMatchesPinned, true);
    assert.equal(res.pinnedFingerprint, ledger.trusted_key_fingerprint);
    assert.equal(res.ok, true);
    assert.equal(core.browserLedgerState(res), "ok");
    assert.deepEqual(res.summary, { valid: true, fullyTimeAttested: true, contemporaneouslyRecorded: true, late: [], backdated: [], unstamped: [] });
    assert.equal(res.summary.valid, ledger.verification_at_export.valid);
    assert.equal(res.summary.fullyTimeAttested, ledger.verification_at_export.fully_time_attested);
    for (const x of res.rows) {
      for (const k of ["hashOk", "linkOk", "seqOk", "keyOk", "ingestOk", "ok"]) assert.equal(x[k], true, `seq ${x.seq} ${k}`);
      assert.equal(x.sigOk, true, `seq ${x.seq} sigOk`);
      assert.equal(x.token.bound, true, `seq ${x.seq} token bound`);
      assert.equal(x.token.nonceOk, true, `seq ${x.seq} nonce`);
      assert.equal(x.token.stampLagOk, true, `seq ${x.seq} stamp lag`);
      assert.equal(x.token.columnAgrees, true, `seq ${x.seq}: genTime from the token equals tsa_gen_time_ms`);
      assert.equal(x.token.genTimeMs, x.r.tsa_gen_time_ms);
    }
    const cp = res.checkpoint;
    assert.deepEqual([cp.present, cp.keyOk, cp.sigOk, cp.match, cp.token.bound, cp.token.nonceOk, cp.token.columnAgrees, cp.ok],
      [true, true, true, true, true, true, true, true]);

    // The same exact decimal is visible in the export, the parsed ledger and the token.
    const nonceDigits = [...text.matchAll(/"tsa_nonce":\s*(\d+)/g)].map((m) => m[1]);
    const entries = [ledger.checkpoint, ...ledger.records];
    assert.deepEqual(entries.map((r) => r.tsa_nonce), nonceDigits);
    assert.deepEqual(entries.map((r) => core.parseTimestampToken(r.tsa_token_b64).nonceDecimal), nonceDigits);
  });
}

test("ward sample: an edit then an insider reseal fails on signature and token, not on hash or link", async () => {
  const { ledger } = sample("sample-ledger.json");
  const records = ledger.records.map((r) => ({ ...r }));
  const p = JSON.parse(records[1].payload_json);
  p.response_latency_sec = 4.2;
  records[1].payload_json = core.canon(p);

  const edited = await run({ ...ledger, records }, PINNED);
  assert.deepEqual(edited.rows.map((x) => x.ok), [true, false, true, true]);
  assert.deepEqual([edited.rows[1].hashOk, edited.rows[1].sigOk, edited.rows[1].token.bound], [false, false, false]);

  const resealed = await core.resealAsInsider(records);
  assert.notEqual(resealed[1], records[1]);
  assert.equal(records[1].record_hash, ledger.records[1].record_hash, "the input is not modified");
  assert.deepEqual(resealed.map((r) => r.signature_hex), records.map((r) => r.signature_hex), "signatures untouched");
  assert.deepEqual(resealed.map((r) => r.tsa_token_b64), records.map((r) => r.tsa_token_b64), "tokens untouched");
  const res = await run({ ...ledger, records: resealed }, PINNED);
  assert.equal(res.rows[0].ok, true);
  for (const x of res.rows.slice(1)) {
    assert.equal(x.hashOk, true, `seq ${x.seq} hash`);
    assert.equal(x.linkOk, true, `seq ${x.seq} link`);
    assert.equal(x.keyOk, true);
    assert.equal(x.sigOk, false, `seq ${x.seq} signature`);
    assert.equal(x.token.bound, false, `seq ${x.seq} token`);
    assert.equal(x.ok, false);
  }
  assert.equal(res.checkpoint.sigOk, true);
  assert.equal(res.checkpoint.match, false);
  assert.equal(res.summary.valid, false);
});

test("keyholder rewrite sample: everything a key holder can redo passes; late stamps and the checkpoint expose it", async () => {
  const { ledger } = sample("sample-ledger-keyholder.json");
  const res = await run(ledger, PINNED);
  const [r1, ...rest] = res.rows;
  assert.equal(r1.ok, true);
  assert.equal(r1.token.nonceOk, true);
  assert.equal(r1.token.stampLagOk, true);
  for (const x of rest) {
    for (const k of ["hashOk", "linkOk", "seqOk", "keyOk", "ingestOk"]) assert.equal(x[k], true, `seq ${x.seq} ${k}`);
    assert.equal(x.sigOk, true, `seq ${x.seq} sigOk`);
    assert.equal(x.token.bound, true, `seq ${x.seq} bound`);
    assert.equal(x.token.nonceOk, true, `seq ${x.seq} nonce`);
    assert.equal(x.token.columnAgrees, true);
    assert.equal(x.token.stampLagOk, false, `seq ${x.seq} stamp lag`);
    assert.ok(x.token.stampLagMs > 3_600_000);
    assert.equal(x.ok, false);
  }
  assert.equal(res.checkpoint.sigOk, true);
  assert.equal(res.checkpoint.token.bound, true);
  assert.equal(res.checkpoint.token.nonceOk, true);
  assert.equal(res.checkpoint.match, false);
  assert.deepEqual(res.summary, { valid: false, fullyTimeAttested: false, contemporaneouslyRecorded: true, late: [2, 3, 4], backdated: [], unstamped: [] });
  assert.equal(res.summary.valid, ledger.verification_at_export.valid);
  assert.equal(res.summary.fullyTimeAttested, ledger.verification_at_export.fully_time_attested);
});

test("a different pinned key fails every row on keyOk", async () => {
  for (const name of ["sample-ledger.json", "delivery-sample.json", "sample-ledger-keyholder.json"]) {
    const { ledger } = sample(name);
    const res = await run(ledger, OTHER_KEY);
    assert.equal(res.fileKeyMatchesPinned, false);
    assert.equal(res.ok, false);
    assert.equal(res.summary.valid, false);
    for (const x of res.rows) {
      assert.equal(x.keyOk, false);
      assert.equal(x.sigOk, false);
      assert.equal(x.hashOk, true);
      assert.equal(x.ok, false);
    }
    assert.equal(res.checkpoint.keyOk, false);
    assert.equal(res.checkpoint.sigOk, false);
  }
});

test("a file naming another key fails fileKeyMatchesPinned even when every signature is good", async () => {
  const { ledger } = sample("sample-ledger.json");
  const res = await run({ ...ledger, trusted_public_key_hex: OTHER_KEY }, PINNED);
  assert.ok(res.rows.every((x) => x.ok));
  assert.equal(res.fileKeyMatchesPinned, false);
  assert.equal(res.ok, false);
});

test("without Ed25519 signatures are 'not checked' (null), never failed", async () => {
  const { ledger } = sample("sample-ledger.json");
  await withSubtle("importKey", async () => { throw new DOMException("no", "NotSupportedError"); }, async () => {
    const res = await run(ledger, PINNED);
    assert.equal(res.edSupported, false);
    assert.ok(res.rows.every((x) => x.sigOk === null && x.ok));
    assert.equal(res.checkpoint.sigOk, null);
    assert.equal(res.summary.valid, true);
    assert.equal(core.browserLedgerState(res), "warn");
  });
});

test("an exception inside WebCrypto verify is 'not checked' (null), never failed", async () => {
  const { ledger } = sample("delivery-sample.json");
  await withSubtle("verify", async () => { throw new Error("boom"); }, async () => {
    const res = await run(ledger, PINNED);
    assert.equal(res.edSupported, true);
    assert.ok(res.rows.every((x) => x.sigOk === null && x.ok));
    assert.equal(res.checkpoint.sigOk, null);
    assert.equal(core.browserLedgerState(res), "warn");
    assert.ok(res.rows.every((x) => core.browserRecordState(x) === "warn"));
  });
});

test("records with a malformed signature or header fail without throwing", async () => {
  const { ledger } = sample("sample-ledger.json");
  const records = ledger.records.map((r) => ({ ...r }));
  records[0].signature_hex = "zz";
  records[1].signature_hex = records[1].signature_hex.slice(0, 126);
  delete records[2].payload_json;
  records[3].tsa_token_b64 = "!!!not base64!!!";
  const res = await run({ ...ledger, records }, PINNED);
  assert.deepEqual(res.rows.map((x) => x.sigOk), [false, false, false, true]);
  assert.equal(res.rows[2].hashOk, false);
  assert.deepEqual([res.rows[3].token.present, res.rows[3].token.parsed, res.rows[3].token.bound], [true, false, false]);
});

test("an unstamped record is reported, not failed", async () => {
  const { ledger } = sample("sample-ledger.json");
  const records = ledger.records.map((r, i) => (i === 2 ? { ...r, tsa_token_b64: null, tsa_nonce: null, tsa_gen_time_ms: null } : r));
  const res = await run({ ...ledger, records }, PINNED);
  assert.deepEqual(res.rows[2].token, { present: false, parsed: false, bound: null, nonceOk: null, imprintHex: null, genTimeMs: null, columnAgrees: null, stampLagMs: null, stampLagOk: null });
  assert.equal(res.rows[2].ok, true);
  assert.equal(core.browserLedgerState(res), "warn");
  assert.deepEqual(res.summary, { valid: true, fullyTimeAttested: false, contemporaneouslyRecorded: true, late: [], backdated: [], unstamped: [3] });
});

test("a missing record or checkpoint nonce leaves time attestation incomplete", async () => {
  for (const location of ["record", "checkpoint"]) {
    for (const value of [undefined, null]) {
      const { ledger } = sample("sample-ledger.json");
      const entry = location === "record" ? ledger.records[0] : ledger.checkpoint;
      if (value === undefined) delete entry.tsa_nonce;
      else entry.tsa_nonce = value;

      const result = await run(ledger, PINNED);
      const token = location === "record" ? result.rows[0].token : result.checkpoint.token;
      assert.equal(token.bound, true);
      assert.equal(token.nonceOk, null);
      assert.equal(result.summary.valid, true);
      assert.equal(core.browserLedgerState(result), "warn");
      assert.equal(result.summary.fullyTimeAttested, false, `${location} nonce ${value}`);
    }
  }
});

test("a tsa_gen_time_ms column that lies is ignored and reported", async () => {
  const { ledger } = sample("sample-ledger.json");
  const records = ledger.records.map((r, i) => (i === 1 ? { ...r, tsa_gen_time_ms: r.recorded_time_ms } : r));
  const res = await run({ ...ledger, records }, PINNED);
  assert.equal(res.rows[1].token.columnAgrees, false);
  assert.equal(res.rows[1].token.genTimeMs, ledger.records[1].tsa_gen_time_ms);
  assert.equal(res.rows[1].ok, true);
  assert.equal(core.browserLedgerState(res), "warn");
});

test("a checkpoint that covers only a prefix cannot complete the browser verdict", async () => {
  const { ledger } = sample("sample-ledger.json");
  const res = await run(ledger, PINNED);
  assert.equal(core.browserLedgerState({ ...res, checkpoint: { ...res.checkpoint, headSeq: 3 } }), "warn");
  const noCheckpoint = await run({ ...ledger, checkpoint: null }, PINNED);
  assert.equal(core.browserLedgerState(noCheckpoint), "warn");
  assert.equal(noCheckpoint.summary.fullyTimeAttested, true);
});

test("room reports distinguish waiting, partial checks, failures and unavailable records", () => {
  const labels = {
    checking: "checking", ledgerUnavailable: "ledger unavailable", ledgerInvalid: "ledger invalid",
    ledgerPartial: "ledger partial", recordUnavailable: "record unavailable",
    sealed: "sealed", changed: "changed", nChanged: "{k} of {n} changed", nSealed: "{n} sealed",
  };
  assert.equal(roomRecordStatus(undefined, [1], labels).text, "checking");
  assert.equal(roomRecordStatus({ state: "unavailable", rows: [] }, [1], labels).text, "ledger unavailable");
  assert.equal(roomRecordStatus({ state: "fail", rows: [] }, [1], labels).text, "ledger invalid");
  assert.equal(roomRecordStatus({ state: "warn", rows: [] }, [1], labels).text, "ledger partial");
  const ok = { state: "ok", rows: [{ seq: 1, ok: true }] };
  assert.equal(roomRecordStatus(ok, [1], labels).single.seq, 1);
  assert.equal(roomRecordStatus(ok, [2], labels).text, "record unavailable");
  const edited = { state: "fail", rows: [...ok.rows, { seq: 2, ok: false }] };
  assert.equal(roomRecordStatus(edited, [1, 2], labels).text, "1 of 2 changed");
  assert.equal(roomRecordStatus(edited, [1], labels).text, "ledger invalid");
  assert.equal(formatRecordNumbers([1, 2, 3, 6, 8, 9]), "1–3, 6, 8–9");
});

test("limits can be overridden; defaults are the core's", async () => {
  assert.deepEqual({ ...core.DEFAULT_LIMITS }, { maxStampLagMs: 300_000, maxIngestLagMs: 120_000, clockSkewMs: 120_000 });
  const { ledger } = sample("sample-ledger.json");
  const res = await run(ledger, PINNED, { limits: { maxStampLagMs: 250 } });
  assert.equal(res.limits.maxIngestLagMs, 120_000);
  assert.deepEqual(res.rows.map((x) => x.token.stampLagOk), [true, false, true, false]); // lags 213, 301, -163, 367 ms
  assert.deepEqual(res.summary.late, [2, 4]);
});

// ------------------------------------------------------------------------------------------ token parser

test("parseTimestampToken rejects truncated and garbage input without throwing", () => {
  const { ledger } = sample("sample-ledger.json");
  const der = Uint8Array.from(Buffer.from(ledger.records[0].tsa_token_b64, "base64"));
  assert.ok(core.parseTimestampToken(der));
  assert.deepEqual(core.parseTimestampToken(der.buffer), core.parseTimestampToken(ledger.records[0].tsa_token_b64));
  for (let n = 0; n < der.length; n++) assert.equal(core.parseTimestampToken(der.subarray(0, n)), null, `prefix ${n}`);
  const trailing = new Uint8Array(der.length + 1);
  trailing.set(der);
  assert.equal(core.parseTimestampToken(trailing), null, "trailing byte");

  const indefinite = der.slice();
  indefinite[1] = 0x80;
  const huge = Uint8Array.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x06, 0x00]);
  const fiveByteLen = Uint8Array.from([0x30, 0x85, 0, 0, 0, 0, 1, 0]);
  const highTag = Uint8Array.from([0x1f, 0x01, 0x00]);
  let seed = 7;
  const rand = (n) => Uint8Array.from({ length: n }, () => (seed = (seed * 1103515245 + 12345) >>> 0) >>> 24);
  const flips = Array.from({ length: 300 }, (_, i) => {
    const x = der.slice();
    x[(i * 7919) % x.length] ^= 1 << (i % 8);
    return x;
  });
  for (const bad of [new Uint8Array(0), indefinite, huge, fiveByteLen, highTag, rand(10), rand(4000), "", "!!!", "AAAA",
    "MIIB", null, undefined, 42, {}, [], ...flips]) {
    let out;
    assert.doesNotThrow(() => { out = core.parseTimestampToken(bad); });
    if (out !== null) {
      // A flipped bit can land in a field the walk does not read (the signature, a certificate).
      assert.equal(typeof out.imprintHex, "string");
    }
  }
  for (const bad of [new Uint8Array(0), indefinite, huge, fiveByteLen, highTag, "", "!!!", null, undefined, 42, {}]) {
    assert.equal(core.parseTimestampToken(bad), null);
  }
});

test("parseTimestampToken reads FreeTSA tokens in the sealed samples", () => {
  for (const name of sealedSamples) {
    for (const r of sample(name).ledger.records) {
      const t = core.parseTimestampToken(r.tsa_token_b64);
      assert.equal(t.hashAlgOid, "2.16.840.1.101.3.4.2.1");
      assert.equal(t.imprintHex, r.record_hash);
      assert.equal(t.genTimeMs, r.tsa_gen_time_ms);
      assert.match(t.genTimeText, /^\d{14}Z$/);
      assert.match(t.nonceDecimal, /^\d+$/);
      assert.match(t.serialHex, /^([0-9a-f]{2})+$/);
    }
  }
});

test("a token whose imprint algorithm is not SHA-256 is not bound, as in the core", async () => {
  const { ledger } = sample("sample-ledger.json");
  const der = Buffer.from(ledger.records[1].tsa_token_b64, "base64");
  // messageImprint: SEQUENCE { AlgorithmIdentifier { sha256, NULL }, OCTET STRING (32) } followed by the hash.
  const at = der.indexOf(Buffer.concat([Buffer.from("3031300d060960864801650304020105000420", "hex"), Buffer.from(ledger.records[1].record_hash, "hex")]));
  assert.ok(at > 0);
  der[at + 14] = 0x02; // last OID byte: 2.16.840.1.101.3.4.2.2 is SHA-384
  const records = ledger.records.map((r, i) => (i === 1 ? { ...r, tsa_token_b64: der.toString("base64") } : r));
  const t = core.parseTimestampToken(records[1].tsa_token_b64);
  assert.equal(t.hashAlgOid, "2.16.840.1.101.3.4.2.2");
  assert.equal(t.imprintHex, ledger.records[1].record_hash);
  const res = await run({ ...ledger, records }, PINNED);
  assert.deepEqual([res.rows[1].token.parsed, res.rows[1].token.bound, res.rows[1].ok], [true, false, false]);
});

test("importing ledger-core has no side effects and exposes only functions and constants", async () => {
  const fresh = await import(`../public/scripts/ledger-core.js?fresh=${Date.now()}`);
  assert.deepEqual(Object.keys(fresh).sort(), [
    "DEFAULT_LIMITS", "GENESIS_HASH", "RECORD_DOMAIN", "browserCheckpointState", "browserLedgerState", "browserRecordState",
    "canon", "checkpointDigest", "checkpointFailure", "fingerprint", "fromHex", "hex",
    "importEd25519", "parseLedgerJson", "parseTimestampToken", "recordDigest", "resealAsInsider", "sha256", "tokenFailure", "verifyChain",
  ]);
  assert.ok(Object.isFrozen(fresh.DEFAULT_LIMITS));
  const src = readFileSync(join(SITE, "public", "scripts", "ledger-core.js"), "utf8");
  assert.doesNotMatch(src, /\b(document|window|localStorage|fetch)\b/);
});
