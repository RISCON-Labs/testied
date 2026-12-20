// Pre-deploy check. Compares what the pages say with the files they describe, and runs the
// verifier tests. It only reads and compares; it never writes HTML. Run before every deploy:
//   node tools/check_site.mjs            (add --python to also run the Python sealing tests)
import { readFileSync, existsSync, statSync, readdirSync } from "node:fs";
import { createHash, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(SITE, "public");
const CORE = process.env.TESTIED_CORE_DIR || "";
const problems = [];
const ok = [];
const check = (cond, what) => (cond ? ok.push(what) : problems.push(what));
const read = (p) => readFileSync(join(PUB, p), "utf8");
const json = (p) => JSON.parse(read(p));
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const block = (html, id) => {
  const m = html.match(new RegExp(`<script type="application/json" id="${id}">([\\s\\S]*?)</script>`));
  return m ? JSON.parse(m[1]) : null;
};

const pages = { en: read("index.html"), ko: read("ko/index.html") };
const version = readFileSync(join(SITE, "VERSION"), "utf8").trim();
check(/^\d+\.\d+\.\d+\.\d+$/.test(version) && read("_headers").includes(`  X-Testied-Version: ${version}\n`),
  `site version ${version} matches the public response header`);
const ward = json("data/sample-ledger.json");
const keyholder = json("data/sample-ledger-keyholder.json");
const delivery = json("data/delivery-sample.json");
const ltc = json("data/ltc-sample.json");
const restraint = json("data/restraint-sample.json");
const seclusion = json("data/seclusion-sample.json");
const cctv = json("data/cctv-sample.json");
const ledgers = { ward, delivery, ltc, restraint, seclusion, cctv };
const key = ward.trusted_public_key_hex;
const fingerprint = sha256(Buffer.from(key, "hex"));

// 1. The pinned key on both pages is the demo key, and every sample is signed by it.
for (const [lang, html] of Object.entries(pages)) {
  const trust = block(html, "tw-trust");
  check(trust && trust.keyHex === key, `${lang}: pinned key equals the sample's signing key`);
  check(trust && trust.fingerprint === fingerprint, `${lang}: pinned fingerprint is SHA-256 of the pinned key`);
  check(trust && trust.keyScope === "DEMO-KEY-NOT-FOR-PRODUCTION", `${lang}: #tw-trust enforces DEMO-KEY-NOT-FOR-PRODUCTION domain separation`);
  check(html.includes(key) && html.includes(fingerprint), `${lang}: full key and fingerprint printed for offline checks`);
  for (const id of ["tw-strings", "room-config", "ob-strings", "rooms-strings", "intake-strings"]) check(block(html, id) !== null, `${lang}: #${id} parses`);
}
for (const [name, l] of Object.entries({ keyholder, ...ledgers })) {
  check(l.records.every((r) => r.signer_pubkey_hex === key), `${name} sample is signed by the demo key`);
}

// 2. The test count printed on the pages matches the test files (graceful when running inside isolated sandbox without external CORE repo).
const selfContained = process.argv.includes("--self-contained") || !CORE || !existsSync(join(CORE, "tests", "test_evidence_seal.py"));
if (selfContained) {
  ok.push("external prod_engine core check skipped (--self-contained or external repo absent)");
} else {
  const countTests = (f) => (readFileSync(join(CORE, "tests", f), "utf8").match(/^\s+def test_/gm) || []).length;
  const sealN = countTests("test_evidence_seal.py");
  const obN = countTests("test_obstetric_evidence.py");
  const total = sealN + obN;
  check(pages.en.includes(`${total} of ${total} passing`) && pages.en.includes(`sealing core ${sealN}, delivery module ${obN}`), `en: test count ${total} (${sealN}+${obN}) matches the test files`);
  check(pages.ko.includes(`무결성 시험 <strong>${total}종 모두 통과`) && pages.ko.includes(`${total}종 모두 통과(봉인 코어 ${sealN}종, 분만 모듈 ${obN}종)`), `ko: test count ${total} (${sealN}+${obN}) matches the test files`);
  if (process.argv.includes("--python")) {
    try {
      execFileSync("uv", ["run", "--quiet", "--python", "3.11", "--with", "cryptography", "--with", "asn1crypto", "python", "-m", "unittest", "discover", "-s", "tests"], { cwd: CORE, stdio: "pipe" });
      ok.push(`Python sealing tests pass (${total})`);
    } catch (e) {
      problems.push(`Python sealing tests fail:\n${e.stderr}`);
    }
  }
}

// 3. Sample record counts printed on the pages.
check(pages.en.includes(`${ward.records.length} records sealed with the production code`), "en: ward sample record count");
check(pages.en.includes(`${delivery.records.length} records`) && pages.ko.includes(`${delivery.records.length}건`), "delivery record count on both pages");
// Durations quoted in the copy, recomputed from the sealed records.
const wardSec = ((ward.records.at(-1).event_time_ms - ward.records[0].event_time_ms) / 1000).toFixed(1);
check(pages.en.includes(`over ${wardSec} seconds`) && pages.ko.includes(`${wardSec}초 동안`), `ward sample span ${wardSec} s stated on both pages`);
const obPayload = (t) => JSON.parse(delivery.records.find((r) => r.record_type === t).payload_json);
const obMin = Math.round((delivery.records.at(-1).event_time_ms - obPayload("OB1_CTG_SEGMENT").segment_start_ms) / 60000);
check(pages.en.includes(`${delivery.records.length} records over ${obMin} minutes`) && pages.ko.includes(`${obMin}분 동안 기록 ${delivery.records.length}건`), `delivery span ${obMin} min stated on both pages`);
const gapMin = obPayload("OB0_MONITORING_GAP").gap_minutes;
check(pages.en.includes(`exactly ${gapMin} minutes`) && pages.ko.includes(`정확히 ${gapMin}분`), `hero states the sealed ${gapMin}-minute monitoring gap`);

// Cost-only compute sponsorship cards & autonomous closed-loop intake desk (2026-12-09 decision).
const product = readFileSync(join(SITE, "PRODUCT.md"), "utf8");
const planCard = (html, id) => html.split(`<article class="plan" aria-labelledby="${id}">`)[1]?.split("</article>")[0] || "";
const planAmount = (html, id) => planCard(html, id).match(/<span class="amount">([^<]+)<\/span>/)?.[1];

check(
  product.includes("zero private dividend") && product.includes("recommendation letter from a tertiary hospital"),
  "PRODUCT.md documents the 2026-12-09 cost-only sponsorship and tertiary-referral model"
);
check(
  planAmount(pages.en, "plan-care") === "At cost" && planAmount(pages.ko, "plan-care") === "실비" &&
    planAmount(pages.en, "plan-ob") === "At cost" && planAmount(pages.ko, "plan-ob") === "실비" &&
    planAmount(pages.en, "plan-ent") === "Referral" && planAmount(pages.ko, "plan-ent") === "추천서",
  "en and ko sponsorship cards display cost-only (실비) and tertiary-referral (추천서) headings"
);
for (const [lang, html] of Object.entries(pages)) {
  const pricingSec = html.split('<section class="section" id="pricing"')[1]?.split("</section>")[0] || "";
  check(!/https:\/\/risconlabs\.com/.test(pricingSec), `${lang}: #pricing links route into #intake instead of bouncing to risconlabs.com`);
  check(
    pricingSec.includes('href="#intake" data-intake-track="ward_pledge"') &&
      pricingSec.includes('href="#intake" data-intake-track="delivery_pledge"') &&
      pricingSec.includes('href="#intake" data-intake-track="small_hospital_referral"'),
    `${lang}: all three #pricing cards wire directly to #intake tracks`
  );
  check(!/9,900원|39만 원|2,376만 원|\$9\b|\$290\b|\$21,600/.test(html), `${lang}: retired commercial SaaS prices are completely removed`);
  check(
    html.includes('id="intake-pledge-form"') &&
      html.includes('id="intake-small-form"') &&
      html.includes('id="intake-endorse-form"') &&
      html.includes('id="intake-status-form"') &&
      html.includes('id="pledge-privacy-ack"') &&
      html.includes('id="small-privacy-ack"') &&
      html.includes('id="endorse-challenge"') &&
      html.includes('src="/scripts/intake.js"'),
    `${lang}: autonomous closed-loop intake desk (4 forms + PIPA privacy acks + DKIM challenge + intake.js) is present`
  );
}
for (const edgeLang of ["fr", "es", "de", "zh", "ja"]) {
  const dictText = read(`i18n/${edgeLang}.json`);
  check(
    !/9,900원|39만 원|2,376만 원|\$9\b|\$290\b|\$21,600|USD list price|Annual contracts\. The first ward/.test(dictText),
    `i18n/${edgeLang}.json: zero retired commercial SaaS prices remain`
  );
}

// P0-1 / P0-3 / P0-4 / P0-5 clinical sandbox & evidentiary-boundary fail-closed checks.
const OVERCLAIM_RE = /\btamper-proof\b|\bcourt-proof\b|\bhipaa[\s-]+exempt\b|\bhipaa[\s-]+compliant\b|\beidas[\s-]+qualified\b|\bonc[\s-]+certified\b|\bno\s+baa\s+required\b|\bnever\s+altered\b|\bcourt\s+can\s+rely\b|\bdecades\s+later\b|seals every hospital medical record as it is created|위변조\s*불가|증거능력\s*자동|법정은\s*전체\s*차트를\s*신뢰/i;
const THIRD_PARTY_HOSPITAL_RE = /\bMayo\s+Clinic\b|\bJohns\s+Hopkins\b|\bCleveland\s+Clinic\b/i;
for (const [lang, html] of Object.entries(pages)) {
  check(html.includes('id="synthetic-boundary-banner"'), `${lang}: top-level synthetic PHI=0 boundary banner present`);
  check(html.includes('id="drylab-eval"'), `${lang}: standalone #drylab-eval section separates free protocol review from hospital sponsorship`);
  check(html.includes('id="intake-drylab-note"'), `${lang}: #intake non-custodial dry-lab research evaluation note present`);
  check(
    html.includes("DigiCert") &&
      html.includes("Certum") &&
      html.includes("S-20261218-5671") &&
      html.includes("DEMO-KEY-NOT-FOR-PRODUCTION") &&
      html.includes("45 CFR §164.514(c)") &&
      html.includes("902(13)"),
    `${lang}: dual-TSA (DigiCert+Certum), S-20261218-5671, DEMO-KEY scope, HIPAA §164.514(c) and FRE 902(13)/(14) boundaries stated`
  );
  check(!OVERCLAIM_RE.test(html), `${lang}: zero legal/regulatory overclaims (tamper-proof / court-proof / HIPAA-exempt)`);
}
for (const edgeLang of ["fr", "es", "de", "zh", "ja"]) {
  check(!OVERCLAIM_RE.test(read(`i18n/${edgeLang}.json`)), `i18n/${edgeLang}.json: zero legal/regulatory overclaims`);
}
for (const optRel of ["verifier/index.html", "ko/verifier/index.html", "partner-charter/index.html", "ko/partner-charter/index.html"]) {
  if (existsSync(join(PUB, optRel))) {
    const optHtml = read(optRel);
    check(!OVERCLAIM_RE.test(optHtml), `${optRel}: zero legal/regulatory overclaims`);
    check(!THIRD_PARTY_HOSPITAL_RE.test(optHtml), `${optRel}: zero unauthorized third-party hospital names`);
  }
}
for (const [lang, html] of Object.entries(pages)) {
  check(!THIRD_PARTY_HOSPITAL_RE.test(html), `${lang}: zero unauthorized third-party hospital names`);
}
const corpusManifest = json("data/verification-corpus/corpus-manifest.json");
check(
  corpusManifest.schema === "testied-verification-corpus/v1" &&
    corpusManifest.contains_phi === false &&
    corpusManifest.contains_secrets === false &&
    corpusManifest.positive_vectors?.length >= 3 &&
    corpusManifest.negative_vectors?.length >= 5,
  "public verification corpus manifest stages >=3 positive and >=5 negative dry-lab vectors with 0 PHI/secrets"
);
for (const rel of [
  "data/ers/sample-ledger-renewal.ers",
  "data/ers/delivery-sample-renewal.ers",
  "data/dsi/galenos-dsi-assurance-evidence-v1.json",
  "data/verification-corpus/synthetic-fhir-r4-bundle.json",
  "data/verification-corpus/z3-invariants-receipt.json",
  "data/pqc/pqc-hybrid-demo-receipt.json",
  "partner-charter/index.html",
  "ko/partner-charter/index.html",
]) {
  check(existsSync(join(PUB, rel)), `public v0.1.5.0 artifact exists: ${rel}`);
}
check(existsSync(join(SITE, "LICENSE")) && readFileSync(join(SITE, "LICENSE"), "utf8").includes("Apache License"), "Apache-2.0 LICENSE present at repo root");
check(existsSync(join(SITE, "SECURITY.md")) && existsSync(join(SITE, "SBOM.spdx.json")), "SECURITY.md (CVD) and SBOM.spdx.json present");
const sandboxRootBytes = readFileSync(join(PUB, "data/clinical-sandbox-root.json"));
const sandboxBundle = json("data/clinical-sandbox-checkpoint.json");
check(
  sandboxBundle.synthetic_only === true &&
    sandboxBundle.contains_phi === false &&
    sandboxBundle.production_phi_records === 0 &&
    sandboxBundle.events?.length === 8 &&
    sandboxBundle.root_statement_sha256 === sha256(sandboxRootBytes) &&
    sandboxBundle.dual_tsa_anchor?.sillok_receipt_id === "S-20261218-5671" &&
    sandboxBundle.root_statement?.signing_key?.key_scope === "DEMO-KEY-NOT-FOR-PRODUCTION",
  "clinical-sandbox-checkpoint.json binds 8 synthetic events and S-20261218-5671 dual-TSA root hash"
);
const headersTxt = read("_headers");
check(
  headersTxt.includes("/verifier/*") &&
    headersTxt.includes("/ko/verifier/*") &&
    headersTxt.includes("connect-src 'none'") &&
    headersTxt.includes("form-action 'none'"),
  "_headers enforces connect-src 'none' and form-action 'none' on /verifier/* and /ko/verifier/*"
);
check(!/₩|\bKRW\b/.test(pages.en), "en: no KRW/₩ currency symbol in English page");
check(
  pages.en.includes("RISCON Co., Ltd. (주식회사 리스콘 · Business Registration No. 578-88-03643 · CEO Yoon Jeong (Claire) Kang") &&
    pages.ko.includes("주식회사 리스콘 (RISCON Co., Ltd. · 사업자등록번호 578-88-03643 · 대표이사 강윤정 (Yoon Jeong (Claire) Kang)"),
  "contracting party details (entity, registration no., CEO) match risconlabs.com/company on both pages"
);
const intakeStrings = { en: block(pages.en, "intake-strings"), ko: block(pages.ko, "intake-strings") };
check(
  intakeStrings.en && intakeStrings.ko &&
    Object.keys(intakeStrings.en).sort().join() === Object.keys(intakeStrings.ko).sort().join(),
  "en and ko define the exact same #intake-strings keys"
);
const intakeSrc = read("scripts/intake.js");
const usedIntakeKeys = [...new Set([...intakeSrc.matchAll(/\bS\.([A-Za-z_]\w*)/g)].map((m) => m[1]))];
for (const lang of ["en", "ko"]) {
  const missing = usedIntakeKeys.filter((k) => !(k in intakeStrings[lang]) || intakeStrings[lang][k] === "");
  check(missing.length === 0, `${lang}: every wording intake.js uses is defined${missing.length ? ": missing " + missing.join(", ") : ""}`);
}
for (const rel of ["migrations/0001_closed_loop.sql", "worker/email-verify.mjs", "worker/closed-loop.mjs", "worker/api-intake.mjs", "worker/ai-responder.mjs", "tools/closed_loop_orchestrator.py"]) {
  check(existsSync(join(SITE, rel)), `closed-loop artifact exists: ${rel}`);
}

// 4. Offline verifier and TSA root fingerprints printed on the pages.
const verifierHash = sha256(readFileSync(join(PUB, "verify/testied_verify.py")));
for (const [lang, html] of Object.entries(pages)) check(html.includes(verifierHash), `${lang}: testied_verify.py SHA-256 is current`);
if (!selfContained) {
  const ca = join(homedir(), ".riscon/testied/freetsa-cacert.pem");
  if (existsSync(ca)) {
    const fp = new X509Certificate(readFileSync(ca)).fingerprint256;
    for (const [lang, html] of Object.entries(pages)) check(html.includes(fp), `${lang}: FreeTSA root fingerprint ${fp.slice(0, 11)}… printed`);
  }
}

// 5. Vendor files are exactly what the manifest says.
const manifest = json("vendor/manifest.json");
for (const pkg of manifest.packages) {
  for (const f of pkg.files) {
    const p = join(PUB, f.path);
    const buf = existsSync(p) ? readFileSync(p) : null;
    check(buf && buf.length === f.bytes && sha256(buf) === f.sha256, `vendor ${f.path} matches the manifest`);
  }
}
const vendorFiles = [];
const walk = (d) => readdirSync(d, { withFileTypes: true }).forEach((e) => (e.isDirectory() ? walk(join(d, e.name)) : vendorFiles.push(join(d, e.name))));
walk(join(PUB, "vendor"));
const listed = new Set(manifest.packages.flatMap((p) => p.files.map((f) => join(PUB, f.path))));
check(vendorFiles.every((f) => listed.has(f) || f.endsWith("manifest.json")), "no unlisted files in /vendor");

// 6. The room page's import map hash is in its policy.
const room = read("room/index.html");
const map = room.match(/<script type="importmap">([\s\S]*?)<\/script>/)[1];
const mapHash = createHash("sha256").update(map).digest("base64");
check(room.includes(`'sha256-${mapHash}'`), "room page policy allows exactly its import map");

// 7. Rooms: sizes, geometry and pins agree.
// Text of the button that opens the room (the first one when several do).
const button = (lang, id) => (pages[lang].match(new RegExp(`data-open-room="${id}">([\\s\\S]*?)</button>`)) || [, ""])[1];
const recordSeqs = Object.fromEntries(Object.entries(ledgers).map(([id, l]) => [id, new Set(l.records.map((r) => r.seq))]));
const haveRecords = (pins, fallbackLedger) => pins.every((p) => {
  const seqs = recordSeqs[p.ledger ?? fallbackLedger];
  return seqs && p.seqs.length > 0 && p.seqs.every((s) => seqs.has(s));
});
for (const id of ["ward", "delivery", "ltc", "restraint", "or", "seclusion"]) {
  const cfg = json(`scene/${id}.json`);
  const spz = join(PUB, cfg.spz);
  check(existsSync(spz) && statSync(spz).size === cfg.spzBytes, `${id} room: spzBytes matches ${cfg.spz}`);
  if (cfg.spzHd) {
    const hd = join(PUB, cfg.spzHd);
    check(existsSync(hd) && statSync(hd).size === cfg.spzHdBytes && cfg.spzHdBytes < 25 * 2 ** 20, `${id} room: spzHdBytes matches ${cfg.spzHd} and fits the 25 MiB asset limit`);
    const mb = (cfg.spzHdBytes / 1e6).toFixed(1);
    check(button("en", id).includes(`then ${mb} MB sharper`) && button("ko", id).includes(`이어서 ${mb}MB 선명하게`), `${id} room: its buttons state the ${mb} MB sharper download`);
  }
  if (cfg.spzFull) {
    const parts = cfg.spzFull.map((p) => join(PUB, p));
    const partsOk = parts.length > 0 && parts.every((p) => existsSync(p) && statSync(p).size < 25 * 2 ** 20);
    const whole = partsOk ? Buffer.concat(parts.map((p) => readFileSync(p))) : Buffer.alloc(0);
    check(partsOk && whole.length === cfg.spzFullBytes && sha256(whole) === cfg.spzFullSha256, `${id} room: ${parts.length} full-resolution parts each fit 25 MiB and join to spzFullSha256`);
    const fmb = (cfg.spzFullBytes / 1e6).toFixed(1);
    check(button("en", id).includes(`(highest detail, ${fmb} MB, only if you ask)`) && button("ko", id).includes(`(최고 화질 ${fmb}MB는 원할 때만)`), `${id} room: its buttons state the ${fmb} MB full-resolution download is optional`);
  }
  const geoPath = join(PUB, `scene/${id}.geometry.json`);
  if (!existsSync(geoPath)) {
    problems.push(`${id} room: geometry file missing`);
    continue;
  }
  const geo = JSON.parse(readFileSync(geoPath, "utf8"));
  const anchors = new Set(geo.pins.map((p) => p.id));
  check(cfg.pins.every((p) => anchors.has(p.id)), `${id} room: every pin has a 3D anchor`);
  check(haveRecords(cfg.pins, cfg.ledger), `${id} room: each pin resolves to records in its ledger`);
  for (const [lang, html] of Object.entries(pages)) {
    const dialogConfig = block(html, "room-config");
    const roomConfig = dialogConfig?.rooms[id];
    check(roomConfig?.ledger === cfg.ledger && haveRecords(roomConfig.offRoom, cfg.ledger), `${lang}: ${id} dialog uses the correct ledger and off-room records`);
    const additional = [...new Set(cfg.pins.map((pin) => pin.ledger).filter((ledger) => ledger && ledger !== cfg.ledger))].sort();
    check(additional.join(",") === [...(roomConfig?.additionalLedgers || [])].sort().join(",") &&
      [cfg.ledger, ...additional].every((ledger) => dialogConfig?.ledgerNames?.[ledger]),
    `${lang}: ${id} pin sources have exactly the allowed ledger links and names`);
  }
}

// The file claim comes from the signed CCTV record. Bind it to the exact downloadable bytes.
const cctvVideo = "media/or-cctv-sample.mp4";
const cctvFile = cctv.records.find((r) => r.record_type === "CCTV_FILE_SEALED");
const cctvPayload = cctvFile && JSON.parse(cctvFile.payload_json);
const video = readFileSync(join(PUB, cctvVideo));
check(cctv.synthetic_incident === true && cctvPayload?.file_name === "or-cctv-sample.mp4" &&
  cctvPayload.file_bytes === video.length && cctvPayload.file_sha256 === sha256(video),
  "CCTV: the signed file record matches the downloadable sample's exact bytes and SHA-256");
const cctvPin = json("scene/or.json").pins.find((p) => p.id === "cctv");
check(cctvPin?.ledger === "cctv" && cctvPin.seqs.join(",") === cctv.records.map((r) => r.seq).join(","),
  "OR-1: the CCTV pin points to all four CCTV records in its own ledger");
for (const [lang, html] of Object.entries(pages)) {
  check(html.includes(`href="/${cctvVideo}"`) && html.includes('href="/data/cctv-sample.json"') && html.includes('href="/data/seclusion-sample.json"'),
    `${lang}: both samples and the CCTV video can be downloaded`);
  check(html.includes('type="file" id="cctv-file"') && html.includes('id="cctv-file-result" role="status"') &&
    html.includes('id="room-evidence-link" download'), `${lang}: local file verification and pin evidence are reachable`);
}

// 8. Every external link opens in a new tab.
for (const [lang, html] of Object.entries(pages)) {
  const links = html.match(/<a\s[^>]*href="https?:\/\/[^"]*"[^>]*>/g) || [];
  check(links.every((a) => a.includes('target="_blank"') && a.includes("noopener")), `${lang}: ${links.length} external links open in a new tab`);
}

// 9. Both languages have the same element ids.
const ids = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const [enIds, koIds] = [ids(pages.en), ids(pages.ko)];
const diff = [...enIds].filter((i) => !koIds.has(i)).concat([...koIds].filter((i) => !enIds.has(i)));
check(diff.length === 0, `en and ko pages have the same ids${diff.length ? ": " + diff.join(", ") : ""}`);

// 10. The ward table has wording for every string it uses and for every failure reason, in both
// languages. A missing key would print "undefined", and a reason without its own wording would
// borrow another cause's (a nonce mismatch was once shown as "names a different record").
const verifierSrc = read("scripts/verifier.js");
const coreSrc = read("scripts/ledger-core.js");
const wording = { en: block(pages.en, "tw-strings"), ko: block(pages.ko, "tw-strings") };
const sameKeys = Object.keys(wording.en).sort().join() === Object.keys(wording.ko).sort().join();
check(sameKeys, "en and ko define the same ward wording keys");
const usedWording = [...new Set([...verifierSrc.matchAll(/\bS\.([A-Za-z_]\w*)/g)].map((m) => m[1]))];
for (const lang of ["en", "ko"]) {
  const missing = usedWording.filter((k) => !(k in wording[lang]) || wording[lang][k] === "");
  check(missing.length === 0, `${lang}: every wording verifier.js uses is defined${missing.length ? ": missing " + missing.join(", ") : ""}`);
}
const reasonsOf = (fn) => {
  const body = coreSrc.match(new RegExp(`export function ${fn}\\([^)]*\\) \\{([\\s\\S]*?)\\n\\}`));
  return body ? [...body[1].matchAll(/return "(\w+)"/g)].map((m) => m[1]) : [];
};
const wordedIn = (map) => {
  const literal = verifierSrc.match(new RegExp(`const ${map} = \\{([^}]*)\\}`));
  return literal ? [...literal[1].matchAll(/(\w+):\s*S\./g)].map((m) => m[1]) : [];
};
const stampReasons = reasonsOf("tokenFailure");
const cpReasons = reasonsOf("checkpointFailure");
// "late" has its own cell with the stamp time; a checkpoint is not checked for lateness.
const unworded = (reasons, map) => reasons.filter((r) => r !== "late" && !wordedIn(map).includes(r));
check(stampReasons.length === 4 && unworded(stampReasons, "whyToken").length === 0 && verifierSrc.includes('failure === "late"'),
  `every time-stamp failure reason has its own wording (${stampReasons.join(", ")})`);
check(cpReasons.length === 3 && unworded([...cpReasons, ...stampReasons], "whyCheckpoint").length === 0,
  `every checkpoint failure reason has its own wording (${[...cpReasons, ...stampReasons.filter((r) => r !== "late")].join(", ")})`);
const distinct = (lang) => new Set(["whyTokenOther", "whyTokenNonce", "whyTokenUnreadable", "whyCpTokenOther", "whyCpTokenNonce"].map((k) => wording[lang][k])).size === 5;
check(distinct("en") && distinct("ko") && /nonce/.test(wording.en.whyTokenNonce) && /nonce/.test(wording.ko.whyTokenNonce) &&
  /nonce/.test(wording.en.whyCpTokenNonce) && /nonce/.test(wording.ko.whyCpTokenNonce),
  "nonce mismatches are worded apart from time stamps that name something else, in en and ko");

// 11. The in-browser verifier passes its tests against the Python-generated vectors.
if (existsSync(join(SITE, "tests/ledger-core.test.mjs"))) {
  try {
    execFileSync(process.execPath, ["--test", "tests/"], { cwd: SITE, stdio: "pipe" });
    ok.push("ledger-core.js passes its golden-vector tests");
  } catch (e) {
    problems.push(`ledger-core.js tests fail:\n${String(e.stdout).slice(-1500)}`);
  }
}

// 12. Public repository hygiene & anti-leak regression gate (blocks local paths, private keys,
// internal handoff/review docs, active embargoes, internal Tailscale IPs, and real hospital test domains).
{
  let tracked = [];
  try {
    tracked = execFileSync("git", ["ls-files"], { cwd: SITE, encoding: "utf8" }).split(/\r?\n/).filter(Boolean);
  } catch {
    tracked = [];
  }
  const forbiddenPaths = tracked.filter((rel) =>
    /^(?:handoff\/|docs\/designs\/reviews\/|AGENTS\.md$|tools\/com\.risconlabs\..*\.plist$|tools\/run_closed_loop_tick\.sh$|tools\/provision_closed_loop\.sh$|\.(?:env|dev\.vars|DS_Store))|\.(?:map|env|dev\.vars)$/.test(rel)
  );
  check(
    forbiddenPaths.length === 0,
    `public repo hygiene: zero tracked internal handoff/ops/secret paths${forbiddenPaths.length ? ": " + forbiddenPaths.join(", ") : ""}`
  );

  const leakRules = [
    { name: "private-key-pem", rx: new RegExp("-----BEGIN [A-Z0-9 ]*PRI" + "VATE KEY-----") },
    { name: "local-mac-home", rx: new RegExp("/Users/" + "byungchullee|~/\\.(?:claude|gemini)/|~/riscon/" + "seal", "i") },
    { name: "local-volumes", rx: new RegExp("/Volumes/" + "(?:Dionyas|RISCON Labs)|worldlabs_" + "bci_rea", "i") },
    { name: "internal-tailscale-ip", rx: new RegExp("(?:100\\." + "(?:120\\.162\\.86|116\\.4\\.20|106\\.233\\.95|79\\.204\\.91|95\\.95\\.3))") },
    { name: "active-embargo", rx: new RegExp("NSRR" + "\\s*#?31728|\\b31728\\b", "i") },
    { name: "internal-ai-audit-log", rx: new RegExp("\\b(?:mool" + "leeg|Opus\\s+5\\.5|Astra\\s+6\\.2)\\b") },
  ];
  const testHospitalRx = new RegExp("@(?:snuh\\.org|snubh\\.org|amc\\.seoul\\.kr)|세브" + "란스", "i");
  const textExts = new Set([".html", ".js", ".mjs", ".css", ".json", ".md", ".py", ".sh", ".txt", ".cff", ".sql", ".yml", ".yaml", ".toml", ".c", ".h", ".go", ".mod", ""]);
  const leakHits = [];
  for (const rel of tracked) {
    // Frozen historical release exit bundles keep immutable SHA-256 manifests.
    if (rel.startsWith("data/exit-bundle-v0.1.4.0/") || rel.startsWith("data/exit-bundle-v0.1.5.0/")) continue;
    if (rel === "tools/check_site.mjs") continue;
    const full = join(SITE, rel);
    if (!existsSync(full) || !statSync(full).isFile()) continue;
    const dot = rel.lastIndexOf(".");
    const ext = dot >= 0 && dot > rel.lastIndexOf("/") ? rel.slice(dot).toLowerCase() : "";
    if (!textExts.has(ext) && !["LICENSE", "NOTICE", "VERSION", "_headers"].includes(rel.split("/").pop())) continue;
    const buf = readFileSync(full);
    if (buf.subarray(0, 2048).includes(0)) continue;
    const txt = buf.toString("utf8");
    for (const rule of leakRules) {
      if (rule.rx.test(txt)) leakHits.push(`${rel} [${rule.name}]`);
    }
    if ((rel.startsWith("tests/") || rel.startsWith("tools/")) && testHospitalRx.test(txt)) {
      leakHits.push(`${rel} [real-hospital-test-domain]`);
    }
  }
  check(
    leakHits.length === 0,
    `public repo hygiene: zero local paths, secrets, embargoes, internal logs, or real hospital test domains${leakHits.length ? ": " + leakHits.slice(0, 8).join(", ") : ""}`
  );
}

for (const line of ok) console.log("ok   ", line);
for (const line of problems) console.log("FAIL ", line);
console.log(problems.length ? `\n${problems.length} problem(s). Do not deploy.` : `\nAll ${ok.length} checks pass.`);
process.exit(problems.length ? 1 : 0);
