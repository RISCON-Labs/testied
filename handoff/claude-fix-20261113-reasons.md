# 실패 사유 문구 수정: 변경분, 테스트, 관문 검사

운영 0.1.1.1 응답과 로컬 파일의 차이입니다.

```diff
--- live-0.1.1.1/scripts/ledger-core.js
+++ local/scripts/ledger-core.js
@@ -401,16 +401,39 @@
   return row.sigOk === true && tokenChecked(row.token) && row.token.stampLagOk === true ? "ok" : "warn";
 }
 
 export function browserCheckpointState(checkpoint) {
   if (checkpoint.ok === false) return "fail";
   return checkpoint.sigOk === true && tokenChecked(checkpoint.token) ? "ok" : "warn";
 }
 
+// Why a time stamp fails, most basic cause first, so the page can say what happened without
+// borrowing another cause's wording. "unreadable": the token cannot be parsed. "other": it names
+// different content. "nonce": it names this content, but the nonce stored with it is not the
+// token's. "late": it was issued too long after the entry. null: nothing has failed.
+export function tokenFailure(token) {
+  if (!token.present) return null;
+  if (!token.parsed) return "unreadable";
+  if (token.bound === false) return "other";
+  if (token.nonceOk === false) return "nonce";
+  if (token.stampLagOk === false) return "late";
+  return null;
+}
+
+// Why a checkpoint fails: "key" (signed by a key other than the pinned one), "signature",
+// "match" (the chain no longer ends where the checkpoint says), or a time-stamp reason above.
+export function checkpointFailure(checkpoint) {
+  if (!checkpoint.present || checkpoint.ok !== false) return null;
+  if (checkpoint.keyOk === false) return "key";
+  if (checkpoint.sigOk === false) return "signature";
+  if (checkpoint.match === false) return "match";
+  return tokenFailure(checkpoint.token);
+}
+
 export function browserLedgerState(result) {
   if (!result.ok) return "fail";
   return browserCheckpointState(result.checkpoint) === "ok" && result.checkpoint.headSeq === result.rows.at(-1).seq &&
     result.rows.every((row) => browserRecordState(row) === "ok") ? "ok" : "warn";
 }
 
 /**
  * Verifies an exported ledger against a pinned key. Resolves to
--- live-0.1.1.1/scripts/verifier.js
+++ local/scripts/verifier.js
@@ -1,10 +1,10 @@
 // The ward sample and its tamper test. All checks come from ledger-core.js, the same code the
 // golden-vector tests run against the Python sealing core. The trusted key is the one pinned in
 // this page (#tw-trust), never the key written inside the file being checked.
-import { browserCheckpointState, browserLedgerState, browserRecordState, verifyChain, resealAsInsider, fingerprint, canon, parseLedgerJson } from "/scripts/ledger-core.js";
+import { browserCheckpointState, browserLedgerState, browserRecordState, checkpointFailure, tokenFailure, verifyChain, resealAsInsider, fingerprint, canon, parseLedgerJson } from "/scripts/ledger-core.js";
 import { publishRoomLedger } from "/scripts/room-ledger.js";
 
 const S = JSON.parse(document.getElementById("tw-strings").textContent);
 const TRUST = JSON.parse(document.getElementById("tw-trust").textContent);
 const $ = (sel) => document.querySelector(sel);
 
@@ -49,21 +49,27 @@
     case "T4_GUARDIAN_NOTIFICATION":
       return p.delivery_confirmed ? S.sub.deliveredYes : S.sub.deliveredNo;
     default:
       return "";
   }
 }
+
+// Each failure reason from ledger-core.js has its own wording. A time stamp that names this
+// record but carries another nonce is not one that names a different record.
+const whyToken = { unreadable: S.whyTokenUnreadable, other: S.whyTokenOther, nonce: S.whyTokenNonce };
+const whyCheckpoint = { key: S.whyKey, signature: S.whyCpSig, match: S.whyCpMatch, unreadable: S.whyTokenUnreadable, other: S.whyCpTokenOther, nonce: S.whyCpTokenNonce };
 
 // The time-stamp cell: the time is read from the token itself, never from the ledger's column.
 function tokenCell(x, r) {
   const tok = x.token || {};
   if (!tok.present) return `<span class="muted">${esc(S.noToken)}</span>`;
-  if (tok.bound === false || tok.nonceOk === false) return `<span class="no">${ICON_NO}${esc(S.fail)}<span class="why">${esc(S.whyTokenOther)}</span></span>`;
-  if (tok.stampLagOk === false) {
+  const failure = tokenFailure(tok);
+  if (failure === "late") {
     return `<span class="no">${ICON_NO}${esc(fmt(S.tokenLate, { time: t(tok.genTimeMs) }))}<span class="why">${esc(fmt(S.whyTokenLate, { m: minutes(tok.stampLagMs) }))}</span></span>`;
   }
+  if (failure) return `<span class="no">${ICON_NO}${esc(S.fail)}<span class="why">${esc(whyToken[failure])}</span></span>`;
   if (tok.bound !== true || tok.nonceOk !== true || tok.columnAgrees === false) return `<span class="muted">${esc(S.notChecked)}</span>`;
   const text = esc(fmt(S.tokenCell, { time: t(tok.genTimeMs), lag: signed(tok.stampLagMs) }))
     .replace(/\(([^)]*)\)/, (m, inner) => `<span class="nowrap">(${inner.replace(/ /g, " ")})</span>`);
   return `<span class="ok">${ICON_OK}${text}</span><br><a href="#" data-token="${r.seq}">${esc(S.downloadToken)}</a>`;
 }
 
@@ -130,13 +136,13 @@
           `<td>${cell(x.hashOk, S.whyHash)}</td><td>${cell(x.linkOk && x.seqOk !== false, S.whyLink)}</td>` +
           `<td>${cell(x.keyOk ? x.sigOk : false, x.keyOk ? S.whySig : S.whyKey)}</td>` +
           `<td>${tokenCell(x, r)}</td></tr>`;
       })
       .join("");
     const cpState = browserCheckpointState(cp);
-    const cpWhy = cp.sigOk === false ? S.whyCpSig : !cp.match ? S.whyCpMatch : S.whyTokenOther;
+    const cpWhy = whyCheckpoint[checkpointFailure(cp)] ?? "";
     const cpCell = cpState === "ok" ? `<span class="ok">${ICON_OK}${esc(S.cpOk)}</span>` : cell(cpState === "warn" ? null : false, cpWhy);
     const cpRow = `<tr><td class="n">CP</td><td>${esc(S.checkpoint)}</td><td colspan="3">${cpCell}</td><td class="cp-note"><span class="note">${esc(S.cpHanded)}</span></td></tr>`;
     setHtml($("#checks-body"), body + cpRow);
     // Column names ride on each cell so the narrow layout can stack rows as labelled cards.
     const heads = Array.from(document.querySelectorAll(".checks thead th"), (th) => th.textContent);
     document.querySelectorAll("#checks-body tr").forEach((tr) => {
--- live-0.1.1.1/styles/site.css
+++ local/styles/site.css
@@ -26,3 +26,3 @@
   font-family: "Pretendard";
-  src: url("/fonts/pretendard-ko-5959ee0f3e.woff2") format("woff2-variations");
+  src: url("/fonts/pretendard-ko-649d4120b6.woff2") format("woff2-variations");
   font-weight: 45 920;
@@ -788,2 +788,6 @@
 .panel .checks td:last-child .no svg { display: inline; vertical-align: -2px; margin-right: 4px; }
+/* A failed checkpoint is laid out like a failed time stamp: the reason sits under "Fails",
+   not squeezed beside it, because a reason can run to two or three lines. */
+.panel .checks td[colspan] .no { display: inline; white-space: normal; }
+.panel .checks td[colspan] .no svg { display: inline; vertical-align: -2px; margin-right: 4px; }
 .checks th {
--- live-0.1.1.1/index.html
+++ local/index.html
@@ -666,2 +666,6 @@
  "whyTokenOther": "Names a different record.",
+ "whyTokenNonce": "Names this record, but its one-time number (nonce) differs from the one stored in the ledger.",
+ "whyTokenUnreadable": "The time stamp cannot be read.",
+ "whyCpTokenOther": "Its time stamp names a different checkpoint.",
+ "whyCpTokenNonce": "Its time stamp names this checkpoint, but the one-time number (nonce) differs from the one stored in the ledger.",
  "whyTokenLate": "Stamped {m} min after it was written.",
--- live-0.1.1.1/ko/index.html
+++ local/ko/index.html
@@ -9,3 +9,3 @@
   <link rel="alternate" hreflang="en" href="/">
-  <link rel="preload" href="/fonts/pretendard-ko-5959ee0f3e.woff2" as="font" type="font/woff2" crossorigin>
+  <link rel="preload" href="/fonts/pretendard-ko-649d4120b6.woff2" as="font" type="font/woff2" crossorigin>
   <link rel="stylesheet" href="/styles/site.css">
@@ -665,2 +665,6 @@
  "whyTokenOther": "다른 기록을 가리킵니다.",
+ "whyTokenNonce": "이 기록을 가리키지만, 토큰의 일회용 값(nonce)이 원장에 저장된 값과 다릅니다.",
+ "whyTokenUnreadable": "시점확인 토큰을 읽을 수 없습니다.",
+ "whyCpTokenOther": "시점확인이 다른 체크포인트를 가리킵니다.",
+ "whyCpTokenNonce": "시점확인은 이 체크포인트를 가리키지만, 토큰의 일회용 값(nonce)이 원장에 저장된 값과 다릅니다.",
  "whyTokenLate": "작성 {m}분 후에 발급됐습니다.",
```

## tests/ledger-core.test.mjs 에 추가한 테스트

```js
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
```

## tools/check_site.mjs 에 추가한 검사

```js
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
```
