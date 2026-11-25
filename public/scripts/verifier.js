// The ward sample and its tamper test. All checks come from ledger-core.js, the same code the
// golden-vector tests run against the Python sealing core. The trusted key is the one pinned in
// this page (#tw-trust), never the key written inside the file being checked.
import { browserCheckpointState, browserLedgerState, browserRecordState, checkpointFailure, tokenFailure, verifyChain, resealAsInsider, fingerprint, canon, parseLedgerJson } from "/scripts/ledger-core.js";
import { publishRoomLedger } from "/scripts/room-ledger.js";

import "./artifact-viewer.js";
const S = JSON.parse(document.getElementById("tw-strings").textContent);
const TRUST = JSON.parse(document.getElementById("tw-trust").textContent);
const $ = (sel) => document.querySelector(sel);

const ICON_OK = '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const ICON_NO = '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M4.5 4.5l7 7m0-7l-7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
const ICON_STATUS_OK = '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor" opacity=".16"/><path d="M4.8 8.3l2.2 2.2 4.2-4.8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const ICON_STATUS_NO = '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor" opacity=".16"/><path d="M8 4.5v4.2M8 11.2v.3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>';

const fmt = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clock = new Intl.DateTimeFormat(document.documentElement.lang === "ko" ? "ko-KR" : "en-GB", {
  timeZone: "Asia/Seoul", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
const t = (ms) => clock.format(new Date(ms));
const secs = (ms) => (ms / 1000).toFixed(1);
const signed = (ms) => (ms < 0 ? "−" : "+") + Math.abs(ms / 1000).toFixed(1);
const minutes = (ms) => Math.round(ms / 60_000);
// Write only when the markup changes, so live regions announce a result once, not per keystroke.
const setHtml = (el, html) => {
  if (el && el.innerHTML !== html) el.innerHTML = html;
};

let ledger = null; // the ward sample as published
let original = [];
let working = [];
let checkpoint = null;
let mode = "original"; // original | edited | insider | keyholder
let keyholder = null;
let firstRun = true;
let generation = 0;
let pinnedFingerprintOk = true;

function subline(r) {
  const p = JSON.parse(r.payload_json);
  switch (r.record_type) {
    case "T1_SENSOR_EVENT":
      return S.sub.T1_SENSOR_EVENT;
    case "T2_STAFF_RESPONSE":
      return fmt(S.sub.T2_STAFF_RESPONSE, { role: p.staff_role, s: p.response_latency_sec });
    case "T3_RESTRAINT_DECISION": {
      if (p.restraint_applied) return S.sub.restraintUsed;
      const alts = Array.isArray(p.alternatives_considered) ? p.alternatives_considered.filter((x) => typeof x === "string" && x.trim()) : [];
      return alts.length > 0 ? S.sub.restraintNotUsed : (S.sub.restraintNotUsedNoAlt || S.sub.restraintNotUsed);
    }
    case "T4_GUARDIAN_NOTIFICATION":
      return p.delivery_confirmed ? S.sub.deliveredYes : S.sub.deliveredNo;
    default:
      return "";
  }
}

// Each failure reason from ledger-core.js has its own wording. A time stamp that names this
// record but carries another nonce is not one that names a different record.
const whyToken = { unreadable: S.whyTokenUnreadable, other: S.whyTokenOther, nonce: S.whyTokenNonce };
const whyCheckpoint = { key: S.whyKey, signature: S.whyCpSig, match: S.whyCpMatch, unreadable: S.whyTokenUnreadable, other: S.whyCpTokenOther, nonce: S.whyCpTokenNonce };

// The time-stamp cell: the time is read from the token itself, never from the ledger's column.
function tokenCell(x, r) {
  const tok = x.token || {};
  if (!tok.present) return `<span class="muted">${esc(S.noToken)}</span>`;
  const failure = tokenFailure(tok);
  if (failure === "late") {
    return `<span class="no">${ICON_NO}${esc(fmt(S.tokenLate, { time: t(tok.genTimeMs) }))}<span class="why">${esc(fmt(S.whyTokenLate, { m: minutes(tok.stampLagMs) }))}</span></span>`;
  }
  if (failure) return `<span class="no">${ICON_NO}${esc(S.fail)}<span class="why">${esc(whyToken[failure])}</span></span>`;
  if (tok.bound !== true || tok.nonceOk !== true || tok.columnAgrees === false) return `<span class="muted">${esc(S.notChecked)}</span>`;
  const text = esc(fmt(S.tokenCell, { time: t(tok.genTimeMs), lag: signed(tok.stampLagMs) }))
    .replace(/\(([^)]*)\)/, (m, inner) => `<span class="nowrap">(${inner.replace(/ /g, " ")})</span>`);
  return `<span class="ok">${ICON_OK}${text}</span><br><a href="#" data-token="${r.seq}">${esc(S.downloadToken)}</a>`;
}

function render(result) {
  const rows = result.rows;
  const broken = rows.filter((x) => !x.ok);
  const cp = result.checkpoint;
  const state = pinnedFingerprintOk ? browserLedgerState(result) : "fail";
  const partial = S.verdictPartial;
  const t0 = working[0].event_time_ms;

  // Hero card
  const status = $("#hero-status");
  status.dataset.state = state;
  const badge = state === "fail" ? (mode === "original" ? S.sealBroken : S.statusFail) : state === "ok" ? S.statusOk : S.statusWarn;
  setHtml(status, (state === "ok" ? ICON_STATUS_OK : ICON_STATUS_NO) + esc(badge));
  setHtml($("#hero-timeline"), rows
    .map((x) => {
      const r = x.r;
      const rowState = browserRecordState(x);
      const chip = rowState === "fail"
        ? `<span class="seal" data-state="fail">${ICON_NO}${esc(S.sealBroken)}</span>`
        : rowState === "warn" || state !== "ok"
          ? `<span class="seal" data-state="pending">${esc(S.notChecked)}</span>`
          : `<span class="seal"${firstRun ? " data-just-checked" : ""}>${ICON_OK}TSA ${esc(t(x.token.genTimeMs))} · ${esc(r.record_hash.slice(0, 6))}</span>`;
      return `<li><span class="t">${esc(t(r.event_time_ms))}<small>+${secs(r.event_time_ms - t0)} s</small></span>` +
        `<span class="what">${esc(S.types[r.record_type] || r.record_type)}<small>${esc(subline(r))}</small></span>${chip}</li>`;
    })
    .join(""));
  const sigsChecked = rows.filter((x) => x.sigOk === true).length;
  const foot = !pinnedFingerprintOk ? S.keyMismatch : mode === "original" ? S.sealBroken : S.footFail;
  setHtml($("#hero-foot"), state === "ok"
    ? `<span>${esc(fmt(S.footOk, { n: rows.length, s: sigsChecked }))}</span><span class="mono">${esc(S.keyLabel)} ${esc(TRUST.fingerprint.slice(0, 8))}…</span>`
    : `<span>${esc(state === "warn" ? partial : foot)}</span>`);

  // Tamper panel
  const verdict = $("#verdict");
  if (verdict) {
    verdict.dataset.state = state;
    let msg;
    const integrityBroken = rows.filter((x) => x.integrityOk === false);
    const lateStamps = rows.filter((x) => x.token?.stampLagOk === false);
    const delayedIngest = rows.filter((x) => x.ingestOk === false);
    const allCryptoPass = rows.every((x) => x.hashOk && x.linkOk && x.keyOk && x.sigOk === true);
    if (state === "ok") msg = fmt(S.verdictOk, { n: rows.length });
    else if (state === "warn") msg = partial;
    else if (!pinnedFingerprintOk) msg = S.keyMismatch;
    else if (allCryptoPass && (lateStamps.length > 0 || cp?.match === false) && mode === "keyholder" && lateStamps.length > 0) {
      msg = fmt(S.verdictKeyholder, { m: minutes(Math.min(...lateStamps.map((x) => x.token.stampLagMs))) });
    } else if (rows.every((x) => x.hashOk && x.linkOk) && rows.some((x) => x.sigOk === false)) {
      msg = S.verdictInsider;
    } else if (integrityBroken.length) {
      const first = integrityBroken[0];
      msg = fmt(S.verdictEdited, { seq: first.r.seq, what: S.types[first.r.record_type] || first.r.record_type });
    } else if (delayedIngest.length || lateStamps.length) {
      msg = S.statusDelayed || S.sealBroken;
    } else msg = S.sealBroken;
    setHtml(verdict, (state === "ok" ? ICON_STATUS_OK : ICON_STATUS_NO) + `<span>${esc(msg)}</span>`);

    const cell = (ok, why) =>
      ok === null
        ? `<span class="muted">${esc(S.notChecked)}</span>`
        : ok
          ? `<span class="ok">${ICON_OK}${esc(S.pass)}</span>`
          : `<span class="no">${ICON_NO}${esc(S.fail)}<span class="why">${esc(why)}</span></span>`;
    const body = rows
      .map((x) => {
        const r = x.r;
        return `<tr><td class="n">${r.seq}</td><td>${esc(S.types[r.record_type] || r.record_type)}</td>` +
          `<td>${cell(x.hashOk, S.whyHash)}</td><td>${cell(x.linkOk && x.seqOk !== false, S.whyLink)}</td>` +
          `<td>${cell(x.keyOk ? x.sigOk : false, x.keyOk ? S.whySig : S.whyKey)}</td>` +
          `<td>${tokenCell(x, r)}</td></tr>`;
      })
      .join("");
    const cpState = browserCheckpointState(cp);
    const cpWhy = whyCheckpoint[checkpointFailure(cp)] ?? "";
    const cpCell = cpState === "ok" ? `<span class="ok">${ICON_OK}${esc(S.cpOk)}</span>` : cell(cpState === "warn" ? null : false, cpWhy);
    const cpRow = `<tr><td class="n">CP</td><td>${esc(S.checkpoint)}</td><td colspan="3">${cpCell}</td><td class="cp-note"><span class="note">${esc(S.cpHanded)}</span></td></tr>`;
    setHtml($("#checks-body"), body + cpRow);
    // Column names ride on each cell so the narrow layout can stack rows as labelled cards.
    const heads = Array.from(document.querySelectorAll(".checks thead th"), (th) => th.textContent);
    document.querySelectorAll("#checks-body tr").forEach((tr) => {
      let col = 0;
      Array.from(tr.cells).forEach((td) => {
        td.dataset.label = heads[col] || "";
        col += td.colSpan || 1;
      });
    });
    $("#btn-insider").disabled = mode !== "edited";
    $("#btn-keyholder").disabled = mode === "keyholder";
  }

  // Share the result with the 3D room so each pin shows its record's state.
  const shared = rows.map((x) => ({ seq: x.seq, ok: x.ok, integrityOk: x.integrityOk, timingOk: x.timingOk, genTimeMs: x.token.genTimeMs, hash: x.r.record_hash }));
  publishRoomLedger("ward", state === "fail" && mode === "original" ? [] : shared, state);
  firstRun = false;
}

async function recheck() {
  const gen = ++generation;
  const statusEl = $("#hero-status");
  if (statusEl) {
    statusEl.dataset.state = "pending";
    setHtml(statusEl, esc(S.checking || "Checking…"));
  }
  const verdictEl = $("#verdict");
  if (verdictEl) {
    verdictEl.dataset.state = "pending";
    setHtml(verdictEl, `<span>${esc(S.checking || "Checking…")}</span>`);
  }
  publishRoomLedger("ward", [], "pending");
  const result = await verifyChain({ records: working, checkpoint, pinnedKeyHex: TRUST.keyHex, fileKeyHex: ledger?.trusted_public_key_hex });
  if (gen !== generation) return; // a newer edit is already being checked
  render(result);
}

function isEdited() {
  return working.some((r, i) => r.payload_json !== original[i].payload_json || r.event_time_ms !== original[i].event_time_ms);
}

async function readWardSample(path) {
  const response = await fetch(path, { cache: "no-cache" });
  if (!response.ok) throw new Error(String(response.status));
  const sample = parseLedgerJson(await response.text());
  if (!Array.isArray(sample?.records) || sample.records.length !== 4) throw new Error("Expected four records");
  for (const record of sample.records) {
    if (!Number.isSafeInteger(record?.seq) || typeof record.payload_json !== "string") {
      throw new Error("Invalid ward record");
    }
    const payload = JSON.parse(record.payload_json);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error("Invalid ward payload");
  }
  return sample;
}

function wireControls() {
  const arrival = $("#edit-arrival");
  const restraint = $("#edit-restraint");
  const message = $("#edit-message");
  const restore = $("#btn-restore");
  const keyholderButton = $("#btn-keyholder");
  const p2 = JSON.parse(original[1].payload_json);
  const p3 = JSON.parse(original[2].payload_json);
  const p4 = JSON.parse(original[3].payload_json);
  const showValues = (records) => {
    arrival.value = JSON.parse(records[1].payload_json).response_latency_sec;
    restraint.checked = JSON.parse(records[2].payload_json).restraint_applied;
    message.value = JSON.parse(records[3].payload_json).message_summary;
  };
  showValues(original);
  for (const control of [arrival, restraint, message, restore]) control.disabled = false;

  function setPayload(index, mutate, extra) {
    const fromSimulation = mode === "insider" || mode === "keyholder";
    if (fromSimulation) {
      working = original.map((r) => ({ ...r }));
      checkpoint = ledger.checkpoint;
    }
    const r = { ...working[index] };
    const p = JSON.parse(original[index].payload_json);
    if (mutate(p)) {
      r.payload_json = canon(p);
      Object.assign(r, extra || {});
    } else {
      r.payload_json = original[index].payload_json;
      r.event_time_ms = original[index].event_time_ms;
    }
    working[index] = r;
    mode = isEdited() ? "edited" : "original";
    if (fromSimulation) showValues(working);
    recheck();
  }

  arrival.addEventListener("input", () => {
    const v = Number(arrival.value);
    if (!Number.isFinite(v) || arrival.value === "") return;
    setPayload(1, (p) => {
      if (v === p2.response_latency_sec) return false;
      p.response_latency_sec = v;
      if ("claimed_response_latency_sec" in p) p.claimed_response_latency_sec = v;
      return true;
    }, { event_time_ms: original[0].event_time_ms + Math.round(v * 1000) });
  });
  restraint.addEventListener("change", () => {
    setPayload(2, (p) => {
      if (restraint.checked === p3.restraint_applied) return false;
      p.restraint_applied = restraint.checked;
      return true;
    });
  });
  message.addEventListener("input", () => {
    setPayload(3, (p) => {
      if (message.value === p4.message_summary) return false;
      p.message_summary = message.value;
      return true;
    });
  });

  $("#btn-insider").addEventListener("click", async () => {
    // Without the signing key, an insider can only recompute every hash and link.
    const gen = ++generation;
    const records = await resealAsInsider(working);
    if (gen !== generation) return;
    working = records;
    mode = "insider";
    recheck();
  });
  keyholderButton.addEventListener("click", async () => {
    // A rewrite by someone holding the real key, sealed in advance with the production core
    // (tools/make_keyholder_rewrite.py): the browser cannot sign, so it loads that ledger.
    const gen = ++generation;
    const verdict = $("#verdict");
    keyholderButton.disabled = true;
    verdict.dataset.state = "pending";
    setHtml(verdict, `<span>${esc(S.keyholderLoading)}</span>`);
    try {
      keyholder ??= await readWardSample("/data/sample-ledger-keyholder.json");
    } catch {
      if (gen === generation) {
        keyholderButton.disabled = false;
        verdict.dataset.state = "warn";
        setHtml(verdict, `<span>${esc(S.loadFailed)}</span>`);
      }
      return;
    }
    if (gen !== generation) return;
    working = keyholder.records.map((r) => ({ ...r }));
    checkpoint = keyholder.checkpoint; // the checkpoint handed out on the night
    mode = "keyholder";
    showValues(working);
    recheck();
  });
  restore.addEventListener("click", () => {
    working = original.map((r) => ({ ...r }));
    checkpoint = ledger.checkpoint;
    mode = "original";
    showValues(original);
    recheck();
  });

  document.addEventListener("click", (e) => {
    const a = e.target.closest("a[data-token]");
    if (!a) return;
    e.preventDefault();
    const r = working.find((x) => String(x.seq) === a.dataset.token);
    const bin = Uint8Array.from(atob(r.tsa_token_b64), (c) => c.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bin], { type: "application/timestamp-reply" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: `testied-sample-record-${r.seq}.tst` });
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}

function main() {
  // Keep the independent 3D entry available if the poster cannot load.
  const sceneImg = document.querySelector(".scene img");
  if (sceneImg) {
    const hide = () => {
      sceneImg.closest(".scene").querySelector("figcaption").remove();
      sceneImg.remove();
    };
    if (sceneImg.complete && sceneImg.naturalWidth === 0) hide();
    else sceneImg.addEventListener("error", hide, { once: true });
  }

  const status = $("#hero-status");
  const retry = $("#ward-retry");
  const retrySlot = retry.parentElement;
  const showStatus = (state, text) => {
    const verdict = $("#verdict");
    status.dataset.state = state;
    verdict.dataset.state = state;
    status.textContent = text;
    verdict.textContent = text;
    $("#hero-foot").textContent = text;
    for (const seal of document.querySelectorAll("#hero-timeline .seal")) {
      seal.dataset.state = "pending";
      seal.textContent = S.notChecked;
    }
  };
  if (!window.crypto?.subtle) {
    showStatus("warn", S.noCrypto);
    publishRoomLedger("ward", [], "warn");
    return;
  }

  let loading = false;
  async function load() {
    if (loading || ledger) return;
    loading = true;
    retry.setAttribute("aria-disabled", "true");
    showStatus("pending", S.sampleLoading);
    publishRoomLedger("ward", [], "pending");
    try {
      ledger = await readWardSample("/data/sample-ledger.json");
      // The pinned key must hash to the fingerprint printed on the page.
      pinnedFingerprintOk = (await fingerprint(TRUST.keyHex)) === TRUST.fingerprint;
      original = ledger.records.map((r) => ({ ...r }));
      working = ledger.records.map((r) => ({ ...r }));
      checkpoint = ledger.checkpoint;
      await recheck();
      wireControls();
      if (document.activeElement === retry) status.focus({ preventScroll: true });
      retrySlot.hidden = true;
    } catch {
      ledger = null;
      showStatus("warn", S.loadFailed);
      retrySlot.hidden = false;
      publishRoomLedger("ward", [], "unavailable");
    } finally {
      retry.removeAttribute("aria-disabled");
      loading = false;
    }
  }

  retry.addEventListener("click", load);
  load();
}

main();
