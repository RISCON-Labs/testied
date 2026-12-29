// The delivery-room demo: a synthetic emergency caesarean sealed in real time with the
// production obstetric module. Everything drawn here comes from sealed records: the fetal heart
// and contraction traces from the CTG segments, the shaded gap from the sealed gap record, the
// decision, consent and delivery marks from their records' event times. Nothing is interpreted.
import { browserLedgerState, browserRecordState, parseLedgerJson, verifyChain } from "/scripts/ledger-core.js";
import { publishRoomLedger } from "/scripts/room-ledger.js";

const S = JSON.parse(document.getElementById("ob-strings").textContent);
const TRUST = JSON.parse(document.getElementById("tw-trust").textContent);
const $ = (id) => document.getElementById(id);
const section = $("delivery");
const status = $("ob-status");
const retry = $("ob-retry");
const retrySlot = retry.parentElement;
const NS = "http://www.w3.org/2000/svg";
const lang = document.documentElement.lang === "ko" ? "ko" : "en";
const clock = new Intl.DateTimeFormat(lang === "ko" ? "ko-KR" : "en-GB", {
  timeZone: "Asia/Seoul", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
const t = (ms) => clock.format(new Date(ms));
const fill = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const BACKDATE_MS = 5 * 60_000;

let original = [];
let working = [];
let checkpoint = null;
let generation = 0;
let range = null; // the time span the chart shows

const payload = (r) => JSON.parse(r.payload_json);
const ofType = (records, type) => records.filter((r) => r.record_type === type);
const recordLabel = (state) => state === "ok" ? S.sealed : state === "fail" ? S.changed : state === "delayed" ? (S.delayed || S.partial) : S.partial;

// ---------- chart ----------
const W = 1000;
const PAD_L = 46;
const PAD_R = 14;
const FHR = { top: 30, h: 170, min: 50, max: 210 };
const UC = { top: 232, h: 70, min: 0, max: 100 };
const EEG = { top: 362, h: 26 };
const H = 400;

function el(name, attrs, text) {
  const n = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
}

function drawChart(records, stateOf, t0, t1) {
  const x = (ms) => PAD_L + ((ms - t0) / (t1 - t0)) * (W - PAD_L - PAD_R);
  const yF = (v) => FHR.top + FHR.h - ((v - FHR.min) / (FHR.max - FHR.min)) * FHR.h;
  const yU = (v) => UC.top + UC.h - ((v - UC.min) / (UC.max - UC.min)) * UC.h;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, class: "ctg-svg", role: "img", "aria-labelledby": "ctg-title ctg-desc" });
  svg.append(el("title", { id: "ctg-title" }, S.chartTitle), el("desc", { id: "ctg-desc" }, S.chartDesc));

  // Grid: FHR every 10 bpm (labels every 30), UC every 25, one line per minute.
  const grid = el("g", { class: "ctg-grid" });
  for (let v = FHR.min; v <= FHR.max; v += 10) grid.append(el("line", { x1: PAD_L, x2: W - PAD_R, y1: yF(v), y2: yF(v), class: v % 30 === 0 ? "major" : "" }));
  for (let v = UC.min; v <= UC.max; v += 25) grid.append(el("line", { x1: PAD_L, x2: W - PAD_R, y1: yU(v), y2: yU(v), class: v % 50 === 0 ? "major" : "" }));
  for (let m = 0; t0 + m * 60_000 <= t1; m++) {
    const gx = x(t0 + m * 60_000);
    grid.append(el("line", { x1: gx, x2: gx, y1: FHR.top, y2: FHR.top + FHR.h, class: m % 5 === 0 ? "major" : "" }));
    grid.append(el("line", { x1: gx, x2: gx, y1: UC.top, y2: UC.top + UC.h, class: m % 5 === 0 ? "major" : "" }));
  }
  svg.append(grid);
  const labels = el("g", { class: "ctg-axis" });
  for (let v = 60; v <= FHR.max; v += 30) labels.append(el("text", { x: PAD_L - 6, y: yF(v) + 4, "text-anchor": "end" }, v));
  for (let v = 0; v <= UC.max; v += 50) labels.append(el("text", { x: PAD_L - 6, y: yU(v) + 4, "text-anchor": "end" }, v));
  for (let m = 0; t0 + m * 60_000 <= t1; m += 5) labels.append(el("text", { x: x(t0 + m * 60_000), y: UC.top + UC.h + 16, "text-anchor": "middle" }, t(t0 + m * 60_000).slice(0, 5)));
  labels.append(el("text", { x: PAD_L, y: FHR.top - 10, class: "ctg-track" }, S.trackFhr));
  labels.append(el("text", { x: PAD_L, y: UC.top - 8, class: "ctg-track" }, S.trackUc));
  labels.append(el("text", { x: PAD_L, y: EEG.top - 8, class: "ctg-track" }, S.trackEeg));
  svg.append(labels);

  // Sealed monitoring gaps.
  for (const r of ofType(records, "OB0_MONITORING_GAP")) {
    const p = payload(r);
    const state = stateOf(r);
    const g = el("g", { class: "ctg-gap", "data-state": state });
    g.append(el("rect", { x: x(p.gap_start_ms), y: FHR.top, width: x(p.gap_end_ms) - x(p.gap_start_ms), height: UC.top + UC.h - FHR.top }));
    g.append(el("text", { x: (x(p.gap_start_ms) + x(p.gap_end_ms)) / 2, y: FHR.top + 22, "text-anchor": "middle" }, fill(S.gapLabel, { m: p.gap_minutes })));
    g.append(el("text", { x: (x(p.gap_start_ms) + x(p.gap_end_ms)) / 2, y: FHR.top + 40, "text-anchor": "middle", class: "sub" }, state === "ok" ? S.gapSealed : recordLabel(state)));
    svg.append(g);
  }

  // Traces: a missing sample breaks the line; nothing is filled in.
  for (const r of ofType(records, "OB1_CTG_SEGMENT")) {
    const p = payload(r);
    const state = stateOf(r);
    const step = 1000 / p.sample_rate_hz;
    const path = (vals, y) => {
      let d = "";
      let pen = false;
      vals.forEach((v, i) => {
        if (v === null || v === 0) {
          pen = false;
          return;
        }
        d += `${pen ? "L" : "M"}${x(p.segment_start_ms + i * step).toFixed(1)} ${y(v).toFixed(1)}`;
        pen = true;
      });
      return d;
    };
    svg.append(el("path", { d: path(p.fhr_bpm, yF), class: "ctg-fhr", "data-state": state }));
    svg.append(el("path", { d: path(p.uc, yU), class: "ctg-uc", "data-state": state }));
  }

  // External EEG output, shown as sent.
  for (const r of ofType(records, "OB4_EXTERNAL_DEVICE_OUTPUT")) {
    const p = payload(r);
    const g = el("g", { class: "ctg-eeg", "data-state": stateOf(r) });
    g.append(el("circle", { cx: x(r.event_time_ms), cy: EEG.top + 8, r: 3.5 }));
    if (typeof p.output?.index === "number") g.append(el("text", { x: x(r.event_time_ms), y: EEG.top + 26, "text-anchor": "middle" }, p.output.index));
    svg.append(g);
  }

  // Decision, consent and delivery marks, from their own records' event times.
  const marks = [
    ["OB2_CLINICAL_DECISION", S.markDecision],
    ["OB3_CONSENT", S.markConsent],
    ["OB5_DELIVERY", S.markDelivery],
  ];
  const names = []; // drawn after every line, so no line crosses a name
  let lane = 0;
  for (const [type, label] of marks) {
    for (const r of ofType(records, type)) {
      const state = stateOf(r);
      const mx = x(r.event_time_ms);
      const movable = type === "OB2_CLINICAL_DECISION";
      const g = el("g", { class: movable ? "ctg-mark is-movable" : "ctg-mark", "data-state": state });
      g.append(el("line", { x1: mx, x2: mx, y1: FHR.top - 4, y2: EEG.top + EEG.h }));
      const anchor = mx > W - 150 ? "end" : "start";
      const name = el("g", { class: "ctg-mark", "data-state": state });
      name.append(el("text", { x: mx + (anchor === "end" ? -6 : 6), y: FHR.top + 58 + lane * 18, "text-anchor": anchor }, `${label} ${t(r.event_time_ms)}${state === "ok" ? "" : " · " + recordLabel(state)}`));
      // The decision can be dragged along the time axis; the grip shows where to take hold.
      if (movable) g.append(el("path", { d: `M${mx - 9} ${FHR.top - 20}h18v12l-9 8l-9 -8z`, class: "ctg-grip" }));
      svg.append(g);
      names.push(name);
      lane = (lane + 1) % 3;
    }
  }
  svg.append(...names);
  svg.append(el("line", { class: "ctg-probe", x1: -9, x2: -9, y1: FHR.top, y2: EEG.top + EEG.h }));
  return svg;
}

// ---------- facts beside the chart ----------
function renderFacts(records, stateOf) {
  const decision = ofType(records, "OB2_CLINICAL_DECISION").at(-1);
  const delivery = ofType(records, "OB5_DELIVERY").at(-1);
  const ddi = $("ob-ddi");
  if (decision && delivery) {
    const inputs = [stateOf(decision), stateOf(delivery)];
    const state = inputs.includes("fail") ? "fail" : inputs.includes("warn") ? "warn" : "ok";
    const recomputed = Math.round(((delivery.event_time_ms - decision.event_time_ms) / 60_000) * 10) / 10;
    const sealedValue = payload(delivery).decision_to_delivery_min;
    const agrees = sealedValue === recomputed;
    ddi.dataset.state = state === "ok" && !agrees ? "fail" : state;
    ddi.querySelector(".v").textContent = fill(S.minutes, { m: recomputed });
    ddi.querySelector(".d").textContent = state === "fail"
      ? S.ddiBroken
      : state === "warn"
        ? S.partial
        : agrees
          ? fill(S.ddiAgrees, { a: t(decision.event_time_ms), b: t(delivery.event_time_ms) })
          : fill(S.ddiDiffers, { m: sealedValue });
  }
  const gap = ofType(records, "OB0_MONITORING_GAP")[0];
  const gapEl = $("ob-gap");
  if (gap) {
    const p = payload(gap);
    gapEl.dataset.state = stateOf(gap);
    gapEl.querySelector(".v").textContent = fill(S.minutes, { m: p.gap_minutes });
    gapEl.querySelector(".d").textContent = fill(S.gapDetail, { a: t(p.gap_start_ms), b: t(p.gap_end_ms) });
  }
  const consent = ofType(records, "OB3_CONSENT")[0];
  const cEl = $("ob-consent");
  if (consent) {
    const p = payload(consent);
    cEl.dataset.state = stateOf(consent);
    cEl.querySelector(".v").textContent = p.signed_time_ms ? t(p.signed_time_ms) : S.notSigned;
    const gaps = (p.compliance_gaps || []).map((g) => S.consentGaps[g] || g);
    cEl.querySelector(".d").textContent = fill(S.consentDetail, {
      who: p.explained_by,
      n: (p.explained_items || []).length,
      hash: (p.consent_document_sha256 || "").slice(0, 8),
    }) + " " + (gaps.length ? fill(S.consentGapsSome, { list: gaps.join(", ") }) : S.consentGapsNone);
  }

  // External EEG output rendered via DOM textContent (no raw innerHTML interpolation).
  const eeg = ofType(records, "OB4_EXTERNAL_DEVICE_OUTPUT");
  const eegBody = $("ob-eeg-body");
  eegBody.replaceChildren(...eeg.map((r) => {
    const p = payload(r);
    const state = stateOf(r);
    const tr = document.createElement("tr");
    const tdSeq = document.createElement("td");
    tdSeq.className = "n";
    tdSeq.textContent = String(r.seq);
    const tdTime = document.createElement("td");
    tdTime.textContent = t(r.event_time_ms);
    const tdSent = document.createElement("td");
    tdSent.className = "mono";
    // One span per reading, so a narrow screen breaks between readings and never inside one.
    tdSent.append(...Object.entries(p.output || {}).map(([k, v], i, all) => {
      const reading = document.createElement("span");
      reading.textContent = `${k} ${JSON.stringify(v)}${i < all.length - 1 ? " · " : ""}`;
      return reading;
    }));
    const tdState = document.createElement("td");
    const span = document.createElement("span");
    span.className = state === "fail" ? "no" : state === "delayed" ? "warn" : state;
    span.textContent = recordLabel(state);
    tdState.append(span);
    tr.append(tdSeq, tdTime, tdSent, tdState);
    return tr;
  }));
  if (eeg[0]) $("ob-eeg-device").textContent = fill(S.eegDevice, { vendor: payload(eeg[0]).vendor });
}

// ---------- verification and rendering ----------
async function recheck() {
  const gen = ++generation;
  status.dataset.state = "pending";
  status.textContent = S.checking || "Checking…";
  publishRoomLedger("delivery", [], "pending");
  const result = await verifyChain({ records: working, checkpoint, pinnedKeyHex: TRUST.keyHex });
  if (gen !== generation) return; // a newer edit is already being checked
  const rowBySeq = new Map(result.rows.map((r) => [r.seq, r]));
  const broken = result.rows.filter((r) => !r.ok);
  const state = browserLedgerState(result);
  const stateOf = (r) => {
    const row = rowBySeq.get(r.seq);
    if (!row) return "warn";
    if (row.integrityOk === false) return "fail";
    if (row.integrityOk === true && row.timingOk === false) return "delayed";
    const record = browserRecordState(row);
    if (record === "fail") return "fail";
    return state === "ok" && record === "ok" ? "ok" : "warn";
  };
  // A CTG record is timed at the end of its minute, so the chart starts where the first minute starts.
  const t0 = Math.min(...original.map((r) => payload(r).segment_start_ms ?? r.event_time_ms));
  const t1 = Math.max(...original.map((r) => r.event_time_ms)) + 60_000;
  const holder = $("ob-chart");
  range = { t0, t1 };
  holder.replaceChildren(drawChart(working, stateOf, t0, t1));
  renderFacts(working, stateOf);

  status.dataset.state = state;
  status.textContent =
    state === "fail" ? (broken.length ? fill(S.statusFail, { n: broken.length }) : S.statusInvalid) :
      state === "ok" ? fill(S.statusOk, { n: result.rows.length }) : S.statusWarn;

  const rows = result.rows.map((r) => ({ seq: r.seq, ok: r.ok, integrityOk: r.integrityOk, timingOk: r.timingOk, genTimeMs: r.token.genTimeMs, hash: r.r.record_hash, prev: r.r.prev_hash, digest: r.digestHex }));
  publishRoomLedger("delivery", rows, state);
}

function wire() {
  const backdate = $("ob-backdate");
  const restore = $("ob-restore");
  backdate.addEventListener("click", () => {
    // Move the decision 5 minutes earlier, as someone shortening the decision-to-delivery time
    // on paper would. The sealed hash no longer matches, so the record fails.
    working = working.map((r) => (r.record_type === "OB2_CLINICAL_DECISION" ? { ...r, event_time_ms: r.event_time_ms - BACKDATE_MS } : r));
    backdate.disabled = true;
    restore.disabled = false;
    recheck();
  });
  restore.addEventListener("click", () => {
    working = original.map((r) => ({ ...r }));
    backdate.disabled = false;
    restore.disabled = true;
    recheck();
  });
  backdate.disabled = false;

  // Dragging the decision mark is the same edit as the button, by any amount of time.
  const holder = $("ob-chart");
  const decision = original.find((r) => r.record_type === "OB2_CLINICAL_DECISION");
  const delivery = original.find((r) => r.record_type === "OB5_DELIVERY");
  const line = () => holder.querySelector(".ctg-probe");
  const at = (e) => {
    const box = holder.querySelector("svg").getBoundingClientRect();
    const x = ((e.clientX - box.left) / box.width) * W;
    const y = ((e.clientY - box.top) / box.height) * H;
    return { x, y, ms: range.t0 + ((x - PAD_L) / (W - PAD_L - PAD_R)) * (range.t1 - range.t0) };
  };
  const xOf = (ms) => PAD_L + ((ms - range.t0) / (range.t1 - range.t0)) * (W - PAD_L - PAD_R);
  const current = () => working.find((r) => r.seq === decision.seq).event_time_ms;
  const near = (p) => Math.abs(p.x - xOf(current())) < 14 && p.y < FHR.top + FHR.h;
  let dragging = false;
  function moveDecision(ms) {
    let next = Math.round(Math.max(range.t0, Math.min(delivery.event_time_ms, ms)) / 1000) * 1000 + (decision.event_time_ms % 1000);
    if (Math.abs(next - decision.event_time_ms) < 9_000) next = decision.event_time_ms;
    if (next === current()) return;
    working = working.map((r) => (r.seq === decision.seq ? { ...r, event_time_ms: next } : r));
    const moved = next !== decision.event_time_ms;
    backdate.disabled = moved;
    restore.disabled = !moved;
    recheck();
  }
  // What the sealed records hold at the pointer. Nothing is interpolated between samples.
  function read(ms) {
    const seg = working.find((r) => r.record_type === "OB1_CTG_SEGMENT" && ms >= payload(r).segment_start_ms && ms < payload(r).segment_start_ms + 60_000);
    const gap = working.find((r) => r.record_type === "OB0_MONITORING_GAP" && ms >= payload(r).gap_start_ms && ms < payload(r).gap_end_ms);
    const out = $("ob-probe");
    if (seg) {
      const p = payload(seg);
      const v = p.fhr_bpm[Math.floor(((ms - p.segment_start_ms) / 1000) * p.sample_rate_hz)];
      out.textContent = fill(v ? S.probe : S.probeNone, { t: t(ms), seq: seg.seq, v, hash: seg.record_hash.slice(0, 12) });
    } else if (gap) out.textContent = fill(S.probeGap, { t: t(ms), seq: gap.seq, hash: gap.record_hash.slice(0, 12) });
    else out.textContent = fill(S.probeOff, { t: t(ms) });
  }
  holder.addEventListener("pointerdown", (e) => {
    const p = at(e);
    if (!near(p)) return;
    dragging = true;
    holder.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  holder.addEventListener("pointermove", (e) => {
    const p = at(e);
    holder.dataset.cursor = dragging || near(p) ? "drag" : "";
    if (dragging) moveDecision(p.ms);
    if (p.ms < range.t0 || p.ms > range.t1) return;
    line()?.setAttribute("x1", p.x);
    line()?.setAttribute("x2", p.x);
    read(p.ms);
  });
  const stop = () => { dragging = false; };
  holder.addEventListener("pointerup", stop);
  holder.addEventListener("pointercancel", stop);
}

let loading = false;
let loaded = false;

async function load() {
  if (loading || loaded) return;
  if (!window.crypto?.subtle) {
    status.dataset.state = "warn";
    status.textContent = S.statusWarn;
    publishRoomLedger("delivery", [], "warn");
    return;
  }

  loading = true;
  retry.setAttribute("aria-disabled", "true");
  status.dataset.state = "pending";
  status.textContent = S.loading;
  publishRoomLedger("delivery", [], "pending");
  try {
    const response = await fetch("/data/delivery-sample.json", { cache: "no-cache" });
    if (!response.ok) throw new Error(String(response.status));
    const ledger = parseLedgerJson(await response.text());
    if (!Array.isArray(ledger?.records) || !ledger.records.length) throw new Error("Missing records");
    original = ledger.records.map((r) => ({ ...r }));
    working = original.map((r) => ({ ...r }));
    checkpoint = ledger.checkpoint;
    loaded = true;
    await recheck();
    wire();
  } catch {
    status.dataset.state = loaded ? "fail" : "warn";
    status.textContent = loaded ? S.statusInvalid : S.loadFailed;
    if (!loaded) retrySlot.hidden = false;
    publishRoomLedger("delivery", [], loaded ? "fail" : "unavailable");
  } finally {
    if (loaded) {
      if (document.activeElement === retry) status.focus({ preventScroll: true });
      retrySlot.hidden = true;
    }
    retry.removeAttribute("aria-disabled");
    loading = false;
  }
}

retry.addEventListener("click", load);

// Load when the section comes near, or as soon as someone opens the delivery room.
const io = new IntersectionObserver((entries) => {
  if (entries.some((e) => e.isIntersecting)) {
    io.disconnect();
    load();
  }
}, { rootMargin: "600px 0px" });
io.observe(section);
// The operating room card below shows records from this ledger, so load it there too.
const roomsSection = document.getElementById("rooms");
if (roomsSection) io.observe(roomsSection);
document.querySelectorAll('[data-open-room="delivery"], [data-open-room="or"]').forEach((b) => b.addEventListener("click", load));
