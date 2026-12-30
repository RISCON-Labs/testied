// Small hands-on parts of the page: the record strips, the wording test, the room panels, the CCTV
// joint and the status filter. Every digit drawn here is a real SHA-256.
import { hex, sha256 } from "/scripts/ledger-core.js";
import { mates, digits, pair, strip } from "/scripts/joints.js";

const S = JSON.parse(document.getElementById("tw-strings").textContent).home;
const $ = (id) => document.getElementById(id);
const fmt = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));

// Re-align initial #anchor target after dynamic ledger/bench SVGs settle above it (stops on user input).
if (location.hash.length > 1) {
  let userMoved = false;
  const stop = () => { userMoved = true; };
  for (const ev of ["wheel", "touchstart", "pointerdown", "keydown"]) {
    window.addEventListener(ev, stop, { once: true, passive: true });
  }
  const realign = () => {
    if (userMoved) return;
    const id = decodeURIComponent(location.hash.slice(1));
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: "instant", block: "start" });
  };
  document.addEventListener("tw:ledger", () => requestAnimationFrame(realign));
  document.addEventListener("tw:bench", () => requestAnimationFrame(realign));
  const mainEl = document.querySelector("main");
  if (mainEl && typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(() => requestAnimationFrame(realign));
    ro.observe(mainEl);
    setTimeout(() => ro.disconnect(), 2500);
    for (const ev of ["wheel", "touchstart", "pointerdown", "keydown"]) {
      window.addEventListener(ev, () => ro.disconnect(), { once: true, passive: true });
    }
  }
  window.addEventListener("load", () => {
    realign();
    setTimeout(realign, 250);
    setTimeout(realign, 700);
  }, { once: true });
}

// ---------- strips: each ledger as a run of joined records ----------
function drawStrip(report) {
  const hosts = document.querySelectorAll(`[data-strip="${report.ledger}"]`);
  if (!hosts.length || !report.rows?.length || !report.rows[0].digest) return;
  const n = report.rows.length;
  for (const host of hosts) fitted(host, (width) => {
    const room = Math.min(width, n > 12 ? 1400 : 460);
    const depth = Math.min(18, room / n / 3.2);
    const w = Math.floor(((room - depth - 2) / n) * 10) / 10;
    // Numbers are left out where they could only be drawn too small to read.
    return strip(report.rows.map((r) => ({ prev: r.prev, hash: r.digest, w, state: r.ok ? "ok" : "fail", label: w - depth > 17 ? String(r.seq) : "" })), { height: 52, depth });
  });
}
// Drawn at the size it is shown, so its figures keep their size, and again when that size changes.
const drawers = new WeakMap();
const watch = new ResizeObserver((es) => es.forEach((e) => drawers.get(e.target)?.(Math.floor(e.contentRect.width))));
function fitted(host, draw) {
  let last = 0;
  const run = (width) => {
    if (!width || Math.abs(width - last) < 2) return;
    last = width;
    const svg = draw(width);
    svg.setAttribute("width", svg.viewBox.baseVal.width);
    host.replaceChildren(svg);
  };
  drawers.set(host, run);
  watch.observe(host);
  run(host.clientWidth);
}
document.addEventListener("tw:ledger", (e) => drawStrip(e.detail));
for (const r of Object.values(window.__twLedgerReports || {})) drawStrip(r);

// The four ward records and the outside checkpoint, for browsers without WebGL and for print.
function drawWard(d) {
  const host = $("ward-strip");
  if (!host) return;
  const byId = new Map(d.blocks.map((b) => [b.id, b]));
  fitted(host, (width) => strip(d.rail.map((id) => byId.get(id)).map((b) => ({ prev: b.prev, hash: b.digest, w: Math.min(230, width / 5.6), state: b.hashOk && b.sigOk !== false ? "ok" : "fail", label: String(b.seq) })),
    { height: 110, depth: Math.min(30, width / 24), cap: { hash: d.checkpoint.head, w: Math.min(110, width / 9), state: d.checkpoint.ok ? "ok" : "fail" } }));
}
document.addEventListener("tw:bench", (e) => drawWard(e.detail));
if (window.__twBench) drawWard(window.__twBench);

// ---------- seal your own wording ----------
const input = $("cut-input");
if (input && window.crypto?.subtle) {
  let sealed = null;
  let gen = 0;
  const update = async () => {
    const my = ++gen;
    const now = hex(await sha256(input.value));
    if (my !== gen) return;
    sealed ??= now;
    fitted($("cut-joint"), (width) => pair(sealed, now, { width, height: 182, depth: Math.min(48, width / 8) }));
    $("cut-sealed").textContent = sealed;
    $("cut-now").textContent = now;
    const off = [...now].filter((c, i) => c !== sealed[i]).length;
    const out = $("cut-result");
    out.dataset.state = off ? "fail" : "ok";
    out.textContent = off ? fmt(S.cutOff, { n: off }) : S.cutFits;
  };
  input.addEventListener("input", update);
  $("cut-seal").addEventListener("click", () => { sealed = null; update(); });
  update();
}

// ---------- rooms: one open, three standing by ----------
const panels = [...document.querySelectorAll(".room-panel")];
const openPanel = (p) => panels.forEach((x) => { x.dataset.open = String(x === p); });
panels.forEach((p) => {
  p.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") openPanel(p); });
  p.addEventListener("focusin", () => openPanel(p));
  p.addEventListener("click", () => openPanel(p));
});

// ---------- CCTV: the sealed hash against the hash of a file ----------
document.addEventListener("tw:cctv", (e) => {
  const { sealed, computed } = e.detail;
  const host = $("cctv-joint");
  if (!host) return;
  fitted(host, (width) => pair(sealed, computed || "", { width, height: 182, depth: Math.min(48, width / 8) }));
  host.dataset.state = computed ? (computed === sealed && mates(digits(sealed), digits(computed)) ? "ok" : "fail") : "empty";
});

// ---------- status table filter ----------
const filter = $("status-filter");
if (filter) {
  const rows = [...document.querySelectorAll("#status-table tbody tr")];
  const kind = (tr) => tr.querySelector("[class*=state-]").className.match(/state-(\w+)/)[1];
  filter.querySelectorAll("button").forEach((b) => {
    const k = b.dataset.kind;
    const n = k === "all" ? rows.length : rows.filter((r) => kind(r) === k).length;
    b.querySelector("[data-n]").textContent = String(n);
    b.addEventListener("click", () => {
      filter.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      rows.forEach((r) => { r.hidden = k !== "all" && kind(r) !== k; });
    });
  });
  filter.hidden = false;
}
