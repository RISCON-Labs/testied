// Opens a 3D room in a dialog. The room itself runs in /room/, a sandboxed frame without
// allow-same-origin: it gets its own policy (WebAssembly, workers) and cannot reach this page.
// This page keeps the text, the dialog, full screen and the record states, and sends the
// frame only the public verification result for its ledger.
import { formatRecordNumbers, roomRecordStatus } from "/scripts/room-ledger.js";

const config = JSON.parse(document.getElementById("room-config").textContent);
const S = config.strings;
const lang = document.documentElement.lang === "ko" ? "ko" : "en";
const dialog = document.getElementById("room-dialog");
const frame = document.getElementById("room-frame");
const title = document.getElementById("room-title");
const status = document.getElementById("room-status");
const progress = document.getElementById("room-progress");
const progressBar = progress.querySelector(".room-progress-bar");
const help = document.getElementById("room-help");
const offWrap = document.getElementById("room-offroom-wrap");
const offRoom = document.getElementById("room-offroom");
const evidence = document.getElementById("room-evidence");
const evidenceText = document.getElementById("room-evidence-text");
const evidenceLink = document.getElementById("room-evidence-link");
const fullscreenBtn = document.getElementById("room-fullscreen");

const ledgers = { ...window.__twLedgerReports };
const ledgerFiles = {
  ward: "/data/sample-ledger.json",
  delivery: "/data/delivery-sample.json",
  ltc: "/data/ltc-sample.json",
  restraint: "/data/restraint-sample.json",
  seclusion: "/data/seclusion-sample.json",
  cctv: "/data/cctv-sample.json",
};
let current = null; // room id shown in the frame
const fill = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => vars[k]);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// The frame has an opaque origin, so messages to it use "*". They carry only public data.
const toFrame = (msg) => frame.contentWindow && frame.contentWindow.postMessage(msg, "*");

function sendLedgers() {
  for (const report of Object.values(ledgers)) toFrame({ type: "tw:ledger", ...report });
}

function renderOffRoom() {
  if (!current) return;
  const room = config.rooms[current];
  offWrap.hidden = !room.offRoom.length;
  offRoom.innerHTML = room.offRoom
    .map((p) => {
      const s = roomRecordStatus(ledgers[room.ledger], p.seqs, S);
      return `<span class="room-off" data-state="${s.cls}">${esc(p.label)} · ${esc(s.text)}</span>`;
    })
    .join(" ");
}

document.addEventListener("tw:ledger", (e) => {
  const report = e.detail;
  if (!report || !Object.hasOwn(ledgerFiles, report.ledger) || !Array.isArray(report.rows)) return;
  ledgers[report.ledger] = report;
  toFrame({ type: "tw:ledger", ...report });
  renderOffRoom();
});

function showEvidence({ room, ledger, label, seqs }) {
  if (!dialog.open || room !== current || !evidence || !Object.hasOwn(ledgerFiles, ledger)) return;
  const roomConfig = config.rooms[current];
  const allowed = ledger === roomConfig.ledger || roomConfig.additionalLedgers?.includes(ledger);
  if (!allowed || typeof label !== "string" || label.length > 160 || !Array.isArray(seqs) ||
      !seqs.length || seqs.length > 100 || !seqs.every((seq) => Number.isSafeInteger(seq) && seq > 0)) return;

  const ordered = [...new Set(seqs)].sort((a, b) => a - b);
  evidenceLink.href = ledgerFiles[ledger];
  evidence.hidden = false;
  evidenceText.textContent = fill(S.pinEvidence, {
    pin: label,
    ledger: config.ledgerNames[ledger],
    seqs: formatRecordNumbers(ordered),
  });
}

function setProgress(p) {
  if (p === undefined) {
    progress.hidden = true;
    return;
  }
  progress.hidden = false;
  progress.classList.toggle("is-indeterminate", p === null);
  if (p === null) {
    progress.removeAttribute("aria-valuenow");
  } else {
    const pct = Math.round(p * 100);
    progressBar.style.width = pct + "%";
    progress.setAttribute("aria-valuenow", String(pct));
  }
}

window.addEventListener("message", (e) => {
  if (e.source !== frame.contentWindow) return;
  const m = e.data || {};
  if (m.type === "room:ready") {
    sendLedgers();
    toFrame({ type: "room:visible", visible: dialog.open });
  } else if (m.type === "room:status" && typeof m.text === "string") {
    status.textContent = m.text;
    setProgress(typeof m.progress === "number" || m.progress === null ? m.progress : undefined);
  } else if (m.type === "room:close") {
    dialog.close();
  } else if (m.type === "room:pin") {
    showEvidence(m);
  }
});

function open(id) {
  const room = config.rooms[id];
  if (!room) return;
  title.textContent = room.title;
  help.textContent = room.help;
  frame.title = room.title;
  dialog.showModal();
  if (current !== id) {
    current = id;
    status.textContent = "";
    if (evidence) evidence.hidden = true;
    setProgress(undefined);
    frame.src = `/room/?room=${encodeURIComponent(id)}&lang=${lang}`;
  } else {
    toFrame({ type: "room:visible", visible: true });
  }
  renderOffRoom();
  frame.focus();
}

document.querySelectorAll("[data-open-room]").forEach((btn) => {
  btn.addEventListener("click", () => open(btn.dataset.openRoom || "ward"));
});
dialog.addEventListener("close", () => {
  toFrame({ type: "room:visible", visible: false });
  if (fsElement()) exitFs();
});
document.getElementById("room-close").addEventListener("click", () => dialog.close());

// Full screen: try the dialog first; some browsers refuse a modal dialog, so fall back to
// the whole page (the open dialog already fills the window, so it then fills the screen).
const fsElement = () => document.fullscreenElement || document.webkitFullscreenElement;
const requestFs = (el) => (el.requestFullscreen ? el.requestFullscreen() : el.webkitRequestFullscreen ? Promise.resolve(el.webkitRequestFullscreen()) : Promise.reject(new Error("no fullscreen")));
const exitFs = () => (document.exitFullscreen ? document.exitFullscreen() : document.webkitExitFullscreen && document.webkitExitFullscreen());
if (document.fullscreenEnabled || document.webkitFullscreenEnabled) {
  fullscreenBtn.addEventListener("click", async () => {
    if (fsElement()) {
      exitFs();
      return;
    }
    try {
      await requestFs(dialog);
    } catch (e) {
      try {
        await requestFs(document.documentElement);
      } catch (e2) {
        status.textContent = S.fullscreenBlocked;
      }
    }
    frame.focus();
  });
  const sync = () => {
    fullscreenBtn.textContent = fsElement() ? S.exitFullscreen : S.fullscreen;
    fullscreenBtn.setAttribute("aria-pressed", fsElement() ? "true" : "false");
  };
  document.addEventListener("fullscreenchange", sync);
  document.addEventListener("webkitfullscreenchange", sync);
} else {
  fullscreenBtn.hidden = true;
}
