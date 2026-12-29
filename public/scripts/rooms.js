// Re-check each public sample in the browser and share the results with the 3D rooms.
// OR-1 shows delivery records from the delivery demo and CCTV records from a separate ledger.
import { browserLedgerState, hex, parseLedgerJson, sha256, verifyChain } from "/scripts/ledger-core.js";
import { publishRoomLedger } from "/scripts/room-ledger.js";

const TRUST = JSON.parse(document.getElementById("tw-trust").textContent);
const S = JSON.parse(document.getElementById("rooms-strings").textContent);
const fill = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => vars[k]);
const section = document.getElementById("rooms");
const sampleIds = ["ltc", "restraint", "seclusion", "cctv"].filter((id) => document.getElementById(`rooms-${id}-status`));
const cctvName = "or-cctv-sample.mp4";
const mediaCheck = document.getElementById("cctv-check");
const mediaResult = document.getElementById("cctv-check-result");
const fileCheck = document.getElementById("cctv-file-check");
const fileInput = document.getElementById("cctv-file");
const fileResult = document.getElementById("cctv-file-result");
let sealedVideo;
let fileAttempt = 0;

function setStatus(id, state, text) {
  const el = document.getElementById(`rooms-${id}-status`);
  el.dataset.state = state;
  el.textContent = text;
}

function readVideoEvidence(rows) {
  const files = rows.filter(({ r }) => r.record_type === "CCTV_FILE_SEALED");
  if (files.length !== 1) throw new Error("Expected one sealed CCTV file");
  const payload = JSON.parse(files[0].r.payload_json);
  if (payload.file_name !== cctvName || typeof payload.file_sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(payload.file_sha256) || !Number.isSafeInteger(payload.file_bytes) ||
      payload.file_bytes <= 0 || payload.file_bytes > 25 * 2 ** 20) {
    throw new Error("Invalid sealed CCTV file metadata");
  }
  return payload;
}

// The joint drawing shows both hashes; the answer below it comes from the full comparison.
const showHashes = (computed) => document.dispatchEvent(new CustomEvent("tw:cctv", { detail: { sealed: sealedVideo.file_sha256, computed } }));

async function matchesVideo(bytes) {
  const computed = hex(await sha256(bytes));
  showHashes(computed);
  return bytes.byteLength === sealedVideo.file_bytes && computed === sealedVideo.file_sha256;
}

mediaCheck?.addEventListener("click", async () => {
  if (!sealedVideo || mediaCheck.disabled) return;
  mediaCheck.disabled = true;
  mediaResult.textContent = S.mediaChecking;
  try {
    const response = await fetch(`/media/${cctvName}`, { cache: "no-cache" });
    if (!response.ok) throw new Error(String(response.status));
    const matches = await matchesVideo(await response.arrayBuffer());
    mediaResult.textContent = matches ? S.mediaMatch : S.mediaMismatch;
  } catch {
    mediaResult.textContent = S.mediaFailed;
  } finally {
    mediaCheck.disabled = false;
  }
});

fileInput?.addEventListener("click", () => {
  // The current selection stays visible until the next pick. Clear it when
  // reopening the picker so the same file can be checked again.
  fileInput.value = "";
  fileResult.textContent = "";
  fileAttempt++;
});

fileInput?.addEventListener("change", async () => {
  const file = fileInput.files?.[0];
  const attempt = ++fileAttempt;
  if (!file || !sealedVideo) {
    fileResult.textContent = "";
    return;
  }
  fileResult.textContent = S.fileChecking;
  let message;
  try {
    // A file of another size cannot match. It is still hashed, to show the difference, up to 25 MiB.
    const matches = file.size <= 25 * 2 ** 20 ? await matchesVideo(await file.arrayBuffer()) : false;
    message = matches ? S.fileMatch : S.fileMismatch;
  } catch {
    message = S.fileFailed;
  }
  if (attempt === fileAttempt) fileResult.textContent = message;
});

// Dropping a file on the joint is the same as choosing it.
const dropZone = document.getElementById("cctv-drop");
if (dropZone && fileInput) {
  const over = (e) => {
    if (!sealedVideo || !e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dropZone.dataset.over = "true";
  };
  dropZone.addEventListener("dragenter", over);
  dropZone.addEventListener("dragover", over);
  dropZone.addEventListener("dragleave", () => delete dropZone.dataset.over);
  dropZone.addEventListener("drop", (e) => {
    delete dropZone.dataset.over;
    if (!sealedVideo || !e.dataTransfer?.files?.length) return;
    e.preventDefault();
    fileInput.files = e.dataTransfer.files;
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

const loading = new Map();

function showReport(id, state, text, rows = []) {
  setStatus(id, state === "unavailable" ? "warn" : state, text);
  publishRoomLedger(id, rows, state);
}

async function loadSample(id) {
  if (!window.crypto?.subtle) {
    showReport(id, "warn", S.statusWarn);
    return;
  }
  let response;
  try {
    response = await fetch(`/data/${id}-sample.json`, { cache: "no-cache" });
    if (!response.ok) throw new Error(String(response.status));
  } catch {
    loading.delete(id);
    showReport(id, "unavailable", S.loadFailed);
    return;
  }

  let result;
  try {
    const ledger = parseLedgerJson(await response.text());
    result = await verifyChain({ records: ledger.records, checkpoint: ledger.checkpoint, pinnedKeyHex: TRUST.keyHex });
  } catch {
    showReport(id, "fail", S.statusInvalid);
    return;
  }
  const state = browserLedgerState(result);
  if (state !== "ok") {
    const broken = result.rows.filter((r) => !r.ok).length;
    showReport(id, state, state === "fail" ? (broken ? fill(S.statusFail, { n: broken }) : S.statusInvalid) : S.statusWarn);
    return;
  }
  if (id === "cctv") {
    try {
      sealedVideo = readVideoEvidence(result.rows);
    } catch {
      showReport(id, "fail", S.metadataInvalid);
      return;
    }
    if (mediaCheck) {
      document.getElementById("cctv-sha256").textContent = sealedVideo.file_sha256;
      mediaCheck.hidden = false;
      mediaCheck.disabled = false;
    }
    if (fileCheck) fileCheck.hidden = false;
    showHashes(null);
  }
  showReport(id, "ok", fill(S.statusOk, { n: result.rows.length }), result.rows.map((r) => ({
    seq: r.seq, ok: true, genTimeMs: r.token.genTimeMs, hash: r.r.record_hash, prev: r.r.prev_hash, digest: r.digestHex,
  })));
}

function load(id) {
  if (!loading.has(id)) loading.set(id, loadSample(id));
  return loading.get(id);
}

// The operating room follows the delivery ledger, checked by the delivery demo.
function orStatus(rows, state) {
  const bad = rows.filter((r) => !r.ok).length;
  if (state === "pending") {
    setStatus("or", state, S.statusChecking);
  } else if (state === "unavailable") {
    setStatus("or", "warn", S.loadFailed);
  } else {
    const s = state || (bad ? "fail" : "ok");
    const failure = bad ? fill(S.statusFail, { n: bad }) : S.statusInvalid;
    setStatus("or", s, s === "fail" ? failure : s === "ok" ? fill(S.statusOk, { n: rows.length }) : S.statusWarn);
  }
}
document.addEventListener("tw:ledger", (e) => {
  if (e.detail?.ledger === "delivery") orStatus(e.detail.rows, e.detail.state);
});
const delivery = window.__twLedgerReports?.delivery;
if (delivery) orStatus(delivery.rows, delivery.state);

// Load when the section comes near, or as soon as someone opens one of its rooms.
const io = new IntersectionObserver((entries) => {
  if (entries.some((e) => e.isIntersecting)) {
    io.disconnect();
    sampleIds.forEach(load);
  }
}, { rootMargin: "600px 0px" });
io.observe(section);
for (const id of sampleIds) {
  const room = id === "cctv" ? "or" : id;
  document.querySelectorAll(`[data-open-room="${room}"]`).forEach((b) => b.addEventListener("click", () => load(id)));
}
