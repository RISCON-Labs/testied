// The 3D room: walk, look around and zoom inside a World Labs Gaussian-splat world (Atlas or
// legacy Marble), with a pin at the place each sealed record happened. It runs in its own
// sandboxed iframe page so the pages that verify the ledger keep a strict policy (no WebAssembly,
// no workers). Pin colours come from the parent page's live verification by postMessage, so a
// record altered in the tamper test turns its pin red here. The room is generated and
// illustrative; it is never used in a check.
//
// Renderer hierarchy (Stage 1 B-plan):
//   1. Primary: @sparkjsdev/radix 0.0.2 on WebGPU (GPU compute sort, single draw call).
//   2. Fallback: @sparkjsdev/spark 2.5.0 on WebGL 2 (with paged .rad LoD streaming when config.rad
//      is present, else progressive 100k -> 500k -> opt-in full .spz loading).
import { formatRecordNumbers, roomRecordStatus } from "/scripts/room-ledger.js";

const params = new URLSearchParams(location.search);
const ROOM = /^[a-z]+$/.test(params.get("room") || "") ? params.get("room") : "ward";
const LANG = params.get("lang") === "ko" ? "ko" : "en";
document.documentElement.lang = LANG;
const S = JSON.parse(document.getElementById("room-strings").textContent)[LANG];

const stage = document.getElementById("stage");
const pinLayer = document.getElementById("pins");
const pinList = document.getElementById("pin-list");
const overlay = document.getElementById("overlay");
const overlayText = document.getElementById("overlay-text");
const retryBtn = document.getElementById("retry");
const controls = document.getElementById("controls");
const presetsGroup = document.getElementById("presets");
const enginePill = document.getElementById("engine-pill");
const minimapWrap = document.getElementById("minimap-wrap");
const mapToggle = document.getElementById("map-toggle");
const minimapBody = document.getElementById("minimap-body");
const minimapCanvas = document.getElementById("minimap");
const detailBox = document.getElementById("detail");
const detailBtn = document.getElementById("detail-btn");
const detailNote = document.getElementById("detail-note");

const VENDOR_WEBGPU = [
  "/vendor/three-0.187.0/build/three.core.js",
  "/vendor/three-0.187.0/build/three.tsl.js",
  "/vendor/three-0.187.0/build/three.webgpu.js",
  "/vendor/radix-0.0.2/dist/radix.module.js",
];
const VENDOR_WEBGL2 = [
  "/vendor/three-0.187.0/build/three.core.js",
  "/vendor/three-0.187.0/build/three.module.js",
  "/vendor/three-0.187.0/examples/jsm/postprocessing/Pass.js",
  "/vendor/spark-2.5.0/dist/spark.module.min.js",
];

const FOV = { start: 68, min: 24, max: 82, flight: 62 };
const WALK_MPS = 1.45;
const TURN_RAD_PER_S = Math.PI / 2;
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
const coarse = matchMedia("(pointer: coarse)").matches;
const compactView = matchMedia("(max-width: 699px)");

const embedded = window.parent !== window;
const parentOrigin = (() => {
  try {
    return new URL(document.referrer).origin;
  } catch (e) {
    return null;
  }
})();
const post = (msg) => embedded && window.parent.postMessage(msg, parentOrigin || "*");
const fill = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => vars[k]);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const mb = (n) => (n / 1e6).toFixed(1);
const fmtTime = new Intl.DateTimeFormat(LANG === "ko" ? "ko-KR" : "en-GB", {
  timeZone: "Asia/Seoul", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});

stage.setAttribute("aria-label", S.stage);
document.getElementById("badge").textContent = S.badge;
pinList.setAttribute("aria-label", S.pinList);
presetsGroup.setAttribute("aria-label", S.presetsLabel);
presetsGroup.querySelector('[data-preset="entrance"]').textContent = S.presetEntrance;
presetsGroup.querySelector('[data-preset="bedside"]').textContent = S.presetBedside;
presetsGroup.querySelector('[data-preset="overview"]').textContent = S.presetOverview;
minimapCanvas.setAttribute("aria-label", S.mapCanvas);
for (const btn of controls.querySelectorAll("[data-hold]")) btn.setAttribute("aria-label", S[btn.dataset.hold]);
controls.querySelector('[data-zoom="in"]').setAttribute("aria-label", S.zoomIn);
controls.querySelector('[data-zoom="out"]').setAttribute("aria-label", S.zoomOut);
controls.querySelector("[data-reset]").setAttribute("aria-label", S.reset);
for (const btn of controls.querySelectorAll("button")) {
  btn.title = btn.getAttribute("aria-label") || btn.textContent;
}

function setStatus(text, progress) {
  post({ type: "room:status", text, progress });
}

function showOverlay(text, retry) {
  overlay.hidden = false;
  overlayText.textContent = text;
  retryBtn.hidden = !retry;
  retryBtn.textContent = S.retry;
}

let activeBackend = "webgl2";
let activeQualityKey = "quality100k";
function updateEnginePill() {
  if (!config) return;
  const backendText = activeBackend === "webgpu" ? S.engineWebGPU : S.engineWebGL2;
  const qualityText = S[activeQualityKey] || activeQualityKey;
  const sourceText = config.engine === "atlas" ? S.sourceAtlas : S.sourceMarble;
  enginePill.textContent = `${backendText} · ${qualityText} · ${sourceText}`;
  enginePill.dataset.backend = activeBackend;
  enginePill.hidden = false;
  stage.dataset.backend = activeBackend;
  stage.dataset.detail = activeQualityKey;
}
function initialQualityKey(isLod) {
  if (isLod) return "qualityLod";
  if (typeof config?.spzQuality === "string" && config.spzQuality) return config.spzQuality;
  return "quality100k";
}

// ---------- minimap toggle ----------
let mapOpen = !compactView.matches;
function syncMapToggle() {
  minimapBody.hidden = !mapOpen;
  mapToggle.setAttribute("aria-expanded", mapOpen ? "true" : "false");
  mapToggle.textContent = mapOpen ? S.mapHide : S.mapShow;
}
syncMapToggle();
mapToggle.addEventListener("click", () => {
  mapOpen = !mapOpen;
  syncMapToggle();
  drawMinimapNow && drawMinimapNow();
});

// ---------- ledger state from the parent page ----------
const ledgerReports = Object.create(null);
let config = null;
let drawMinimapNow = null;

function pinState(pin) {
  const result = roomRecordStatus(ledgerReports[pin.ledger ?? config.ledger], pin.seqs, S);
  if (!result.single) return result;
  const row = result.single;
  const time = row.genTimeMs ? fmtTime.format(new Date(row.genTimeMs)) : "";
  return { cls: "ok", text: [S.sealed, time, row.hash?.slice(0, 6)].filter(Boolean).join(" · ") };
}

function renderPinStates() {
  if (!config) return;
  config.pins.forEach((p, i) => {
    const el = pinLayer.children[i];
    if (!el) return;
    const s = pinState(p);
    el.dataset.state = s.cls;
    el.querySelector(".pin-state").textContent = s.text;
  });
  pinList.innerHTML = config.pins.map((p, i) => `<li>${i + 1}. ${esc(p.label[LANG])}: ${esc(pinState(p).text)}</li>`).join("");
  drawMinimapNow && drawMinimapNow();
}

let resume = null;
let pause = null;
let roomVisible = true;
window.addEventListener("message", (e) => {
  if (e.source !== window.parent || (parentOrigin && e.origin !== parentOrigin)) return;
  const m = e.data || {};
  if (m.type === "tw:ledger" && typeof m.ledger === "string" && Array.isArray(m.rows)) {
    ledgerReports[m.ledger] = m;
    renderPinStates();
  } else if (m.type === "room:visible") {
    roomVisible = !!m.visible;
    if (m.visible) {
      resume && resume();
      stage.focus({ preventScroll: true });
    } else {
      pause && pause();
    }
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") post({ type: "room:close" });
});

// ---------- capability detection ----------
async function getJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  return res.json();
}

async function supportsWebGPU() {
  try {
    if (typeof WebAssembly !== "object" || !navigator.gpu) return false;
    const adapter = await navigator.gpu.requestAdapter();
    if (!adapter) return false;
    return true;
  } catch (e) {
    return false;
  }
}

function supportsWebGL2() {
  try {
    if (typeof WebAssembly !== "object") return false;
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) return false;
    const lose = gl.getExtension("WEBGL_lose_context");
    if (lose) lose.loseContext();
    return true;
  } catch (e) {
    return false;
  }
}

async function downloadAll(files) {
  const controller = new AbortController();
  const total = files.reduce((n, f) => n + (f.bytes || 0), 0) || 1;
  let loaded = 0;
  let shown = -1;
  const tick = () => {
    if (controller.signal.aborted) return;
    const p = Math.min(loaded / total, 1);
    const pct = Math.floor(p * 100);
    if (pct !== shown) {
      shown = pct;
      setStatus(fill(S.downloading, { p: pct }), p);
    }
  };
  tick();
  try {
    return await Promise.all(files.map(async (f) => {
      const res = await fetch(f.url, { signal: controller.signal });
      if (!res.ok || !res.body) throw new Error(`${f.url}: ${res.status}`);
      const reader = res.body.getReader();
      const chunks = [];
      let got = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        got += value.length;
        loaded += value.length;
        tick();
      }
      const bytes = new Uint8Array(got);
      let o = 0;
      for (const c of chunks) {
        bytes.set(c, o);
        o += c.length;
      }
      return bytes;
    }));
  } catch (error) {
    controller.abort();
    throw error;
  }
}

async function fetchBytes(urls, total, onProgress) {
  const controller = new AbortController();
  let loaded = 0;
  let parts;
  try {
    parts = await Promise.all(
      urls.map(async (u) => {
        const res = await fetch(u, { signal: controller.signal });
        if (!res.ok || !res.body) throw new Error(`${u}: ${res.status}`);
        const reader = res.body.getReader();
        const chunks = [];
        for (;;) {
          const { done, value } = await reader.read();
          if (controller.signal.aborted) throw new Error(`${u}: cancelled`);
          if (done) break;
          chunks.push(value);
          loaded += value.length;
          onProgress && onProgress(Math.min(loaded / (total || 1), 1));
        }
        const part = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
        let o = 0;
        for (const c of chunks) {
          part.set(c, o);
          o += c.length;
        }
        return part;
      }),
    );
  } catch (error) {
    controller.abort();
    throw error;
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// ---------- progressive detail offer ----------
let offerBound = false;
function setupDetailOffer(swapIn) {
  const desktop = !coarse && Math.min(screen.width, screen.height) >= 700 && (navigator.deviceMemory ?? 8) >= 8;
  if (!desktop || !config.spzFull || offerBound) return;
  offerBound = true;
  const full = { urls: config.spzFull, bytes: config.spzFullBytes, qualityKey: "qualityFull" };
  detailBtn.textContent = S.detailOffer;
  detailNote.textContent = fill(S.detailNote, { mb: mb(full.bytes) });
  detailBox.hidden = false;
  let busy = false;
  detailBtn.addEventListener("click", async () => {
    if (busy || compactView.matches) return;
    busy = true;
    detailBtn.disabled = true;
    detailBtn.textContent = fill(S.detailLoading, { p: 0 });
    try {
      await swapIn(full, (p) => {
        detailBtn.textContent = p < 1 ? fill(S.detailLoading, { p: Math.floor(p * 100) }) : S.detailBuilding;
      });
      activeQualityKey = "qualityFull";
      updateEnginePill();
      detailBtn.textContent = S.detailDone;
      detailNote.textContent = "";
    } catch (e) {
      busy = false;
      detailBtn.disabled = false;
      detailBtn.textContent = S.detailRetry;
    }
  });
}

// ---------- boot (WebGL2 Spark 2.5.0 default; experimental WebGPU Radix 0.0.2 opt-in with auto-fallback) ----------
// Real-device GPU test (2027-01-01, L40S Vulkan Chromium) showed @sparkjsdev/radix 0.0.2 (experimental)
// can emit `Instance dropped in popErrorScope` with a blank frame on Dawn/Vulkan headless builds,
// so WebGPU Radix runs only when explicitly opted in (`?renderer=webgpu`) and auto-falls back to
// WebGL2 Spark 2.5.0 if init or the WebGPU device reports any error.
let started = false;
async function start() {
  if (started) return;
  started = true;
  overlay.hidden = true;

  const preferWebGPU = params.get("renderer") === "webgpu" && await supportsWebGPU();
  const canWebGL2 = supportsWebGL2();
  if (!preferWebGPU && !canWebGL2) {
    showOverlay(S.failedCapability, false);
    setStatus(S.failedCapability);
    return;
  }

  let geo, manifest, sizes;
  try {
    const [room, geometry, vendorManifest] = await Promise.all([
      getJson(`/scene/${ROOM}.json`),
      getJson(`/scene/${ROOM}.geometry.json`),
      getJson("/vendor/manifest.json"),
    ]);
    config = room;
    geo = geometry;
    manifest = vendorManifest;
    sizes = new Map(manifest.packages.flatMap((p) => p.files.map((f) => [f.path, f.bytes])));
  } catch (e) {
    started = false;
    showOverlay(S.failedNetwork, true);
    setStatus(S.failedNetwork);
    return;
  }

  const startWebGL2 = async () => {
    const usePagedRad = Boolean(config.rad) && params.get("lod") !== "off";
    const files = usePagedRad
      ? VENDOR_WEBGL2.map((url) => ({ url, bytes: sizes.get(url) }))
      : [...VENDOR_WEBGL2.map((url) => ({ url, bytes: sizes.get(url) })), { url: config.spz, bytes: config.spzBytes }];
    const results = await downloadAll(files);
    const spzBytes = usePagedRad ? null : results[results.length - 1];
    setStatus(S.building, null);
    const [THREE, Spark] = await Promise.all([import("three"), import("/vendor/spark-2.5.0/dist/spark.module.min.js")]);
    await buildSparkScene(THREE, Spark, geo, spzBytes, usePagedRad);
  };

  if (preferWebGPU) {
    try {
      const targetUrl = config.rad || config.spz;
      const targetBytes = config.rad ? (config.radBytes || 0) : config.spzBytes;
      const files = [...VENDOR_WEBGPU.map((url) => ({ url, bytes: sizes.get(url) })), { url: targetUrl, bytes: targetBytes }];
      const results = await downloadAll(files);
      const splatBytes = results[results.length - 1];
      setStatus(S.building, null);
      const [THREE, Radix] = await Promise.all([import("three/webgpu"), import("@sparkjsdev/radix")]);
      await buildRadixScene(THREE, Radix, geo, splatBytes, targetUrl, () => {
        if (!canWebGL2) {
          showOverlay(S.failedCapability, false);
          setStatus(S.failedCapability);
          return;
        }
        const prevCanvas = stage.querySelector(":scope > canvas");
        if (prevCanvas) prevCanvas.remove();
        pause && pause();
        startWebGL2().catch(() => {
          showOverlay(S.failedNetwork, true);
          setStatus(S.failedNetwork);
        });
      });
      return;
    } catch (err) {
      const prevCanvas = stage.querySelector(":scope > canvas");
      if (prevCanvas) prevCanvas.remove();
      if (!canWebGL2) {
        showOverlay(S.failedCapability, false);
        setStatus(S.failedCapability);
        return;
      }
    }
  }

  try {
    await startWebGL2();
  } catch (e) {
    started = false;
    showOverlay(S.failedNetwork, true);
    setStatus(S.failedNetwork);
  }
}
retryBtn.addEventListener("click", start);

// ---------- shared exploration engine (renderer-agnostic) ----------
function mountController(THREE, { renderer, scene, camera, geo, onReady }) {
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.domElement.setAttribute("aria-hidden", "true");
  stage.prepend(renderer.domElement);

  // --- floor grid: where a person can stand ---
  const unit = 1 / geo.units_to_m;
  const baseEyeY = geo.start_pos ? geo.start_pos[1] : (geo.eye_y || 0);
  const startOrigin = geo.start_pos
    ? new THREE.Vector3(geo.start_pos[0], geo.start_pos[1], geo.start_pos[2])
    : new THREE.Vector3(0, baseEyeY, 0);
  const grid = geo.grid;
  const bits = Uint8Array.from(atob(grid.bits), (c) => c.charCodeAt(0));
  const cellOf = (x, z) => [Math.floor((x - grid.x0) / grid.cell), Math.floor((z - grid.z0) / grid.cell)];
  const freeCell = (i, j) => {
    if (i < 0 || j < 0 || i >= grid.w || j >= grid.h) return false;
    const n = j * grid.w + i;
    return Boolean((bits[n >> 3] >> (n & 7)) & 1);
  };
  const free = (x, z) => {
    const [i, j] = cellOf(x, z);
    return freeCell(i, j);
  };
  const sameCell = (a, b) => {
    const [i1, j1] = cellOf(a.x, a.z);
    const [i2, j2] = cellOf(b.x, b.z);
    return i1 === i2 && j1 === j2;
  };

  // Compute real walkable bounds from the verified collider grid so Atlas multi-view rooms are
  // never cramped by a hardcoded 2.5 m cap while staying strictly on safe floor cells.
  let gridMinX = Infinity, gridMaxX = -Infinity, gridMinZ = Infinity, gridMaxZ = -Infinity;
  let gridMaxR = 0;
  for (let j = 0; j < grid.h; j++) {
    for (let i = 0; i < grid.w; i++) {
      if (!freeCell(i, j)) continue;
      const cx = grid.x0 + (i + 0.5) * grid.cell;
      const cz = grid.z0 + (j + 0.5) * grid.cell;
      if (cx < gridMinX) gridMinX = cx;
      if (cx > gridMaxX) gridMaxX = cx;
      if (cz < gridMinZ) gridMinZ = cz;
      if (cz > gridMaxZ) gridMaxZ = cz;
      const r = Math.hypot(cx, cz);
      if (r > gridMaxR) gridMaxR = r;
    }
  }
  const hasFreeCells = gridMaxR > 0;
  if (!hasFreeCells) {
    gridMinX = -2 * unit; gridMaxX = 2 * unit; gridMinZ = -2 * unit; gridMaxZ = 2 * unit;
  }
  const softWalkRadius = config.walkLimitM
    ? config.walkLimitM * unit
    : Math.max((config.maxWalkM || 2.5) * unit, gridMaxR + 0.15 * unit);
  const distFromStart = (x, z) => Math.hypot(x - startOrigin.x, z - startOrigin.z);
  const canMoveTo = (from, x, z) => distFromStart(x, z) <= softWalkRadius && (free(x, z) || sameCell(from, { x, z }));

  // Snap near-edge floor clicks to the closest free cell within maxDistM (e.g. clicking near a bed).
  const snapToFloor = (tx, tz, maxDistM = 0.48) => {
    if (free(tx, tz) && distFromStart(tx, tz) <= softWalkRadius) return { x: tx, z: tz };
    const maxCells = Math.ceil((maxDistM * unit) / grid.cell);
    const [ci, cj] = cellOf(tx, tz);
    let best = null;
    let bestD2 = (maxDistM * unit) ** 2;
    for (let dj = -maxCells; dj <= maxCells; dj++) {
      for (let di = -maxCells; di <= maxCells; di++) {
        const i = ci + di;
        const j = cj + dj;
        if (!freeCell(i, j)) continue;
        const cx = grid.x0 + (i + 0.5) * grid.cell;
        const cz = grid.z0 + (j + 0.5) * grid.cell;
        if (distFromStart(cx, cz) > softWalkRadius) continue;
        const d2 = (cx - tx) ** 2 + (cz - tz) ** 2;
        if (d2 < bestD2) {
          bestD2 = d2;
          best = { x: cx, z: cz };
        }
      }
    }
    return best;
  };

  // --- camera state ---
  const dirOf = (u, v) => {
    const lon = (u - 0.5) * 2 * Math.PI;
    const lat = (0.5 - v) * Math.PI;
    return new THREE.Vector3(Math.sin(lon) * Math.cos(lat), Math.sin(lat), -Math.cos(lon) * Math.cos(lat));
  };
  const yawPitchOf = (d) => ({
    yaw: Math.atan2(-d.x, -d.z),
    pitch: Math.asin(Math.max(-1, Math.min(1, d.y / Math.max(d.length(), 1e-6)))),
  });
  const startView = yawPitchOf(dirOf(geo.start.u, geo.start.v));
  const pos = startOrigin.clone();
  let yaw = startView.yaw;
  let pitch = startView.pitch;
  let fov = FOV.start;
  const PITCH_MAX = THREE.MathUtils.degToRad(80);
  const clampPitch = () => { pitch = Math.max(-PITCH_MAX, Math.min(PITCH_MAX, pitch)); };
  const setFov = (f) => { fov = Math.max(FOV.min, Math.min(FOV.max, f)); };

  // Smooth cinematic camera flight (arc + easeInOutCubic + subtle FOV breathing).
  let glide = null;
  let activePreset = "entrance";
  const syncPresetButtons = () => {
    for (const btn of presetsGroup.querySelectorAll("[data-preset]")) {
      const on = btn.dataset.preset === activePreset;
      btn.classList.toggle("is-active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    }
  };
  syncPresetButtons();

  const glideTo = (goal) => {
    if (goal.preset !== undefined) {
      activePreset = goal.preset;
      syncPresetButtons();
    } else if (goal.preset === undefined) {
      activePreset = "";
      syncPresetButtons();
    }
    if (reducedMotion.matches) {
      if (goal.pos) pos.copy(goal.pos);
      if (goal.yaw !== undefined) { yaw = goal.yaw; pitch = goal.pitch; }
      if (goal.fov !== undefined) setFov(goal.fov);
      return;
    }
    const startPos = pos.clone();
    const targetPos = goal.pos ? goal.pos.clone() : startPos.clone();
    const distM = startPos.distanceTo(targetPos) / unit;
    const arcY = goal.arc ? Math.min(0.14 * unit, distM * 0.045 * unit) : 0;
    glide = {
      from: { pos: startPos, yaw, pitch, fov },
      goal: { ...goal, pos: targetPos },
      arcY,
      t: 0,
      dur: goal.dur || Math.min(1.5, Math.max(0.45, 0.35 + distM * 0.38)),
    };
  };
  const shortAngle = (a, b) => {
    let d = b - a;
    while (d > Math.PI) d -= 2 * Math.PI;
    while (d < -Math.PI) d += 2 * Math.PI;
    return d;
  };
  const easeInOutCubic = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

  // Walk a straight line toward (x, z) and stop at the last point a person could stand.
  const reachable = (tx, tz, stopShortM = 0) => {
    const dx = tx - pos.x;
    const dz = tz - pos.z;
    const len = Math.hypot(dx, dz);
    if (len < 1e-5) return new THREE.Vector3(pos.x, baseEyeY, pos.z);
    const end = Math.max(0, len - stopShortM * unit);
    const step = grid.cell / 3;
    let x = pos.x;
    let z = pos.z;
    for (let s = step; s <= end; s += step) {
      const nx = pos.x + (dx / len) * s;
      const nz = pos.z + (dz / len) * s;
      if (!canMoveTo({ x, z }, nx, nz)) break;
      x = nx;
      z = nz;
    }
    return new THREE.Vector3(x, baseEyeY, z);
  };

  // --- pins at their 3D anchors ---
  const anchors = new Map(geo.pins.map((p) => [p.id, new THREE.Vector3(...p.hit)]));
  const pins = config.pins.map((p) => ({ ...p, pos: anchors.get(p.id) || dirOf(0.5, 0.5).multiplyScalar(2) }));
  let activePinIndex = -1;
  const ARROW = '<svg class="pin-arrow" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3l5 5-5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  pinLayer.innerHTML = pins
    .map((p, i) => {
      const records = fill(S.records, { seqs: formatRecordNumbers(p.seqs) });
      const label = esc(`${S.lookAt} ${p.label[LANG]} · ${records}`);
      return `<button class="pin" type="button" data-i="${i}" aria-label="${label}">${ARROW}<span class="pin-dot">${i + 1}</span><span class="pin-text"><strong>${esc(p.label[LANG])}</strong><span class="pin-state"></span></span></button>`;
    })
    .join("");
  renderPinStates();

  const focusPin = (idx, presetTag) => {
    if (idx < 0 || idx >= pins.length) return;
    activePinIndex = idx;
    const pin = pins[idx];
    for (let i = 0; i < pinLayer.children.length; i++) {
      pinLayer.children[i].classList.toggle("is-active", i === idx);
    }
    post({ type: "room:pin", room: ROOM, ledger: pin.ledger ?? config.ledger, label: pin.label[LANG], seqs: pin.seqs });
    const stand = reachable(pin.pos.x, pin.pos.z, 1.25);
    const look = yawPitchOf(pin.pos.clone().sub(stand));
    glideTo({ pos: stand, yaw: look.yaw, pitch: look.pitch, fov: 64, dur: 0.95, arc: true, preset: presetTag ?? "" });
  };

  pinLayer.addEventListener("click", (e) => {
    const btn = e.target.closest(".pin");
    if (!btn) return;
    focusPin(Number(btn.dataset.i));
  });

  // --- viewpoints (entrance / primary / overview) ---
  const pinCentroid = pins.reduce((acc, p) => acc.add(p.pos), new THREE.Vector3()).multiplyScalar(1 / Math.max(pins.length, 1));
  const findOverviewSpot = () => {
    let best = new THREE.Vector3(0, baseEyeY + 0.35 * unit, 0);
    let bestScore = -1;
    for (let j = 0; j < grid.h; j++) {
      for (let i = 0; i < grid.w; i++) {
        if (!freeCell(i, j)) continue;
        const cx = grid.x0 + (i + 0.5) * grid.cell;
        const cz = grid.z0 + (j + 0.5) * grid.cell;
        const d = Math.hypot(cx - pinCentroid.x, cz - pinCentroid.z);
        if (d > bestScore && Math.hypot(cx, cz) <= softWalkRadius) {
          bestScore = d;
          best = new THREE.Vector3(cx, baseEyeY + 0.32 * unit, cz);
        }
      }
    }
    return best;
  };
  const goPreset = (name) => {
    if (name === "entrance") {
      activePinIndex = -1;
      for (const el of pinLayer.children) el.classList.remove("is-active");
      glideTo({ pos: startOrigin.clone(), yaw: startView.yaw, pitch: startView.pitch, fov: FOV.start, dur: 0.85, arc: true, preset: "entrance" });
    } else if (name === "bedside") {
      focusPin(0, "bedside");
    } else if (name === "overview") {
      activePinIndex = -1;
      for (const el of pinLayer.children) el.classList.remove("is-active");
      const spot = findOverviewSpot();
      const look = yawPitchOf(pinCentroid.clone().sub(spot));
      glideTo({ pos: spot, yaw: look.yaw, pitch: Math.max(look.pitch, -0.35), fov: 78, dur: 1.0, arc: true, preset: "overview" });
    }
  };
  presetsGroup.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-preset]");
    if (btn) goPreset(btn.dataset.preset);
  });

  // --- tactile floor cursor + click ripple ---
  const ringMat = new THREE.MeshBasicMaterial({ color: 0xcef79e, transparent: true, opacity: 0.85, depthTest: false });
  const ringOuter = new THREE.Mesh(new THREE.RingGeometry(0.11 * unit, 0.145 * unit, 44), ringMat);
  const ringDot = new THREE.Mesh(
    new THREE.CircleGeometry(0.032 * unit, 24),
    new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.9, depthTest: false }),
  );
  ringOuter.rotation.x = -Math.PI / 2;
  ringDot.rotation.x = -Math.PI / 2;
  ringOuter.renderOrder = 10;
  ringDot.renderOrder = 11;
  ringOuter.visible = false;
  ringDot.visible = false;
  scene.add(ringOuter);
  scene.add(ringDot);

  const rippleMat = new THREE.MeshBasicMaterial({ color: 0xcef79e, transparent: true, opacity: 0, depthTest: false });
  const rippleMesh = new THREE.Mesh(new THREE.RingGeometry(0.08 * unit, 0.12 * unit, 44), rippleMat);
  rippleMesh.rotation.x = -Math.PI / 2;
  rippleMesh.renderOrder = 9;
  rippleMesh.visible = false;
  scene.add(rippleMesh);
  let rippleT = 1;
  const triggerRipple = (x, z) => {
    if (reducedMotion.matches) return;
    rippleMesh.position.set(x, geo.floor_y + 0.012 * unit, z);
    rippleMesh.scale.set(1, 1, 1);
    rippleMesh.visible = true;
    rippleT = 0;
  };

  const raycaster = new THREE.Raycaster();
  const ndc = new THREE.Vector2();
  const floorHit = (clientX, clientY) => {
    const r = stage.getBoundingClientRect();
    ndc.set(((clientX - r.left) / r.width) * 2 - 1, -((clientY - r.top) / r.height) * 2 + 1);
    raycaster.setFromCamera(ndc, camera);
    const { origin, direction } = raycaster.ray;
    if (direction.y >= -1e-4) return null;
    const t = (geo.floor_y - origin.y) / direction.y;
    if (t <= 0 || t > 14 * unit) return null;
    return origin.clone().addScaledVector(direction, t);
  };

  // --- interactive HiDPI canvas minimap ---
  const mctx = minimapCanvas.getContext("2d");
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const MAP_CSS = compactView.matches ? 112 : 136;
  minimapCanvas.width = Math.round(MAP_CSS * dpr);
  minimapCanvas.height = Math.round(MAP_CSS * dpr);
  const padPx = 10;
  const mapMinX = Math.min(gridMinX, ...pins.map((p) => p.pos.x)) - 0.35 * unit;
  const mapMaxX = Math.max(gridMaxX, ...pins.map((p) => p.pos.x)) + 0.35 * unit;
  const mapMinZ = Math.min(gridMinZ, ...pins.map((p) => p.pos.z)) - 0.35 * unit;
  const mapMaxZ = Math.max(gridMaxZ, ...pins.map((p) => p.pos.z)) + 0.35 * unit;
  const spanX = Math.max(mapMaxX - mapMinX, 0.5);
  const spanZ = Math.max(mapMaxZ - mapMinZ, 0.5);
  const mapScale = (MAP_CSS - padPx * 2) / Math.max(spanX, spanZ);
  const offX = (MAP_CSS - spanX * mapScale) / 2;
  const offZ = (MAP_CSS - spanZ * mapScale) / 2;
  const toMap = (x, z) => [offX + (x - mapMinX) * mapScale, offZ + (z - mapMinZ) * mapScale];
  const fromMap = (mx, mz) => [mapMinX + (mx - offX) / mapScale, mapMinZ + (mz - offZ) / mapScale];

  const drawMinimap = () => {
    if (!mctx || !mapOpen || minimapWrap.hidden) return;
    mctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    mctx.clearRect(0, 0, MAP_CSS, MAP_CSS);
    mctx.fillStyle = "rgba(15, 22, 23, 0.65)";
    mctx.fillRect(0, 0, MAP_CSS, MAP_CSS);

    // Draw walkable floor cells
    const cellPx = Math.max(1.5, grid.cell * mapScale + 0.35);
    mctx.fillStyle = "rgba(255, 255, 255, 0.22)";
    for (let j = 0; j < grid.h; j++) {
      for (let i = 0; i < grid.w; i++) {
        if (!freeCell(i, j)) continue;
        const [mx, mz] = toMap(grid.x0 + i * grid.cell, grid.z0 + j * grid.cell);
        mctx.fillRect(mx, mz, cellPx, cellPx);
      }
    }

    // View frustum wedge
    const [cx, cz] = toMap(pos.x, pos.z);
    const dirX = -Math.sin(yaw);
    const dirZ = -Math.cos(yaw);
    const heading = Math.atan2(dirZ, dirX);
    const halfFov = THREE.MathUtils.degToRad(fov) * 0.52;
    const coneLen = Math.max(20, MAP_CSS * 0.22);
    mctx.beginPath();
    mctx.moveTo(cx, cz);
    mctx.arc(cx, cz, coneLen, heading - halfFov, heading + halfFov);
    mctx.closePath();
    mctx.fillStyle = "rgba(206, 247, 158, 0.24)";
    mctx.fill();

    // Pins (live verification colours)
    pins.forEach((p, i) => {
      const [px, pz] = toMap(p.pos.x, p.pos.z);
      const st = pinState(p).cls;
      mctx.beginPath();
      mctx.arc(px, pz, i === activePinIndex ? 6.5 : 5, 0, Math.PI * 2);
      mctx.fillStyle = st === "fail" ? "#b42318" : st === "ok" ? "#0a6660" : "#5b6565";
      mctx.fill();
      mctx.lineWidth = 1.5;
      mctx.strokeStyle = i === activePinIndex ? "#cef79e" : "#ffffff";
      mctx.stroke();
    });

    // Camera position
    mctx.beginPath();
    mctx.arc(cx, cz, 3.6, 0, Math.PI * 2);
    mctx.fillStyle = "#cef79e";
    mctx.fill();
    mctx.lineWidth = 1.5;
    mctx.strokeStyle = "#182223";
    mctx.stroke();
  };
  drawMinimapNow = drawMinimap;
  minimapWrap.hidden = !hasFreeCells;
  drawMinimap();

  minimapCanvas.addEventListener("click", (e) => {
    const r = minimapCanvas.getBoundingClientRect();
    const mx = ((e.clientX - r.left) / r.width) * MAP_CSS;
    const mz = ((e.clientY - r.top) / r.height) * MAP_CSS;
    // Pin click takes priority
    for (let i = 0; i < pins.length; i++) {
      const [px, pz] = toMap(pins[i].pos.x, pins[i].pos.z);
      if (Math.hypot(mx - px, mz - pz) <= 10) {
        focusPin(i);
        return;
      }
    }
    const [wx, wz] = fromMap(mx, mz);
    const snapped = snapToFloor(wx, wz, 0.9);
    if (snapped) {
      triggerRipple(snapped.x, snapped.z);
      glideTo({ pos: reachable(snapped.x, snapped.z), arc: true });
    }
  });

  // --- pointer: drag to look, pinch to zoom, click/tap floor to walk ---
  const pointers = new Map();
  let drag = null;
  let pinch = null;
  stage.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".pin, .controls, .detail, .overlay, .minimap-wrap, .hud-top-right")) return;
    stage.setPointerCapture(e.pointerId);
    pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pointers.size === 1) {
      drag = { x: e.clientX, y: e.clientY, moved: 0, t: performance.now() };
      stage.classList.add("is-dragging");
    } else if (pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      pinch = { dist: Math.hypot(a.x - b.x, a.y - b.y), fov };
      drag = null;
    }
    glide = null;
  });
  stage.addEventListener("pointermove", (e) => {
    if (pointers.has(e.pointerId)) pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pinch && pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      const d = Math.hypot(a.x - b.x, a.y - b.y);
      if (d > 0) setFov(pinch.fov * (pinch.dist / d));
      return;
    }
    if (drag) {
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      drag.x = e.clientX;
      drag.y = e.clientY;
      drag.moved += Math.abs(dx) + Math.abs(dy);
      const k = THREE.MathUtils.degToRad(fov) / Math.max(stage.clientHeight, 1);
      yaw += dx * k;
      pitch += dy * k;
      clampPitch();
      ringOuter.visible = false;
      ringDot.visible = false;
      return;
    }
    if (e.pointerType === "mouse") {
      const hit = floorHit(e.clientX, e.clientY);
      const snapped = hit ? snapToFloor(hit.x, hit.z, 0.45) : null;
      const show = Boolean(snapped);
      ringOuter.visible = show;
      ringDot.visible = show;
      if (show) {
        ringOuter.position.set(snapped.x, geo.floor_y + 0.01 * unit, snapped.z);
        ringDot.position.set(snapped.x, geo.floor_y + 0.011 * unit, snapped.z);
      }
    }
  });
  const endPointer = (e) => {
    const wasTap = drag && drag.moved < 6 && performance.now() - drag.t < 600 && pointers.size === 1;
    pointers.delete(e.pointerId);
    if (pointers.size < 2) pinch = null;
    if (pointers.size === 0) stage.classList.remove("is-dragging");
    if (wasTap && e.type === "pointerup") {
      const hit = floorHit(e.clientX, e.clientY);
      const snapped = hit ? snapToFloor(hit.x, hit.z, 0.48) : null;
      if (snapped) {
        triggerRipple(snapped.x, snapped.z);
        glideTo({ pos: reachable(snapped.x, snapped.z), arc: true });
      }
    }
    if (pointers.size === 0) drag = null;
  };
  stage.addEventListener("pointerup", endPointer);
  stage.addEventListener("pointercancel", endPointer);
  stage.addEventListener("pointerleave", () => {
    ringOuter.visible = false;
    ringDot.visible = false;
  });
  stage.addEventListener("wheel", (e) => {
    e.preventDefault();
    setFov(fov * Math.exp(e.deltaY * 0.0014));
  }, { passive: false });

  // --- keys and held buttons ---
  const held = new Set();
  const KEYS = {
    KeyW: "forward", ArrowUp: "forward", KeyS: "back", ArrowDown: "back",
    KeyA: "left", KeyD: "right", ArrowLeft: "turnLeft", ArrowRight: "turnRight",
  };
  stage.addEventListener("keydown", (e) => {
    if (e.target.closest(".pin, .controls, .map-toggle")) return;
    const act = KEYS[e.code];
    if (act) {
      held.add(act);
      glide = null;
      e.preventDefault();
    } else if (e.key === "+" || e.key === "=") {
      setFov(fov / 1.2);
    } else if (e.key === "-" || e.key === "_") {
      setFov(fov * 1.2);
    } else if (e.key === "1") {
      goPreset("entrance");
    } else if (e.key === "2") {
      goPreset("bedside");
    } else if (e.key === "3") {
      goPreset("overview");
    } else if (e.key === "r" || e.key === "R") {
      goPreset("entrance");
    } else if (e.key === "m" || e.key === "M") {
      mapOpen = !mapOpen;
      syncMapToggle();
      drawMinimap();
    } else if (e.key === "]") {
      focusPin((activePinIndex + 1 + pins.length) % pins.length);
    } else if (e.key === "[") {
      focusPin((activePinIndex - 1 + pins.length) % pins.length);
    }
  });
  stage.addEventListener("keyup", (e) => {
    const act = KEYS[e.code];
    if (act) held.delete(act);
  });
  stage.addEventListener("blur", () => held.clear());
  for (const btn of controls.querySelectorAll("[data-hold]")) {
    const act = btn.dataset.hold;
    const on = (e) => {
      e.preventDefault();
      held.add(act);
      btn.classList.add("is-held");
      glide = null;
    };
    const off = () => {
      held.delete(act);
      btn.classList.remove("is-held");
    };
    btn.addEventListener("pointerdown", on);
    btn.addEventListener("pointerup", off);
    btn.addEventListener("pointerleave", off);
    btn.addEventListener("pointercancel", off);
    btn.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      e.preventDefault();
      if (act === "turnLeft" || act === "turnRight") {
        glideTo({ yaw: yaw + (act === "turnLeft" ? 1 : -1) * Math.PI / 12, pitch, dur: 0.25 });
      } else {
        const sign = act === "forward" ? 1 : -1;
        glideTo({ pos: reachable(pos.x - Math.sin(yaw) * 0.5 * unit * sign, pos.z - Math.cos(yaw) * 0.5 * unit * sign), dur: 0.3 });
      }
    });
  }
  for (const btn of controls.querySelectorAll("[data-zoom]")) {
    btn.addEventListener("click", () => setFov(btn.dataset.zoom === "in" ? fov / 1.25 : fov * 1.25));
  }
  controls.querySelector("[data-reset]").addEventListener("click", () => goPreset("entrance"));

  // --- frame loop ---
  const resize = () => {
    renderer.setSize(stage.clientWidth, stage.clientHeight, false);
    camera.aspect = stage.clientWidth / Math.max(stage.clientHeight, 1);
    camera.updateProjectionMatrix();
  };
  new ResizeObserver(resize).observe(stage);
  resize();

  const v = new THREE.Vector3();
  const c = new THREE.Vector3();
  const EDGE = 20;
  let last = performance.now();
  let lastMapHash = "";
  const loop = (now) => {
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;

    if (held.has("turnLeft")) yaw += TURN_RAD_PER_S * dt;
    if (held.has("turnRight")) yaw -= TURN_RAD_PER_S * dt;
    let fwd = 0;
    let side = 0;
    if (held.has("forward")) fwd += 1;
    if (held.has("back")) fwd -= 1;
    if (held.has("right")) side += 1;
    if (held.has("left")) side -= 1;
    if (fwd || side) {
      activePreset = "";
      syncPresetButtons();
      // Gentle radial slowdown near the very outer rim of softWalkRadius.
      const distRatio = Math.hypot(pos.x, pos.z) / Math.max(softWalkRadius, 1e-4);
      const speedScale = distRatio > 0.88 ? Math.max(0.35, 1 - (distRatio - 0.88) * 4) : 1;
      const step = WALK_MPS * speedScale * unit * dt / Math.hypot(fwd, side);
      const sx = Math.sin(yaw);
      const cz = Math.cos(yaw);
      const mx = (-sx * fwd + cz * side) * step;
      const mz = (-cz * fwd - sx * side) * step;
      if (canMoveTo(pos, pos.x + mx, pos.z + mz)) { pos.x += mx; pos.z += mz; }
      else if (canMoveTo(pos, pos.x + mx, pos.z)) pos.x += mx;
      else if (canMoveTo(pos, pos.x, pos.z + mz)) pos.z += mz;
    }
    if (glide) {
      glide.t = Math.min(1, glide.t + dt / glide.dur);
      const k = easeInOutCubic(glide.t);
      if (glide.goal.pos) {
        pos.lerpVectors(glide.from.pos, glide.goal.pos, k);
        pos.y += Math.sin(glide.t * Math.PI) * glide.arcY;
      }
      if (glide.goal.yaw !== undefined) {
        yaw = glide.from.yaw + shortAngle(glide.from.yaw, glide.goal.yaw) * k;
        pitch = glide.from.pitch + (glide.goal.pitch - glide.from.pitch) * k;
      }
      if (glide.goal.fov !== undefined) {
        const arcFov = Math.sin(glide.t * Math.PI) * (FOV.flight - Math.max(glide.from.fov, glide.goal.fov)) * 0.25;
        setFov(glide.from.fov + (glide.goal.fov - glide.from.fov) * k + (glide.arcY > 0 ? arcFov : 0));
      }
      if (glide.t >= 1) glide = null;
    }

    // Subtle cursor pulse + click ripple
    if (ringOuter.visible && !reducedMotion.matches) {
      const pulse = 1 + 0.08 * Math.sin(now * 0.005);
      ringOuter.scale.set(pulse, pulse, 1);
    }
    if (rippleT < 1) {
      rippleT = Math.min(1, rippleT + dt * 1.9);
      const s = 1 + rippleT * 2.4;
      rippleMesh.scale.set(s, s, 1);
      rippleMat.opacity = (1 - rippleT) * 0.72;
      if (rippleT >= 1) rippleMesh.visible = false;
    }

    clampPitch();
    camera.position.copy(pos);
    camera.rotation.set(pitch, yaw, 0);
    if (camera.fov !== fov) {
      camera.fov = fov;
      camera.updateProjectionMatrix();
    }
    camera.updateMatrixWorld();
    renderer.render(scene, camera);

    const mapHash = `${pos.x.toFixed(2)},${pos.z.toFixed(2)},${yaw.toFixed(2)},${Math.round(fov)},${activePinIndex}`;
    if (mapHash !== lastMapHash) {
      lastMapHash = mapHash;
      drawMinimap();
    }

    const w = stage.clientWidth;
    const h = stage.clientHeight;
    pins.forEach((p, i) => {
      const el = pinLayer.children[i];
      c.copy(p.pos).applyMatrix4(camera.matrixWorldInverse);
      v.copy(p.pos).project(camera);
      const onScreen = c.z < 0 && Math.abs(v.x) <= 1 && Math.abs(v.y) <= 1;
      const box = el.getBoundingClientRect();
      if (onScreen) {
        const x = ((v.x + 1) / 2) * w;
        const y = ((1 - v.y) / 2) * h;
        const flip = x + box.width - 14 > w - 8;
        el.removeAttribute("data-off");
        el.classList.toggle("pin-flip", flip);
        el.style.transform = `translate(${flip ? x - box.width + 28 : x}px, ${y}px)`;
        return;
      }
      let dx = c.x;
      let dy = -c.y;
      if (Math.abs(dx) < 1e-6 && Math.abs(dy) < 1e-6) dx = 1;
      const scale = 1 / Math.max(Math.abs(dx) / (w / 2), Math.abs(dy) / (h / 2));
      const bottom = controls.hidden ? EDGE : controls.offsetHeight + 2 * EDGE;
      const x = Math.min(Math.max(w / 2 + dx * scale, EDGE + 14), w - box.width + 14 - EDGE);
      const y = Math.min(Math.max(h / 2 + dy * scale, EDGE + 56), h - box.height + 14 - bottom);
      el.dataset.off = "";
      el.classList.remove("pin-flip");
      el.style.transform = `translate(${x}px, ${y}px)`;
      el.style.setProperty("--arrow-angle", `${Math.atan2(dy, dx)}rad`);
    });
  };
  renderer.setAnimationLoop(loop);
  resume = () => {
    last = performance.now();
    renderer.setAnimationLoop(loop);
  };
  pause = () => {
    held.clear();
    renderer.setAnimationLoop(null);
  };
  stage.focus({ preventScroll: true });
  onReady && onReady();
}

// ---------- Engine 1: @sparkjsdev/radix 0.0.2 on WebGPU (opt-in ?renderer=webgpu) ----------
async function buildRadixScene(THREE, Radix, geo, initialBytes, initialUrl, onFatalWebGpuError) {
  const renderer = await Radix.createRenderer({ backend: "webgpu", antialias: false, directCanvas: true });
  let fellBack = false;
  const triggerFallback = () => {
    if (fellBack || !onFatalWebGpuError) return;
    fellBack = true;
    try { renderer.setAnimationLoop(null); renderer.dispose?.(); } catch (e) {}
    onFatalWebGpuError();
  };
  const gpuDevice = renderer.backend?.device;
  if (gpuDevice) {
    gpuDevice.addEventListener("uncapturederror", triggerFallback, { once: true });
    gpuDevice.lost?.then(() => triggerFallback()).catch(() => {});
  }
  const onScopeErr = (ev) => {
    if (String(ev.message || "").includes("popErrorScope")) triggerFallback();
  };
  window.addEventListener("error", onScopeErr, { once: true });

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x222f30);
  const camera = new THREE.PerspectiveCamera(FOV.start, 1, 0.01, 200);
  camera.rotation.order = "YXZ";

  const matrixWorld = config.flipX180 === false
    ? new THREE.Matrix4()
    : new THREE.Matrix4().makeRotationX(Math.PI);
  const decodeUpload = async (bytes, name) => {
    const decoded = await Radix.SplatFiles.decode(bytes, { name });
    const gpuArrays = Radix.GpuArrays.fromData(renderer, decoded.splats);
    const shPalette = decoded.shPalette ? Radix.GpuArrays.fromData(renderer, decoded.shPalette) : undefined;
    const obj = Radix.SplatCollection.arrays(gpuArrays, { matrixWorld, ...(shPalette ? { shPalette } : {}) });
    return { collection: new Radix.SplatCollection([obj]), gpuArrays, shPalette };
  };

  let current = await decodeUpload(initialBytes, initialUrl);
  const splatRenderer = new Radix.SplatRenderer({ renderer, collection: current.collection });
  scene.add(splatRenderer);

  activeBackend = "webgpu";
  activeQualityKey = initialQualityKey(Boolean(config.rad));
  updateEnginePill();

  const swapIn = async (step, onProgress) => {
    while (!roomVisible) await new Promise((r) => setTimeout(r, 1000));
    const bytes = await fetchBytes(step.urls, step.bytes, onProgress);
    if (step.bytes && bytes.length !== step.bytes) throw new Error(`size ${bytes.length} != ${step.bytes}`);
    const next = await decodeUpload(bytes, step.urls[0]);
    const old = current;
    splatRenderer.collection = next.collection;
    current = next;
    // Defer GPU buffer disposal across two frames so active WebGPU command buffers finish cleanly.
    requestAnimationFrame(() => requestAnimationFrame(() => {
      old.gpuArrays.dispose();
      old.shPalette?.dispose();
    }));
    activeQualityKey = step.qualityKey;
    updateEnginePill();
  };

  mountController(THREE, {
    renderer, scene, camera, geo,
    onReady: () => {
      setStatus(coarse || compactView.matches ? S.readyTouch : S.ready);
      controls.hidden = false;
      const saveData = navigator.connection?.saveData === true;
      if (!config.rad && !saveData && config.spzHd) {
        swapIn({ urls: [config.spzHd], bytes: config.spzHdBytes, qualityKey: "quality500k" })
          .catch(() => {})
          .finally(() => setupDetailOffer(swapIn));
      } else {
        setupDetailOffer(swapIn);
      }
    },
  });
}

// ---------- Engine 2: @sparkjsdev/spark 2.5.0 on WebGL 2 (with .rad paged LoD) ----------
async function buildSparkScene(THREE, Spark, geo, spzBytes, usePagedRad) {
  const renderer = new THREE.WebGLRenderer({ antialias: false });
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x222f30);
  const camera = new THREE.PerspectiveCamera(FOV.start, 1, 0.01, 200);
  camera.rotation.order = "YXZ";
  scene.add(new Spark.SparkRenderer({ renderer }));

  let room = usePagedRad
    ? new Spark.SplatMesh({ url: config.rad, paged: true })
    : new Spark.SplatMesh({ fileBytes: spzBytes });
  if (config.flipX180 !== false) room.quaternion.set(1, 0, 0, 0);
  scene.add(room);

  activeBackend = "webgl2";
  activeQualityKey = initialQualityKey(usePagedRad);
  updateEnginePill();

  let current = room;
  let pending = null;
  const dropPending = () => {
    if (!pending) return;
    scene.remove(pending);
    pending.dispose?.();
    pending = null;
  };
  const swapIn = async (step, onProgress) => {
    while (!roomVisible) await new Promise((r) => setTimeout(r, 1000));
    const bytes = await fetchBytes(step.urls, step.bytes, onProgress);
    if (step.bytes && bytes.length !== step.bytes) throw new Error(`size ${bytes.length} != ${step.bytes}`);
    pending = new Spark.SplatMesh({ fileBytes: bytes });
    pending.quaternion.copy(room.quaternion);
    pending.visible = false;
    scene.add(pending);
    await pending.initialized;
    pending.visible = true;
    scene.remove(current);
    current.dispose?.();
    current = pending;
    pending = null;
    activeQualityKey = step.qualityKey;
    updateEnginePill();
  };

  const fallbackToSpz = async () => {
    const fallbackBytes = await fetchBytes([config.spz], config.spzBytes);
    const spzMesh = new Spark.SplatMesh({ fileBytes: fallbackBytes });
    if (config.flipX180 !== false) spzMesh.quaternion.set(1, 0, 0, 0);
    scene.add(spzMesh);
    await spzMesh.initialized;
    scene.remove(room);
    room.dispose?.();
    room = spzMesh;
    current = spzMesh;
    activeQualityKey = initialQualityKey(false);
    updateEnginePill();
    setStatus(coarse || compactView.matches ? S.readyTouch : S.ready);
    controls.hidden = false;
    drawMinimapNow && drawMinimapNow();
    setupDetailOffer(swapIn);
  };

  room.initialized
    .then(async () => {
      // Spark 2.5.0 paged .rad files without `allChunkBytes` resolve initialized with 0 splats.
      const nSplats = room.splats?.getNumSplats?.() ?? room.packedSplats?.numSplats ?? null;
      if (usePagedRad && (nSplats === 0 || (room.paged && room.paged.numSplats === 0))) {
        await fallbackToSpz();
        return;
      }
      setStatus(coarse || compactView.matches ? S.readyTouch : S.ready);
      controls.hidden = false;
      drawMinimapNow && drawMinimapNow();
      const saveData = navigator.connection?.saveData === true;
      if (!usePagedRad && !saveData && config.spzHd) {
        swapIn({ urls: [config.spzHd], bytes: config.spzHdBytes, qualityKey: "quality500k" })
          .catch(dropPending)
          .finally(() => setupDetailOffer(swapIn));
      } else {
        setupDetailOffer(swapIn);
      }
    })
    .catch(async () => {
      if (usePagedRad) {
        try {
          await fallbackToSpz();
          return;
        } catch (err) {
          /* fall through to overlay */
        }
      }
      showOverlay(S.failedCapability, false);
      setStatus(S.failedCapability);
    });

  mountController(THREE, { renderer, scene, camera, geo });
}

post({ type: "room:ready" });
start();
