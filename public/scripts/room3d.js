// The 3D room: walk, look around and zoom inside a World Labs Gaussian-splat world, with a pin
// at the place each sealed record happened. It runs in its own iframe page so the pages that
// verify the ledger keep a strict policy (no WebAssembly, no workers). Pin colours come from
// the parent page's live verification by postMessage, so a record altered in the tamper test
// turns its pin red here. The room is generated and illustrative; it is never used in a check.
//
// Walking does not ship the collider mesh. tools/make_room_geometry.py turns World Labs'
// collider mesh into a small floor grid (where a person can stand) and a 3D anchor per pin.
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

const VENDOR = [
  "/vendor/three-0.187.0/build/three.core.js",
  "/vendor/three-0.187.0/build/three.module.js",
  "/vendor/three-0.187.0/examples/jsm/postprocessing/Pass.js",
  "/vendor/spark-2.4.0/dist/spark.module.min.js",
];
const FOV = { start: 70, min: 25, max: 80 };
const WALK_MPS = 1.2;
const TURN_RAD_PER_S = Math.PI / 2;
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
const coarse = matchMedia("(pointer: coarse)").matches;
const compactView = matchMedia("(max-width: 699px)");

// The frame is sandboxed without allow-same-origin, so it cannot touch the verifier page and
// its own origin is opaque ("null"). The parent's origin comes from the referrer. Messages in
// both directions carry only public data (status text, verification results).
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
const fmtTime = new Intl.DateTimeFormat(LANG === "ko" ? "ko-KR" : "en-GB", {
  timeZone: "Asia/Seoul", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});

stage.setAttribute("aria-label", S.stage);
document.getElementById("badge").textContent = S.badge;
pinList.setAttribute("aria-label", S.pinList);
for (const btn of controls.querySelectorAll("[data-hold]")) btn.setAttribute("aria-label", S[btn.dataset.hold]);
controls.querySelector('[data-zoom="in"]').setAttribute("aria-label", S.zoomIn);
controls.querySelector('[data-zoom="out"]').setAttribute("aria-label", S.zoomOut);
controls.querySelector("[data-reset]").setAttribute("aria-label", S.reset);
for (const btn of controls.querySelectorAll("button")) btn.title = btn.getAttribute("aria-label");

function setStatus(text, progress) {
  // progress: 0..1, null for "working, length unknown", undefined to hide the bar.
  post({ type: "room:status", text, progress });
}

function showOverlay(text, retry) {
  overlay.hidden = false;
  overlayText.textContent = text;
  retryBtn.hidden = !retry;
  retryBtn.textContent = S.retry;
}

// ---------- ledger state from the parent page ----------
const ledgerReports = Object.create(null);
let config = null;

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
}

let resume = null;
let pause = null;
let roomVisible = true; // false while the parent's dialog is closed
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

// ---------- loading ----------
async function getJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  return res.json();
}

function capable() {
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

// Download every file the room needs while counting bytes, so the parent's bar shows real progress.
async function downloadAll(files) {
  const controller = new AbortController();
  const total = files.reduce((n, f) => n + f.bytes, 0);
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

let started = false;
async function start() {
  if (started) return;
  started = true;
  overlay.hidden = true;
  if (!capable()) {
    showOverlay(S.failedCapability, false);
    setStatus(S.failedCapability);
    return; // no retry: the browser cannot do it
  }
  let geo, spzBytes;
  try {
    const [room, geometry, manifest] = await Promise.all([
      getJson(`/scene/${ROOM}.json`),
      getJson(`/scene/${ROOM}.geometry.json`),
      getJson("/vendor/manifest.json"),
    ]);
    config = room;
    geo = geometry;
    const sizes = new Map(manifest.packages.flatMap((p) => p.files.map((f) => [f.path, f.bytes])));
    const files = [...VENDOR.map((url) => ({ url, bytes: sizes.get(url) })), { url: config.spz, bytes: config.spzBytes }];
    // Library files land in the HTTP cache, so the imports below do not download them again.
    const results = await downloadAll(files);
    spzBytes = results[results.length - 1];
  } catch (e) {
    started = false;
    showOverlay(S.failedNetwork, true);
    setStatus(S.failedNetwork);
    return;
  }
  setStatus(S.building, null);
  let THREE, Spark;
  try {
    THREE = await import("three");
    Spark = await import("/vendor/spark-2.4.0/dist/spark.module.min.js");
  } catch (e) {
    started = false;
    showOverlay(S.failedNetwork, true);
    setStatus(S.failedNetwork);
    return;
  }
  try {
    build(THREE, Spark, geo, spzBytes);
  } catch (e) {
    showOverlay(S.failedCapability, false);
    setStatus(S.failedCapability);
  }
}
retryBtn.addEventListener("click", start);

// The 100k-splat world opens fast; the same world then loads in the background at 500k splats
// and replaces it once decoded. Same world, same frame, so pins and the floor grid still fit.
// Only the visitor's own "save data" setting skips it: the browser's connection estimate
// (effectiveType) often reads "3g" on a fast line right after a page loads, so it is not used.
// Full resolution (1.92M splats, ~28 MB in parts under the 25 MiB asset limit) loads only when
// the visitor asks for it with the button in the corner, and only on a desktop computer.
// A failed step keeps the room it already shows.
// When one part fails the attempt is over: its other requests are cancelled and nothing more
// is reported, so a chunk that arrives late cannot change what the page says after the failure.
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
          onProgress && onProgress(Math.min(loaded / total, 1));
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

const detailBox = document.getElementById("detail");
const detailBtn = document.getElementById("detail-btn");
const detailNote = document.getElementById("detail-note");
const mb = (n) => (n / 1e6).toFixed(1);

function sharpen(Spark, scene, room) {
  let current = room;
  let next = null;
  const swapIn = async (step, onProgress) => {
    // Do not download while the dialog is closed.
    while (!roomVisible) await new Promise((r) => setTimeout(r, 1000));
    const bytes = await fetchBytes(step.urls, step.bytes, onProgress);
    if (bytes.length !== step.bytes) throw new Error(`size ${bytes.length} != ${step.bytes}`);
    next = new Spark.SplatMesh({ fileBytes: bytes });
    next.quaternion.copy(room.quaternion);
    next.visible = false;
    scene.add(next);
    await next.initialized;
    next.visible = true;
    scene.remove(current);
    current.dispose?.();
    current = next;
    next = null;
    stage.dataset.detail = step.tag;
  };
  const dropPending = () => {
    if (!next) return;
    scene.remove(next);
    next.dispose?.();
    next = null;
  };

  // Full resolution needs a desktop: a fine pointer, a large screen and enough memory.
  const desktop = !coarse && Math.min(screen.width, screen.height) >= 700 && (navigator.deviceMemory ?? 8) >= 8;
  const offerFull = () => {
    if (!desktop || !config.spzFull) return;
    const full = { urls: config.spzFull, bytes: config.spzFullBytes, tag: "full" };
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
        detailBtn.textContent = S.detailDone;
        detailNote.textContent = "";
      } catch (e) {
        dropPending();
        busy = false;
        detailBtn.disabled = false;
        detailBtn.textContent = S.detailRetry;
      }
    });
  };

  const saveData = navigator.connection?.saveData === true;
  if (saveData || !config.spzHd) {
    offerFull();
    return;
  }
  swapIn({ urls: [config.spzHd], bytes: config.spzHdBytes, tag: "500k" })
    .catch(dropPending)
    .finally(offerFull);
}

// ---------- the room ----------
function build(THREE, Spark, geo, spzBytes) {
  const renderer = new THREE.WebGLRenderer({ antialias: false });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.domElement.setAttribute("aria-hidden", "true");
  stage.prepend(renderer.domElement);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x222f30);
  const camera = new THREE.PerspectiveCamera(FOV.start, 1, 0.01, 200);
  camera.rotation.order = "YXZ";
  scene.add(new Spark.SparkRenderer({ renderer }));

  const room = new Spark.SplatMesh({ fileBytes: spzBytes });
  room.quaternion.set(1, 0, 0, 0); // World Labs splats are stored y-down; flip to y-up.
  scene.add(room);
  room.initialized
    .then(() => {
      setStatus(coarse || compactView.matches ? S.readyTouch : S.ready);
      controls.hidden = false;
      sharpen(Spark, scene, room);
    })
    .catch(() => {
      showOverlay(S.failedCapability, false);
      setStatus(S.failedCapability);
    });

  // --- floor grid: where a person can stand ---
  const unit = 1 / geo.units_to_m; // scene units per metre
  const grid = geo.grid;
  const bits = Uint8Array.from(atob(grid.bits), (c) => c.charCodeAt(0));
  const cellOf = (x, z) => [Math.floor((x - grid.x0) / grid.cell), Math.floor((z - grid.z0) / grid.cell)];
  const free = (x, z) => {
    const [i, j] = cellOf(x, z);
    if (i < 0 || j < 0 || i >= grid.w || j >= grid.h) return false;
    const n = j * grid.w + i;
    return (bits[n >> 3] >> (n & 7)) & 1;
  };
  const sameCell = (a, b) => {
    const [i1, j1] = cellOf(a.x, a.z);
    const [i2, j2] = cellOf(b.x, b.z);
    return i1 === i2 && j1 === j2;
  };
  // Moving is allowed onto free floor. The start (the panorama's centre) may sit in a cell the
  // grid marks blocked, so stepping within that cell is allowed too, which lets you walk out.
  // Far from the start the splats thin out, so walking is kept within maxWalkM of it.
  const maxWalk = (config.maxWalkM || Infinity) * unit;
  const canMoveTo = (from, x, z) => Math.hypot(x, z) <= maxWalk && (free(x, z) || sameCell(from, { x, z }));

  // --- camera state ---
  const dirOf = (u, v) => {
    const lon = (u - 0.5) * 2 * Math.PI;
    const lat = (0.5 - v) * Math.PI;
    return new THREE.Vector3(Math.sin(lon) * Math.cos(lat), Math.sin(lat), -Math.cos(lon) * Math.cos(lat));
  };
  const yawPitchOf = (d) => ({ yaw: Math.atan2(-d.x, -d.z), pitch: Math.asin(Math.max(-1, Math.min(1, d.y / d.length()))) });
  const startView = yawPitchOf(dirOf(geo.start.u, geo.start.v));
  const pos = new THREE.Vector3(0, geo.eye_y || 0, 0);
  let yaw = startView.yaw;
  let pitch = startView.pitch;
  let fov = FOV.start;
  const PITCH_MAX = THREE.MathUtils.degToRad(80);
  const clampPitch = () => { pitch = Math.max(-PITCH_MAX, Math.min(PITCH_MAX, pitch)); };
  const setFov = (f) => {
    fov = Math.max(FOV.min, Math.min(FOV.max, f));
  };

  // A smooth move or turn toward a goal; null when idle.
  let glide = null;
  const glideTo = (goal) => {
    if (reducedMotion.matches) {
      if (goal.pos) pos.copy(goal.pos);
      if (goal.yaw !== undefined) { yaw = goal.yaw; pitch = goal.pitch; }
      return;
    }
    glide = { from: { pos: pos.clone(), yaw, pitch }, goal, t: 0, dur: goal.dur || 0.6 };
  };
  const shortAngle = (a, b) => {
    let d = b - a;
    while (d > Math.PI) d -= 2 * Math.PI;
    while (d < -Math.PI) d += 2 * Math.PI;
    return d;
  };

  // Walk a straight line toward (x, z) and stop at the last point a person could stand.
  const reachable = (tx, tz, stopShortM = 0) => {
    const from = pos.clone();
    const dx = tx - from.x;
    const dz = tz - from.z;
    const len = Math.hypot(dx, dz);
    const end = Math.max(0, len - stopShortM * unit);
    const step = grid.cell / 3;
    let x = from.x;
    let z = from.z;
    for (let s = step; s <= end; s += step) {
      const nx = from.x + (dx / len) * s;
      const nz = from.z + (dz / len) * s;
      if (!canMoveTo({ x, z }, nx, nz)) break;
      x = nx;
      z = nz;
    }
    return new THREE.Vector3(x, pos.y, z);
  };

  // --- pins at their 3D anchors ---
  const anchors = new Map(geo.pins.map((p) => [p.id, new THREE.Vector3(...p.hit)]));
  const pins = config.pins.map((p) => ({ ...p, pos: anchors.get(p.id) || dirOf(0.5, 0.5).multiplyScalar(2) }));
  const ARROW = '<svg class="pin-arrow" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3l5 5-5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  pinLayer.innerHTML = pins
    .map((p, i) => {
      const records = fill(S.records, { seqs: formatRecordNumbers(p.seqs) });
      const label = esc(`${S.lookAt} ${p.label[LANG]} · ${records}`);
      return `<button class="pin" type="button" data-i="${i}" aria-label="${label}">${ARROW}<span class="pin-dot">${i + 1}</span><span class="pin-text"><strong>${esc(p.label[LANG])}</strong><span class="pin-state"></span></span></button>`;
    })
    .join("");
  renderPinStates();
  pinLayer.addEventListener("click", (e) => {
    const btn = e.target.closest(".pin");
    if (!btn) return;
    const pin = pins[Number(btn.dataset.i)];
    post({ type: "room:pin", room: ROOM, ledger: pin.ledger ?? config.ledger, label: pin.label[LANG], seqs: pin.seqs });
    // Turn to the record's place, then walk to about 1.3 m from it if the floor allows.
    const stand = reachable(pin.pos.x, pin.pos.z, 1.3);
    const look = yawPitchOf(pin.pos.clone().sub(stand));
    glideTo({ pos: stand, yaw: look.yaw, pitch: look.pitch, dur: 0.9 });
  });

  // --- floor cursor (mouse only): where a click would take you ---
  const ring = new THREE.Mesh(
    new THREE.RingGeometry(0.11 * unit, 0.15 * unit, 40),
    new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.75, depthTest: false }),
  );
  ring.rotation.x = -Math.PI / 2;
  ring.renderOrder = 10;
  ring.visible = false;
  scene.add(ring);
  const raycaster = new THREE.Raycaster();
  const ndc = new THREE.Vector2();
  const floorHit = (clientX, clientY) => {
    const r = stage.getBoundingClientRect();
    ndc.set(((clientX - r.left) / r.width) * 2 - 1, -((clientY - r.top) / r.height) * 2 + 1);
    raycaster.setFromCamera(ndc, camera);
    const { origin, direction } = raycaster.ray;
    if (direction.y >= -1e-4) return null;
    const t = (geo.floor_y - origin.y) / direction.y;
    if (t <= 0 || t > 12 * unit) return null;
    return origin.clone().addScaledVector(direction, t);
  };

  // --- pointer: drag to look, pinch to zoom, click or tap the floor to walk ---
  const pointers = new Map();
  let drag = null;
  let pinch = null;
  stage.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".pin, .controls, .detail, .overlay")) return;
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
      // Grab-style: the room follows the pointer, about one-to-one at the current zoom.
      const k = THREE.MathUtils.degToRad(fov) / Math.max(stage.clientHeight, 1);
      yaw += dx * k;
      pitch += dy * k;
      clampPitch();
      ring.visible = false;
      return;
    }
    if (e.pointerType === "mouse") {
      const hit = floorHit(e.clientX, e.clientY);
      ring.visible = Boolean(hit && free(hit.x, hit.z));
      if (ring.visible) ring.position.set(hit.x, geo.floor_y + 0.01 * unit, hit.z);
    }
  });
  const endPointer = (e) => {
    const wasTap = drag && drag.moved < 6 && performance.now() - drag.t < 600 && pointers.size === 1;
    pointers.delete(e.pointerId);
    if (pointers.size < 2) pinch = null;
    if (pointers.size === 0) stage.classList.remove("is-dragging");
    if (wasTap && e.type === "pointerup") {
      const hit = floorHit(e.clientX, e.clientY);
      if (hit) glideTo({ pos: reachable(hit.x, hit.z), dur: Math.min(1.6, 0.35 + pos.distanceTo(hit) / unit / 2.2) });
    }
    if (pointers.size === 0) drag = null;
  };
  stage.addEventListener("pointerup", endPointer);
  stage.addEventListener("pointercancel", endPointer);
  stage.addEventListener("pointerleave", () => { ring.visible = false; });
  stage.addEventListener("wheel", (e) => {
    e.preventDefault();
    setFov(fov * Math.exp(e.deltaY * 0.0015));
  }, { passive: false });

  // --- keys and held buttons ---
  const held = new Set();
  const KEYS = {
    KeyW: "forward", ArrowUp: "forward", KeyS: "back", ArrowDown: "back",
    KeyA: "left", KeyD: "right", ArrowLeft: "turnLeft", ArrowRight: "turnRight",
  };
  stage.addEventListener("keydown", (e) => {
    if (e.target.closest(".pin, .controls")) return;
    const act = KEYS[e.code];
    if (act) {
      held.add(act);
      glide = null;
      e.preventDefault();
    } else if (e.key === "+" || e.key === "=") {
      setFov(fov / 1.2);
    } else if (e.key === "-" || e.key === "_") {
      setFov(fov * 1.2);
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
    // Keyboard on the button: one press is one step or a 15° turn.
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
  controls.querySelector("[data-reset]").addEventListener("click", () => {
    setFov(FOV.start);
    glideTo({ pos: new THREE.Vector3(0, pos.y, 0), yaw: startView.yaw, pitch: startView.pitch, dur: 0.8 });
  });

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
      const step = WALK_MPS * unit * dt / Math.hypot(fwd, side);
      const sx = Math.sin(yaw);
      const cz = Math.cos(yaw);
      const mx = (-sx * fwd + cz * side) * step;
      const mz = (-cz * fwd - sx * side) * step;
      // Slide along walls: try the full step, then each axis on its own.
      if (canMoveTo(pos, pos.x + mx, pos.z + mz)) { pos.x += mx; pos.z += mz; }
      else if (canMoveTo(pos, pos.x + mx, pos.z)) pos.x += mx;
      else if (canMoveTo(pos, pos.x, pos.z + mz)) pos.z += mz;
    }
    if (glide) {
      glide.t = Math.min(1, glide.t + dt / glide.dur);
      const k = 1 - Math.pow(1 - glide.t, 3);
      if (glide.goal.pos) pos.lerpVectors(glide.from.pos, glide.goal.pos, k);
      if (glide.goal.yaw !== undefined) {
        yaw = glide.from.yaw + shortAngle(glide.from.yaw, glide.goal.yaw) * k;
        pitch = glide.from.pitch + (glide.goal.pitch - glide.from.pitch) * k;
      }
      if (glide.t >= 1) glide = null;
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

    const w = stage.clientWidth;
    const h = stage.clientHeight;
    pins.forEach((p, i) => {
      const el = pinLayer.children[i];
      // Camera space: the camera looks down -Z, +X is right, +Y is up.
      c.copy(p.pos).applyMatrix4(camera.matrixWorldInverse);
      v.copy(p.pos).project(camera);
      const onScreen = c.z < 0 && Math.abs(v.x) <= 1 && Math.abs(v.y) <= 1;
      const box = el.getBoundingClientRect();
      if (onScreen) {
        const x = ((v.x + 1) / 2) * w;
        const y = ((1 - v.y) / 2) * h;
        const flip = x + box.width - 14 > w - 8; // keep the label inside the right edge
        el.removeAttribute("data-off");
        el.classList.toggle("pin-flip", flip);
        el.style.transform = `translate(${flip ? x - box.width + 28 : x}px, ${y}px)`;
        return;
      }
      // Off screen: park a direction hint on the nearest edge, pointing toward the pin.
      let dx = c.x;
      let dy = -c.y;
      if (Math.abs(dx) < 1e-6 && Math.abs(dy) < 1e-6) dx = 1;
      const scale = 1 / Math.max(Math.abs(dx) / (w / 2), Math.abs(dy) / (h / 2));
      // Keep hints clear of the badge at the top and the controls at the bottom.
      const bottom = controls.hidden ? EDGE : controls.offsetHeight + 2 * EDGE;
      const x = Math.min(Math.max(w / 2 + dx * scale, EDGE + 14), w - box.width + 14 - EDGE);
      const y = Math.min(Math.max(h / 2 + dy * scale, EDGE + 40), h - box.height + 14 - bottom);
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
}

post({ type: "room:ready" });
start();
