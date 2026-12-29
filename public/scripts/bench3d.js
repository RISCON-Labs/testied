// The bench on the home page: finds out what this browser can draw with, opens the untextured bench
// (bench-stage.js, built from tools/pbr/src/) and, when bench-policy.js or the visitor says so, fetches
// the scanned textures behind it and changes over. Without 3D the paper strip of home.js takes its place.
//   ?mode=flat                        stay untextured until the button is pressed
//   ?renderer=webgpu|webgl2|none      choose the renderer, for checks
import { isOn, play, setSound } from "/scripts/bench-audio.js";
import { loadPolicy, megabytes, scanBytes, withSize } from "/scripts/bench-policy.js";

const B = JSON.parse(document.getElementById("tw-strings").textContent).bench;
const host = document.getElementById("bench-stage");
const canvas = document.getElementById("bench-canvas");
const button = document.getElementById("bench-scan-load");
const note = document.getElementById("bench-scan-status");
const query = new URLSearchParams(location.search);
const asked = query.get("renderer");
const IDLE_MS = 120; // rest between the untextured bench and a download nobody asked for
const SOFT_RE = /swiftshader|llvmpipe|software|basic render|softpipe/i;

async function probe() {
  const none = { ok: false, soft: true, backend: "none" };
  if (asked === "none") return none;
  let gpu = null;
  if (asked !== "webgl2" && navigator.gpu) {
    try {
      const a = await navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
      const i = a?.info;
      const name = i ? [i.vendor, i.architecture, i.description].filter(Boolean).join(" ") : "";
      if (a) gpu = { ok: true, backend: "webgpu", soft: Boolean(i?.isFallbackAdapter || a.isFallbackAdapter) || SOFT_RE.test(name) };
    } catch { /* fall through to WebGL2 */ }
  }
  if (gpu && (!gpu.soft || asked === "webgpu")) return gpu;
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) return none;
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const name = String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER) || "");
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return { ok: true, backend: "webgl2", soft: SOFT_RE.test(name) };
  } catch {
    return none;
  }
}

// Removes the loading bar once there is something to see, or when there never will be.
function finishLoader(state) {
  host.dataset.state = state;
  const l = host.querySelector(".gl-loader");
  if (l) setTimeout(() => { l.hidden = true; }, matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 520);
}

// ---------- scanned textures ----------
let bench = null;
let lost = false; // no 3D here, or no longer
let manifest = null;
let scans = "idle"; // idle: nothing requested. loading, ready, failed.
let quiet = true; // still deciding: nothing is offered yet

async function loadManifest() {
  const r = await fetch("/assets/pbr/manifest.json");
  if (!r.ok) throw new Error(`manifest: ${r.status}`);
  return r.json();
}
// The button and the line of text follow from the state alone.
function show() {
  const size = manifest ? megabytes(scanBytes(manifest)) : "";
  const offer = !quiet && (scans === "idle" || scans === "failed");
  if (!offer && document.activeElement === button) canvas.focus({ preventScroll: true });
  button.hidden = !offer;
  button.textContent = withSize(scans === "failed" ? B.scanRetry : B.scanLoad, size);
  const text = { idle: "", loading: withSize(B.scanLoading, size), ready: B.scanReady, failed: B.scanFailed }[scans];
  if (note.textContent !== text) note.textContent = text;
  host.dataset.scans = scans;
}
async function loadScans() {
  if (scans === "loading" || scans === "ready") return;
  scans = "loading";
  quiet = false;
  show();
  try {
    manifest ||= await loadManifest();
    show();
    await bench.prepareScans(manifest);
    if (lost) return;
    bench.setMode("scan");
    scans = "ready";
  } catch (e) {
    if (lost) return;
    console.error(e);
    scans = "failed";
  }
  show();
}
button.addEventListener("click", loadScans);

// ---------- start ----------
function noBench() {
  lost = true;
  finishLoader("nogl");
}
const gpuReady = probe();
const stageReady = gpuReady.then((gpu) => (gpu.ok ? import("/scripts/bench-stage.js") : null));
stageReady.catch(() => { /* reported where it is awaited */ });

async function start() {
  try {
    const gpu = await gpuReady;
    if (!gpu.ok) { noBench(); return; }
    const { open } = await stageReady;
    bench = await open({ gpu, onLost: noBench });
  } catch (e) {
    console.error(e);
    noBench();
    return;
  }
  if (lost) return;
  finishLoader("ready");
  // Two frames later the untextured bench has reached the screen, so no download competes with it.
  await new Promise((r) => { requestAnimationFrame(() => requestAnimationFrame(r)); });
  if (lost) return;
  const policy = loadPolicy(navigator, matchMedia("(pointer: coarse)").matches);
  host.dataset.scanPolicy = policy.auto ? "auto" : "ask";
  if (policy.auto && query.get("mode") !== "flat") {
    await new Promise((r) => { setTimeout(r, IDLE_MS); });
    if (!lost) loadScans();
    return;
  }
  // The button states the real size, so the list of files (not the files) is read first.
  const list = await loadManifest().catch(() => null);
  manifest ||= list;
  quiet = false;
  if (!lost) show();
}
if (window.__twBench) start();
else document.addEventListener("tw:bench", start, { once: true });
document.addEventListener("tw:bench-unavailable", () => finishLoader("nogl"));

const soundBtn = document.getElementById("bench-sound");
soundBtn?.addEventListener("click", () => {
  setSound(!isOn());
  soundBtn.setAttribute("aria-pressed", String(isOn()));
  soundBtn.querySelector("[data-label]").textContent = isOn() ? B.soundOn : B.soundOff;
  play("seat");
});
