// How the 3D bench starts and how its scans arrive: the room light, the frames given back to the page,
// the rest before an unasked download, and one file at a time.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { inTurn, yieldFrame } from "../tools/pbr/src/frame.js";
import { HEIGHT, PEAK, WIDTH, radiance, roomPixels } from "../tools/pbr/src/room.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(join(ROOT, "public/assets/pbr/manifest.json"), "utf8"));
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

test("room light: 64×32 opaque pixels, never black and never clipped", () => {
  const px = roomPixels();
  assert.deepEqual([WIDTH, HEIGHT, px.length], [64, 32, 64 * 32 * 4]);
  let low = 255, high = 0;
  for (let i = 0; i < px.length; i += 4) {
    low = Math.min(low, px[i], px[i + 1], px[i + 2]);
    high = Math.max(high, px[i], px[i + 1], px[i + 2]);
    assert.equal(px[i + 3], 255);
  }
  assert.ok(low > 45, `darkest ${low}`);
  assert.ok(high > 245 && high < 255, `brightest ${high}`);
});
test("room light: the soft boxes stand where the painted studio has them", () => {
  const at = (x, y, z) => { const d = Math.hypot(x, y, z); return radiance([x / d, y / d, z / d])[0]; };
  const near = (a, b) => assert.ok(Math.abs(a - b) < 0.05, `${a} is not ${b}`);
  near(at(-10, 16, 9), 5.2);
  near(at(20, 6, 6), 3.1);
  near(at(-21, 3, 4), 2.2);
  near(at(0, -14, 12), 0.35);
  near(at(0, 9, -20), 1.5);
  assert.ok(at(-10, 16, 9) < PEAK);
  // The brightest pixel of the panorama lies in the ceiling box, so rows and columns are not mirrored.
  const px = roomPixels();
  let best = 0;
  for (let i = 0; i < px.length; i += 4) if (px[i] > px[best]) best = i;
  const x = (best / 4) % WIDTH, y = Math.floor(best / 4 / WIDTH);
  const lon = ((x + 0.5) / WIDTH - 0.5) * 2 * Math.PI, lat = ((y + 0.5) / HEIGHT - 0.5) * Math.PI;
  assert.ok(Math.sin(lat) > 0.4 && Math.cos(lon) < 0.2 && Math.sin(lon) > 0, `${x},${y}`);
});

function page(hidden, raf) {
  globalThis.document = { hidden };
  globalThis.requestAnimationFrame = raf;
}
test("yieldFrame: waits for the frame, and never for ever when the tab is hidden", async (t) => {
  t.after(() => { delete globalThis.document; delete globalThis.requestAnimationFrame; });
  let frames = 0;
  page(false, (f) => setTimeout(() => { frames += 1; f(); }, 5));
  await yieldFrame();
  assert.equal(frames, 1);
  page(true, () => assert.fail("a hidden tab draws no frames"));
  await yieldFrame();
  page(false, () => {}); // hidden while waiting: the frame never comes
  await yieldFrame();
});

test("scans: one file at a time, slot by slot, a frame between any two", async () => {
  const events = [];
  let open = 0, most = 0;
  const load = async (name) => { open += 1; most = Math.max(most, open); events.push(name); await tick(1); open -= 1; return name; };
  const r = await inTurn(manifest, { map: (f) => load(f.url), hardware: load, pause: async () => { assert.equal(open, 0); events.push("frame"); } });
  const slot = (id) => ["albedo", "normal", "orm"].map((k) => manifest.slots[id].files[k].url);
  const files = [...["glaze", "brass", "steel", "slate"].flatMap(slot), manifest.environment.files.map.url, manifest.hardware.url];
  assert.equal(files.length, 14);
  assert.deepEqual(events, files.flatMap((f, i) => (i ? ["frame", f] : [f])));
  assert.equal(most, 1);
  assert.equal(r.textures.steel.orm, manifest.slots.steel.files.orm.url);
  assert.equal(r.sky, manifest.environment.files.map.url);
  assert.equal(r.parts, manifest.hardware.url);
});
test("scans: a file that fails ends the turn, and a new try starts over", async () => {
  let bad = manifest.slots.brass.files.normal.url;
  const asked = [];
  const io = { map: async (f) => { asked.push(f.url); if (f.url === bad) throw new Error("gone"); return f.url; }, hardware: async (u) => u, pause: async () => {} };
  await assert.rejects(inTurn(manifest, io), /gone/);
  assert.equal(asked.length, 5);
  bad = null;
  await inTurn(manifest, io);
  assert.equal(asked.length, 5 + 13);
});

// Runs the page script itself against a small stand-in for the page.
async function runPage(t, { mobile }) {
  const dir = mkdtempSync(join(tmpdir(), "bench3d-"));
  const at = (name, text) => { const f = join(dir, name); writeFileSync(f, text); return pathToFileURL(f).href; };
  const log = [];
  const audio = at("audio.mjs", "export const isOn = () => false, play = () => {}, setSound = () => {};");
  const stage = at("stage.mjs", "export const open = async () => ({ prepareScans: async () => { globalThis.__log.push(['scans', performance.now()]); }, setMode: (m) => globalThis.__log.push([m, performance.now()]) });");
  const script = readFileSync(join(ROOT, "public/scripts/bench3d.js"), "utf8")
    .replace("/scripts/bench-audio.js", audio).replace("/scripts/bench-stage.js", stage)
    .replace("/scripts/bench-policy.js", pathToFileURL(join(ROOT, "public/scripts/bench-policy.js")).href);
  const el = () => ({ dataset: {}, hidden: true, textContent: "", on: {}, addEventListener(k, f) { this.on[k] = f; }, querySelector: () => null, focus() {} });
  const els = Object.fromEntries(["bench-stage", "bench-canvas", "bench-scan-load", "bench-scan-status"].map((id) => [id, el()]));
  els["tw-strings"] = { textContent: JSON.stringify({ bench: { scanLoad: "load {size}", scanRetry: "", scanLoading: "", scanReady: "ready", scanFailed: "" } }) };
  const gl = { getExtension: () => null, getParameter: () => "GPU" };
  const put = {
    __log: log, __twBench: {}, window: globalThis, location: { search: "" }, matchMedia: () => ({ matches: mobile }),
    document: { getElementById: (id) => els[id] || null, createElement: () => ({ getContext: () => gl }), addEventListener() {} },
    navigator: { userAgent: mobile ? "iPhone" : "Macintosh", maxTouchPoints: mobile ? 5 : 0 },
    fetch: async () => ({ ok: true, json: async () => manifest }),
    requestAnimationFrame: (f) => setTimeout(() => { log.push(["frame", performance.now()]); f(); }, 2),
  };
  const before = Object.fromEntries(Object.keys(put).map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));
  for (const [k, value] of Object.entries(put)) Object.defineProperty(globalThis, k, { value, configurable: true, writable: true });
  t.after(() => { for (const [k, d] of Object.entries(before)) d ? Object.defineProperty(globalThis, k, d) : delete globalThis[k]; });
  await import(at("bench3d.mjs", script));
  return { log, button: els["bench-scan-load"], host: els["bench-stage"], when: (name) => log.find((e) => e[0] === name)?.[1] };
}
test("page: an unasked download rests 120 ms after the untextured bench is on screen", async (t) => {
  const p = await runPage(t, { mobile: false });
  await tick(400);
  const frames = p.log.filter((e) => e[0] === "frame");
  assert.equal(frames.length, 2);
  assert.ok(p.when("scans") - frames[1][1] >= 119, `${p.when("scans") - frames[1][1]} ms`);
  assert.equal(p.host.dataset.scans, "ready");
});
test("page: on a phone nothing starts alone, and pressing the button does not wait", async (t) => {
  const p = await runPage(t, { mobile: true });
  await tick(300);
  assert.equal(p.when("scans"), undefined);
  assert.equal(p.button.hidden, false);
  const pressed = performance.now();
  await p.button.on.click();
  assert.ok(p.when("scans") - pressed < 60, `${p.when("scans") - pressed} ms`);
  assert.equal(p.host.dataset.scans, "ready");
});
