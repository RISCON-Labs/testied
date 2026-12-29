// Turns the raw scans in pbr-source/ into the web set served under /assets/pbr/.
//   node pack.mjs            all slots
//   node pack.mjs brass      one slot
//   node pack.mjs --look     only the material settings of slots.json, in a moment
// A slot uses pbr-source/fab/<slot>/ when it holds a colour map and pbr-source/cc0/<slot>/ otherwise.
// Output: albedo.ktx2, normal.ktx2 and orm.ktx2 (R occlusion, G roughness, B metalness) + manifest.json.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { availableParallelism } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { encodeToKTX2 } from "ktx2-encoder";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const RAW = join(ROOT, "pbr-source");
const OUT = join(ROOT, "public/assets/pbr");
const cfg = JSON.parse(readFileSync(join(ROOT, "tools/pbr/slots.json"), "utf8"));
const N = cfg.size;
if (N > 2048) throw new Error("size above 2048 is not a web texture");
sharp.concurrency(2);
sharp.cache(false);

// File names used by Megascans (…_Albedo, …_Normal), by Fab exports for engines (T_…_B / _N / _ORM)
// and by the two CC0 libraries. The first pattern that matches a file decides what it is.
const KINDS = [
  ["orm", /(occlusionroughnessmetal\w*|[_-](orm|arm))$/i],
  ["ao", /(ambient[_-]?occlusion|occlusion|[_-]ao)$/i],
  ["gloss", /(gloss\w*)$/i],
  ["roughness", /(rough(ness)?|[_-]r)$/i],
  ["metalness", /(metal(ness|lic)?|[_-]m)$/i],
  ["normal", /(normal([_-]?(gl|dx|opengl|directx))?|nor[_-]?(gl|dx)|[_-]n)$/i],
  ["height", /(displacement|height|[_-]h)$/i],
  ["albedo", /(albedo|base[_-]?colou?r|colou?r|diff(use)?|[_-](b|bc|d))$/i],
];
const IMAGE = /\.(jpe?g|png|tiff?|webp)$/i;
function detect(dir) {
  const found = {};
  if (!existsSync(dir)) return found;
  for (const f of readdirSync(dir).sort()) {
    if (!IMAGE.test(f) || /preview|thumb/i.test(f)) continue;
    const stem = f.replace(IMAGE, "").replace(/[_-](\d+k|lod\d|1001)$/i, "");
    const kind = KINDS.find(([, re]) => re.test(stem))?.[0];
    if (kind && !found[kind]) found[kind] = join(dir, f);
  }
  return found;
}

// Reads one map, cut to the wanted square plus a band on two sides that is later folded over the
// opposite edge, so a cut-out repeats without a seam. Whole images are already seamless.
async function read(file, crop, channels) {
  const meta = await sharp(file, { limitInputPixels: 16384 * 16384 }).metadata();
  const c = crop || [0, 0, 1, 1];
  const side = Math.round(Math.min(c[2] * meta.width, c[3] * meta.height));
  const band = crop ? Math.round(N * 0.14) : 0;
  const M = N + band;
  let img = sharp(file, { limitInputPixels: 16384 * 16384 })
    .extract({ left: Math.round(c[0] * meta.width), top: Math.round(c[1] * meta.height), width: side, height: side })
    .resize(M, M, { kernel: "lanczos3" });
  img = channels === 1 ? img.grayscale() : img.removeAlpha().toColourspace("srgb");
  const { data, info } = await img.raw().toBuffer({ resolveWithObject: true });
  const px = new Float32Array(N * N * channels);
  const at = (x, y, k) => data[(y * M + x) * info.channels + k] / 255;
  const w = (i) => (i < band ? 0.5 - 0.5 * Math.cos((Math.PI * (i + 0.5)) / band) : 1);
  for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) for (let k = 0; k < channels; k++) {
    const wx = w(x), wy = w(y);
    const row = (yy) => (wx < 1 ? wx * at(x, yy, k) + (1 - wx) * at(x + N, yy, k) : at(x, yy, k));
    px[(y * N + x) * channels + k] = wy < 1 ? wy * row(y) + (1 - wy) * row(y + N) : row(y);
  }
  return { px, source: [meta.width, meta.height], cut: side };
}

// A normal map drawn from a real surface has no curl. Only one reading of its green channel gives
// that, so the file itself tells whether it is OpenGL (up) or DirectX (down).
function handedness(n) {
  let ab = 0, aa = 0, bb = 0;
  for (let y = 1; y < N - 1; y += 1) for (let x = 1; x < N - 1; x += 1) {
    const g = (xx, yy, k) => { const i = (yy * N + xx) * 3; return (n[i + k] * 2 - 1) / Math.max(0.2, n[i + 2] * 2 - 1); };
    const a = -(g(x, y + 1, 0) - g(x, y - 1, 0));
    const b = g(x + 1, y, 1) - g(x - 1, y, 1);
    ab += a * b; aa += a * a; bb += b * b;
  }
  return ab / Math.sqrt(aa * bb || 1);
}

const linear = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
const rgba = (fn) => {
  const d = new Uint8Array(N * N * 4);
  for (let i = 0; i < N * N; i++) { const p = fn(i); for (let k = 0; k < 3; k++) d[i * 4 + k] = Math.max(0, Math.min(255, Math.round(p[k] * 255))); d[i * 4 + 3] = 255; }
  return d;
};
const encode = (data, o) => encodeToKTX2(new Uint8Array(1), { imageDecoder: async () => ({ width: N, height: N, data }), generateMipmap: true, ...o });
const colour = { isUASTC: false, qualityLevel: 235, compressionLevel: 1, isPerceptual: true, isSetKTX2SRGBTransferFunc: true };
const packed = { isUASTC: false, qualityLevel: 235, compressionLevel: 1, isPerceptual: false, isSetKTX2SRGBTransferFunc: false };
const vectors = { isUASTC: true, uastcLDRQualityLevel: 2, enableRDO: true, rdoQualityLevel: 4, needSupercompression: true, isNormalMap: true, isPerceptual: false, isSetKTX2SRGBTransferFunc: false };

const sha = (b) => createHash("sha256").update(b).digest("hex");
function put(dir, name, bytes) {
  mkdirSync(join(OUT, dir), { recursive: true });
  const file = `${name}.${sha(bytes).slice(0, 10)}.ktx2`;
  // Older packings of the same map are generated files of this script and are replaced.
  for (const f of readdirSync(join(OUT, dir))) if (f.startsWith(`${name}.`) && f.endsWith(".ktx2") && f !== file) unlinkSync(join(OUT, dir, f));
  writeFileSync(join(OUT, dir, file), bytes);
  return { url: `${dir}/${file}`, bytes: bytes.length, sha256: sha(bytes) };
}

// Which files a slot is made of, and where they come from.
function slotSource(id) {
  const s = cfg.slots[id];
  if (!s) throw new Error(`unknown slot ${id}`);
  const fab = detect(join(RAW, "fab", id));
  const provider = fab.albedo ? "fab" : "cc0";
  const maps = fab.albedo ? fab : detect(join(RAW, "cc0", id));
  const own = provider === "fab" ? { library: "Fab / Quixel Megascans", title: "Megascans surface", capture: "scan", license: "Fab Standard License", ...s.fab } : s.cc0;
  if (!maps.albedo || !maps.normal || !(maps.roughness || maps.gloss || maps.orm)) throw new Error(`${id}: need colour, normal and roughness maps, found ${Object.keys(maps).join(", ") || "none"}`);
  return { s, provider, maps, own, crop: own.crop, dir: `${provider}/${id}` };
}

// One web texture of one slot. Runs in its own process.
async function packMap(id, kind) {
  const { s, maps, crop, dir } = slotSource(id);
  if (kind === "albedo") {
    const { px: c, source, cut } = await read(maps.albedo, crop, 3);
    let lum = 0;
    for (let i = 0; i < N * N; i++) lum += 0.2126 * linear(c[i * 3]) + 0.7152 * linear(c[i * 3 + 1]) + 0.0722 * linear(c[i * 3 + 2]);
    return { file: put(dir, kind, await encode(rgba((i) => [c[i * 3], c[i * 3 + 1], c[i * 3 + 2]]), colour)), channels: { albedo: "scan" }, stats: { luminance: +(lum / (N * N)).toFixed(4) }, pixels: source, cut };
  }
  if (kind === "normal") {
    const { px: n } = await read(maps.normal, crop, 3);
    const curl = handedness(n);
    // A name that states the convention is believed. Without one the relief itself decides; a nearly
    // flat surface says too little, and OpenGL is assumed.
    const stem = maps.normal.replace(IMAGE, "");
    const named = /(dx|directx)([_-]|$)/i.test(stem) ? "dx" : /(gl|opengl)([_-]|$)/i.test(stem) ? "gl" : null;
    const convention = named || (curl < -0.15 ? "dx" : "gl");
    const flip = convention === "dx" ? -1 : 1;
    const bytes = await encode(rgba((i) => {
      const x = n[i * 3] * 2 - 1, y = (n[i * 3 + 1] * 2 - 1) * flip, z = Math.max(0.05, n[i * 3 + 2] * 2 - 1);
      const l = Math.hypot(x, y, z);
      return [x / l / 2 + 0.5, y / l / 2 + 0.5, z / l / 2 + 0.5];
    }), vectors);
    return { file: put(dir, kind, bytes), channels: { normal: "scan" }, normalConvention: { read: convention === "dx" ? "DirectX, green flipped" : "OpenGL", from: named ? "file name" : "relief", relief: +curl.toFixed(2) } };
  }
  const orm = maps.orm ? (await read(maps.orm, crop, 3)).px : null;
  const one = async (f) => (f ? (await read(f, crop, 1)).px : null);
  const rough = orm ? null : maps.roughness ? await one(maps.roughness) : (await one(maps.gloss)).map((v) => 1 - v);
  const metal = orm || !s.metal ? null : await one(maps.metalness);
  let ao = orm ? null : await one(maps.ao);
  let aoFrom = orm || ao ? "scan" : "constant 1";
  if (!orm && !ao && maps.height) {
    // No occlusion file: take it from the scanned relief. A point below its surroundings is shaded.
    const h = await one(maps.height);
    const { data: blur, info } = await sharp(Buffer.from(h.map((v) => v * 255)), { raw: { width: N, height: N, channels: 1 } }).blur(14).raw().toBuffer({ resolveWithObject: true });
    ao = h.map((v, i) => Math.max(0.35, Math.min(1, 1 - 4 * (blur[i * info.channels] / 255 - v))));
    aoFrom = "computed from the scanned relief";
  }
  const R = (i) => (orm ? orm[i * 3 + 1] : rough[i]);
  const all = Float32Array.from({ length: N * N }, (_, i) => R(i)).sort();
  const bytes = await encode(rgba((i) => [orm ? orm[i * 3] : ao ? ao[i] : 1, R(i), orm ? orm[i * 3 + 2] : metal ? metal[i] : s.metal ? 1 : 0]), packed);
  return {
    file: put(dir, kind, bytes),
    channels: { roughness: maps.gloss && !maps.roughness && !orm ? "scan, from gloss" : "scan", metalness: orm || metal ? "scan" : `constant ${s.metal ? 1 : 0}`, ao: aoFrom },
    stats: { roughness: [0.02, 0.98].map((q) => +all[Math.floor(N * N * q)].toFixed(3)) },
  };
}

function describe(id, parts) {
  const { s, provider, own } = slotSource(id);
  const { albedo: a, normal: n, orm: o } = parts;
  return {
    id, provider, part: s.part, metal: s.metal, size: N, look: { ...s.look, ...own.look },
    source: { library: own.library, title: own.title, capture: own.capture, license: own.license, url: own.url || null, pixels: a.pixels, cut: a.cut },
    channels: { ...a.channels, ...n.channels, ...o.channels }, normalConvention: n.normalConvention, stats: { ...a.stats, ...o.stats },
    files: { albedo: a.file, normal: n.file, orm: o.file },
  };
}

// Reads a Radiance file and evens out its colour cast, so white surfaces stay white under it. The
// balance is taken from everything except the lamps. Written back without run-length packing.
function neutral(d) {
  const start = d.indexOf("\n\n") + 2;
  const eol = d.indexOf(10, start);
  const [, h, w] = d.toString("latin1", start, eol).match(/-Y (\d+) \+X (\d+)/).map(Number);
  let p = eol + 1;
  const px = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++) {
    p += 4;
    for (let k = 0; k < 4; k++) for (let x = 0; x < w;) {
      const n = d[p++];
      if (n > 128) { const v = d[p++]; for (let i = n - 128; i > 0; i--) px[(y * w + x++) * 4 + k] = v; }
      else for (let i = n; i > 0; i--) px[(y * w + x++) * 4 + k] = d[p++];
    }
  }
  const sum = [0, 0, 0];
  const f = (i) => 2 ** (px[i + 3] - 136);
  for (let i = 0; i < px.length; i += 4) { const e = f(i); if (px[i + 1] * e < 1) for (let k = 0; k < 3; k++) sum[k] += px[i + k] * e; }
  const gain = sum.map((v) => sum[1] / v);
  for (let i = 0; i < px.length; i += 4) {
    const c = [0, 1, 2].map((k) => px[i + k] * f(i) * gain[k]);
    const top = Math.max(...c);
    if (top < 1e-6) { px.fill(0, i, i + 4); continue; }
    const e = Math.floor(Math.log2(top)) + 1;
    for (let k = 0; k < 3; k++) px[i + k] = Math.min(255, Math.floor(c[k] * 2 ** (8 - e)));
    px[i + 3] = e + 128;
  }
  return { gain, bytes: Buffer.concat([Buffer.from(`#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y ${h} +X ${w}\n`), px]) };
}

async function packEnvironment() {
  const dir = join(RAW, "cc0/studio");
  const hdr = readdirSync(dir).find((f) => f.endsWith(".hdr"));
  const { gain, bytes: even } = neutral(readFileSync(join(dir, hdr)));
  const bytes = await encodeToKTX2(new Uint8Array(even), { isHDR: true, imageType: "hdr", hdrQualityLevel: 1, isUASTC: true, generateMipmap: false, needSupercompression: true, isPerceptual: false, isSetKTX2SRGBTransferFunc: false, outputBufferSize: 6e6 });
  const e = cfg.environment.cc0;
  return { yaw: cfg.environment.yaw, whiteBalance: gain.map((v) => +v.toFixed(3)), source: { library: e.library, title: e.title, capture: e.capture, license: e.license, url: e.url }, files: { map: put("cc0/studio", "studio", bytes) } };
}

const args = process.argv.slice(2);
if (args[0] === "--look") {
  // Material settings only: copies them from slots.json into the manifest, textures stay as they are.
  const path = join(OUT, "manifest.json");
  const m = JSON.parse(readFileSync(path, "utf8"));
  for (const [id, s] of Object.entries(m.slots)) s.look = { ...cfg.slots[id].look, ...cfg.slots[id][s.provider]?.look };
  m.environment.yaw = cfg.environment.yaw;
  writeFileSync(path, JSON.stringify(m, null, 1) + "\n");
} else if (args[0] === "--part") {
  const [, id, kind] = args;
  process.send(id === "environment" ? await packEnvironment() : await packMap(id, kind));
  process.disconnect();
} else {
  const ids = args.length ? args : [...Object.keys(cfg.slots), "environment"];
  const t0 = Date.now();
  // Every texture is packed in its own process; two cores stay free for the rest of the machine.
  const jobs = ids.flatMap((id) => (id === "environment" ? [[id, ""]] : ["normal", "orm", "albedo"].map((k) => [id, k])));
  for (const id of ids) if (id !== "environment") slotSource(id); // fail before the slow part
  const parts = {};
  await Promise.all(Array.from({ length: Math.max(1, Math.min(8, availableParallelism() - 2)) }, async () => {
    for (let job; (job = jobs.shift());) {
      const [id, kind] = job;
      (parts[id] ||= {})[kind] = await new Promise((ok, no) => {
        let out = null;
        const p = spawn(process.execPath, [fileURLToPath(import.meta.url), "--part", id, kind], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
        p.on("message", (m) => { out = m; });
        p.on("exit", (code) => (code === 0 && out ? ok(out) : no(new Error(`packing ${id} ${kind} failed`))));
      });
    }
  }));
  mkdirSync(OUT, { recursive: true });
  const path = join(OUT, "manifest.json");
  const old = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : { slots: {} };
  const packedSlots = Object.fromEntries(ids.filter((id) => id !== "environment").map((id) => [id, describe(id, parts[id])]));
  const all = { ...old.slots, ...packedSlots };
  const next = { environment: parts.environment?.[""] || old.environment, slots: Object.fromEntries(Object.keys(cfg.slots).filter((k) => all[k]).map((k) => [k, all[k]])), hardware: old.hardware };
  next.textureBytes = [...Object.values(next.slots), next.environment].filter(Boolean).flatMap((s) => Object.values(s.files)).reduce((a, f) => a + f.bytes, 0);
  writeFileSync(path + ".tmp", JSON.stringify(next, null, 1) + "\n");
  renameSync(path + ".tmp", path);
  // A slot that changed library leaves no web files of the other one behind.
  for (const [id, s] of Object.entries(packedSlots)) {
    const other = join(OUT, s.provider === "fab" ? "cc0" : "fab", id);
    if (existsSync(other)) for (const f of readdirSync(other)) if (f.endsWith(".ktx2")) unlinkSync(join(other, f));
  }
  for (const [k, s] of Object.entries(packedSlots)) console.log(k.padEnd(6), s.provider, Object.entries(s.files).map(([n, f]) => `${n} ${(f.bytes / 1024).toFixed(0)} KB`).join("  "), `| normal ${s.normalConvention.read} by ${s.normalConvention.from} (${s.normalConvention.relief}) | ao ${s.channels.ao} | rough ${s.stats.roughness} lum ${s.stats.luminance}`);
  console.log(`textures ${(next.textureBytes / 1048576).toFixed(2)} MB in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
}
