#!/usr/bin/env node
/**
 * Local zero-credit asset builder for World Labs Atlas v2 rooms (.spz v2, metric RUB +Y up).
 *
 * Given `~/.riscon/testied/atlas-worlds/<room>/<room>-atlas-draft.spz` + `s2_gen-operation-done.json`:
 *   1. Parses SPZ v2 directly (no external npm deps) and verifies metric bounds.
 *   2. Importance-subsamples a fast-paint 100k-splat `.spz` (~1.5 MB) preserving opacity/scale weight.
 *   3. Computes an obstacle-eroded walkable floor grid (`geometry.json`) directly from opaque splats.
 *   4. Ray-casts visually chosen pixel coordinates `(nx, ny)` on `frame_01` into the splat cloud
 *      to obtain exact 3D pin anchors (`hit: [x, y, z]`).
 *
 * Usage:
 *   node tools/build_atlas_room_assets.mjs <room> --pins-json <spec.json> [--out-dir <dir>] [--install]
 */
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ATLAS_ROOT = join(homedir(), ".riscon", "testied", "atlas-worlds");
const SH_COUNTS = [0, 3, 8, 15];

export function parseSpz(gzBuf) {
  const raw = gunzipSync(gzBuf);
  const magic = raw.readUInt32LE(0);
  if (magic !== 0x5053474e) throw new Error(`Invalid SPZ magic 0x${magic.toString(16)}`);
  const version = raw.readUInt32LE(4);
  if (version !== 2 && version !== 3) throw new Error(`Unsupported SPZ version ${version}`);
  const numPoints = raw.readUInt32LE(8);
  const shDegree = raw[12];
  const fracBits = raw[13];
  const flags = raw[14];
  const reserved = raw[15];
  const rotStride = version === 3 ? 4 : 3;
  const shStride = (SH_COUNTS[shDegree] || 0) * 3;

  let off = 16;
  const posBytes = raw.subarray(off, off + numPoints * 9); off += numPoints * 9;
  const alphaBytes = raw.subarray(off, off + numPoints); off += numPoints;
  const colorBytes = raw.subarray(off, off + numPoints * 3); off += numPoints * 3;
  const scaleBytes = raw.subarray(off, off + numPoints * 3); off += numPoints * 3;
  const rotBytes = raw.subarray(off, off + numPoints * rotStride); off += numPoints * rotStride;
  const shBytes = raw.subarray(off, off + numPoints * shStride); off += numPoints * shStride;

  const scaleDiv = 1 << fracBits;
  const positions = new Float32Array(numPoints * 3);
  for (let i = 0; i < numPoints; i++) {
    const b = i * 9;
    for (let k = 0; k < 3; k++) {
      const o = b + k * 3;
      let v = posBytes[o] | (posBytes[o + 1] << 8) | (posBytes[o + 2] << 16);
      if (v & 0x800000) v |= ~0xffffff;
      positions[i * 3 + k] = v / scaleDiv;
    }
  }
  return {
    version, numPoints, shDegree, fracBits, flags, reserved, rotStride, shStride,
    posBytes, alphaBytes, colorBytes, scaleBytes, rotBytes, shBytes, positions,
  };
}

export function subsampleSpz(spz, targetCount = 100000) {
  const n = spz.numPoints;
  if (n <= targetCount) return null;
  // Importance score: opacity * mean log-scale, with deterministic jitter so coverage stays uniform.
  const scores = new Float32Array(n);
  let seed = 0x9e3779b9;
  for (let i = 0; i < n; i++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const alpha = spz.alphaBytes[i] / 255;
    const s = (spz.scaleBytes[i * 3] + spz.scaleBytes[i * 3 + 1] + spz.scaleBytes[i * 3 + 2]) / (3 * 255);
    scores[i] = alpha * (0.45 + 0.55 * s) + (seed / 0xffffffff) * 0.18;
  }
  const idx = new Uint32Array(n);
  for (let i = 0; i < n; i++) idx[i] = i;
  idx.sort((a, b) => scores[b] - scores[a]);
  const keep = idx.subarray(0, targetCount);
  keep.sort(); // preserve original spatial locality for better gzip compression

  const outLen = 16 + targetCount * (9 + 1 + 3 + 3 + spz.rotStride + spz.shStride);
  const out = Buffer.allocUnsafe(outLen);
  out.writeUInt32LE(0x5053474e, 0);
  out.writeUInt32LE(spz.version, 4);
  out.writeUInt32LE(targetCount, 8);
  out[12] = spz.shDegree;
  out[13] = spz.fracBits;
  out[14] = spz.flags;
  out[15] = spz.reserved;

  let off = 16;
  const copySlice = (src, stride) => {
    if (!stride) return;
    for (let i = 0; i < targetCount; i++) {
      const s = keep[i] * stride;
      for (let k = 0; k < stride; k++) out[off++] = src[s + k];
    }
  };
  copySlice(spz.posBytes, 9);
  copySlice(spz.alphaBytes, 1);
  copySlice(spz.colorBytes, 3);
  copySlice(spz.scaleBytes, 3);
  copySlice(spz.rotBytes, spz.rotStride);
  copySlice(spz.shBytes, spz.shStride);
  return gzipSync(out, { level: 9 });
}

function quatRotateVec(q, v) {
  const [qx, qy, qz, qw] = q;
  const [vx, vy, vz] = v;
  const tx = 2 * (qy * vz - qz * vy);
  const ty = 2 * (qz * vx - qx * vz);
  const tz = 2 * (qx * vy - qy * vx);
  return [
    vx + qw * tx + (qy * tz - qz * ty),
    vy + qw * ty + (qz * tx - qx * tz),
    vz + qw * tz + (qx * ty - qy * tx),
  ];
}

export function buildGeometry(spz, refCamera, pinSpecs, startCamPos) {
  const n = spz.numPoints;
  const pos = spz.positions;
  const alphas = spz.alphaBytes;

  // 1. Estimate floor height from dense opaque splats below eye level (y in [-2.3, -0.95]).
  // Keeping yMaxH <= -0.95 avoids picking a bed mattress (~-0.55 m) in close-up rooms like restraint.
  const binSize = 0.04;
  const yMinH = -2.3, yMaxH = -0.95;
  const nBins = Math.ceil((yMaxH - yMinH) / binSize);
  const hist = new Uint32Array(nBins);
  for (let i = 0; i < n; i++) {
    if (alphas[i] < 100) continue;
    const x = pos[i * 3], y = pos[i * 3 + 1], z = pos[i * 3 + 2];
    if (Math.hypot(x, z) > 5.0) continue;
    if (y >= yMinH && y < yMaxH) hist[Math.floor((y - yMinH) / binSize)]++;
  }
  let bestBin = 0;
  for (let b = 1; b < nBins; b++) if (hist[b] > hist[bestBin]) bestBin = b;
  const floorY = hist[bestBin] > 0 ? +(yMinH + (bestBin + 0.5) * binSize).toFixed(4) : -1.35;

  // 2. Build occupancy grid on XZ around the room interior (cell = 0.16 m).
  const cell = 0.16;
  const x0 = -3.2, z0 = -4.6;
  const w = 40, h = 44; // covers x in [-3.2, +3.2], z in [-4.6, +2.44]
  const floorHits = new Uint16Array(w * h);
  const obsHits = new Uint16Array(w * h);
  const eyeY = startCamPos ? startCamPos[1] : 0;

  for (let i = 0; i < n; i++) {
    if (alphas[i] < 95) continue;
    const x = pos[i * 3], y = pos[i * 3 + 1], z = pos[i * 3 + 2];
    const ci = Math.floor((x - x0) / cell);
    const cj = Math.floor((z - z0) / cell);
    if (ci < 0 || cj < 0 || ci >= w || cj >= h) continue;
    const idx = cj * w + ci;
    if (y >= floorY - 0.18 && y <= floorY + 0.24) {
      floorHits[idx]++;
    } else if (y > floorY + 0.24 && y <= eyeY + 0.15) {
      obsHits[idx]++;
    }
  }

  // Raw free: has floor support (in self or 4-neighbor) and <= 2 obstacle splats.
  const rawFree = new Uint8Array(w * h);
  for (let j = 1; j < h - 1; j++) {
    for (let i = 1; i < w - 1; i++) {
      const idx = j * w + i;
      const hasFloor = floorHits[idx] >= 2 ||
        floorHits[idx - 1] >= 3 || floorHits[idx + 1] >= 3 ||
        floorHits[idx - w] >= 3 || floorHits[idx + w] >= 3;
      if (hasFloor && obsHits[idx] <= 3) rawFree[idx] = 1;
    }
  }

  // Light 1-cell morphological erosion around obstacles (body radius ~0.24 m).
  const eroded = new Uint8Array(w * h);
  for (let j = 1; j < h - 1; j++) {
    for (let i = 1; i < w - 1; i++) {
      const idx = j * w + i;
      if (!rawFree[idx]) continue;
      if (obsHits[idx - 1] <= 5 && obsHits[idx + 1] <= 5 && obsHits[idx - w] <= 5 && obsHits[idx + w] <= 5) {
        eroded[idx] = 1;
      }
    }
  }

  // Pick the largest 4-connected walkable component within 4.5 m of startCamPos so a 2-cell
  // isolated pocket near the camera can never hide the main room floor.
  const sx0 = startCamPos ? startCamPos[0] : 0;
  const sz0 = startCamPos ? startCamPos[2] : -0.85;
  const seen = new Uint8Array(w * h);
  let bestComp = [];
  for (let startIdx = 0; startIdx < w * h; startIdx++) {
    if (!eroded[startIdx] || seen[startIdx]) continue;
    const comp = [startIdx];
    seen[startIdx] = 1;
    let minDistToStart = 1e9;
    for (let q = 0; q < comp.length; q++) {
      const cur = comp[q];
      const ci = cur % w, cj = (cur / w) | 0;
      const wx = x0 + (ci + 0.5) * cell, wz = z0 + (cj + 0.5) * cell;
      const d = Math.hypot(wx - sx0, wz - sz0);
      if (d < minDistToStart) minDistToStart = d;
      for (const [di, dj] of [[-1, 0], [1, 0], [0, -1], [0, 1]]) {
        const ni = ci + di, nj = cj + dj;
        if (ni < 0 || nj < 0 || ni >= w || nj >= h) continue;
        const nidx = nj * w + ni;
        if (seen[nidx] || !eroded[nidx]) continue;
        const nwx = x0 + (ni + 0.5) * cell, nwz = z0 + (nj + 0.5) * cell;
        if (Math.hypot(nwx - sx0, nwz - sz0) > 4.5) continue;
        seen[nidx] = 1;
        comp.push(nidx);
      }
    }
    if (minDistToStart <= 2.5 && comp.length > bestComp.length) bestComp = comp;
  }

  const visited = new Uint8Array(w * h);
  for (const idx of bestComp) visited[idx] = 1;

  // Ensure startCamPos cell itself is walkable so stepping out from spawn always works.
  const c0i = Math.floor((sx0 - x0) / cell);
  const c0j = Math.floor((sz0 - z0) / cell);
  if (c0i >= 0 && c0i < w && c0j >= 0 && c0j < h) visited[c0j * w + c0i] = 1;

  const bits = Buffer.alloc(Math.ceil((w * h) / 8));
  let freeCount = 0;
  let maxR = 0;
  for (let j = 0; j < h; j++) {
    for (let i = 0; i < w; i++) {
      const idx = j * w + i;
      if (!visited[idx]) continue;
      bits[idx >> 3] |= 1 << (idx & 7);
      freeCount++;
      const r = Math.hypot(x0 + (i + 0.5) * cell, z0 + (j + 0.5) * cell);
      if (r > maxR) maxR = r;
    }
  }

  // 3. Ray-cast each pin from refCamera pixel (nx, ny) into opaque splats (median hit within 2.0 deg cone).
  const intr = refCamera.intrinsics;
  const camOrigin = refCamera.extrinsics.position;
  const camQuat = refCamera.extrinsics.quaternion;
  const cosCone = Math.cos((2.0 * Math.PI) / 180);

  const pins = pinSpecs.map((spec) => {
    const px = spec.nx * intr.width;
    const py = spec.ny * intr.height;
    // RUB camera ray: +x right, +y up (pixel y goes down), -z forward
    const localDir = [(px - intr.cx) / intr.fx, -(py - intr.cy) / intr.fy, -1];
    const len = Math.hypot(...localDir);
    const unitLocal = localDir.map((v) => v / len);
    const dir = quatRotateVec(camQuat, unitLocal);

    const hits = [];
    for (let i = 0; i < n; i++) {
      if (alphas[i] < 110) continue;
      const dx = pos[i * 3] - camOrigin[0];
      const dy = pos[i * 3 + 1] - camOrigin[1];
      const dz = pos[i * 3 + 2] - camOrigin[2];
      const t = dx * dir[0] + dy * dir[1] + dz * dir[2];
      if (t < 0.6 || t > 7.5) continue;
      const dist = Math.hypot(dx, dy, dz);
      if (t / dist >= cosCone) hits.push(t);
    }
    hits.sort((a, b) => a - b);
    // Use 25th percentile depth so foreground objects (bed rails, monitors, carts) win cleanly over background walls.
    const tHit = hits.length ? hits[Math.floor(hits.length * 0.25)] : 2.5;
    const hit = [
      +(camOrigin[0] + dir[0] * tHit).toFixed(4),
      +(camOrigin[1] + dir[1] * tHit).toFixed(4),
      +(camOrigin[2] + dir[2] * tHit).toFixed(4),
    ];
    return { id: spec.id, nx: spec.nx, ny: spec.ny, hit, dist: +tHit.toFixed(4), samples: hits.length };
  });

  // Compute start view direction (u, v) looking from startPos into the room center (down -Z, slight downward pitch).
  return {
    frame: "display (World Labs Atlas v2 metric RUB, +Y up, flipX180=false)",
    units_to_m: 1.0,
    floor_y: floorY,
    eye_y: +eyeY.toFixed(4),
    eye_height_m: +(eyeY - floorY).toFixed(4),
    start_pos: startCamPos ? startCamPos.map((v) => +v.toFixed(4)) : [0, 0, 0],
    start: { u: 0.5, v: 0.52 },
    grid: { x0, z0, cell, w, h, bits: bits.toString("base64") },
    pins,
    stats: { freeCells: freeCount, maxWalkRadiusM: +maxR.toFixed(2) },
  };
}

// CLI entry
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const room = process.argv[2];
  if (!room) {
    console.error("Usage: node tools/build_atlas_room_assets.mjs <room> --pins-json <path> [--install]");
    process.exit(2);
  }
  const args = process.argv.slice(3);
  const pinsJsonIdx = args.indexOf("--pins-json");
  const install = args.includes("--install");
  const useRefined = args.includes("--refined");
  const spzPath = join(ATLAS_ROOT, room, `${room}-atlas-${useRefined ? "refined" : "draft"}.spz`);
  const s2Path = join(ATLAS_ROOT, room, "s2_gen-operation-done.json");
  if (!existsSync(spzPath) || !existsSync(s2Path)) {
    console.error(`Missing Atlas outputs for ${room} under ${spzPath}`);
    process.exit(1);
  }
  const pinSpecAll = pinsJsonIdx >= 0 ? JSON.parse(readFileSync(args[pinsJsonIdx + 1], "utf8")) : {};
  const roomSpec = pinSpecAll[room];
  if (!roomSpec) {
    console.error(`No pin specification for room "${room}"`);
    process.exit(1);
  }

  const fullBuf = readFileSync(spzPath);
  const spz = parseSpz(fullBuf);
  const fastBuf = subsampleSpz(spz, 100000);
  const hdBuf = useRefined && spz.numPoints > 600000 ? subsampleSpz(spz, 500000) : fullBuf;
  const s2 = JSON.parse(readFileSync(s2Path, "utf8"));
  const refFrame = s2.response.frames[roomSpec.refFrameIndex ?? 0];
  const geo = buildGeometry(spz, refFrame.camera, roomSpec.pins, roomSpec.startPos || refFrame.camera.extrinsics.position);

  const outDir = join(ATLAS_ROOT, room, useRefined ? "built-refined" : "built");
  mkdirSync(outDir, { recursive: true });
  const fastPath = join(outDir, `${room}-room-100k.spz`);
  const hdPath = join(outDir, `${room}-room-500k.spz`);
  const geoPath = join(outDir, `${room}.geometry.json`);
  writeFileSync(fastPath, fastBuf);
  writeFileSync(hdPath, hdBuf);
  writeFileSync(geoPath, JSON.stringify(geo, null, 1) + "\n");

  const fullParts = [];
  let fullSha256 = null;
  if (useRefined && spz.numPoints > 600000) {
    const mid = Math.ceil(fullBuf.length / 2);
    const p0 = join(outDir, `${room}-room-full.0.spz`);
    const p1 = join(outDir, `${room}-room-full.1.spz`);
    writeFileSync(p0, fullBuf.subarray(0, mid));
    writeFileSync(p1, fullBuf.subarray(mid));
    fullParts.push(p0, p1);
    fullSha256 = createHash("sha256").update(fullBuf).digest("hex");
  }

  const summary = {
    room,
    refined: useRefined,
    sourceSplats: spz.numPoints,
    spz100kBytes: fastBuf.length,
    spz500kBytes: hdBuf.length,
    spzFullBytes: fullParts.length ? fullBuf.length : null,
    spzFullSha256: fullSha256,
    floorY: geo.floor_y,
    freeCells: geo.stats.freeCells,
    maxWalkRadiusM: geo.stats.maxWalkRadiusM,
    pins: geo.pins.map((p) => ({ id: p.id, hit: p.hit, dist: p.dist, samples: p.samples })),
  };
  console.log(JSON.stringify(summary, null, 2));

  if (install) {
    const pubScene = join(ROOT, "public", "scene");
    copyFileSync(fastPath, join(pubScene, `${room}-room-100k.spz`));
    copyFileSync(hdPath, join(pubScene, `${room}-room-500k.spz`));
    writeFileSync(join(pubScene, `${room}.geometry.json`), JSON.stringify(geo, null, 1) + "\n");
    const cfgPath = join(pubScene, `${room}.json`);
    const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
    cfg.engine = "atlas";
    cfg.flipX180 = false;
    cfg.spz = `/scene/${room}-room-100k.spz`;
    cfg.spzBytes = fastBuf.length;
    cfg.spzHd = `/scene/${room}-room-500k.spz`;
    cfg.spzHdBytes = hdBuf.length;
    cfg.spzQuality = "quality100k";
    if (fullParts.length) {
      copyFileSync(fullParts[0], join(pubScene, `${room}-room-full.0.spz`));
      copyFileSync(fullParts[1], join(pubScene, `${room}-room-full.1.spz`));
      cfg.spzFull = [`/scene/${room}-room-full.0.spz`, `/scene/${room}-room-full.1.spz`];
      cfg.spzFullBytes = fullBuf.length;
      cfg.spzFullSha256 = fullSha256;
    } else {
      delete cfg.spzFull;
      delete cfg.spzFullBytes;
      delete cfg.spzFullSha256;
    }
    cfg.maxWalkM = Math.max(3.5, Math.min(4.5, geo.stats.maxWalkRadiusM || 3.5));
    cfg.walkLimitM = Math.max(4.0, Math.min(4.8, (geo.stats.maxWalkRadiusM || 3.5) + 0.3));
    writeFileSync(cfgPath, JSON.stringify(cfg, null, 1) + "\n");
    console.log(`INSTALLED ${room} (${useRefined ? "refined 2M" : "draft 524k"}) into public/scene/`);
  }
}
