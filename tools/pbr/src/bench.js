// The bench: four sealed ward records as glazed blocks on a rail, and the checkpoint piece that is
// kept outside the hospital. Every joint is cut from real digits (see public/scripts/joints.js). This
// file draws what verifier.js reports and hands the visitor's moves back to it; it decides nothing
// itself. Every part carries two materials: "flat" is drawn first and needs no download, "scan" uses
// scanned maps and is built by prepareScans while the bench stays in use. Built into
// public/scripts/bench-stage.js; bench3d.js decides when the scans are fetched.
import { THREE, createStage, ease } from "./stage.js";
import { yieldFrame } from "./frame.js";
import { flat, scanSet, uniform } from "./surfaces.js";
import { hardwareShapes } from "./hardware-shapes.js";
import { loadScans } from "./assets.js";
import { TEETH, clearance, digits, mates } from "/scripts/joints.js";
import { play } from "/scripts/bench-audio.js";

const { brass, steel, glaze } = flat;

const S = JSON.parse(document.getElementById("tw-strings").textContent);
const B = S.bench;
const host = document.getElementById("bench-stage");
const canvas = document.getElementById("bench-canvas");
const readout = document.getElementById("bench-readout");
const fmt = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));
const command = (detail) => document.dispatchEvent(new CustomEvent("tw:bench-command", { detail }));

const W = 2.06;
const H = 1.5;
const D = 0.3;
const Z = 0.42;
const FOIL_W = 1.34;
const PX = 620;
const RED = new THREE.Color(0xc23c17);
const BRASS = new THREE.Color(0xe3bf7e);
const FLAT = Array(TEETH).fill(0);
const css = getComputedStyle(document.documentElement);
const fonts = () => ({
  display: css.getPropertyValue("--display"), sans: css.getPropertyValue("--sans"), mono: css.getPropertyValue("--mono"),
  dw: css.getPropertyValue("--display-weight").trim() || "400",
});

function outline(left, right, w) {
  const step = H / TEETH;
  const pts = [];
  const add = (x, y) => {
    const a = pts.at(-1);
    if (a && Math.abs(a[0] - x) < 1e-6 && Math.abs(a[1] - y) < 1e-6) return;
    const b = pts.at(-2);
    if (a && b && Math.abs(a[0] - x) < 1e-6 && Math.abs(b[0] - x) < 1e-6) pts.pop();
    pts.push([x, y]);
  };
  const xl = (i) => (left[i] / 15) * D;
  const xr = (i) => w + (right[i] / 15) * D;
  add(xl(TEETH - 1), 0);
  for (let i = TEETH - 1; i >= 0; i--) { add(xr(i), H - (i + 1) * step); add(xr(i), H - i * step); }
  for (let i = 0; i < TEETH; i++) { add(xl(i), H - i * step); if (i < TEETH - 1) add(xl(i), H - (i + 1) * step); }
  return new THREE.Shape(pts.map(([x, y]) => new THREE.Vector2(x, y)));
}
function bodyGeometry(left, right, w) {
  const bevel = 0.014;
  const g = new THREE.ExtrudeGeometry(outline(left, right, w), {
    depth: Z - 2 * bevel, bevelEnabled: true, bevelSize: bevel, bevelThickness: bevel, bevelOffset: -bevel - 0.002, bevelSegments: 2,
  });
  g.translate(0, 0, -Z / 2 + bevel);
  // Lids come back first, then front: give each its own material so the text sits on the front only.
  const lids = g.groups[0];
  const sides = g.groups[1];
  g.clearGroups();
  g.addGroup(lids.start, lids.count / 2, 1);
  g.addGroup(lids.start + lids.count / 2, lids.count / 2, 0);
  g.addGroup(sides.start, sides.count, 2);
  return g;
}

function wrapLines(c, text, max, limit) {
  const words = /\s/.test(text) ? text.split(/(\s+)/) : [...text];
  const lines = [];
  let line = "";
  for (const w of words) {
    if (c.measureText(line + w).width > max && line.trim()) {
      lines.push(line.trim());
      line = w.trimStart();
    } else line += w;
  }
  if (line.trim()) lines.push(line.trim());
  if (lines.length > limit) {
    lines.length = limit;
    let l = lines[limit - 1];
    while (l && c.measureText(l + "…").width > max) l = l.slice(0, -1);
    lines[limit - 1] = l + "…";
  }
  return lines;
}

const canvasTexture = (w, h) => {
  const el = document.createElement("canvas");
  el.width = w;
  el.height = h;
  const t = new THREE.CanvasTexture(el);
  t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = 8;
  return { el, c: el.getContext("2d"), t };
};

// Lettering for the scanned faces is drawn as coverage, one colour channel per ink, on black. The
// material lays those inks over the scan, so nothing is painted where the surface should show.
const MASK = { bg: "#000", ink: "#f00", soft: "#0f0", bad: "#00f" };
const INKS = { face: [0x1c262c, 0x46545d, 0xa52f0f], foil: [0xeef3f5, 0xc2ced5, 0xe2674a] };

// The face of a block. Digits sit beside the tooth they cut.
function drawFace(tex, b, info, mask = null) {
  const { c, el } = tex;
  const f = fonts();
  const dark = b.foil;
  const w = b.w;
  const u = (v) => v * PX;
  const ink = mask?.ink || (dark ? "#eef3f5" : "#1c262c");
  const soft = mask?.soft || (dark ? "#c2ced5" : "#46545d");
  const bad = mask?.bad || "#a52f0f";
  c.fillStyle = mask?.bg || (dark ? "#43525c" : b.tone);
  c.fillRect(0, 0, el.width, el.height);
  const step = H / TEETH;
  c.textBaseline = "middle";
  c.font = `500 ${u(0.082)}px ${f.mono}`;
  const right = info.digest || "";
  const left = info.prev || "";
  for (let i = 0; i < TEETH; i++) {
    const y = u((i + 0.5) * step);
    const badL = b.leftOff?.[i];
    const badR = b.rightOff?.[i];
    c.fillStyle = badL ? bad : soft;
    c.textAlign = "left";
    if (left[i]) c.fillText(left[i], u((b.leftT[i] / 15) * D + 0.05), y);
    if (!b.foil) {
      c.fillStyle = badR ? bad : soft;
      c.textAlign = "right";
      if (right[i]) c.fillText(right[i], u(w + (b.rightT[i] / 15) * D - 0.05), y);
    }
  }
  const x0 = u(D + 0.17);
  const x1 = u(w - 0.13);
  c.textAlign = "left";
  c.textBaseline = "alphabetic";
  c.fillStyle = ink;
  if (b.foil) {
    c.font = `${f.dw} ${u(0.122)}px ${f.display}`;
    let y = u(0.26);
    for (const l of wrapLines(c, S.checkpoint, x1 - x0 + u(0.1), 2)) { c.fillText(l, x0, y); y += u(0.15); }
    c.font = `450 ${u(0.086)}px ${f.sans}`;
    c.fillStyle = soft;
    y += u(0.02);
    for (const l of wrapLines(c, B.foil, x1 - x0 + u(0.1), 6)) { c.fillText(l, x0, y); y += u(0.115); }
    tex.t.needsUpdate = true;
    return;
  }
  c.font = `400 ${u(0.27)}px ${f.display}`;
  c.fillText(String(info.seq), x0 - u(0.01), u(0.33));
  c.font = `500 ${u(0.088)}px ${f.mono}`;
  c.fillStyle = soft;
  c.textAlign = "right";
  c.fillText(info.time, x1 - u(0.02), u(0.2));
  c.fillText(info.offset, x1 - u(0.02), u(0.32));
  c.textAlign = "left";
  c.fillStyle = ink;
  c.font = `${f.dw} ${u(0.142)}px ${f.display}`;
  let y = u(0.56);
  for (const l of wrapLines(c, info.title, x1 - x0, 1)) { c.fillText(l, x0, y); y += u(0.16); }
  c.font = `450 ${u(0.088)}px ${f.sans}`;
  c.fillStyle = soft;
  y -= u(0.015);
  for (const l of wrapLines(c, info.sub, x1 - x0, 2)) { c.fillText(l, x0, y); y += u(0.115); }
  c.fillStyle = ink;
  if (b.id === 1) {
    c.font = `500 ${u(0.128)}px ${f.mono}`;
    c.fillText(`${info.value} s`, u(D + 0.68), u(1.2));
  } else if (b.id === 2) {
    c.font = `600 ${u(0.1)}px ${f.sans}`;
    wrapLines(c, info.value, x1 - x0 - u(0.92), 2).forEach((l, i, a) => c.fillText(l, u(D + 0.68), u(1.22 + (i - (a.length - 1) / 2) * 0.12)));
  } else if (b.id === 3) {
    c.font = `450 ${u(0.086)}px ${f.sans}`;
    wrapLines(c, info.value, x1 - x0 - u(0.5), 3).forEach((l, i) => c.fillText(l, x0, u(1.1 + i * 0.112)));
  } else {
    c.font = `500 ${u(0.074)}px ${f.mono}`;
    c.fillText(info.value, x0, u(1.24));
  }
  tex.t.needsUpdate = true;
}

// Guilloche for the signature signet: 64 rays whose lengths are the signature's own hex digits.
function drawSignet(tex, sig, bad, mask = null) {
  const { c, el } = tex;
  const r = el.width / 2;
  c.setTransform(1, 0, 0, 1, 0, 0);
  c.fillStyle = mask ? mask.bg : bad ? "#cf5530" : "#e3bf7e";
  c.fillRect(0, 0, el.width, el.height);
  c.translate(r, r);
  c.strokeStyle = mask ? mask.ink : "rgba(40,26,6,.82)";
  c.lineWidth = 4;
  c.beginPath();
  c.arc(0, 0, r * 0.9, 0, Math.PI * 2);
  c.stroke();
  for (let i = 0; i < 64; i++) {
    const v = Number.parseInt(sig?.[i] || "0", 16) / 15;
    c.save();
    c.rotate((i / 64) * Math.PI * 2);
    c.beginPath();
    c.moveTo(0, -r * 0.82);
    c.lineTo(0, -r * (0.72 - 0.48 * v));
    c.stroke();
    c.restore();
  }
  tex.t.needsUpdate = true;
}
function drawTab(tex, info, mask = null) {
  const { c, el } = tex;
  const f = fonts();
  c.fillStyle = mask ? mask.bg : info.bad ? "#a93512" : "#2f3d46";
  c.fillRect(0, 0, el.width, el.height);
  c.fillStyle = mask ? mask.ink : "#f3f6f7";
  c.textAlign = "center";
  c.textBaseline = "middle";
  c.font = `500 ${el.height * 0.39}px ${f.mono}`;
  c.fillText(info.text, el.width / 2, el.height * 0.53);
  tex.t.needsUpdate = true;
}
async function main(p, onLost) {
  const stage = await createStage({ canvas, host, soft: p.soft, backend: p.backend, fov: 22, onResize: fit, onFrame, onLost });
  await yieldFrame();
  const { scene, camera } = stage;
  const cam = { x: 0, yaw: 0, pitch: 0, px: 0 };
  const view = { x: 0, yaw: 0, pitch: 0, px: 0, dist: 20, narrow: false };
  const rack = new THREE.Group();
  scene.add(rack);
  let state = window.__twBench; // read again at the start, once changes are listened for
  let sel = 1;
  let inspect = null;
  let held = null;
  let preview = -1;
  let mode = "flat";
  // Every visible part: its mesh, its flat material(s), and how to build the scanned one(s).
  const skins = [];
  const skin = (mesh, make, name) => { skins.push({ mesh, flat: mesh.material, make, scan: null, name }); return mesh; };
  // Fixed parts. Several blocks share one shape. The flat look keeps the computed ones.
  const shapes = { flat: hardwareShapes(THREE), scan: null };
  const part = (name, material, make) => skin(new THREE.Mesh(shapes.flat[name], material), make, name);
  const TONES = ["#eef1f0", "#e7ecee", "#edefeb", "#e6eaeb"];

  // ---------- rail ----------
  const railLen = 4 * W + D * 0.4 + FOIL_W + 1.5;
  const x0 = -(4 * W + D * 0.4 + FOIL_W) / 2;
  const rail = part("rail", steel(), (S) => S.part("steel", { turn: true }));
  rail.position.set(x0 + railLen - 0.62, 0, 0);
  rail.castShadow = rail.receiveShadow = true;
  stage.footprint(x0 - 0.62 + railLen / 2, railLen / 2);
  rack.add(rail);
  const stop = part("stop", brass({ roughness: 0.4 }), (S) => S.part("brass", { shift: [0.3, 0.1] }));
  stop.position.set(x0 - 0.145, 0.09, -0.23);
  stop.castShadow = true;
  rack.add(stop);
  for (const sx of [x0 + 0.1, x0 + (railLen - 1.24) / 2, x0 + railLen - 1.34]) {
    const screw = part("screw", brass({ color: 0x8c979d, roughness: 0.5 }), (S) => S.part("steel", { shift: [sx, 0.4] }));
    screw.position.set(sx, 0.052, 0.424);
    screw.rotation.x = Math.PI / 2;
    rack.add(screw);
  }

  // ---------- blocks ----------
  const pickable = [];
  function makeBlock(id, foil = false) {
    const w = foil ? FOIL_W : W;
    const tex = canvasTexture(Math.round((w + D) * PX), Math.round(H * PX));
    tex.t.repeat.set(1 / (w + D), 1 / H);
    const front = glaze(foil ? { map: tex.t, roughness: 0.5 } : { map: tex.t });
    const back = glaze(foil ? { color: 0x43525c } : { color: 0xe4e9ea });
    const side = foil ? steel({ color: 0x7c8b94, roughness: 0.38 }) : brass();
    const shift = [((id * 0.37) % 1) + 0.05, (id * 0.61) % 1];
    const b = {
      id, foil, w, tex, mask: null, live: { red: uniform(0), sig: uniform(0), tab: uniform(0) }, tone: TONES[id] || TONES[0], g: new THREE.Group(),
      leftT: FLAT.slice(), rightT: FLAT.slice(), left: FLAT.slice(), right: FLAT.slice(), cut: 1,
      p: { x: 0, y: 0, z: 0, rx: 0, ry: 0, rz: 0 }, t: { x: 0, y: 0.095, z: 0, rx: 0, ry: 0, rz: 0 }, placed: false, seated: true,
      red: 0, redT: 0, side, sig: 0, sigT: 0, tab: 0, tabT: 0,
    };
    b.body = new THREE.Mesh(bodyGeometry(b.left, b.right, w), [front, back, side]);
    b.body.castShadow = b.body.receiveShadow = true;
    b.body.userData = { b, role: "block" };
    skin(b.body, (S) => {
      b.mask = canvasTexture(tex.el.width, tex.el.height);
      b.mask.t.colorSpace = THREE.NoColorSpace;
      b.mask.t.repeat.copy(tex.t.repeat);
      const kind = foil ? "slate" : "glaze";
      const front2 = S.part(kind, { shift, ink: b.mask.t, inks: INKS[foil ? "foil" : "face"], inkRoughness: foil ? 0.7 : 0.58 });
      return [front2, S.part(kind, { shift: [shift[0] + 0.4, shift[1]] }), foil ? S.part("slate", { shift: [0.2, 0.7] }) : S.part("brass", { shift, red: b.live.red })];
    });
    b.g.add(b.body);
    pickable.push(b.body);
    if (!foil) {
      b.sigTex = canvasTexture(256, 256);
      const cap = flat.plain({ map: b.sigTex.t, metalness: 0.85, roughness: 0.36 });
      const rim = brass({ roughness: 0.3 });
      const geo = new THREE.CylinderGeometry(0.17, 0.17, 0.2, 48);
      geo.rotateX(Math.PI / 2);
      b.signet = skin(new THREE.Mesh(geo, [rim, cap, rim]), (S) => {
        b.sigMask = canvasTexture(256, 256);
        b.sigMask.t.colorSpace = THREE.NoColorSpace;
        const look = { repeat: 0.36 }; // a cylinder's own coordinates run 0..1 across 0.34
        const side2 = S.part("brass", { shift, red: b.live.sig, look });
        return [side2, S.part("brass", { shift, red: b.live.sig, look, ink: b.sigMask.t, inks: [0x2a1b07, 0, 0], inkRoughness: 0.8 }), side2];
      });
      b.signet.position.set(W - 0.3, 0.29, Z / 2 - 0.07);
      b.signet.castShadow = true;
      b.signet.userData = { b, role: "block" };
      const well = skin(new THREE.Mesh(new THREE.RingGeometry(0.17, 0.195, 48), flat.plain({ color: 0x6f5a33, roughness: 0.8 })), (S) => S.part("brass", { tint: [0.16, 0.1, 0.04], look: { roughness: [0.6, 0.9] } }));
      well.position.set(W - 0.3, 0.29, Z / 2 + 0.002);
      b.tabTex = canvasTexture(760, 150);
      b.tabTex.t.repeat.set(1 / 1.12, 1 / 0.22);
      b.tabTex.t.offset.set(0, -0.14 / 0.22);
      b.tabMesh = part("tab", [flat.plain({ map: b.tabTex.t, roughness: 0.32, metalness: 0.1 }), steel({ color: 0x3b4851, roughness: 0.4 })], (S) => {
        b.tabMask = canvasTexture(760, 150);
        b.tabMask.t.colorSpace = THREE.NoColorSpace;
        b.tabMask.t.repeat.copy(b.tabTex.t.repeat);
        b.tabMask.t.offset.copy(b.tabTex.t.offset);
        const tint = [0.1, 0.13, 0.155];
        return [S.part("steel", { shift, tint, red: b.live.tab, ink: b.tabMask.t, inks: [0xf3f6f7, 0, 0] }), S.part("steel", { shift, tint, red: b.live.tab })];
      });
      b.tabMesh.castShadow = true;
      b.tabMesh.userData = { b, role: "block" };
      b.g.add(b.signet, well, b.tabMesh);
      pickable.push(b.signet, b.tabMesh);
    }
    if (id === 1) {
      b.knob = new THREE.Group();
      const grip = part("grip", brass({ roughness: 0.3 }), (S) => S.part("brass", { shift: [0.15, 0.55] }));
      const face = part("dial", brass({ roughness: 0.46, color: 0xecca8c }), (S) => S.part("brass", { tint: [0.86, 0.65, 0.34], look: { roughness: [0.24, 0.52] } }));
      face.rotation.x = Math.PI / 2;
      face.position.z = 0.16;
      const mark = part("mark", flat.plain({ color: 0x1c262c, roughness: 0.6 }), (S) => S.part("steel", { tint: [0.05, 0.06, 0.07] }));
      mark.position.set(0, 0.105, 0.178);
      b.knob.add(grip, face, mark);
      b.knob.position.set(D + 0.4, 0.34, Z / 2 + 0.004);
      b.knob.traverse((m) => { if (m.isMesh) { m.castShadow = true; m.receiveShadow = true; m.userData = { b, role: "knob" }; pickable.push(m); } });
      b.g.add(b.knob);
    }
    if (id === 2) {
      const base = part("leverPlate", steel({ color: 0x3f4d56 }), (S) => S.part("steel", { tint: [0.2, 0.235, 0.26] }));
      base.position.set(D + 0.18, 0.18, Z / 2);
      b.lever = new THREE.Group();
      const arm = part("leverArm", brass(), (S) => S.part("brass"));
      arm.position.z = 0.11;
      arm.rotation.x = Math.PI / 2;
      const knob = part("leverKnob", glaze({ color: 0xf2f4f3, roughness: 0.25 }), (S) => S.part("glaze"));
      knob.position.z = 0.235;
      b.lever.add(arm, knob);
      b.lever.position.set(D + 0.39, 0.3, Z / 2 + 0.03);
      b.leverA = 0;
      for (const m of [base, arm, knob]) { m.castShadow = true; m.userData = { b, role: "lever" }; pickable.push(m); }
      b.g.add(base, b.lever);
    }
    rack.add(b.g);
    return b;
  }
  const blocks = [0, 1, 2, 3].map((id) => makeBlock(id));
  const foil = makeBlock(9, true);
  await yieldFrame();

  // ---------- layout ----------
  const onRail = () => state.rail.filter((id) => id !== held?.b.id);
  function order() {
    const ids = onRail();
    if (held && preview >= 0) ids.splice(preview, 0, held.b.id);
    return ids.map((id) => blocks[id]);
  }
  function layout() {
    const row = order();
    let x = x0;
    let prev = null;
    for (const b of [...row, foil]) {
      if (prev) x += clearance(prev.rightT, b.leftT) * D + (mates(prev.rightT, b.leftT) ? 0 : 0.035);
      b.t.x = x;
      b.t.y = 0.095;
      b.t.z = 0;
      b.t.rx = b.t.ry = b.t.rz = 0;
      b.off = false;
      x += b.w;
      prev = b;
    }
    blocks.filter((b) => !state.rail.includes(b.id) && b !== held?.b).forEach((b) => {
      b.off = true;
      Object.assign(b.t, { x: x0 + b.id * (W + 0.16) + 0.1, y: 0.03, z: view.narrow ? 1.7 : 2.2, rx: -1.26, ry: 0, rz: b.id % 2 ? -0.05 : 0.04 });
    });
    if (inspect !== null) {
      const b = blocks[inspect];
      Object.assign(b.t, { x: view.x - W / 2 - 0.15, y: 0.42, z: 2.3, rx: 0.05, ry: -0.5, rz: 0 });
    }
  }
  function apply(next) {
    state = next;
    const byId = new Map(next.blocks.map((b) => [b.id, b]));
    for (const b of blocks) {
      const info = byId.get(b.id);
      const r = digits(info.digest);
      if (r.some((v, i) => v !== b.rightT[i])) {
        b.from = b.right.slice();
        b.rightT = r;
        b.cut = 0;
        if (b.placed) play("cut");
      }
      const l = digits(info.prev);
      if (l.some((v, i) => v !== b.leftT[i])) {
        b.fromL = b.left.slice();
        b.leftT = l;
        b.cut = 0;
      }
      b.info = info;
      b.redT = info.hashOk === false ? 1 : 0;
      b.sigT = info.sigOk === false ? 1 : 0;
      b.tabT = info.tokenBad ? 1 : 0;
    }
    foil.leftT = digits(next.checkpoint.head);
    if (foil.leftT.some((v, i) => v !== foil.left[i])) { foil.fromL = foil.left.slice(); foil.cut = 0; }
    foil.info = { prev: next.checkpoint.head };
    const row = state.rail.map((id) => blocks[id]);
    [...row, foil].forEach((b, i) => {
      const before = i ? row[i - 1] : null;
      b.leftOff = b.leftT.map((v, k) => (before ? before.rightT[k] !== v : b !== foil && v !== 0));
      if (before) before.rightOff = before.rightT.map((v, k) => b.leftT[k] !== v);
    });
    for (const b of blocks) if (!state.rail.includes(b.id)) b.leftOff = b.rightOff = null;
    draw();
    layout();
    showReadout();
    stage.wake(400);
  }
  // Redraws the lettering for the materials in use; the other set is redrawn when it is chosen.
  function draw() {
    const m = mode === "scan" ? MASK : null;
    for (const b of [...blocks, foil]) {
      if (!b.info) continue;
      drawFace(m ? b.mask : b.tex, b, b.info, m);
      if (b.foil) continue;
      drawSignet(m ? b.sigMask : b.sigTex, b.info.sig, b.info.sigOk === false, m);
      drawTab(m ? b.tabMask : b.tabTex, { text: b.info.tab, bad: b.info.tokenBad }, m);
    }
  }
  function showReadout() {
    const b = state.blocks[sel];
    if (!b || !readout) return;
    readout.dataset.state = b.digest === b.stored ? "ok" : "fail";
    readout.querySelector("[data-r=seq]").textContent = fmt(B.record, { seq: b.seq });
    readout.querySelector("[data-r=now]").textContent = b.digest;
    readout.querySelector("[data-r=stored]").textContent = b.stored;
  }

  // ---------- camera ----------
  function fit(size, c) {
    view.narrow = size.w < 760;
    const span = view.narrow ? 2.95 : railLen + 0.75;
    const half = Math.tan((c.fov * Math.PI) / 360);
    view.dist = Math.min(34, span / (2 * half * c.aspect));
    // Never let the vertical field drop below what a lifted block needs.
    view.dist = Math.max(view.dist, 3.3 / (2 * half));
    if (view.narrow) focus(sel);
    else view.x = 0;
    layout();
  }
  function focus(i) {
    if (view.narrow) view.x = i >= 4 ? foil.t.x + 0.6 : blocks[i].t.x + W / 2 + 0.1;
  }
  function placeCamera() {
    const yaw = cam.yaw + cam.px * 0.05;
    const pitch = 0.16 + cam.pitch;
    // Turned sideways, the near end of the rail comes closer: step back so it stays in view.
    const dist = view.dist * (view.narrow ? 1 : 1 + 1.1 * Math.abs(cam.yaw));
    const ty = view.narrow ? 0.62 : 0.66;
    camera.position.set(cam.x + Math.sin(yaw) * Math.cos(pitch) * dist, ty + Math.sin(pitch) * dist, Math.cos(yaw) * Math.cos(pitch) * dist);
    camera.lookAt(cam.x, ty, 0);
    stage.key.position.set(cam.x - 5.5, 9, 7);
    stage.key.target.position.set(cam.x, 0, 0);
  }
  {
    const s = stage.key.shadow.camera;
    s.left = -7; s.right = 7; s.top = 5; s.bottom = -5; s.near = 1; s.far = 26;
    s.updateProjectionMatrix();
  }

  // ---------- frame ----------
  function onFrame(dt) {
    let moving = false;
    const m = (v) => { moving = v || moving; };
    m(ease(cam, "x", view.x, 7, dt));
    m(ease(cam, "yaw", view.yaw, 9, dt));
    m(ease(cam, "pitch", view.pitch, 9, dt));
    m(ease(cam, "px", view.px, 4, dt, 0.004));
    placeCamera();
    for (const b of [...blocks, foil]) {
      const isHeld = held?.b === b;
      const rate = isHeld ? 22 : 10;
      const aligned = Math.abs(b.p.x - b.t.x) < 0.05 && Math.abs(b.p.y - b.t.y) < 0.12;
      const push = !isHeld && !b.off && inspect !== b.id && !aligned && b.p.z > 0.55;
      m(ease(b.p, "x", b.t.x, rate, dt));
      m(ease(b.p, "y", push ? Math.max(b.t.y, 0.2) : b.t.y, rate, dt));
      m(ease(b.p, "z", push ? 0.62 : b.t.z, push ? 12 : isHeld ? 18 : 13, dt));
      for (const k of ["rx", "ry", "rz"]) m(ease(b.p, k, b.t[k], isHeld ? 12 : 11, dt));
      if (!b.seated && !isHeld && !b.off && inspect !== b.id && b.p.z < 0.02 && Math.abs(b.p.x - b.t.x) < 0.02) {
        b.seated = true;
        const row = [...state.rail.map((id) => blocks[id]), foil];
        const i = row.indexOf(b);
        const ok = (i < 1 || mates(row[i - 1].rightT, b.leftT)) && (i > row.length - 2 || mates(b.rightT, row[i + 1].leftT));
        play(ok ? "seat" : "jam");
      }
      b.g.position.set(b.p.x, b.p.y, b.p.z);
      b.g.rotation.set(b.p.rx, b.p.ry, b.p.rz);
      if (b.cut < 1) {
        b.cut = stage.still() ? 1 : Math.min(1, b.cut + dt / 0.55);
        const k = 1 - (1 - b.cut) ** 3;
        if (b.from) b.right = b.from.map((v, i) => v + (b.rightT[i] - v) * k);
        if (b.fromL) b.left = b.fromL.map((v, i) => v + (b.leftT[i] - v) * k);
        b.body.geometry.dispose();
        b.body.geometry = bodyGeometry(b.left, b.right, b.w);
        if (b.cut === 1) b.from = b.fromL = null;
        moving = true;
      }
      if (b.foil) continue;
      m(ease(b, "red", b.redT, 8, dt));
      b.live.red.value = b.red;
      b.side.color.copy(BRASS).lerp(RED, b.red);
      b.side.metalness = 1 - 0.75 * b.red;
      m(ease(b, "sig", b.sigT, 9, dt));
      b.live.sig.value = b.sig;
      b.signet.position.z = Z / 2 - 0.07 + b.sig * 0.24;
      b.signet.rotation.set(-0.28 * b.sig, 0.34 * b.sig, 0);
      m(ease(b, "tab", b.tabT, 9, dt));
      b.live.tab.value = b.tab;
      b.tabMesh.position.set(0.55, H - 0.14 + b.tab * 0.19, -0.03);
      b.tabMesh.rotation.z = b.tab * 0.07;
      if (b.knob) b.knob.rotation.z = -Number(b.info?.value || 0) * 0.21;
      if (b.lever) {
        m(ease(b, "leverA", b.info?.flag ? 1 : 0, 13, dt));
        b.lever.rotation.y = (b.leverA * 2 - 1) * 0.62;
      }
    }
    return moving || Boolean(held);
  }

  // ---------- hands ----------
  const ray = new THREE.Raycaster();
  const ndc = new THREE.Vector2();
  const plane = new THREE.Plane(new THREE.Vector3(0, 0, 1), 0);
  const hitPoint = new THREE.Vector3();
  const aim = (e) => {
    const r = canvas.getBoundingClientRect();
    ndc.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
    ray.setFromCamera(ndc, camera);
  };
  const pick = (e) => {
    aim(e);
    return ray.intersectObjects(pickable, false)[0] || null;
  };
  const onPlane = (z) => { plane.constant = -z; return ray.ray.intersectPlane(plane, hitPoint); };
  const arrival = document.getElementById("edit-arrival");
  let down = null;

  canvas.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    const h = pick(e);
    const role = h?.object.userData.role;
    const b = h?.object.userData.b;
    down = { x: e.clientX, y: e.clientY, lx: e.clientX, ly: e.clientY, role: b?.foil ? "foil" : role, b, moved: false, point: h?.point.clone(), yaw: view.yaw, pitch: view.pitch, vx: view.x, value: Number(arrival.value) || 0 };
    canvas.setPointerCapture(e.pointerId);
    if (b && !b.foil) select(b.id, false);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!down) {
      const h = pick(e);
      const role = h?.object.userData.role;
      canvas.dataset.cursor = role === "knob" ? "turn" : role === "lever" ? "press" : h ? (h.object.userData.b.foil ? "" : "grab") : "orbit";
      if (e.pointerType === "mouse" && !stage.still()) { view.px = ndc.x; stage.wake(); }
      return;
    }
    const dx = e.clientX - down.x;
    const dy = e.clientY - down.y;
    if (!down.moved && Math.hypot(dx, dy) < 5) return;
    if (!down.moved) {
      down.moved = true;
      if (down.role === "block" && inspect === null) pickUp(e);
    }
    if (held) carry(e);
    else if (down.role === "knob") {
      const v = Math.max(0, Math.min(600, Math.round((down.value + (dx - dy) * 0.05) * 10) / 10));
      if (!arrival.disabled && Number(arrival.value) !== v) {
        arrival.value = v;
        arrival.dispatchEvent(new Event("input", { bubbles: true }));
        play("tick");
      }
    } else if (view.narrow && inspect === null) {
      view.x = Math.max(blocks[0].t.x + W / 2, Math.min(foil.t.x + 0.6, down.vx - dx * 0.0085));
    } else {
      view.yaw = Math.max(-0.75, Math.min(0.75, down.yaw - dx * 0.0045));
      view.pitch = Math.max(-0.12, Math.min(0.55, down.pitch + dy * 0.004));
    }
    canvas.dataset.cursor = held ? "grabbing" : down.role === "knob" ? "turn" : "orbiting";
    stage.wake();
  });
  const release = (e) => {
    if (!down) return;
    const d = down;
    down = null;
    if (held) drop();
    else if (!d.moved && e.type !== "pointercancel") tap(d);
    else if (view.narrow && d.role !== "knob") {
      const list = [...blocks.map((b) => b.t.x + W / 2), foil.t.x + 0.6];
      const i = list.reduce((best, x, k) => (Math.abs(x - view.x) < Math.abs(list[best] - view.x) ? k : best), 0);
      if (i < 4) select(i); else view.x = list[4];
    }
    canvas.dataset.cursor = "";
    stage.wake();
  };
  canvas.addEventListener("pointerup", release);
  canvas.addEventListener("pointercancel", release);

  function pickUp(e) {
    const b = down.b;
    aim(e);
    onPlane(0.95);
    held = { b, ox: b.p.x - (down.point?.x ?? hitPoint.x), oy: b.p.y - (down.point?.y ?? hitPoint.y), wasRail: state.rail.includes(b.id) };
    b.seated = false;
    b.off = false;
    preview = state.rail.indexOf(b.id);
    play("lift");
  }
  function carry(e) {
    aim(e);
    if (!onPlane(0.95)) return;
    const b = held.b;
    const x = hitPoint.x + held.ox;
    const y = Math.max(0.05, hitPoint.y + held.oy);
    const v = x - b.p.x;
    const over = y < 1.05 && y > -0.2 && hitPoint.y > 0.05;
    const rest = onRail().map((id) => blocks[id]);
    const next = over ? rest.filter((o) => o.p.x + W / 2 < x + W / 2).length : -1;
    if (next !== preview) { preview = next; layout(); }
    Object.assign(b.t, { x, y, z: 0.95, rx: 0.08, ry: Math.max(-0.4, Math.min(0.4, v * 0.5)), rz: Math.max(-0.2, Math.min(0.2, -v * 0.16)) });
  }
  function drop() {
    const { b, wasRail } = held;
    const at = preview;
    held = null;
    preview = -1;
    if (at >= 0) {
      if (wasRail && state.rail.indexOf(b.id) === at) layout();
      else command({ type: "place", id: b.id, index: at });
    } else if (wasRail) {
      if (state.rail.length < 2) layout();
      else command({ type: "remove", id: b.id });
    } else layout();
  }
  function tap(d) {
    if (d.role === "lever") { document.getElementById("edit-restraint").click(); play("lever"); return; }
    if (d.role === "knob") { arrival.focus({ preventScroll: true }); return; }
    if (inspect !== null) { closeUp(null); return; }
    if (d.role === "block") closeUp(d.b.id);
  }
  function closeUp(id) {
    if (inspect !== null) blocks[inspect].seated = false;
    inspect = id;
    if (id !== null) { blocks[id].seated = false; play("lift"); }
    layout();
    stage.wake();
  }
  function select(i, pan = true) {
    sel = i;
    if (pan) focus(i);
    showReadout();
    stage.wake();
  }

  // Keyboard: arrows choose a record, Enter brings it close, Space takes it out or puts it back.
  canvas.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") select((sel + (e.key === "ArrowRight" ? 1 : 3)) % 4);
    else if (e.key === "Enter") closeUp(inspect === sel ? null : sel);
    else if (e.key === "Escape" && inspect !== null) closeUp(null);
    else if (e.key === " ") command({ type: state.rail.includes(sel) ? "remove" : "place", id: sel });
    else return;
    e.preventDefault();
  });
  document.getElementById("bench-prev")?.addEventListener("click", () => select((sel + 3) % 4));
  document.getElementById("bench-next")?.addEventListener("click", () => select((sel + 1) % 4));
  document.getElementById("bench-reset-view")?.addEventListener("click", () => {
    view.yaw = view.pitch = 0;
    if (inspect !== null) closeUp(null);
    stage.wake();
  });

  // ---------- start ----------
  document.addEventListener("tw:bench", (e) => {
    const before = state.rail;
    for (const id of e.detail.rail) if (!before.includes(id) || before.indexOf(id) !== e.detail.rail.indexOf(id)) blocks[id].seated = false;
    apply(e.detail);
  });
  apply(window.__twBench); // no change made while the renderer and the parts were built is lost
  await yieldFrame();
  await stage.compileInitial();
  stage.begin();
  layout();
  for (const b of [...blocks, foil]) {
    b.from = null; b.fromL = null; b.right = b.rightT.slice(); b.left = b.leftT.slice();
    // The records arrive a little apart and close up once.
    Object.assign(b.p, b.t);
    if (!stage.still()) { b.p.x += (b.foil ? 5 : b.id + 0.4) * 0.34; b.seated = false; }
    b.placed = true;
  }
  cam.x = view.x;
  host.dataset.renderer = p.soft ? "soft" : "gpu";
  host.dataset.backend = p.backend;

  // ---------- materials ----------
  function setMode(next) {
    if (next === "scan" && !shapes.scan) return false;
    mode = next;
    host.dataset.mode = next;
    for (const s of skins) {
      s.mesh.material = s[next];
      if (s.name) s.mesh.geometry = shapes[next][s.name];
    }
    draw();
    stage.setMode(next);
    stage.wake(200);
    return true;
  }
  // Fetches the scans, builds the second set of materials and compiles it before it is first shown.
  async function prepareScans(manifest) {
    const { textures, sky, parts } = await loadScans(stage.renderer, manifest);
    await yieldFrame();
    const env = stage.environmentFrom(sky);
    sky.dispose();
    await yieldFrame();
    const S = scanSet(manifest, textures, env);
    stage.onScanLight(S.setIntensity);
    for (const s of skins) s.scan = s.make(S);
    await yieldFrame();
    await stage.compile(skins.map((s) => ({ mesh: s.mesh, material: s.scan, geometry: s.name && parts[s.name] })));
    shapes.scan = parts;
  }
  // Read by the page checks: loop state and settled positions.
  window.__twBenchDebug = () => ({ running: stage.running(), x: blocks.map((b) => +b.p.x.toFixed(4)), foil: +foil.p.x.toFixed(4), rail: state.rail, inspect,
    mode, screen: (id, dx = 0.9, dy = 0.75) => {
      const v = new THREE.Vector3(dx, dy, Z / 2).applyMatrix4(blocks[id].g.matrixWorld).project(camera);
      const r = canvas.getBoundingClientRect();
      return [r.left + ((v.x + 1) / 2) * r.width, r.top + ((1 - v.y) / 2) * r.height];
    } });
  await stage.first;
  return { setMode, prepareScans };
}

// Opens the bench once verifier.js has published the ledger. Resolves when the first frame is drawn.
export async function open({ gpu, onLost }) {
  const f = fonts();
  const sample = Object.values(S.types).join("") + S.checkpoint;
  try {
    await Promise.race([
      Promise.all([document.fonts.load(`${f.dw} 40px ${f.display}`, sample + "0123456789"), document.fonts.load(`450 20px ${f.sans}`, sample), document.fonts.load(`500 20px ${f.mono}`, "0123456789abcdef")]),
      new Promise((r) => setTimeout(r, 2500)),
    ]);
  } catch { /* system faces will do */ }
  return main(gpu, onLost);
}
