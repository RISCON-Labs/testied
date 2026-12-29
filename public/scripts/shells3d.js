// The renewal shells: one ledger inside three layers of time stamps, cut open along their length.
// Each layer is one entry of the published RFC 4998 record. Drag sideways to pull them apart.
import { THREE, brass, createStage, ease, finishLoader, glaze, probe, steel } from "/scripts/gl-kit.js";

const OPEN = Math.PI * 1.36; // how much of each tube is left after the cut
const START = -Math.PI * 0.11;

function tube(r0, r1, len) {
  const lip = Math.min(0.05, (r1 - r0) * 0.4);
  const pts = [[r0, 0], [r1 - lip, 0], [r1, lip], [r1, len - lip], [r1 - lip, len], [r0, len], [r0, 0]].map(([x, y]) => new THREE.Vector2(x, y));
  const g = new THREE.LatheGeometry(pts, 96, START, OPEN);
  g.computeVertexNormals();
  g.rotateZ(-Math.PI / 2);
  return g;
}
function cutFace(r0, r1, len, angle) {
  const g = new THREE.PlaneGeometry(len, r1 - r0);
  g.translate(len / 2, (r0 + r1) / 2, 0);
  // Lathe angle 0 points along +z; after the turn onto the x axis it becomes the same direction here.
  g.rotateX(Math.PI / 2 - angle + Math.PI);
  return g;
}
function engraving(lines, bg, ink, r, len) {
  const el = document.createElement("canvas");
  el.width = 2048;
  el.height = Math.round((2048 * (r * OPEN)) / len);
  const c = el.getContext("2d");
  const css = getComputedStyle(document.documentElement);
  c.fillStyle = bg;
  c.fillRect(0, 0, el.width, el.height);
  c.fillStyle = ink;
  c.textBaseline = "middle";
  const u = 2048 / len;
  const mid = el.height * 0.5;
  c.font = `${css.getPropertyValue("--display-weight") || 400} ${0.27 * u}px ${css.getPropertyValue("--display")}`;
  c.fillText(lines[0], 0.24 * u, mid - 0.16 * u);
  c.font = `500 ${0.135 * u}px ${css.getPropertyValue("--mono")}`;
  c.fillText(lines[1], 0.24 * u, mid + 0.12 * u);
  c.globalAlpha = 0.55;
  c.font = `400 ${0.1 * u}px ${css.getPropertyValue("--mono")}`;
  const row = (lines[2] + "  ").repeat(4);
  for (let y = 0.1 * u; y < el.height; y += 0.17 * u) if (Math.abs(y - mid) > 0.42 * u) c.fillText(row, 0.24 * u, y);
  const t = new THREE.CanvasTexture(el);
  t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = 8;
  return t;
}

export function mountShells({ host, canvas, layers, onPull }) {
  const p = probe();
  const none = { setPull() {}, setExpired() {}, select() {} };
  if (!p.ok) { finishLoader(host, "nogl"); return none; }
  const view = { yaw: -0.42, pitch: 0.24, pull: 0.34 };
  const cam = { yaw: -0.42, pitch: 0.24, pull: 0 };
  let picked = -1;
  let dist = 12;
  let stage;
  try {
    stage = createStage({ canvas, host, soft: p.soft, fov: 24, onResize(size, c) {
      const half = Math.tan((c.fov * Math.PI) / 360);
      dist = Math.max(8.4 / (2 * half * c.aspect), 3.4 / (2 * half));
    }, onFrame });
  } catch { finishLoader(host, "nogl"); return none; }
  const { scene, camera } = stage;
  const root = new THREE.Group();
  root.position.y = 1.32;
  scene.add(root);

  // Core: the ledger file itself. Then one tube per time stamp, inside out.
  const spec = [
    { r0: 0, r1: 0.34, len: 4.5, bg: "#eef1f0", ink: "#1c262c", tint: 0xeef1f0 },
    { r0: 0.38, r1: 0.58, len: 3.9, bg: "#8d9ea9", ink: "#141c21", tint: 0x8d9ea9 },
    { r0: 0.62, r1: 0.84, len: 3.3, bg: "#c9d4da", ink: "#1c262c", tint: 0xc9d4da },
    { r0: 0.88, r1: 1.12, len: 2.7, bg: "#43525c", ink: "#eef3f5", tint: 0x43525c },
  ];
  const shells = spec.map((s, i) => {
    const l = layers[i];
    const g = new THREE.Group();
    const tex = engraving([l.name, l.when, l.digest], s.bg, s.ink, s.r1, s.len);
    const outer = glaze({ map: tex, roughness: 0.44 });
    const cut = brass({ roughness: 0.5, metalness: 0.55 });
    let mesh;
    if (i === 0) {
      const geo = new THREE.CylinderGeometry(s.r1, s.r1, s.len, 96, 1, false);
      geo.rotateZ(-Math.PI / 2);
      geo.translate(s.len / 2, 0, 0);
      tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
      tex.center.set(0.5, 0.5);
      tex.rotation = Math.PI / 2;
      tex.repeat.set((Math.PI * 2) / OPEN, 1);
      mesh = new THREE.Mesh(geo, [outer, cut, cut]);
      const cap = new THREE.Mesh(new THREE.CylinderGeometry(s.r1 + 0.05, s.r1 + 0.05, 0.12, 64), brass());
      cap.rotation.z = Math.PI / 2;
      cap.position.x = -0.05;
      g.add(cap);
    } else {
      // The lathe runs u around and v along; turn the drawing so it reads along the tube.
      tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
      tex.center.set(0.5, 0.5);
      tex.rotation = Math.PI / 2;
      mesh = new THREE.Mesh(tube(s.r0, s.r1, s.len), outer);
      outer.side = THREE.DoubleSide;
      for (const a of [START, START + OPEN]) {
        const f = new THREE.Mesh(cutFace(s.r0, s.r1, s.len, a), cut);
        cut.side = THREE.DoubleSide;
        f.userData = { i };
        f.castShadow = true;
        g.add(f);
      }
    }
    mesh.castShadow = mesh.receiveShadow = true;
    mesh.userData = { i };
    g.add(mesh);
    root.add(g);
    return { g, outer, cut, tint: new THREE.Color(0xffffff), x: 0, dead: 0, deadT: 0, lift: 0, len: s.len };
  });
  // Two V-blocks carry the core so nothing floats.
  for (const x of [-1, 1]) {
    const v = new THREE.Shape();
    v.moveTo(-0.62, 0); v.lineTo(0.62, 0); v.lineTo(0.5, 0.3); v.lineTo(0, 0.06); v.lineTo(-0.5, 0.3); v.lineTo(-0.62, 0);
    const mesh = new THREE.Mesh(new THREE.ExtrudeGeometry(v, { depth: 0.34, bevelEnabled: true, bevelSize: 0.012, bevelThickness: 0.012, bevelSegments: 2 }), steel());
    mesh.rotation.y = Math.PI / 2;
    mesh.position.set(x, 0, 0);
    mesh.castShadow = mesh.receiveShadow = true;
    scene.add(mesh);
  }

  function onFrame(dt) {
    let moving = false;
    const m = (v) => { moving = v || moving; };
    m(ease(cam, "yaw", view.yaw, 8, dt));
    m(ease(cam, "pitch", view.pitch, 8, dt));
    m(ease(cam, "pull", view.pull, 8, dt));
    shells.forEach((s, i) => {
      // Pulled apart, each layer slides clear of the one it covers.
      const closed = -2.25 + (4.5 - s.len) * 0.62;
      const open = [-3.9, -2.55, -0.55, 1.35][i];
      s.g.position.x = closed + (open - closed) * cam.pull;
      m(ease(s, "lift", picked === i ? 1 : 0, 9, dt));
      s.g.position.y = s.lift * 0.09;
      m(ease(s, "dead", s.deadT, 7, dt));
      s.outer.color.setScalar(1 - 0.28 * s.dead);
      s.outer.clearcoat = 0.75 * (1 - s.dead);
      s.outer.roughness = 0.44 + 0.56 * s.dead;
      s.cut.metalness = 0.55 * (1 - s.dead);
      s.cut.color.set(0xd9ae62).lerp(new THREE.Color(0x8c8f8f), s.dead);
    });
    camera.position.set(Math.sin(cam.yaw) * Math.cos(cam.pitch) * dist, 1.25 + Math.sin(cam.pitch) * dist, Math.cos(cam.yaw) * Math.cos(cam.pitch) * dist);
    camera.lookAt(0, 1.18, 0);
    return moving;
  }
  {
    const c = stage.key.shadow.camera;
    c.left = -6; c.right = 6; c.top = 5; c.bottom = -4; c.near = 1; c.far = 26;
    c.updateProjectionMatrix();
  }

  const ray = new THREE.Raycaster();
  const ndc = new THREE.Vector2();
  const hit = (e) => {
    const r = canvas.getBoundingClientRect();
    ndc.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
    ray.setFromCamera(ndc, camera);
    return ray.intersectObjects(root.children, true).find((h) => h.object.userData.i !== undefined);
  };
  let down = null;
  canvas.addEventListener("pointerdown", (e) => {
    const h = hit(e);
    down = { x: e.clientX, y: e.clientY, i: h ? h.object.userData.i : -1, pull: view.pull, yaw: view.yaw, pitch: view.pitch, moved: false };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!down) {
      canvas.dataset.cursor = hit(e) ? "pull" : "orbit";
      return;
    }
    const dx = e.clientX - down.x;
    const dy = e.clientY - down.y;
    if (Math.hypot(dx, dy) > 5) down.moved = true;
    if (!down.moved) return;
    if (down.i >= 0) {
      // Pulling the core goes left, everything around it goes right.
      const dir = down.i === 0 ? -1 : 1;
      view.pull = Math.max(0, Math.min(1, down.pull + (dir * dx) / (canvas.clientWidth * 0.38)));
      onPull(view.pull, null);
    } else {
      view.yaw = Math.max(-1.1, Math.min(1.1, down.yaw - dx * 0.005));
      view.pitch = Math.max(0.05, Math.min(0.8, down.pitch + dy * 0.004));
    }
    stage.wake();
  });
  const up = () => {
    if (down && !down.moved && down.i >= 0) onPull(view.pull, down.i);
    down = null;
  };
  canvas.addEventListener("pointerup", up);
  canvas.addEventListener("pointercancel", () => { down = null; });

  stage.begin();
  stage.first.then(() => finishLoader(host, "ready"));
  window.__twShellsDebug = () => ({ running: stage.running(), pull: +cam.pull.toFixed(3), dead: shells.map((s) => s.deadT) });
  return {
    setPull(v) { view.pull = v; stage.wake(); },
    setExpired(list) { shells.forEach((s, i) => { s.deadT = list[i] ? 1 : 0; }); stage.wake(); },
    select(i) { picked = i; stage.wake(); },
  };
}
