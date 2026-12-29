// Same stage as public/scripts/gl-kit.js, drawn with WebGPURenderer: WebGPU where the browser has it,
// its WebGL2 backend otherwise. Every surface exists twice, "flat" (constant materials lit by the
// painted studio of gl-kit.js) and "scan" (scanned maps lit by the photographed studio).
import * as THREE from "three/webgpu";
import { abs, exp, length, max, positionWorld, uniform, vec2 } from "three/tsl";
import { flat } from "./surfaces.js";

export { THREE };
const reduced = matchMedia("(prefers-reduced-motion: reduce)");

// The painted studio of gl-kit.js, box for box.
function studio() {
  const s = new THREE.Scene();
  const box = (w, h, x, y, z, v) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: new THREE.Color(v, v, v * 1.02), side: THREE.DoubleSide }));
    m.position.set(x, y, z);
    m.lookAt(0, 0, 0);
    s.add(m);
  };
  s.add(new THREE.Mesh(new THREE.SphereGeometry(40, 24, 12), new THREE.MeshBasicMaterial({ color: 0x7d8a93, side: THREE.BackSide })));
  box(22, 9, -10, 16, 9, 5.2);
  box(7, 18, 20, 6, 6, 3.1);
  box(4, 20, -21, 3, 4, 2.2);
  box(34, 5, 0, -14, 12, 0.35);
  box(26, 8, 0, 9, -20, 1.5);
  box(60, 30, 0, 4, 32, 1.25);
  box(4, 16, -9, 6, 22, 4.2);
  box(2.4, 16, 7, 6, 23, 3);
  return s;
}

const LIGHT = {
  flat: { light: { exposure: 1.02, env: 0.82, key: 2.1, shadow: 0.26, tint: 0xffffff }, dark: { exposure: 0.86, env: 0.55, key: 1.7, shadow: 0.5, tint: 0xffffff } },
  scan: { light: { exposure: 1, env: 1.5, key: 1.75, shadow: 0.34, tint: 0xfffaf3, contact: 0.5 }, dark: { exposure: 0.92, env: 0.95, key: 1.6, shadow: 0.6, tint: 0xfff6ea, contact: 0.75 } },
};

export async function createStage({ canvas, host, soft, backend, fov = 24, onResize, onFrame, onLost }) {
  const renderer = new THREE.WebGPURenderer({ canvas, antialias: !soft, alpha: true, powerPreference: "high-performance", forceWebGL: backend !== "webgpu" });
  await renderer.init();
  renderer.setClearColor(0, 0);
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.shadowMap.enabled = !soft;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(fov, 1, 0.1, 80);
  const env = { flat: null, scan: null };
  {
    const pmrem = new THREE.PMREMGenerator(renderer);
    env.flat = pmrem.fromScene(studio(), 0.035).texture;
    pmrem.dispose();
  }
  flat.setEnvironment(env.flat);

  const key = new THREE.DirectionalLight(0xffffff, 2.1);
  key.position.set(-5.5, 9, 7);
  key.castShadow = !soft;
  key.shadow.mapSize.set(2048, 2048);
  key.shadow.radius = 5;
  key.shadow.bias = -0.0004;
  key.shadow.normalBias = 0.02;
  scene.add(key, key.target);
  // The bench itself is the page: only its shadows are drawn.
  const ground = new THREE.Mesh(new THREE.PlaneGeometry(60, 40), new THREE.ShadowMaterial({ opacity: 0.26, color: 0x12202a }));
  ground.rotation.x = -Math.PI / 2;
  ground.receiveShadow = true;
  scene.add(ground);

  // Light from all sides, as the photographed studio gives it, fades out where the rail meets the
  // bench. The falloff is computed from the distance to the rail's outline; the flat look has none.
  const foot = { x: uniform(0), half: uniform(1), strength: uniform(0) };
  const contact = new THREE.Mesh(new THREE.PlaneGeometry(60, 40), new THREE.MeshBasicNodeMaterial({ color: 0x0c161c, transparent: true, depthWrite: false }));
  {
    const away = length(max(abs(vec2(positionWorld.x.sub(foot.x), positionWorld.z)).sub(vec2(foot.half, 0.42)), 0));
    contact.material.opacityNode = exp(away.div(-0.07)).mul(0.45).add(exp(away.div(-0.55)).mul(0.55)).mul(foot.strength);
  }
  contact.rotation.x = -Math.PI / 2;
  contact.position.y = 0.002;
  contact.visible = false;
  scene.add(contact);

  let mode = "flat";
  let scanLight = () => {};
  const light = () => {
    const v = LIGHT[mode][document.documentElement.dataset.theme === "dark" ? "dark" : "light"];
    renderer.toneMappingExposure = v.exposure;
    if (mode === "flat") flat.setIntensity(v.env);
    else scanLight(v.env);
    key.intensity = v.key;
    key.color.set(v.tint);
    ground.material.opacity = v.shadow;
    contact.visible = mode === "scan";
    foot.strength.value = v.contact || 0;
    wake();
  };

  let raf = 0;
  let until = 0;
  let last = 0;
  let onScreen = true;
  let size = { w: 0, h: 0 };
  let dead = false;
  const still = () => soft || reduced.matches;
  let firstFrame;
  const first = new Promise((r) => { firstFrame = r; });

  function frame(now) {
    raf = 0;
    if (dead || !size.w) return;
    const dt = still() ? 10 : Math.min(0.05, (now - last) / 1000 || 0.016);
    last = now;
    const moving = onFrame(dt, now / 1000);
    renderer.render(scene, camera);
    if (firstFrame) { firstFrame(); firstFrame = null; }
    if (!still() && (moving || now < until)) schedule();
  }
  function schedule() {
    if (!raf && !dead && onScreen && !document.hidden) raf = requestAnimationFrame(frame);
  }
  function wake(ms = 120) {
    until = Math.max(until, performance.now() + ms);
    if (!raf) last = performance.now();
    schedule();
  }
  const resize = () => {
    const r = host.getBoundingClientRect();
    const w = Math.round(r.width);
    const h = Math.round(r.height);
    if (!w || !h || (w === size.w && h === size.h)) return;
    size = { w, h };
    renderer.setPixelRatio(soft ? 1 : Math.min(2, window.devicePixelRatio || 1));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    onResize?.(size, camera);
    camera.updateProjectionMatrix();
    wake();
  };
  function begin() {
    new ResizeObserver(resize).observe(host);
    new IntersectionObserver((es) => {
      onScreen = es.at(-1).isIntersecting;
      if (onScreen) wake();
    }, { rootMargin: "80px" }).observe(host);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) wake(); });
    document.addEventListener("tw:theme", light);
    light();
    resize();
  }
  // Builds the shaders of materials that are not on show yet, on stand-ins that are never drawn. The
  // bench keeps moving meanwhile, and the first frame with the new materials does not stall.
  async function compile(list) {
    const group = new THREE.Group();
    group.matrixWorldAutoUpdate = false;
    for (const { mesh, material, geometry } of [...list, { mesh: contact, material: contact.material }]) {
      const m = new THREE.Mesh(geometry || mesh.geometry, material);
      m.matrixAutoUpdate = m.matrixWorldAutoUpdate = m.frustumCulled = false;
      m.matrixWorld.copy(mesh.matrixWorld);
      m.castShadow = mesh.castShadow;
      m.receiveShadow = mesh.receiveShadow;
      group.add(m);
    }
    await renderer.compileAsync(group, camera, scene);
  }
  // Without its device the canvas stays blank, so the page has to know. three passes on a lost WebGL
  // context and most lost WebGPU devices, but not one that counts as destroyed. Nothing here destroys it.
  const lose = () => { if (dead) return; dead = true; onLost?.(); };
  renderer.onDeviceLost = lose;
  renderer.backend.device?.lost.then(lose);
  return {
    begin, renderer, scene, camera, key, ground, wake, first, still, compile,
    get size() { return size; },
    running: () => raf !== 0,
    setMode(next) { mode = next; light(); },
    onScanLight(fn) { scanLight = fn; },
    footprint(x, half) { foot.x.value = x; foot.half.value = half; },
    environmentFrom(texture) {
      const pmrem = new THREE.PMREMGenerator(renderer);
      const t = pmrem.fromEquirectangular(texture).texture;
      pmrem.dispose();
      return t;
    },
  };
}

// Critically damped follow. Returns true while it is still travelling.
export function ease(obj, prop, target, rate, dt, eps = 0.0008) {
  const d = target - obj[prop];
  if (Math.abs(d) < eps) { obj[prop] = target; return false; }
  obj[prop] += d * (1 - Math.exp(-rate * dt));
  return true;
}
