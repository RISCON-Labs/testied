// Shared WebGL plumbing for the two scenes on this page: one renderer per canvas, light, glaze and
// brass materials, and a loop that stops as soon as nothing moves, the tab hides or the canvas
// scrolls away. Software renderers and reduced motion get single settled frames.
import * as THREE from "/vendor/three-0.187.0/build/three.module.js";

export { THREE };
export const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const SOFT_RE = /swiftshader|llvmpipe|software|basic render|softpipe/i;

export function probe() {
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) return { ok: false, soft: true };
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const name = String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER) || "");
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return { ok: true, soft: SOFT_RE.test(name), name };
  } catch {
    return { ok: false, soft: true };
  }
}

// A few large soft boxes: enough for a glaze to have something to reflect.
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
  // What a face turned to the viewer reflects: without it brass and steel read as black.
  box(60, 30, 0, 4, 32, 1.25);
  box(4, 16, -9, 6, 22, 4.2);
  box(2.4, 16, 7, 6, 23, 3);
  return s;
}

export const brass = (o = {}) => new THREE.MeshStandardMaterial({ color: 0xe3bf7e, metalness: 1, roughness: 0.3, ...o });
export const steel = (o = {}) => new THREE.MeshStandardMaterial({ color: 0x8d9aa2, metalness: 0.92, roughness: 0.36, ...o });
export const glaze = (o = {}) => new THREE.MeshPhysicalMaterial({ color: 0xffffff, metalness: 0, roughness: 0.42, clearcoat: 0.75, clearcoatRoughness: 0.13, ...o });

export function createStage({ canvas, host, soft, fov = 24, onResize, onFrame }) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: !soft, alpha: true, powerPreference: "high-performance" });
  renderer.setClearColor(0, 0);
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.shadowMap.enabled = !soft;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(fov, 1, 0.1, 80);
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(studio(), 0.035).texture;
  pmrem.dispose();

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

  const theme = () => {
    const dark = document.documentElement.dataset.theme === "dark";
    renderer.toneMappingExposure = dark ? 0.86 : 1.02;
    scene.environmentIntensity = dark ? 0.55 : 0.82;
    key.intensity = dark ? 1.7 : 2.1;
    ground.material.opacity = dark ? 0.5 : 0.26;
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
  // Called once the scene exists, because resizing asks the scene to frame itself.
  function begin() {
    new ResizeObserver(resize).observe(host);
    new IntersectionObserver((es) => {
      onScreen = es.at(-1).isIntersecting;
      if (onScreen) wake();
    }, { rootMargin: "80px" }).observe(host);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) wake(); });
    document.addEventListener("tw:theme", theme);
    theme();
    resize();
  }
  canvas.addEventListener("webglcontextlost", (e) => { e.preventDefault(); dead = true; host.dataset.state = "nogl"; });
  return { begin, renderer, scene, camera, key, ground, wake, first, still, soft, get size() { return size; }, running: () => raf !== 0 };
}

// Critically damped follow. Returns true while it is still travelling.
export function ease(obj, prop, target, rate, dt, eps = 0.0008) {
  const d = target - obj[prop];
  if (Math.abs(d) < eps) { obj[prop] = target; return false; }
  obj[prop] += d * (1 - Math.exp(-rate * dt));
  return true;
}

// Removes the loading bar once there is something to see, or when there never will be.
export function finishLoader(host, state) {
  host.dataset.state = state;
  const l = host.querySelector(".gl-loader");
  if (l) setTimeout(() => { l.hidden = true; }, reduced.matches ? 0 : 520);
}
