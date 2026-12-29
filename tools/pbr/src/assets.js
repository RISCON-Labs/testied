// Loads the web-packed files: the hardware GLB, the KTX2 maps of the four slots and the KTX2 studio.
import * as THREE from "three/webgpu";
import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
import { KTX2Loader } from "three/addons/loaders/KTX2Loader.js";
import { MeshoptDecoder } from "three/addons/libs/meshopt_decoder.module.js";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";

const BASE = "/assets/pbr/";
// The decoder keeps its file name and is cached for a year, so its address carries its own hash.
const manager = new THREE.LoadingManager();
manager.setURLModifier((url) => (url.startsWith(`${BASE}basis/`) ? `${url}?v=${DECODER_HASH}` : url));

// Unpacks a quantized part to plain floats in scene units: small parts, and every backend reads them.
function plain(mesh) {
  const g = new THREE.BufferGeometry();
  mesh.updateWorldMatrix(true, false);
  for (const [name, size] of [["position", 3], ["normal", 3], ["uv", 2]]) {
    const a = mesh.geometry.attributes[name];
    const out = new Float32Array(a.count * size);
    for (let i = 0; i < a.count; i++) for (let k = 0; k < size; k++) out[i * size + k] = a.getComponent(i, k) * (name === "uv" ? 16 : 1); // stored at 1/16
    g.setAttribute(name, new THREE.BufferAttribute(out, size));
  }
  g.setIndex([...mesh.geometry.index.array]);
  g.applyMatrix4(mesh.matrixWorld);
  return g;
}

async function loadHardware(url) {
  const loader = new GLTFLoader().setMeshoptDecoder(MeshoptDecoder);
  const { scene } = await loader.loadAsync(`${BASE}${url}`);
  const parts = {};
  for (const node of scene.children) {
    const meshes = node.isMesh ? [node] : node.children;
    const list = meshes.map(plain);
    parts[node.name] = list.length > 1 ? mergeGeometries(list, true) : list[0];
  }
  return parts;
}

// Everything the scanned look needs. Nothing here is requested before the page asks for that look.
export async function loadScans(renderer, manifest) {
  const loader = new KTX2Loader(manager).setTranscoderPath(`${BASE}basis/`).detectSupport(renderer);
  // The loader does not report a decoder worker that cannot start or breaks off: its textures would be
  // awaited for ever. halt() ends the wait for all of them, so the page can offer another try.
  let halt;
  const halted = new Promise((_, no) => { halt = no; });
  halted.catch(() => { /* reported through the textures */ });
  const pool = loader.workerPool;
  const setCreator = pool.setWorkerCreator;
  pool.setWorkerCreator = (create) => setCreator.call(pool, () => {
    const worker = create();
    worker.addEventListener("error", (e) => halt(new Error(`texture decoder: ${e.message || "worker did not start"}`)));
    return worker;
  });
  const jobs = [];
  const get = (f, repeat) => {
    const job = Promise.race([loader.loadAsync(`${BASE}${f.url}`), halted]).then((t) => {
      if (repeat) { t.wrapS = t.wrapT = THREE.RepeatWrapping; t.anisotropy = 8; t.needsUpdate = true; }
      return t;
    });
    jobs.push(job);
    return job;
  };
  const slot = async ([id, { files }]) => {
    const [albedo, normal, orm] = await Promise.all([get(files.albedo, true), get(files.normal, true), get(files.orm, true)]);
    return [id, { albedo, normal, orm }];
  };
  try {
    const [sky, parts, ...slots] = await Promise.all([get(manifest.environment.files.map), loadHardware(manifest.hardware.url), ...Object.entries(manifest.slots).map(slot)]);
    sky.mapping = THREE.EquirectangularReflectionMapping;
    return { textures: Object.fromEntries(slots), sky, parts };
  } catch (e) {
    // Let the other downloads end before their decoder goes away, but not for ever, and keep nothing of
    // a failed try.
    setTimeout(() => halt(e), 20000);
    for (const r of await Promise.allSettled(jobs)) r.value?.dispose();
    throw e;
  } finally { loader.dispose(); }
}
