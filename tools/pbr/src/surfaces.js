// The two sets of materials. flat.* are the constants of public/scripts/gl-kit.js; scan.* read the packed scans.
import * as THREE from "three/webgpu";
import { clamp, float, luminance, mix, normalMap, texture, uniform, uv, vec2, vec3 } from "three/tsl";

const flatAll = new Set();
let flatEnv = null;
let flatIntensity = 1;
const keep = (m) => { m.envMap = flatEnv; m.envMapIntensity = flatIntensity; flatAll.add(m); return m; };
export const flat = {
  brass: (o = {}) => keep(new THREE.MeshStandardMaterial({ color: 0xe3bf7e, metalness: 1, roughness: 0.3, ...o })),
  steel: (o = {}) => keep(new THREE.MeshStandardMaterial({ color: 0x8d9aa2, metalness: 0.92, roughness: 0.36, ...o })),
  glaze: (o = {}) => keep(new THREE.MeshPhysicalMaterial({ color: 0xffffff, metalness: 0, roughness: 0.42, clearcoat: 0.75, clearcoatRoughness: 0.13, ...o })),
  plain: (o = {}) => keep(new THREE.MeshStandardMaterial(o)),
  setEnvironment(t) { flatEnv = t; for (const m of flatAll) m.envMap = t; },
  setIntensity(v) { flatIntensity = v; for (const m of flatAll) m.envMapIntensity = v; },
};

const RED = vec3(0.56, 0.05, 0.012);

// Builds scanned materials from the manifest and the loaded textures.
//   part("brass", { ink, red, shift, tint, ... })
// ink   canvas texture with one lettering colour (see inks) per channel, black where the scan shows
// red   uniform 0..1: how far a broken joint has turned from metal to signal red
export function scanSet(manifest, textures, env) {
  const yaw = manifest.environment.yaw; // turns the photographed studio round the bench
  const made = new Set();
  let intensity = 1;
  function part(id, o = {}) {
    const slot = manifest.slots[id];
    const L = { ...slot.look, ...o.look };
    const t = textures[id];
    const m = new THREE.MeshPhysicalNodeMaterial();
    const shift = o.shift || [0, 0];
    const at = (o.turn ? vec2(uv().y, uv().x) : uv()).mul(float(L.repeat)).add(vec2(shift[0], shift[1]));
    const orm = texture(t.orm, at);
    const raw = texture(t.albedo, at).rgb;
    const seen = mix(vec3(luminance(raw)), raw, L.saturation ?? 1); // 1 keeps the scanned hue
    const [dim, lit] = L.variation || [0.8, 1.12];
    const [lo, hi] = slot.stats.roughness;
    // Rescale the scanned roughness to the range this part is used at; the pattern stays the scan's.
    const rough = mix(float(L.roughness[0]), float(L.roughness[1]), clamp(orm.g.sub(lo).div(Math.max(0.02, hi - lo)), 0, 1));
    const base = vec3(...(o.tint || L.color));
    // scanColor 1 takes the scanned colour; 0 keeps only its light and dark and uses the metal's own.
    let color = L.scanColor ? seen.mul(base) : base.mul(clamp(luminance(raw).div(slot.stats.luminance), dim, lit));
    let roughness = rough;
    let metalness = slot.metal ? mix(float(0.86), float(1), orm.b) : float(0);
    if (o.red) { // under the ink, so the lettering of a rejected tag stays readable
      color = mix(color, RED, o.red);
      metalness = metalness.mul(o.red.mul(0.75).oneMinus());
    }
    if (o.ink) {
      const ink = texture(o.ink);
      const cover = clamp(ink.r.add(ink.g).add(ink.b), 0, 1);
      const [a, b, c] = o.inks.map((h) => new THREE.Color(h)).map((v) => vec3(v.r, v.g, v.b));
      color = color.mul(cover.oneMinus()).add(a.mul(ink.r)).add(b.mul(ink.g)).add(c.mul(ink.b));
      roughness = mix(roughness, float(o.inkRoughness ?? 0.62), cover);
      metalness = metalness.mul(cover.oneMinus());
    }
    m.colorNode = color;
    m.roughnessNode = roughness;
    m.metalnessNode = metalness;
    m.aoNode = mix(float(1), orm.r, L.occlusion ?? 1);
    m.normalNode = normalMap(texture(t.normal, at), vec2(L.normalScale));
    if (L.clearcoat) { m.clearcoat = L.clearcoat; m.clearcoatRoughness = L.clearcoatRoughness; }
    m.envMap = env;
    m.envMapRotation.y = yaw;
    m.envMapIntensity = intensity;
    made.add(m);
    return m;
  }
  return { part, setIntensity(v) { intensity = v; for (const m of made) m.envMapIntensity = v; } };
}
export { uniform };
