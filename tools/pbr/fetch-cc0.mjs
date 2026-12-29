// Downloads the CC0 baseline scans into pbr-source/cc0/<slot>/ (git-ignored). Run once: node fetch-cc0.mjs
import { mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { slots, environment } = JSON.parse(readFileSync(join(ROOT, "tools/pbr/slots.json"), "utf8"));
const UA = { headers: { "User-Agent": "asset-pipeline" } };
const get = async (url) => {
  const r = await fetch(url, UA);
  if (!r.ok) throw new Error(`${r.status} ${url}`);
  return Buffer.from(await r.arrayBuffer());
};
async function polyhaven(asset, res, dir) {
  const files = JSON.parse(await get(`https://api.polyhaven.com/files/${asset}`));
  const maps = { Diffuse: "albedo", nor_gl: "normal_gl", Rough: "roughness", AO: "ao", Metal: "metalness" };
  await Promise.all(Object.entries(maps).filter(([k]) => files[k]?.[res]?.jpg).map(async ([k, name]) => {
    const out = join(dir, `${asset}_${res}_${name}.jpg`);
    if (!existsSync(out)) writeFileSync(out, await get(files[k][res].jpg.url));
  }));
}
async function ambientcg(asset, res, dir) {
  const zip = join(dir, `${asset}_${res.toUpperCase()}-JPG.zip`);
  if (!existsSync(zip)) writeFileSync(zip, await get(`https://ambientcg.com/get?file=${asset}_${res.toUpperCase()}-JPG.zip`));
  // Only the colour, normal, roughness, occlusion and height images are taken out of the archive.
  execFileSync("unzip", ["-qoj", zip, "*_Color.jpg", "*_NormalGL.jpg", "*_Roughness.jpg", "*_Displacement.jpg", "*_AmbientOcclusion.jpg", "-d", dir], { stdio: "ignore" });
}
const run = async (slot, s) => {
  const dir = join(ROOT, "pbr-source/cc0", slot);
  mkdirSync(dir, { recursive: true });
  try { await (s.library === "Poly Haven" ? polyhaven : ambientcg)(s.asset, s.fetch, dir); }
  catch (e) { if (e.status !== 11) throw e; } // unzip reports 11 when an optional map is absent
  console.log("fetched", slot, s.asset, s.fetch);
};
await Promise.all([
  ...Object.entries(slots).map(([k, v]) => run(k, v.cc0)),
  (async () => {
    const e = environment.cc0;
    const files = JSON.parse(await get(`https://api.polyhaven.com/files/${e.asset}`));
    const out = join(ROOT, "pbr-source/cc0/studio", `${e.asset}_1k.hdr`);
    mkdirSync(dirname(out), { recursive: true });
    if (!existsSync(out)) writeFileSync(out, await get(files.hdri["1k"].hdr.url));
    console.log("fetched studio", e.asset);
  })(),
]);
