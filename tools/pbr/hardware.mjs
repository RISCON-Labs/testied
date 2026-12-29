// Writes the fixed metal parts of the bench to one GLB, quantized and packed with Meshopt.
// The shapes come from src/hardware-shapes.js. Texture coordinates are in scene units divided by 16
// (so they can be quantized): one scan has the same scale on every part. Blocks are not here: they are
// cut live. The file keeps its name and is cached for a year, so its address carries its hash.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as THREE from "three";
import { Document, NodeIO } from "@gltf-transform/core";
import { EXTMeshoptCompression, KHRMeshQuantization } from "@gltf-transform/extensions";
import { dedup, meshopt, weld } from "@gltf-transform/functions";
import { MeshoptDecoder, MeshoptEncoder } from "meshoptimizer";
import { hardwareShapes } from "./src/hardware-shapes.js";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "public/assets/pbr/bench-hardware.glb");
const parts = hardwareShapes(THREE);

const doc = new Document();
doc.getRoot().getAsset().generator = "tools/pbr/hardware.mjs";
const buffer = doc.createBuffer();
const scene = doc.createScene("bench-hardware");
let triangles = 0;
for (const [name, g] of Object.entries(parts)) {
  const n = g.attributes.position.count;
  triangles += (g.index ? g.index.count : n) / 3;
  const mesh = doc.createMesh(name);
  // The tab has lettering on its face and plain metal on its sides: two primitives, in group order.
  const groups = name === "tab" ? g.groups : [{ start: 0, count: g.index ? g.index.count : n }];
  for (const gr of groups) {
    const p = doc.createPrimitive();
    const index = Uint16Array.from({ length: gr.count }, (_, i) => (g.index ? g.index.getX(gr.start + i) : gr.start + i));
    p.setIndices(doc.createAccessor().setType("SCALAR").setArray(index).setBuffer(buffer));
    for (const [sem, attr, type] of [["POSITION", "position", "VEC3"], ["NORMAL", "normal", "VEC3"], ["TEXCOORD_0", "uv", "VEC2"]]) {
      p.setAttribute(sem, doc.createAccessor().setType(type).setArray(attr === "uv" ? g.attributes.uv.array.map((v) => v / 16) : new Float32Array(g.attributes[attr].array)).setBuffer(buffer));
    }
    mesh.addPrimitive(p);
  }
  scene.addChild(doc.createNode(name).setMesh(mesh));
}
await MeshoptEncoder.ready;
await doc.transform(weld(), dedup(), meshopt({ encoder: MeshoptEncoder, level: "high", quantizePosition: 16, quantizeTexcoord: 14, quantizeNormal: 12 }));
const io = new NodeIO().registerExtensions([EXTMeshoptCompression, KHRMeshQuantization]).registerDependencies({ "meshopt.encoder": MeshoptEncoder, "meshopt.decoder": MeshoptDecoder });
const bytes = await io.writeBinary(doc);
mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, bytes);
// The page adds this to the maps when it states how much the scanned look downloads.
const listing = join(dirname(OUT), "manifest.json");
const manifest = JSON.parse(readFileSync(listing, "utf8"));
const sha256 = createHash("sha256").update(bytes).digest("hex");
manifest.hardware = { url: `bench-hardware.glb?v=${sha256.slice(0, 10)}`, bytes: bytes.length, sha256 };
writeFileSync(listing, JSON.stringify(manifest, null, 1) + "\n");
console.log(`bench-hardware.glb ${(bytes.length / 1024).toFixed(1)} KB, ${triangles} triangles, ${Object.keys(parts).length} parts`);
