// Licence guard: node guard.mjs [server address]
// Raw scans and Fab files must stay out of git and off the server; only the packed web files of
// public/assets/pbr/ are served.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, statSync } from "node:fs";
import { dirname, extname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { megabytes, scanBytes, scanFiles } from "../../public/scripts/bench-policy.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PUB = join(ROOT, "public");
const APP = join(PUB, "assets/pbr");
const RAW = /\.(exr|hdr|tiff?|tga|psd|zip|uasset|fbx|obj|blend|usd[acz]?|ztl|sbsar?|mtlx|png|jpe?g|map)$/i;
const SERVED = new Set([".json", ".ktx2", ".glb", ".js", ".wasm"]);
const MAX = 2048;
const bad = [];
const fail = (why, what) => bad.push(`${why}: ${what}`);
const git = (...a) => execFileSync("git", ["-C", ROOT, ...a], { encoding: "utf8", maxBuffer: 1 << 26 }).split("\0").filter(Boolean);
const walk = (dir) => (existsSync(dir) ? readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(join(dir, d.name)) : [join(dir, d.name)])) : []);
const head = (file, n) => { const b = Buffer.alloc(n), fd = openSync(file, "r"); readSync(fd, b, 0, n, 0); closeSync(fd); return b; };

// 1. What git holds now, and what `git add -A` would take in.
const all = [...git("ls-files", "-z"), ...git("ls-files", "-z", "--others", "--exclude-standard")];
const ours = all.filter((f) => /^(pbr-source|tools\/pbr|public\/assets\/pbr)\//.test(f));
for (const f of all) if (/(^|\/)pbr-source\//.test(f)) fail("raw scan can be committed", f);
for (const f of ours) {
  if (f.startsWith("public/assets/pbr/fab/")) fail("Fab texture can be committed", f);
  if (RAW.test(f)) fail("source format can be committed", f);
}
// 2. The ignore rules really cover the drop folders, for git and for the deploy.
for (const f of ["pbr-source/fab/glaze/x_4K_Albedo.jpg", "pbr-source/cc0/slate/x.exr", "public/assets/pbr/fab/glaze/albedo.ktx2"]) {
  try { execFileSync("git", ["-C", ROOT, "check-ignore", "-q", f]); } catch { fail("not ignored by git", f); }
}
const undeployed = readFileSync(join(PUB, ".assetsignore"), "utf8").split(/\r?\n/);
for (const line of ["pbr-source/", "assets/pbr/fab/"]) if (!undeployed.includes(line)) fail("missing in public/.assetsignore", line);
// 3. The served folder holds web files only, none above 2K, and no scan lies elsewhere in public/.
const served = walk(APP);
let ktx = 0, glb = 0, largest = 0;
for (const f of served) {
  const name = relative(APP, f), ext = extname(f);
  if (!SERVED.has(ext)) fail("not a web delivery format", name);
  if (ext === ".ktx2") {
    const h = head(f, 28), w = h.readUInt32LE(20), t = h.readUInt32LE(24);
    if (h.toString("latin1", 1, 7) !== "KTX 20") fail("not a KTX2 file", name);
    if (Math.max(w, t) > MAX) fail(`larger than ${MAX} px`, `${name} ${w}×${t}`);
    largest = Math.max(largest, w, t); ktx += 1;
  }
  if (ext === ".glb") {
    const b = readFileSync(f), doc = JSON.parse(b.subarray(20, 20 + b.readUInt32LE(12)).toString("utf8"));
    if (!doc.extensionsRequired?.includes("EXT_meshopt_compression")) fail("mesh is not compressed", name);
    if (doc.images?.length) fail("mesh carries textures", name);
    glb += 1;
  }
}
for (const f of walk(PUB)) if (!f.startsWith(APP) && (/\.(ktx2|exr|hdr|tga|psd|uasset)$/i.test(f) || f.includes("pbr-source"))) fail("scan outside public/assets/pbr", relative(ROOT, f));
// 4. The manifest and the files agree. The page states the download size from these numbers.
const text = readFileSync(join(APP, "manifest.json"), "utf8");
const manifest = JSON.parse(text);
for (const f of scanFiles(manifest)) {
  const path = join(APP, f.url.split("?")[0]);
  if (!existsSync(path)) { fail("listed but missing", f.url); continue; }
  const bytes = readFileSync(path), sha = createHash("sha256").update(bytes).digest("hex");
  if (bytes.length !== f.bytes) fail(`listed as ${f.bytes} bytes, is ${bytes.length}`, f.url);
  if (sha !== f.sha256) fail("SHA-256 differs from the manifest", f.url);
  if (!f.url.includes(sha.slice(0, 10))) fail("cached for a year without its hash in the address", f.url);
}
for (const f of served.filter((x) => x.endsWith(".ktx2"))) if (!text.includes(f.split("/").pop())) fail("left over from an earlier pack", relative(APP, f));
const fabSlots = Object.values(manifest.slots).filter((s) => s.provider === "fab").map((s) => s.id);
// 5. A running server refuses raw files, plainly asked for and by path tricks.
const raws = walk(join(ROOT, "pbr-source")).filter((f) => statSync(f).size).map((f) => relative(ROOT, f));
const base = process.argv[2];
let asked = 0;
if (base) for (const f of (raws.length ? raws : ["pbr-source/cc0/slate/x.exr"]).slice(0, 60)) for (const u of [`/${f}`, `/assets/pbr/${f}`, `/assets/pbr/..%2f..%2f..%2f${f}`, `/assets/pbr/%2e%2e/%2e%2e/%2e%2e/${f}`]) {
  const r = await fetch(base + u); asked += 1;
  if (r.status !== 404) fail(`server answered ${r.status}`, u);
}
console.log(JSON.stringify({ pass: !bad.length, committable: ours.length, rawFilesOnDisk: raws.length, served: served.length, ktx2: ktx, largestPx: largest, glb, download: megabytes(scanBytes(manifest)), fabSlots, rawRequestsRefused: asked, problems: bad }, null, 1));
if (fabSlots.length) console.log(`Local use only: ${fabSlots.join(", ")} use Fab files, which public/.assetsignore keeps out of the deploy. See README.md.`);
process.exit(bad.length ? 1 : 0);
