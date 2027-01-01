// Fail-closed pre-deploy check for the gitignored 3D room .spz binaries.
// Prevents wrangler deploy from wiping live 3D rooms when run from a clean clone without public/scene/*.spz.
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = process.env.TESTIED_PUBLIC_DIR || join(ROOT, "public");
const ROOMS = ["ward", "delivery", "ltc", "restraint", "or", "seclusion"];
const ASSET_LIMIT = 25 * 2 ** 20;

const errors = [];
let verified = 0;

for (const id of ROOMS) {
  const cfgPath = join(PUB, "scene", `${id}.json`);
  if (!existsSync(cfgPath)) {
    errors.push(`missing room config: scene/${id}.json`);
    continue;
  }
  const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
  const checkFile = (rel, expectedBytes) => {
    const cleanRel = rel.replace(/^\/+/, "");
    const abs = join(PUB, cleanRel);
    if (!existsSync(abs)) {
      errors.push(`missing ${cleanRel} (${id})`);
      return 0;
    }
    const size = statSync(abs).size;
    if (size >= ASSET_LIMIT) {
      errors.push(`exceeds 25 MiB asset limit: ${cleanRel} (${size} bytes)`);
      return 0;
    }
    if (expectedBytes !== undefined && size !== expectedBytes) {
      errors.push(`size mismatch ${cleanRel}: got ${size}, expected ${expectedBytes}`);
      return 0;
    }
    verified += 1;
    return size;
  };

  checkFile(cfg.spz, cfg.spzBytes);
  if (cfg.spzHd) checkFile(cfg.spzHd, cfg.spzHdBytes);
  if (cfg.rad) checkFile(cfg.rad, cfg.radBytes);
  if (Array.isArray(cfg.spzFull)) {
    let total = 0;
    for (const part of cfg.spzFull) total += checkFile(part);
    if (total !== cfg.spzFullBytes && cfg.spzFull.length > 0 && errors.every((e) => !e.includes(`(${id})`))) {
      errors.push(`spzFullBytes mismatch (${id}): got ${total}, expected ${cfg.spzFullBytes}`);
    }
  }
}

if (errors.length) {
  console.error("FAIL: 3D room .spz pre-deploy guard blocked deploy.");
  for (const e of errors) console.error("  - " + e);
  console.error("Copy all required 3D room .spz binaries into public/scene/ before deploying.");
  process.exit(1);
}

console.log(`ok: ${verified} 3D room .spz assets verified`);
