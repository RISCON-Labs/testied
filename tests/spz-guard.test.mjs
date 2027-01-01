import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(ROOT, "tools/check_spz_assets.mjs");

test("check_spz_assets.mjs passes when all 14 Atlas room .spz files match", () => {
  const out = execFileSync(process.execPath, [SCRIPT], { cwd: ROOT, encoding: "utf8" });
  assert.match(out, /ok: 14 3D room \.spz assets verified/);
});

test("check_spz_assets.mjs fails closed when .spz binaries are missing", () => {
  const tmp = mkdtempSync(join(tmpdir(), "testied-spz-guard-"));
  try {
    cpSync(join(ROOT, "public/scene/ward.json"), join(tmp, "scene/ward.json"));
    assert.throws(
      () =>
        execFileSync(process.execPath, [SCRIPT], {
          cwd: ROOT,
          env: { ...process.env, TESTIED_PUBLIC_DIR: tmp },
          stdio: "pipe",
        }),
      (err) => err.status === 1 && /missing scene\/ward-room-100k\.spz/.test(String(err.stderr))
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("wrangler.json wires the fail-closed .spz guard into build.command", () => {
  const cfg = JSON.parse(readFileSync(join(ROOT, "wrangler.json"), "utf8"));
  assert.equal(cfg.build?.command, "node tools/check_spz_assets.mjs");
});
