// The scanned textures of the 3D bench: who downloads them unasked, what the button says, which pages get
// the wider policy, and that nothing listed is missing from the deploy.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isMobile, loadPolicy, megabytes, scanBytes, scanFiles, withSize } from "../public/scripts/bench-policy.js";
import { clearDictionaryCache, handleLocalizedRequest, isStaticArtifactPath } from "../worker/i18n.mjs";
import worker from "../worker/index.mjs";

const PUB = join(dirname(fileURLToPath(import.meta.url)), "..", "public");
const read = (p) => readFileSync(join(PUB, p), "utf8");
const manifest = JSON.parse(read("assets/pbr/manifest.json"));
const LANGS = ["fr", "es", "de", "zh", "ja"];
const STRICT = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; worker-src 'none'; font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
const HOME = STRICT.replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'").replace("worker-src 'none'", "worker-src 'self' blob:");

const UA = {
  mac: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
  win: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
  linux: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
  cros: "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
  iphone: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
  phone: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
  tablet: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
};
const android = (connection) => ({ userAgent: UA.phone, userAgentData: { mobile: true, platform: "Android" }, maxTouchPoints: 5, connection });

test("bench policy: desktops, with or without a touch screen, load by themselves", () => {
  assert.equal(isMobile({ userAgent: UA.mac, maxTouchPoints: 0 }), false);
  assert.equal(isMobile({ userAgent: UA.win, maxTouchPoints: 10 }, true), false);
  assert.equal(isMobile({ userAgent: UA.cros, maxTouchPoints: 10 }, true), false);
  assert.equal(isMobile({ userAgent: UA.linux, maxTouchPoints: 10 }, false), false);
  assert.equal(loadPolicy({ userAgent: UA.win }).auto, true);
  assert.equal(loadPolicy({ userAgent: UA.win, connection: { effectiveType: "4g", saveData: true } }).auto, true);
});
test("bench policy: phones and tablets are recognised, also when they ask for desktop pages", () => {
  assert.equal(isMobile({ userAgent: UA.iphone, maxTouchPoints: 5 }), true);
  assert.equal(isMobile({ userAgent: UA.mac, maxTouchPoints: 5 }), true); // iPad
  assert.equal(isMobile({ userAgent: UA.tablet, userAgentData: { mobile: false, platform: "Android" }, maxTouchPoints: 5 }), true);
  assert.equal(isMobile({ userAgent: UA.linux, userAgentData: { mobile: false, platform: "Linux" }, maxTouchPoints: 5 }, true), true);
});
test("bench policy: Android loads by itself on Wi-Fi or Ethernet only, never with Save-Data", () => {
  for (const type of ["wifi", "ethernet"]) {
    assert.equal(loadPolicy(android({ type, saveData: false })).auto, true);
    assert.equal(loadPolicy(android({ type, saveData: true })).auto, false);
  }
  for (const type of ["cellular", "bluetooth", "wimax", "other", "none", "unknown"]) assert.equal(loadPolicy(android({ type, saveData: false })).auto, false);
});
test("bench policy: iOS and any phone without connection.type wait for the button", () => {
  assert.equal(loadPolicy({ userAgent: UA.iphone, maxTouchPoints: 5 }).auto, false);
  assert.equal(loadPolicy(android({ effectiveType: "4g", saveData: false })).auto, false);
});

test("the stated size is that of the listed files, and every file is deployed under its own hash", () => {
  const files = scanFiles(manifest);
  assert.equal(files.length, 14);
  const undeployed = read(".assetsignore").split(/\r?\n/).filter((l) => l.startsWith("assets/pbr/"));
  for (const f of files) {
    const path = `assets/pbr/${f.url.split("?")[0]}`;
    const bytes = readFileSync(join(PUB, path));
    const sha = createHash("sha256").update(bytes).digest("hex");
    assert.equal(bytes.length, f.bytes, path);
    assert.equal(sha, f.sha256, path);
    assert.ok(f.url.includes(sha.slice(0, 10)), `${path}: cached for a year, so its address must carry its hash`);
    assert.ok(!undeployed.some((l) => path.startsWith(l)), `${path}: public/.assetsignore keeps it out of the deploy`);
  }
  assert.equal(scanBytes(manifest), files.reduce((a, f) => a + statSync(join(PUB, "assets/pbr", f.url.split("?")[0])).size, 0));
  const bigger = structuredClone(manifest);
  bigger.slots.glaze.files.albedo.bytes += 2 * 1048576;
  assert.equal(scanBytes(bigger) - scanBytes(manifest), 2 * 1048576);
  assert.equal(megabytes(1048576), "1.0 MB");
  assert.equal(megabytes(1048577), "1.1 MB");
});
test("the decoder's address in the renderer carries the hash of the decoder files", () => {
  const dir = join(PUB, "assets/pbr/basis");
  const js = readFileSync(join(dir, "basis_transcoder.js"));
  const hash = createHash("sha256").update(js).update(readFileSync(join(dir, "basis_transcoder.wasm"))).digest("hex").slice(0, 10);
  assert.ok(read("scripts/bench-stage.js").includes(hash));
  assert.doesNotMatch(js.toString("utf8"), /newFunc\(Function|new Function|\beval\(/);
});

test("bench wording: same keys in English and Korean, the size kept in all seven languages", () => {
  const bench = (p) => JSON.parse(read(p).match(/id="tw-strings">([\s\S]*?)<\/script>/)[1]).bench;
  const en = bench("index.html"), ko = bench("ko/index.html");
  assert.deepEqual(Object.keys(en), Object.keys(ko));
  for (const k of ["scanLoad", "scanRetry", "scanLoading"]) {
    const dicts = LANGS.map((l) => JSON.parse(read(`i18n/${l}.json`)).strings[en[k]]);
    for (const text of [en[k], ko[k], ...dicts]) {
      assert.equal(text.split("{size}").length, 2, text);
      assert.ok(withSize(text, "4.9 MB").includes("4.9 MB"));
      assert.doesNotMatch(withSize(text, ""), /[{}()（）]/, "no empty brackets while the size is unknown");
    }
  }
  for (const p of ["index.html", "ko/index.html", "scripts/bench3d.js"]) assert.doesNotMatch(read(p), /4\.9 MB|3\.7 MB/, `${p}: the size comes from the manifest`);
});

// The rules of a _headers file that apply to a path, as Cloudflare merges them: later rules add to a
// header, and "! Name" drops what earlier rules set.
function headersFor(path) {
  const out = new Map();
  let on = false;
  for (const line of read("_headers").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    if (!/^\s/.test(line)) { on = new RegExp(`^${line.trim().split("*").map((s) => s.replace(/[.\\+?^$()[\]{}|]/g, "\\$&")).join(".*")}$`).test(path); continue; }
    if (!on) continue;
    const drop = line.match(/^\s+!\s*(\S+)/);
    if (drop) { out.delete(drop[1].toLowerCase()); continue; }
    const [, name, value] = line.match(/^\s+([^:]+):\s*(.*)$/);
    const key = name.toLowerCase();
    out.set(key, out.has(key) ? `${out.get(key)}, ${value}` : value);
  }
  return out;
}
test("_headers: WebAssembly and blob workers are allowed on the home pages only", () => {
  for (const p of ["/", "/index.html", "/ko/", "/ko/index.html"]) assert.equal(headersFor(p).get("content-security-policy"), HOME, p);
  for (const p of ["/404.html", "/scripts/bench3d.js", "/assets/pbr/manifest.json", "/data/sample-ledger.json"]) assert.equal(headersFor(p).get("content-security-policy"), STRICT, p);
  for (const p of ["/verifier/", "/ko/verifier/", "/partner-charter/", "/ko/partner-charter/"]) {
    const csp = headersFor(p).get("content-security-policy");
    assert.match(csp, /^default-src 'none'; /, p);
    assert.match(csp, /worker-src 'none'/, p);
    assert.doesNotMatch(csp, /wasm|blob:|unsafe/, p);
  }
});
test("_headers: hashed scan files are cached for a year, their list is not", () => {
  const year = "public, max-age=31536000, immutable";
  for (const f of scanFiles(manifest)) assert.equal(headersFor(`/assets/pbr/${f.url.split("?")[0]}`).get("cache-control"), year, f.url);
  assert.equal(headersFor("/assets/pbr/basis/basis_transcoder.wasm").get("cache-control"), year);
  assert.equal(headersFor("/assets/pbr/manifest.json").get("cache-control"), "no-cache");
});
test("edge locales: the home page gets the home policy, every other page the strict one", async () => {
  clearDictionaryCache();
  const html = (p, status = 200) => new Response(read(p), { status, headers: { "content-type": "text/html; charset=utf-8" } });
  const env = { ASSETS: { async fetch(req) {
    const p = new URL(req.url).pathname;
    if (p === "/" || p === "/index.html") return html("index.html");
    if (p === "/404.html") return html("404.html");
    if (p === "/partner-charter/") return html("partner-charter/index.html");
    if (p.startsWith("/i18n/")) return new Response(read(p.slice(1)), { headers: { "content-type": "application/json" } });
    return new Response("Not Found", { status: 404 });
  } } };
  const csp = async (p) => { const r = await handleLocalizedRequest(new Request(`https://testied.risconlabs.com${p}`), env); return [r.status, r.headers.get("content-security-policy")]; };
  for (const l of LANGS) {
    assert.deepEqual(await csp(`/${l}/`), [200, HOME], l);
    assert.deepEqual(await csp(`/${l}/index.html`), [200, HOME], l);
    assert.deepEqual(await csp(`/${l}/partner-charter/`), [200, STRICT], l);
    assert.deepEqual(await csp(`/${l}/nowhere/`), [404, STRICT], l);
  }
  clearDictionaryCache();
  assert.equal(isStaticArtifactPath("/textures/a.ktx2"), true);
  const art = await handleLocalizedRequest(new Request("https://testied.risconlabs.com/ja/assets/pbr/manifest.json"), env);
  assert.equal(art.status, 301);
});

test("worker root /: deduplicates overlapping _headers CSP to a single HOME policy", async () => {
  const env = {
    ASSETS: {
      async fetch() {
        const headers = new Headers({ "content-type": "text/html; charset=utf-8" });
        headers.append("content-security-policy", HOME);
        headers.append("content-security-policy", STRICT);
        return new Response("ok", { status: 200, headers });
      },
    },
  };
  const rootRes = await worker.fetch(new Request("https://testied.risconlabs.com/"), env);
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get("content-security-policy"), HOME);
  assert.equal(rootRes.headers.getSetCookie?.().length ?? 0, 0);

  const otherRes = await worker.fetch(new Request("https://testied.risconlabs.com/assets/pbr/manifest.json"), env);
  assert.equal(otherRes.headers.get("content-security-policy"), `${HOME}, ${STRICT}`);
});
