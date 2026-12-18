import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  extractTranslatableStrings,
  localizeHtml,
  handleLocalizedRequest,
  clearDictionaryCache,
  isStaticArtifactPath,
} from "../worker/i18n.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(ROOT, "public");
const EN_HTML = readFileSync(join(PUB, "index.html"), "utf8");
const LANGS = ["fr", "es", "de", "zh", "ja"];

test("all 5 edge locale dictionaries cover 100% of Testied EN strings (index + room) and preserve placeholders", () => {
  const ROOM_HTML = readFileSync(join(PUB, "room", "index.html"), "utf8");
  const keys = [...new Set([...extractTranslatableStrings(EN_HTML), ...extractTranslatableStrings(ROOM_HTML)])];
  assert.ok(keys.length > 400, `expected >400 keys, got ${keys.length}`);
  const phRe = /\{[a-zA-Z0-9_]+\}/g;
  for (const lang of LANGS) {
    const raw = JSON.parse(readFileSync(join(PUB, "i18n", `${lang}.json`), "utf8"));
    const dict = raw.strings || raw;
    const missing = keys.filter((k) => !Object.hasOwn(dict, k) || !dict[k]);
    assert.deepEqual(missing, [], `${lang}: missing keys: ${missing.slice(0, 5).join(", ")}`);
    for (const k of keys) {
      const want = (k.match(phRe) || []).sort();
      const got = (dict[k].match(phRe) || []).sort();
      assert.deepEqual(got, want, `${lang}: placeholder mismatch for "${k}" -> "${dict[k]}"`);
    }
  }
});

test("localizeHtml translates HTML + JSON string blocks while keeping #tw-trust and #room-config keys intact", () => {
  const enTrust = JSON.parse(EN_HTML.match(/<script type="application\/json" id="tw-trust">([\s\S]*?)<\/script>/)[1]);
  const enTw = JSON.parse(EN_HTML.match(/<script type="application\/json" id="tw-strings">([\s\S]*?)<\/script>/)[1]);
  const enOb = JSON.parse(EN_HTML.match(/<script type="application\/json" id="ob-strings">([\s\S]*?)<\/script>/)[1]);
  const enRoom = JSON.parse(EN_HTML.match(/<script type="application\/json" id="room-config">([\s\S]*?)<\/script>/)[1]);

  for (const lang of LANGS) {
    const dict = JSON.parse(readFileSync(join(PUB, "i18n", `${lang}.json`), "utf8")).strings;
    const out = localizeHtml(EN_HTML, lang, dict, "/");
    assert.ok(out.includes(`<html lang="${lang}">`), `${lang}: html lang updated`);
    assert.ok(out.includes(`<span class="lang-code" data-lang-code>${lang.toUpperCase()}</span>`), `${lang}: active code updated`);
    assert.ok(out.includes('href="/assets/group-switcher.'), `${lang}: relative group-switcher rewritten to absolute`);
    assert.ok(out.includes(`data-lang-option="${lang}" aria-current="true"`), `${lang}: active dropdown option marked`);

    const trTrust = JSON.parse(out.match(/<script type="application\/json" id="tw-trust">([\s\S]*?)<\/script>/)[1]);
    assert.deepEqual(trTrust, enTrust, `${lang}: #tw-trust untouched`);

    const trTw = JSON.parse(out.match(/<script type="application\/json" id="tw-strings">([\s\S]*?)<\/script>/)[1]);
    assert.deepEqual(Object.keys(trTw).sort(), Object.keys(enTw).sort(), `${lang}: #tw-strings keys preserved`);
    assert.notEqual(trTw.statusFail, enTw.statusFail, `${lang}: #tw-strings values translated`);

    const trOb = JSON.parse(out.match(/<script type="application\/json" id="ob-strings">([\s\S]*?)<\/script>/)[1]);
    assert.deepEqual(Object.keys(trOb.consentGaps).sort(), Object.keys(enOb.consentGaps).sort(), `${lang}: #ob-strings Korean consentGaps keys preserved`);

    const trRoom = JSON.parse(out.match(/<script type="application\/json" id="room-config">([\s\S]*?)<\/script>/)[1]);
    assert.equal(trRoom.rooms.or.ledger, "delivery", `${lang}: #room-config ledger id untouched`);
    assert.deepEqual(trRoom.rooms.or.additionalLedgers, ["cctv"], `${lang}: #room-config additionalLedgers untouched`);
    assert.deepEqual(trRoom.rooms.ward.offRoom[0].seqs, [4], `${lang}: #room-config seqs untouched`);
  }
});

test("handleLocalizedRequest preserves strict CSP, X-Testied-Version, and sets CJK font preload headers", async () => {
  clearDictionaryCache();
  const env = {
    ASSETS: {
      async fetch(req) {
        const p = new URL(req.url).pathname;
        if (p === "/") return new Response(EN_HTML, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
        if (p.startsWith("/i18n/")) {
          const body = readFileSync(join(PUB, p.slice(1)), "utf8");
          return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
        }
        if (p === "/404.html") {
          return new Response(readFileSync(join(PUB, "404.html"), "utf8"), { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };

  const redir = await handleLocalizedRequest(new Request("https://testied.risconlabs.com/ja"), env);
  assert.equal(redir.status, 301);
  assert.equal(redir.headers.get("location"), "https://testied.risconlabs.com/ja/");

  const jaRes = await handleLocalizedRequest(new Request("https://testied.risconlabs.com/ja/"), env);
  assert.equal(jaRes.status, 200);
  assert.equal(jaRes.headers.get("content-language"), "ja");
  assert.equal(jaRes.headers.get("x-testied-version"), "0.1.2.0");
  assert.ok(jaRes.headers.get("content-security-policy").includes("script-src 'self'"));
  assert.ok(jaRes.headers.get("link").includes("/fonts/testied-jp-sans-400.woff2"));

  const frRes = await handleLocalizedRequest(new Request("https://testied.risconlabs.com/fr/"), env);
  assert.equal(frRes.status, 200);
  assert.equal(frRes.headers.get("link"), null, "FR does not preload CJK fonts");

  assert.equal(isStaticArtifactPath("/data/sample.json"), true);
  assert.equal(isStaticArtifactPath("/room/"), false);
  const artRes = await handleLocalizedRequest(new Request("https://testied.risconlabs.com/fr/data/sample.json"), env);
  assert.equal(artRes.status, 301);
  assert.equal(artRes.headers.get("location"), "https://testied.risconlabs.com/data/sample.json");
});
