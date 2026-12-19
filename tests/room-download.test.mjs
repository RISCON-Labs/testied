// node --test tests/
// The 3D room downloads a large file as several parts (public/scripts/room3d.js, fetchBytes).
// The room script needs a browser, so this test takes that one function from the source and
// runs it with a scripted fetch. The button label itself is checked in a real browser; see
// See README.md for 3D room download specification.
//
// Regression: one part of a full-detail download failed, but the other part kept downloading
// and kept reporting progress, which replaced the "Did not load. Try again" label.
// Found on 2026-11-13 (Codex handoff) and reproduced in the 3D room.
// Value: protects=a failed attempt cancels its other requests and reports no later progress;
//   fails_when=the abort or the aborted guard is removed from fetchBytes; why_new=no test ran
//   the room's downloads; seam=none; no_claim=what the button shows (browser check).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = readFileSync(join(HERE, "..", "public", "scripts", "room3d.js"), "utf8");
const found = SOURCE.match(/^async function fetchBytes\(urls, total, onProgress\) \{\n[\s\S]*?\n\}\n/m);
assert.ok(found, "room3d.js still defines fetchBytes(urls, total, onProgress)");
// The function reads only its arguments and `fetch`, so it runs here with fetch supplied.
const fetchBytesWith = (fetch) => new Function("fetch", `${found[0]}\nreturn fetchBytes;`)(fetch);

const turn = () => new Promise((resolve) => setImmediate(resolve));
const deferred = () => {
  let resolve;
  const promise = new Promise((r) => (resolve = r));
  return { promise, resolve };
};

// A response body the test feeds by hand. A chunk pushed after the request was cancelled is
// still delivered: that is the case of a chunk already on its way when another part fails.
function body() {
  const chunks = [];
  let waiting = null;
  const deliver = () => {
    if (waiting && chunks.length) {
      const next = chunks.shift();
      const settle = waiting;
      waiting = null;
      if (next.error) settle.reject(next.error);
      else settle.resolve(next);
    }
  };
  return {
    push(bytes) { chunks.push({ done: false, value: Uint8Array.from(bytes) }); deliver(); },
    end() { chunks.push({ done: true, value: undefined }); deliver(); },
    fail(error) { chunks.push({ error }); deliver(); },
    response: { ok: true, status: 200, body: { getReader: () => ({ read: () => new Promise((resolve, reject) => { waiting = { resolve, reject }; deliver(); }) }) } },
  };
}

// fetch(url, { signal }) answered from a table; records the signal each request was given.
function scripted(table) {
  const signals = {};
  const fetch = async (url, init = {}) => {
    signals[url] = init.signal;
    return table[url];
  };
  return { fetchBytes: fetchBytesWith(fetch), signals };
}

test("parts are joined in the order asked for and progress reaches 100%", async () => {
  const a = body();
  const b = body();
  const { fetchBytes, signals } = scripted({ "/a.spz": a.response, "/b.spz": b.response });
  const progress = [];
  const pending = fetchBytes(["/a.spz", "/b.spz"], 6, (p) => progress.push(p));
  b.push([4, 5]);
  await turn();
  a.push([1, 2]);
  a.push([3]);
  b.push([6]);
  a.end();
  b.end();
  assert.deepEqual([...await pending], [1, 2, 3, 4, 5, 6]);
  assert.equal(progress.at(-1), 1);
  assert.deepEqual(progress, [...progress].sort((x, y) => x - y), "progress never goes back");
  assert.notEqual(signals["/a.spz"]?.aborted, true, "a download that works is not cancelled");
});

test("when one part fails, the other request is cancelled and reports no more progress", async () => {
  const slow = body();
  const bad = deferred();
  const { fetchBytes, signals } = scripted({ "/slow.spz": slow.response, "/bad.spz": bad.promise });
  const progress = [];
  const outcome = fetchBytes(["/slow.spz", "/bad.spz"], 8, (p) => progress.push(p)).then(() => "loaded", (e) => `failed: ${e.message}`);
  slow.push([1, 2]);
  await turn();
  assert.deepEqual(progress, [0.25]);

  bad.resolve({ ok: false, status: 500, body: null });
  assert.equal(await outcome, "failed: /bad.spz: 500");
  assert.equal(signals["/slow.spz"]?.aborted, true, "the surviving request is cancelled");

  slow.push([3, 4]); // a chunk that was already on its way
  await turn();
  assert.deepEqual(progress, [0.25], "no progress is reported after the attempt has failed");
});

test("a part that breaks while streaming fails the attempt the same way", async () => {
  const slow = body();
  const broken = body();
  const { fetchBytes, signals } = scripted({ "/slow.spz": slow.response, "/broken.spz": broken.response });
  const progress = [];
  const outcome = fetchBytes(["/slow.spz", "/broken.spz"], 8, (p) => progress.push(p)).then(() => "loaded", (e) => `failed: ${e.message}`);
  broken.push([9]);
  await turn();
  broken.fail(new Error("connection reset"));
  assert.equal(await outcome, "failed: connection reset");
  assert.equal(signals["/slow.spz"]?.aborted, true, "the surviving request is cancelled");
  slow.push([1, 2, 3]);
  await turn();
  assert.deepEqual(progress, [0.125]);
});

test("a second attempt starts clean after a failed one", async () => {
  const first = body();
  const bad = deferred();
  const again = { a: body(), b: body() };
  let attempt = 0;
  const signals = [];
  const fetch = async (url, init = {}) => {
    signals.push(init.signal);
    if (attempt === 1) return url === "/a.spz" ? first.response : bad.promise;
    return url === "/a.spz" ? again.a.response : again.b.response;
  };
  const fetchBytes = fetchBytesWith(fetch);

  attempt = 1;
  const stale = [];
  const failed = fetchBytes(["/a.spz", "/b.spz"], 4, (p) => stale.push(p)).then(() => "loaded", () => "failed");
  bad.resolve({ ok: false, status: 503, body: null });
  assert.equal(await failed, "failed");

  attempt = 2;
  const progress = [];
  const retry = fetchBytes(["/a.spz", "/b.spz"], 4, (p) => progress.push(p));
  first.push([7, 7]); // the dead attempt's stream wakes up during the retry
  again.a.push([1, 2]);
  again.b.push([3, 4]);
  again.a.end();
  again.b.end();
  assert.deepEqual([...await retry], [1, 2, 3, 4]);
  assert.deepEqual(progress, [0.5, 1], "only the retry's own bytes are counted");
  assert.deepEqual(stale, [], "the failed attempt reports nothing while the retry runs");
  assert.notEqual(signals[2]?.aborted, true, "the retry is not cancelled by the earlier failure");
});
