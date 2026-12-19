import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
// Full-page captures through the Chrome DevTools Protocol with real device emulation.
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const OUT = process.env.TESTIED_CAPTURE_OUT || join(dirname(fileURLToPath(import.meta.url)), "..", ".impeccable", "review");
const jobs = [
  { url: "http://localhost:8788/", file: "desktop.png", w: 1440, h: 900, mobile: false },
  { url: "http://localhost:8788/", file: "mobile.png", w: 390, h: 844, mobile: true },
  { url: "http://localhost:8788/ko/", file: "desktop-ko.png", w: 1440, h: 900, mobile: false },
  { url: "http://localhost:8788/ko/", file: "mobile-ko.png", w: 390, h: 844, mobile: true },
];
const profile = mkdtempSync(join(tmpdir(), "cdp-"));
const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", `--user-data-dir=${profile}`, "--remote-debugging-port=9333", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target;
for (let i = 0; i < 50 && !target; i++) {
  await sleep(200);
  try { target = (await (await fetch("http://127.0.0.1:9333/json/list")).json()).find((t) => t.type === "page"); } catch {}
}
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let id = 0; const pending = new Map(); const events = [];
ws.addEventListener("message", (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } else events.push(d); });
const send = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
await send("Page.enable");
for (const j of jobs) {
  await send("Emulation.setDeviceMetricsOverride", { width: j.w, height: j.h, deviceScaleFactor: 1, mobile: j.mobile });
  events.length = 0;
  await send("Page.navigate", { url: j.url });
  for (let i = 0; i < 100 && !events.some((e) => e.method === "Page.loadEventFired"); i++) await sleep(100);
  await sleep(2500); // let verification finish and the seal motion settle
  const m = await send("Page.getLayoutMetrics");
  const H = Math.ceil(m.result.cssContentSize.height), W = Math.ceil(m.result.cssContentSize.width);
  const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: j.w, height: H, scale: 1 } });
  writeFileSync(join(OUT, j.file), Buffer.from(shot.result.data, "base64"));
  const ev = await send("Runtime.evaluate", { expression: "JSON.stringify({sw: document.documentElement.scrollWidth, iw: innerWidth, status: document.querySelector('#hero-status')?.innerText})", returnByValue: true });
  console.log(j.file, `${j.w}x${H}`, "content width", W, ev.result.result.value);
}
ws.close(); chrome.kill(); await sleep(300); rmSync(profile, { recursive: true, force: true });
