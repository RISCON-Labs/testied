// Render a fixed, elevated camera from the existing synthetic OR-1 splats.
// Node, Chrome and ffmpeg are required. Serve the bundled assets on loopback only.
// Re-encoding changes the file digest and requires sealing a new sample ledger.
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { link, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

const root = fileURLToPath(new URL("../public/", import.meta.url));
const output = join(root, "media", "or-cctv-sample.mp4");
const chromePath = process.env.TESTIED_CHROME ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const mime = new Map([
  [".html", "text/html"], [".css", "text/css"], [".js", "text/javascript"],
  [".json", "application/json"], [".spz", "application/octet-stream"],
  [".wasm", "application/wasm"], [".woff2", "font/woff2"],
]);
const width = 1280;
const height = 720;
const fps = 12;
const seconds = 12;

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    const name = url.pathname === "/room/" ? "room/index.html" : url.pathname.slice(1);
    if (!/^(?:room|scene|styles|scripts|vendor|fonts)\/[a-zA-Z0-9./_-]+$/.test(name) ||
        name.split("/").includes("..")) {
      res.writeHead(404).end();
      return;
    }
    const path = join(root, name);
    if (name === "scene/or.geometry.json") {
      const geometry = JSON.parse(await readFile(path, "utf8"));
      // Use the same room model with a fixed viewpoint about 2.5 m above its floor.
      geometry.eye_y = 0.52;
      geometry.start = { u: 0.5, v: 0.608 };
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(geometry));
      return;
    }
    const info = await stat(path);
    if (!info.isFile()) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": mime.get(extname(path)) ?? "application/octet-stream",
      "Content-Length": info.size,
    });
    const stream = createReadStream(path);
    stream.on("error", () => res.destroy());
    res.on("close", () => stream.destroy());
    stream.pipe(res);
  } catch {
    res.writeHead(404).end();
  }
});

async function render(profile, port) {
  const browser = spawn(chromePath, [
    "--headless=new", "--hide-scrollbars", "--no-first-run", "--no-proxy-server",
    "--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--disable-default-apps", "--remote-debugging-pipe", "--use-angle=swiftshader",
    "--enable-unsafe-swiftshader", "--disable-breakpad", "--disable-crash-reporter",
    "--user-data-dir=" + profile, "about:blank",
  ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const browserClosed = new Promise((resolve) => browser.once("close", resolve));
  let nextId = 0;
  let buffer = "";
  const pending = new Map();
  const fail = (error) => {
    for (const { reject } of pending.values()) reject(error);
  };
  browser.on("error", fail);
  browser.on("exit", (code, signal) => fail(new Error("Chrome stopped: " + (code ?? signal))));
  browser.stdio[3].on("error", fail);
  browser.stdio[4].setEncoding("utf8").on("data", (chunk) => {
    buffer += chunk;
    for (let end; (end = buffer.indexOf("\0")) >= 0;) {
      const { id, result, error } = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      const call = pending.get(id);
      if (!call) continue;
      if (error) call.reject(new Error(error.message));
      else call.resolve(result);
    }
  });
  async function send(method, params = {}, sessionId) {
    const id = ++nextId;
    let timer;
    try {
      return await new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        timer = setTimeout(() => reject(new Error("Chrome timeout: " + method)), 30_000);
        browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
      });
    } finally {
      clearTimeout(timer);
      pending.delete(id);
    }
  }
  try {
    const { targetId } = await send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const page = (method, params) => send(method, params, sessionId);
    const evaluate = async (expression) =>
      (await page("Runtime.evaluate", { expression, returnByValue: true })).result.value;
    await page("Page.enable");
    await page("Emulation.setDeviceMetricsOverride", {
      width, height, deviceScaleFactor: 1, mobile: false, screenWidth: width, screenHeight: height,
    });
    await page("Page.navigate", { url: "http://127.0.0.1:" + port + "/room/?room=or&lang=en" });
    let state;
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      state = await evaluate("document.getElementById('stage')?.dataset.detail");
      if (state === "500k") break;
      await sleep(250);
    }
    if (state !== "500k") {
      const overlay = await evaluate("document.getElementById('overlay-text')?.textContent");
      throw new Error("OR-1 did not reach 500k: " + (overlay || state || "page did not load"));
    }
    await evaluate(
      "document.querySelectorAll('.pins,.controls,.badge,.detail,.overlay').forEach(el => el.style.display = 'none');"
    );
    await sleep(1250);
    const { data } = await page("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    return Buffer.from(data, "base64");
  } finally {
    browser.kill();
    await browserClosed;
  }
}

const scratch = await mkdtemp(join(tmpdir(), "testied-or-cctv-"));
try {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const still = join(scratch, "or-500k.png");
  await writeFile(still, await render(join(scratch, "chrome"), server.address().port));
  await mkdir(join(root, "media"), { recursive: true });
  const filter =
    "drawtext=font=Menlo:fontcolor=0xf4f0e6:fontsize=22:box=1:boxcolor=0x101615@0.82:boxborderw=10:" +
    "x=26:y=24:text='OR-1 / CAM-01  |  SYNTHETIC CCTV SAMPLE'," +
    "drawtext=font=Menlo:fontcolor=0xf4f0e6:fontsize=22:box=1:boxcolor=0x101615@0.82:boxborderw=10:" +
    "x=w-tw-26:y=24:timecode='00\\:00\\:00\\:00':timecode_rate=" + fps;
  const temporary = join(root, "media", ".or-cctv-" + randomUUID() + ".tmp.mp4");
  try {
    const result = spawnSync("ffmpeg", [
      "-hide_banner", "-loglevel", "error", "-y", "-loop", "1", "-framerate", String(fps), "-i", still,
      "-t", String(seconds), "-vf", filter, "-map_metadata", "-1", "-an",
      "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "19", "-movflags", "+faststart", temporary,
    ], { stdio: "inherit" });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error("ffmpeg failed: " + result.status);
    // Publish atomically without replacing bytes that an existing ledger might bind.
    await link(temporary, output);
    console.log(output);
  } finally {
    await rm(temporary, { force: true });
  }
} finally {
  server.close();
  server.closeAllConnections();
  await rm(scratch, { recursive: true, force: true, maxRetries: 3 });
}
