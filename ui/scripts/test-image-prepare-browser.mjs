// 実ブラウザで prepareImage の回帰を確認する。Firefox は WebDriver BiDi、
// Chrome/Edge は CDP で駆動する(テスト用の一時プロフィールのみを使う)。
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = path.dirname(fileURLToPath(import.meta.url));
const entry = path.join(here, "image-prepare-browser-entry.js");
const TEST_TIMEOUT_MS = 90_000;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function waitForProcessExit(proc, ms) {
  return Promise.race([
    once(proc, "exit").then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), ms)),
  ]);
}

async function terminateProcess(proc) {
  if (proc.exitCode !== null || proc.signalCode !== null) return;
  proc.kill();
  if (!(await waitForProcessExit(proc, 3000)) && process.platform === "win32" && proc.pid) {
    spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
    await waitForProcessExit(proc, 3000);
  }
}

class JsonWebSocket {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.nextId = 1;
    this.pending = new Map();
    this.eventWaiters = new Map();
    this.opened = new Promise((resolve, reject) => {
      this.ws.onopen = resolve;
      this.ws.onerror = () => reject(new Error(`websocket connection failed: ${url}`));
    });
    this.ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (!msg.id) {
        const waiters = this.eventWaiters.get(msg.method) || [];
        this.eventWaiters.delete(msg.method);
        for (const waiter of waiters) waiter(msg);
        return;
      }
      if (!this.pending.has(msg.id)) return;
      const { resolve, reject, timer } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      clearTimeout(timer);
      if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else if (msg.type === "error") reject(new Error(`${msg.error}: ${msg.message || ""}`));
      else resolve(msg);
    };
  }

  async send(method, params = {}, extra = {}) {
    await this.opened;
    const id = this.nextId;
    this.nextId += 1;
    const message = { id, method, params, ...extra };
    const response = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(`${method} timed out`));
      }, TEST_TIMEOUT_MS);
      this.pending.set(id, { resolve, reject, timer });
    });
    this.ws.send(JSON.stringify(message));
    return response;
  }

  waitEvent(method, ms = TEST_TIMEOUT_MS) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${method} timed out`)), ms);
      const waiter = (msg) => {
        clearTimeout(timer);
        resolve(msg);
      };
      this.eventWaiters.set(method, [...(this.eventWaiters.get(method) || []), waiter]);
    });
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // 終了済みでもよい。
    }
  }
}

async function serveTestPage() {
  const bundled = await build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: "iife",
    platform: "browser",
    target: "es2021",
    logLevel: "silent",
  });
  const script = bundled.outputFiles[0].text.replaceAll("</script", "<\\/script");
  const html = `<!doctype html><meta charset="utf-8"><title>image-prepare browser test</title><script>${script}</script>`;
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(html);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { server, url: `http://127.0.0.1:${server.address().port}/` };
}

async function waitHttp(url, ms) {
  const deadline = Date.now() + ms;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return true;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`browser debug endpoint did not start: ${url}${lastError ? ` (${lastError.message})` : ""}`);
}

function waitTcpPort(port, ms) {
  const deadline = Date.now() + ms;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const socket = net.connect(port, "127.0.0.1");
      socket.once("connect", () => {
        socket.end();
        resolve();
      });
      socket.once("error", () => {
        socket.destroy();
        if (Date.now() >= deadline) reject(new Error(`browser websocket port did not start: ${port}`));
        else setTimeout(attempt, 150);
      });
    };
    attempt();
  });
}

function evaluateExpression() {
  return `window.runImagePrepareTests().then((result) => ({ ok: true, result }), (error) => ({ ok: false, error: String(error && error.stack || error) })).then(JSON.stringify)`;
}

function parseEvaluation(payload) {
  assert(payload.ok, payload.error || "browser test failed without message");
  return payload.result;
}

function browserPaths() {
  const firefox = process.env.FIREFOX_PATH ||
    (process.platform === "win32" ? "C:\\Program Files\\Mozilla Firefox\\firefox.exe" : "firefox");
  const chrome = process.env.CHROME_PATH ||
    (process.platform === "win32" ? "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" : "google-chrome");
  return [
    { name: "firefox", executable: firefox, run: runFirefox },
    { name: "chrome", executable: chrome, run: runChrome },
  ];
}

async function removeTreeWhenUnlocked(dir) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch (error) {
      if (attempt === 19) {
        console.warn(`warning: temporary browser profile remains: ${dir} (${error.message})`);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
  }
}

async function runFirefox(executable, url) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "kamelio-image-firefox-"));
  const port = await freePort();
  const proc = spawn(executable, [
    "--headless",
    "--no-remote",
    "--profile", profile,
    "--remote-debugging-port", String(port),
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
  let bidi = null;
  try {
    await waitTcpPort(port, 12_000);
    bidi = new JsonWebSocket(`ws://127.0.0.1:${port}/session`);
    await bidi.send("session.new", { capabilities: {} });
    const tree = await bidi.send("browsingContext.getTree", {});
    let context = tree.result.contexts[0]?.context;
    if (!context) {
      const created = await bidi.send("browsingContext.create", { type: "tab" });
      context = created.result.context;
    }
    await bidi.send("browsingContext.navigate", { context, url, wait: "complete" });
    const evaluated = await bidi.send("script.evaluate", {
      expression: evaluateExpression(),
      target: { context },
      awaitPromise: true,
    });
    if (evaluated.result.type === "exception") {
      throw new Error(evaluated.result.exceptionDetails?.exception?.description || evaluated.result.exceptionDetails?.text || JSON.stringify(evaluated.result.exceptionDetails));
    }
    return parseEvaluation(JSON.parse(evaluated.result.result.value));
  } catch (error) {
    throw new Error(`firefox: ${error.message}\n${stderr.slice(-1000)}`);
  } finally {
    if (bidi) bidi.close();
    await terminateProcess(proc);
    await removeTreeWhenUnlocked(profile);
  }
}

async function runChrome(executable, url) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "kamelio-image-chrome-"));
  const port = await freePort();
  const proc = spawn(executable, [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${port}`,
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
  let cdp = null;
  try {
    await waitHttp(`http://127.0.0.1:${port}/json/version`, 12_000);
    const targetUrl = `http://127.0.0.1:${port}/json/new?about:blank`;
    const targetResponse = await fetch(targetUrl, { method: "PUT" });
    assert(targetResponse.ok, `/json/new failed: HTTP ${targetResponse.status}`);
    const target = await targetResponse.json();
    cdp = new JsonWebSocket(target.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    const loaded = cdp.waitEvent("Page.loadEventFired");
    await cdp.send("Page.navigate", { url });
    await loaded;
    const evaluated = await cdp.send("Runtime.evaluate", {
      expression: evaluateExpression(),
      awaitPromise: true,
      returnByValue: true,
    });
    if (evaluated.result.exceptionDetails) {
      throw new Error(evaluated.result.exceptionDetails.exception?.description || evaluated.result.exceptionDetails.text || JSON.stringify(evaluated.result.exceptionDetails));
    }
    return parseEvaluation(JSON.parse(evaluated.result.result.value));
  } catch (error) {
    throw new Error(`chrome: ${error.message}\n${stderr.slice(-1000)}`);
  } finally {
    if (cdp) cdp.close();
    await terminateProcess(proc);
    await removeTreeWhenUnlocked(profile);
  }
}

const { server, url } = await serveTestPage();
try {
  const available = browserPaths().filter((browser) => {
    if (!path.isAbsolute(browser.executable)) return true;
    return fs.existsSync(browser.executable);
  });
  assert(available.length > 0, "no supported browser executable found");
  let failed = false;
  for (const browser of available) {
    try {
      const results = await browser.run(browser.executable, url);
      console.log(`${browser.name}: ok`);
      for (const result of results) {
        const note = result.note ? ` (${result.note})` : "";
        console.log(`  ${result.name}: ${result.width}x${result.height}${note}`);
      }
    } catch (error) {
      failed = true;
      console.error(`${browser.name}: FAIL`);
      console.error(error.message);
    }
  }
  if (failed) process.exitCode = 1;
} finally {
  server.close();
}
