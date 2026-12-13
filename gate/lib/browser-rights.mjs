// The Kerberos page's Access tab (kadmin rights) through the gate's headless browser. Renders
// /kerberos/admin-rights.

import { spawn } from "node:child_process";
import { readdirSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";

const outDir = process.env.BROWSER_OUT || "/out";
const base = process.env.BROWSER_URL;
const adminPass = process.env.BROWSER_ADMIN_PASS || "";
const WAIT_MS = 30000;
const secrets = [adminPass].filter((s) => s.length > 0);
const consoleLines = [];
let chrome;
let ws;
let nextId = 0;
const pending = new Map();

function say(line) {
  process.stdout.write(`${line}\n`);
}

function redact(text) {
  let out = String(text ?? "");
  for (const secret of secrets) out = out.split(secret).join("[redacted]");
  return out;
}

function clip(text) {
  const clean = redact(text).replace(/\s+/g, " ").trim();
  return clean.length > 500 ? clean.slice(0, 500) : clean;
}

function fail(selector, detail) {
  const err = new Error(redact(detail || selector));
  err.selector = selector;
  return err;
}

function row(name, kind, detail) {
  const extra = detail ? ` ${clip(detail)}` : "";
  say(`ROW ${name} ${kind}${extra}`);
}

function chromeBin() {
  const root = "/ms-playwright";
  const dirs = readdirSync(root).filter((name) => /^chromium-\d+$/.test(name));
  if (dirs.length === 0) throw fail("chrome", "no chromium under /ms-playwright");
  return `${root}/${dirs[0]}/chrome-linux64/chrome`;
}

function send(method, params = {}) {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(fail(method, `CDP ${method} timed out`));
    }, WAIT_MS);
    pending.set(id, {
      resolve: (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      reject: (err) => {
        clearTimeout(timer);
        reject(err);
      },
    });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

function onMessage(raw) {
  const msg = JSON.parse(raw.data);
  if (msg.id && pending.has(msg.id)) {
    const waiter = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) waiter.reject(fail(msg.method || "cdp", msg.error.message));
    else waiter.resolve(msg.result);
  } else if (msg.method === "Runtime.consoleAPICalled") {
    const args = (msg.params.args || [])
      .map((arg) => arg.value ?? arg.description ?? arg.type)
      .join(" ");
    consoleLines.push(redact(args));
  } else if (msg.method === "Runtime.exceptionThrown") {
    consoleLines.push(redact(msg.params.exceptionDetails?.text || "exception"));
  }
}

async function evalValue(expression) {
  const result = await send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (result.exceptionDetails) {
    throw fail("evaluate", result.exceptionDetails.text || "evaluate failed");
  }
  return result.result?.value;
}

async function waitFor(expression, selector) {
  const deadline = Date.now() + WAIT_MS;
  while (Date.now() < deadline) {
    try {
      if (await evalValue(expression)) return;
    } catch (err) {
      if (err.finding) throw err;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw fail(selector);
}

async function fill(selector, value) {
  await waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, selector);
  const ok = await evalValue(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    proto.set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new InputEvent("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return el.value === ${JSON.stringify(value)};
  })()`);
  if (!ok) throw fail(selector, "value did not stick");
}

async function clickButton(label) {
  await waitFor(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes(${JSON.stringify(label)}) && !b.disabled)`,
    `button ${label}`,
  );
  const clicked = await evalValue(`(() => {
    const btn = [...document.querySelectorAll("button")].find((b) =>
      b.textContent.includes(${JSON.stringify(label)}) && !b.disabled);
    if (!btn) return false;
    btn.click();
    return true;
  })()`);
  if (!clicked) throw fail(`button ${label}`);
}

async function goto(path) {
  await send("Page.navigate", { url: `${base}${path}` });
  await waitFor(`location.pathname === ${JSON.stringify(path)}`, `path ${path}`);
}

async function connect() {
  const home = process.env.HOME || "/tmp/home";
  await mkdir(home, { recursive: true });
  await mkdir("/tmp/chrome-user", { recursive: true });
  chrome = spawn(
    chromeBin(),
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--remote-debugging-port=9222",
      "--remote-debugging-address=127.0.0.1",
      "--remote-allow-origins=*",
      "--user-data-dir=/tmp/chrome-user",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  chrome.stderr.on("data", (chunk) => {
    consoleLines.push(redact(chunk.toString()));
  });
  const deadline = Date.now() + WAIT_MS;
  let page;
  while (Date.now() < deadline) {
    try {
      const res = await fetch("http://127.0.0.1:9222/json/list");
      const list = await res.json();
      page = list.find((target) => target.type === "page" && target.webSocketDebuggerUrl);
      if (page) break;
    } catch {
      // The port is not up yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  if (!page) throw fail("chrome", "debug port");
  ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", () => reject(fail("chrome", "debug socket")), { once: true });
  });
  ws.addEventListener("message", onMessage);
  await send("Page.enable");
  await send("Runtime.enable");
}

async function login() {
  await goto("/login");
  await fill("#username", "admin");
  await fill("#password", adminPass);
  await clickButton("Login");
  await waitFor(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes("Logout"))`,
    "button Logout",
  );
}

async function tab() {
  await goto("/kerberos/admin-rights");
  // The page opens on Explained. The text area exists only on the Text tab.
  await waitFor(`document.body.innerText.includes("built-in line")`, "built-in line");
  const text = await evalValue(`document.body.innerText`);
  const hasTab = await evalValue(
    `[...document.querySelectorAll(".nav-tabs .nav-link.active")].some((a) => a.textContent.trim() === "Access")`,
  );
  const hasBuiltIn = text.includes("built-in line");
  if (hasTab && hasBuiltIn) {
    row("tab", "PASS", "Access tab and the built-in line");
  } else {
    row("tab", "FAIL", clip(text).slice(0, 240));
  }
}

async function main() {
  if (!base || !adminPass) throw fail("env", "BROWSER_URL and BROWSER_ADMIN_PASS are required");
  await mkdir(outDir, { recursive: true });
  await connect();
  await login();
  await tab();
}

main()
  .catch(async (err) => {
    row("tab", "FAIL", err.message || "driver failed");
    try {
      const shot = await send("Page.captureScreenshot", { format: "png" });
      await writeFile(`${outDir}/tab.png`, Buffer.from(shot.data, "base64"));
    } catch {
      // The row already says the driver failed.
    }
    await writeFile(`${outDir}/console.txt`, consoleLines.join("\n"));
    process.exitCode = 1;
  })
  .finally(() => {
    if (chrome) chrome.kill("SIGKILL");
  });
