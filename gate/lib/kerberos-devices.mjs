// K8 Devices rows. Chromium in the Playwright image, over CDP, against the gate server.
// A keytab is read from the download link's data URL and written under BROWSER_OUT.
// It is never printed. With BROWSER_ROWS=1 the shell drives each WAIT line, then
// writes /out/go-<tag> after its own in-container kinit.

import { spawn } from "node:child_process";
import { appendFileSync, existsSync, readdirSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";

const outDir = process.env.BROWSER_OUT || "/out";
const mode = process.env.BROWSER_MODE;
const base = process.env.BROWSER_URL;
const adminPass = process.env.BROWSER_ADMIN_PASS || "";
const plainPass = process.env.BROWSER_PLAIN_PASS || "";
const plainUser = process.env.BROWSER_USER || "";
const host = process.env.BROWSER_HOST || "";
const spare = process.env.BROWSER_SPARE || "";
const kcHost = process.env.BROWSER_KC || "";
const realm = process.env.BROWSER_REALM || "";
const closedCause = process.env.BROWSER_CAUSE || "";
const recordRows = process.env.BROWSER_ROWS === "1";
const secrets = [adminPass, plainPass].filter((s) => s.length > 0);
const WAIT_MS = 30000;
const NOT_READY =
  "The realm is not ready: devices are added, changed and removed only on the server that holds the realm, while it is ready.";
const NOT_HTTPS =
  "This page is not served over HTTPS. A keytab is a secret and would cross the network in the clear.";
const KC_WARN =
  "This is the Keycloak principal: Keycloak's Kerberos sign-in stops until it is resumed.";

let chrome;
let ws;
let nextId = 0;
const pending = new Map();

function say(line) {
  const text = redact(line);
  process.stdout.write(`${text}\n`);
  if (recordRows) appendFileSync(`${outDir}/rows.txt`, `${text}\n`);
}

function redact(text) {
  let out = String(text ?? "");
  for (const secret of secrets) out = out.split(secret).join("[redacted]");
  return out;
}

function clip(text) {
  const clean = redact(text).replace(/\s+/g, " ").trim();
  return clean.length > 240 ? clean.slice(0, 240) : clean;
}

function fail(selector, detail) {
  const err = new Error(clip(detail || selector));
  err.selector = selector;
  return err;
}

function pass(name, detail) {
  say(`ROW ${name} PASS${detail ? ` ${clip(detail)}` : ""}`);
}

function failRow(name, detail) {
  say(`ROW ${name} FAIL ${clip(detail || "failed")}`);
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

async function waitFor(expression, selector, timeoutMs = WAIT_MS) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await evalValue(expression)) return;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  let raw = "";
  try {
    raw = await evalValue(
      `document.querySelector(".alert-danger,.alert-warning")?.textContent || ""`,
    );
  } catch {
    raw = "";
  }
  const err = fail(selector, clip(raw) || selector);
  err.alert = clip(raw);
  throw err;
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

async function setSelect(selector, value) {
  await waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, selector);
  const ok = await evalValue(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    const proto = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, "value");
    proto.set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new InputEvent("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return el.value === ${JSON.stringify(value)};
  })()`);
  if (!ok) throw fail(selector, value);
}

async function clickButton(label) {
  const selector = `button ${label}`;
  const ready = `[...document.querySelectorAll("button")].some((b) => b.textContent.includes(${JSON.stringify(label)}) && !b.disabled)`;
  await waitFor(ready, selector);
  const clicked = await evalValue(`(() => {
    const btn = [...document.querySelectorAll("button")].find((b) =>
      b.textContent.includes(${JSON.stringify(label)}) && !b.disabled);
    if (!btn) return false;
    btn.click();
    return true;
  })()`);
  if (!clicked) throw fail(selector, "gone before the click");
}

async function goto(path) {
  await send("Page.navigate", { url: `${base}${path}` });
  await waitFor(`location.pathname === ${JSON.stringify(path)}`, `path ${path}`);
}

async function login(who, password, row) {
  await goto("/login");
  await waitFor(`!!document.querySelector("#username")`, "#username");
  await fill("#username", who);
  await fill("#password", password);
  await clickButton("Login");
  await waitFor(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes("Logout"))`,
    "button Logout",
  );
  pass(row);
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
      "--window-size=1280,1400",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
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
  await send("Emulation.setDeviceMetricsOverride", {
    width: 1280,
    height: 1400,
    deviceScaleFactor: 1,
    mobile: false,
  });
}

async function screenshot(step) {
  try {
    const shot = await send("Page.captureScreenshot", {
      format: "png",
      captureBeyondViewport: true,
    });
    await writeFile(`${outDir}/${step}.png`, Buffer.from(shot.data, "base64"));
  } catch {
    // The row still names what failed when the shot itself fails.
  }
}

async function checkpoint(tag) {
  say(`WAIT ${tag}`);
  const flag = `${outDir}/go-${tag}`;
  const deadline = Date.now() + 180000;
  while (!existsSync(flag)) {
    if (Date.now() > deadline) throw fail("checkpoint", tag);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

async function takeKeytab(tag, titlePart) {
  await waitFor(`!!document.querySelector("#keytab-panel a[download]")`, "#keytab-panel");
  const info = await evalValue(`(() => {
    const panel = document.querySelector("#keytab-panel");
    const a = panel.querySelector("a[download]");
    return {
      href: a.getAttribute("href") || "",
      name: a.getAttribute("download") || "",
      title: panel.querySelector("h5")?.textContent || "",
      meta: panel.querySelector("span.text-muted")?.textContent || "",
      https: panel.textContent.includes(${JSON.stringify(NOT_HTTPS)}),
    };
  })()`);
  const marker = "data:application/octet-stream;base64,";
  if (!info.href.startsWith(marker)) throw fail("keytab", "download is not a data url");
  const bytes = Buffer.from(info.href.slice(marker.length), "base64");
  if (bytes.length < 2 || bytes[0] !== 0x05 || bytes[1] !== 0x02) {
    throw fail("keytab", "bad keytab magic");
  }
  if (!info.title.includes(titlePart)) throw fail("keytab", info.title);
  await writeFile(`${outDir}/${tag}.keytab`, bytes);
  const principal = info.title.replace(/ (was made\.|has new keys\.)$/, "");
  const kvno = (info.meta.match(/key version (\d+)/) || [])[1] || "?";
  say(`KEYTAB ${tag} ${principal} ${kvno}`);
  if (tag === "made") {
    if (info.https) pass("not-https");
    else failRow("not-https", "the keytab panel did not warn");
  }
  if (!info.meta.includes("aes256-cts")) throw fail("keytab", "panel names no aes256");
  await evalValue(`(() => {
    const a = document.querySelector("#keytab-panel a[download]");
    a.addEventListener("click", (event) => event.preventDefault(), { capture: true });
    a.click();
    return true;
  })()`);
  await clickButton("Done");
  const stayed = await evalValue(`!!document.querySelector("#keytab-panel .alert-warning")`);
  if (stayed) await clickButton("Done");
  await waitFor(`!document.querySelector("#keytab-panel")`, "#keytab-panel gone");
  if (tag === "now" || tag === "routine") {
    const key = `(key ${kvno})`;
    await waitFor(
      `(document.querySelector("#device-kvno")?.textContent || "").trim() === ${JSON.stringify(kvno)} && (document.querySelector("#device-keytab")?.textContent || "").includes(${JSON.stringify(key)})`,
      "#device-kvno",
    );
    pass(tag === "now" ? "details-now" : "details-routine", kvno);
  }
}

async function addHost(name, tag) {
  const principal = `host/${name}@${realm}`;
  const local = `host/${name}`;
  await goto("/kerberos/devices/create");
  await waitFor(`!!document.querySelector("#host")`, "#host");
  await fill("#host", name);
  await waitFor(
    `(document.querySelector("#device-principal")?.textContent || "").includes(${JSON.stringify(principal)})`,
    "#device-principal",
  );
  await clickButton("Submit");
  await takeKeytab(tag, "was made.");
  await waitFor(
    `location.pathname.includes("/kerberos/device/host/") && location.pathname.includes(${JSON.stringify(name)})`,
    "device page",
  );
  await waitFor(
    `[...document.querySelectorAll("h3")].some((h) => h.textContent.trim() === ${JSON.stringify(local)})`,
    "device name",
  );
  pass(tag === "made" ? "added" : "spare-added", principal);
}

async function rotate(which) {
  const id = which === "now" ? "rotate-now" : "rotate-routine";
  await clickButton("Rotate keys");
  await waitFor(
    `(document.querySelector("#deviceModalLabel")?.textContent || "").includes("Rotate this device's keys")`,
    "#deviceModalLabel",
  );
  const checked = await evalValue(`(() => {
    const el = document.querySelector(${JSON.stringify(`#${id}`)});
    if (!el) return false;
    el.click();
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return el.checked;
  })()`);
  if (!checked) throw fail(`#${id}`, "not checked");
  await clickButton("Confirm");
  await takeKeytab(which === "now" ? "now" : "routine", "has new keys.");
  pass(which === "now" ? "rotated-now" : "rotated-routine");
}

async function suspend() {
  await clickButton("Active");
  await waitFor(
    `(document.querySelector("#deviceModalLabel")?.textContent || "").includes("Suspend this device?")`,
    "Suspend this device?",
  );
  await clickButton("Confirm");
  await waitFor(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes("Suspended"))`,
    "button Suspended",
  );
  pass("suspended");
}

async function resume() {
  await clickButton("Suspended");
  await waitFor(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes("Active") && !b.textContent.includes("Suspended"))`,
    "button Active",
  );
  pass("resumed");
}

async function removeDevice(local) {
  await clickButton("Remove device");
  await waitFor(
    `(document.querySelector("#deleteDevicesModalLabel")?.textContent || "").includes(${JSON.stringify(`Remove ${local}?`)})`,
    "#deleteDevicesModalLabel",
  );
  await fill("#deleteDeviceName", local);
  await clickButton(`Remove ${local}`);
  await waitFor(
    `location.pathname === "/kerberos/devices" && !(document.body.textContent || "").includes(${JSON.stringify(local)})`,
    "removed from the list",
  );
  pass("removed", local);
}

async function protectedPage() {
  await goto("/kerberos/devices/create");
  await setSelect("#kind", "Service");
  await waitFor(`!!document.querySelector("#service")`, "#service");
  await setSelect("#service", "other");
  await waitFor(`!!document.querySelector("#other_service")`, "#other_service");
  await fill("#other_service", "krbtgt");
  await fill("#host", "example.com");
  await waitFor(
    `(document.querySelector("#device-principal")?.textContent || "").includes("krbtgt/example.com@")`,
    "#device-principal",
  );
  await clickButton("Submit");
  await waitFor(
    `(document.querySelector(".alert-danger")?.textContent || "").includes("is not a device")`,
    ".alert-danger",
  );
  pass("protected-page");
}

async function keycloakList(name) {
  await goto("/kerberos/devices");
  try {
    await waitFor(
      `(document.body.textContent || "").includes(${JSON.stringify(name)})`,
      "keycloak on the list",
    );
    pass("keycloak-listed", name);
    return true;
  } catch (err) {
    failRow("keycloak-listed", err.alert || err.message);
    return false;
  }
}

async function keycloakPage(name) {
  await goto("/kerberos/devices");
  await waitFor(
    `(document.body.textContent || "").includes(${JSON.stringify(name)})`,
    "keycloak on the list",
  );
  const link = await evalValue(`(() => {
    const a = [...document.querySelectorAll("a")].find((el) => el.textContent.trim() === ${JSON.stringify(name)});
    return a ? a.getAttribute("href") : "";
  })()`);
  if (!link) {
    failRow("keycloak-open", "no link");
    failRow("keycloak-no-rotate", "not reached");
    failRow("keycloak-warn", "not reached");
    return;
  }
  await send("Page.navigate", { url: `${base}${link}` });
  await waitFor(
    `[...document.querySelectorAll("a")].some((a) => a.textContent.includes("Open Federation"))`,
    "Open Federation",
  );
  pass("keycloak-open");
  const rotate = await evalValue(
    `[...document.querySelectorAll("button")].some((b) => b.textContent.includes("Rotate keys"))`,
  );
  if (rotate) failRow("keycloak-no-rotate", "Rotate keys is on the page");
  else pass("keycloak-no-rotate");
  await clickButton("Active");
  await waitFor(
    `(document.querySelector("#deviceModal")?.textContent || "").includes(${JSON.stringify(KC_WARN)})`,
    "keycloak warning",
  );
  pass("keycloak-warn");
  await clickButton("Cancel");
}

async function devices() {
  const kc = `HTTP/${kcHost}`;
  const local = `host/${host}`;
  await login("admin", adminPass, "admin-login");
  const listed = await keycloakList(kc);
  await addHost(host, "made");
  await checkpoint("made");
  await rotate("routine");
  await checkpoint("routine");
  await rotate("now");
  await checkpoint("now");
  await suspend();
  await checkpoint("suspended");
  await resume();
  await checkpoint("resumed");
  await addHost(spare, "spare");
  await checkpoint("spare");
  await goto(`/kerberos/device/host/${host}`);
  await removeDevice(local);
  await checkpoint("removed");
  await protectedPage();
  if (listed) await keycloakPage(kc);
  else {
    failRow("keycloak-open", "not reached");
    failRow("keycloak-no-rotate", "not reached");
    failRow("keycloak-warn", "not reached");
  }
}

async function plain() {
  await login(plainUser, plainPass, "plain-login");
  await send("Page.navigate", { url: `${base}/kerberos` });
  await waitFor(`location.pathname.startsWith("/user/")`, "own page");
  const path = await evalValue(`location.pathname`);
  if (path === `/user/${plainUser}`) pass("plain-redirect", path);
  else failRow("plain-redirect", path);
}

async function closedSentence(path, name) {
  await goto(path);
  await waitFor(
    `(document.body.textContent || "").includes(${JSON.stringify(NOT_READY)})`,
    name,
  );
  const text = await evalValue(
    `[...document.querySelectorAll(".alert-warning")].map((el) => el.textContent || "").join(" ")`,
  );
  if (text.includes(NOT_READY) && closedCause && text.includes(closedCause)) pass(name);
  else failRow(name, clip(text) || "no cause");
}

async function buttonState(label) {
  return evalValue(`(() => {
    const btn = [...document.querySelectorAll("button")].find((b) =>
      b.textContent.includes(${JSON.stringify(label)}));
    if (!btn) return "missing";
    return btn.disabled ? "disabled" : "enabled";
  })()`);
}

async function closed() {
  const spareName = `host/${spare}`;
  await login("admin", adminPass, "closed-login");
  await closedSentence("/kerberos/devices", "closed-list");
  const add = await evalValue(`(() => {
    const link = [...document.querySelectorAll("a")].find((a) => a.textContent.includes("Add device"));
    if (!link) return "missing";
    return link.hasAttribute("disabled") && link.classList.contains("disabled") ? "disabled" : "enabled";
  })()`);
  if (add === "disabled") pass("closed-add-disabled", "Add device");
  else failRow("closed-add-disabled", add);

  const picked = await evalValue(`(() => {
    const row = [...document.querySelectorAll("tr")].find((tr) =>
      (tr.textContent || "").includes(${JSON.stringify(spareName)}));
    if (!row) return "no row";
    const box = row.querySelector('input[type="checkbox"]');
    if (!box) return "no box";
    box.click();
    return "clicked";
  })()`);
  if (picked !== "clicked") failRow("closed-remove-disabled", picked);
  else {
    const deadline = Date.now() + WAIT_MS;
    let grey = "waiting";
    while (Date.now() < deadline) {
      grey = await evalValue(`(() => {
        const row = [...document.querySelectorAll("tr")].find((tr) =>
          (tr.textContent || "").includes(${JSON.stringify(spareName)}));
        const box = row && row.querySelector('input[type="checkbox"]');
        const btn = [...document.querySelectorAll("button")].find((b) =>
          b.textContent.includes("Remove device"));
        if (!box || !box.checked) return "unchecked";
        if (!btn) return "missing";
        return btn.disabled ? "disabled" : "enabled";
      })()`);
      if (grey === "disabled") break;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    if (grey === "disabled") pass("closed-remove-disabled", "Remove device");
    else failRow("closed-remove-disabled", grey);
  }

  await closedSentence("/kerberos/devices/create", "closed-add");
  const submit = await buttonState("Submit");
  if (submit === "disabled") pass("closed-submit-disabled", "Submit");
  else failRow("closed-submit-disabled", submit);

  await closedSentence(`/kerberos/device/host/${spare}`, "closed-device");
  const rotate = await buttonState("Rotate keys");
  const remove = await buttonState("Remove device");
  const save = await buttonState("Submit");
  const status = await evalValue(`(() => {
    const btn = [...document.querySelectorAll("button")].find((b) =>
      b.textContent.includes("Active") || b.textContent.includes("Suspended"));
    if (!btn) return "missing";
    return btn.disabled ? "disabled" : "enabled";
  })()`);
  const grey = [rotate, status, remove, save].join(" ");
  if (grey === "disabled disabled disabled disabled") pass("closed-device-grey", grey);
  else failRow("closed-device-grey", grey);
}

try {
  await connect();
  if (mode === "devices") await devices();
  else if (mode === "plain") await plain();
  else if (mode === "closed") await closed();
  else throw fail("mode", mode || "unset");
  say("DONE");
} catch (err) {
  failRow(err.selector || "driver", err.alert || err.message || err);
  await screenshot("fail");
  process.exitCode = 1;
} finally {
  if (chrome) chrome.kill("SIGKILL");
}
