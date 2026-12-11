#!/usr/bin/env node

import http from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";

const __dirname = dirname(fileURLToPath(import.meta.url));
const [serverUrl, targetAddress] = process.argv.slice(2);

if (!serverUrl || !targetAddress) {
  console.error("usage: browser-spec-candidate.mjs serverURL remote-address");
  process.exit(1);
}

const pagePath = resolve(__dirname, "spec-candidate.html");
const distDir = resolve(__dirname, "../dist");

const done = deferred();
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
  if (req.method === "POST" && url.pathname === "/report") {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const report = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    log(`${report.status}: ${report.message || ""}`);
    res.writeHead(204).end();
    if (report.status === "ok") done.resolve();
    if (report.status === "fail") done.reject(new Error(report.message || "browser candidate failed"));
    return;
  }

  if (req.method === "GET" && url.pathname === "/dist/index.js") {
    const js = await readFile(resolve(distDir, "index.js"));
    res.writeHead(200, { "content-type": "text/javascript" }).end(js);
    return;
  }

  if (req.method === "GET" && url.pathname === "/") {
    const html = await readFile(pagePath);
    res.writeHead(200, { "content-type": "text/html" }).end(html);
    return;
  }

  res.writeHead(404).end();
});

server.listen(0, "127.0.0.1", async () => {
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const pageURL =
    `${base}/?server=${encodeURIComponent(serverUrl)}` +
    `&target=${encodeURIComponent(targetAddress)}` +
    `&report=${encodeURIComponent(`${base}/report`)}` +
    `&client=${encodeURIComponent("/dist/index.js")}`;

  log(`opening ${pageURL}`);
  try {
    browser = await openBrowser(pageURL);
  } catch (err) {
    done.reject(err);
  }
});

let browser;
let exitCode = 0;
try {
  await done.promise;
} catch (err) {
  console.error(err?.stack || err);
  exitCode = 1;
}
await browser?.close().catch(() => {});
server.close();
process.exit(exitCode);

// SPEC_CANDIDATE_BROWSER=headless runs the page in Playwright's headless
// Chromium (used by CI). Otherwise the page opens in the system browser.
async function openBrowser(url) {
  if (process.env.SPEC_CANDIDATE_BROWSER === "headless") {
    return openHeadless(url);
  }
  openSystemBrowser(url);
  return undefined;
}

async function openHeadless(url) {
  const { chromium } = await import("playwright");
  const browser = await chromium.launch({
    args: [
      // Offer real host candidates instead of mDNS .local names, which the
      // Go tester cannot resolve on CI runners.
      "--disable-features=WebRtcHideLocalIpsWithMdns",
      "--allow-loopback-in-peer-connection",
    ],
  });
  const page = await browser.newPage();
  page.on("console", (msg) => log(`console.${msg.type()}: ${msg.text()}`));
  page.on("pageerror", (err) => done.reject(err));
  await page.goto(url);
  return browser;
}

function openSystemBrowser(url) {
  const cmd = process.env.BROWSER || defaultBrowserCommand();
  const args =
    process.platform === "win32" && !process.env.BROWSER
      ? ["/c", "start", "", url]
      : [url];
  const child = spawn(cmd, args, {
    stdio: "ignore",
    detached: true,
  });
  child.unref();
}

function defaultBrowserCommand() {
  if (process.platform === "darwin") return "open";
  if (process.platform === "win32") return "cmd";
  return "xdg-open";
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function log(message) {
  console.error(`[browser-spec-candidate] ${new Date().toISOString().slice(11, 23)} ${message}`);
}
