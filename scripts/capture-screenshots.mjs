#!/usr/bin/env node
/**
 * Captures genuine headless Google Chrome screenshots of every ZeroGate screen
 * and asserts zero console/uncaught page errors. Uses Node 24 built-in WebSocket + CDP.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const BASE = process.env.ZEROGATE_FRONTEND_URL || 'http://localhost:5175';
const OUT_DIR = path.resolve('docs/screenshots');
const PORT = 9223;

let email = process.env.ZEROGATE_BOOTSTRAP_ADMIN_EMAIL || 'admin@zerogate.local';
let password = process.env.ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD || '';
if (!password && fs.existsSync('.env')) {
  for (const line of fs.readFileSync('.env', 'utf8').split('\n')) {
    if (line.startsWith('ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD=')) password = line.split('=', 2)[1].trim();
    if (line.startsWith('ZEROGATE_BOOTSTRAP_ADMIN_EMAIL=')) email = line.split('=', 2)[1].trim();
  }
}
fs.mkdirSync(OUT_DIR, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.errors = [];
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.errors.push(`JS exception: ${msg.params.exceptionDetails?.text}`);
      } else if (msg.method === 'Console.messageAdded' && msg.params.message?.level === 'error') {
        this.errors.push(`Console error: ${msg.params.message.text}`);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    return res.result?.value;
  }
  async shot(filename) {
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    const full = path.join(OUT_DIR, filename);
    fs.writeFileSync(full, Buffer.from(data, 'base64'));
    console.log(`[SAVED] docs/screenshots/${filename}`);
  }
}

async function waitForTarget() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === 'page');
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(250);
  }
  throw new Error('Timed out waiting for headless Chrome DevTools');
}

const chrome = spawn(CHROME, [
  '--headless=new',
  `--remote-debugging-port=${PORT}`,
  '--window-size=1440,900',
  '--disable-gpu',
  '--no-first-run',
  '--no-default-browser-check',
  '--user-data-dir=/tmp/zg-chrome-qa',
  'about:blank',
], { stdio: 'ignore' });

try {
  const wsUrl = await waitForTarget();
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  const cdp = new CDP(ws);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

  // 1. Login screen
  await cdp.send('Page.navigate', { url: `${BASE}/login` });
  await sleep(1500);
  await cdp.shot('login.png');

  // Sign in via real form inputs
  await cdp.eval(`
    const setVal = (sel, val) => {
      const el = document.querySelector(sel);
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      setter.call(el, val);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };
    setVal('input[type="email"]', ${JSON.stringify(email)});
    setVal('input[type="password"]', ${JSON.stringify(password)});
    document.querySelector('button[type="submit"]').click();
  `);
  await sleep(2500);

  const pages = [
    ['/', 'dashboard.png', 2000],
    ['/clients', 'api-clients.png', 1500],
    ['/policies', 'policy-management.png', 1500],
    ['/simulator', 'policy-simulator.png', 1500],
    ['/routes', 'gateway-routes.png', 1500],
    ['/tenants', 'tenants.png', 1500],
    ['/events', 'security-events.png', 1500],
    ['/threats', 'threat-detection.png', 1500],
    ['/rate-limits', 'rate-limiting.png', 1500],
    ['/settings', 'settings.png', 1500],
  ];

  for (const [route, file, waitMs] of pages) {
    await cdp.send('Page.navigate', { url: `${BASE}${route}` });
    await sleep(waitMs);
    if (route === '/simulator') {
      await cdp.eval(`document.querySelector('button[type="submit"]')?.click();`);
      await sleep(1000);
    }
    const pathNow = await cdp.eval('window.location.pathname');
    const textLen = await cdp.eval('document.body.innerText.trim().length');
    console.log(`[CHECK] ${route} -> rendered path=${pathNow} textLen=${textLen}`);
    await cdp.shot(file);
  }

  // Mobile responsive check on Overview
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await cdp.send('Page.navigate', { url: `${BASE}/` });
  await sleep(1500);
  const overflow = await cdp.eval('document.documentElement.scrollWidth > window.innerWidth');
  console.log(`[CHECK] Mobile 390px horizontal overflow: ${overflow}`);
  await cdp.shot('dashboard-mobile.png');

  if (cdp.errors.length > 0) {
    console.error('BROWSER ERRORS:', cdp.errors);
    process.exitCode = 1;
  } else {
    console.log('ZERO browser console/JS errors across all 11 screens.');
  }
  ws.close();
} finally {
  chrome.kill('SIGTERM');
}
