// Opens https://decodepad.com/ in Chromium, Firefox and WebKit and starts a Worker from a blob, the same way the
// page starts the engine. Inside it, fetch, XHR, WebSocket and importScripts must all be refused by the page's
// Content-Security-Policy. Exit code 1 if any of them succeeds.
// Needs: npm i -D playwright@1.49.1 && npx playwright install --with-deps chromium firefox webkit
import { chromium, firefox, webkit } from 'playwright';

const url = process.argv[2] || 'https://decodepad.com/';
const PROBE = `
const out = {};
const t = async (k, f) => { try { await f(); out[k] = 'ALLOWED'; } catch (e) { out[k] = 'blocked'; } };
(async () => {
  await t('fetch', () => fetch('https://example.com/?probe=1'));
  await t('xhr', () => new Promise((res, rej) => { const x = new XMLHttpRequest(); x.open('GET', 'https://example.com/?probe=2'); x.onload = res; x.onerror = rej; x.send(); }));
  await t('websocket', () => new Promise((res, rej) => { const w = new WebSocket('wss://example.com/'); w.onopen = res; w.onerror = rej; setTimeout(rej, 3000); }));
  await t('importScripts', () => importScripts('https://example.com/x.js'));
  postMessage(out);
})();`;
let bad = false;
for (const [name, type] of Object.entries({ chromium, firefox, webkit })) {
  const browser = await type.launch();
  const page = await browser.newPage();
  await page.goto(url, { waitUntil: 'load' });
  const res = await page.evaluate((src) => new Promise((resolve) => {
    try {
      const u = URL.createObjectURL(new Blob([src], { type: 'text/javascript' }));
      const w = new Worker(u);
      w.onmessage = (e) => resolve(e.data);
      w.onerror = (e) => resolve({ worker: 'refused: ' + (e.message || e.type) });
      setTimeout(() => resolve({ timeout: true }), 12000);
    } catch (e) { resolve({ worker: 'refused: ' + e.message }); }
  }), PROBE);
  const allowed = Object.entries(res).filter(([, v]) => v === 'ALLOWED' || v === true);
  console.log(name.padEnd(9), JSON.stringify(res));
  if (allowed.length) bad = true;
  await browser.close();
}
if (bad) { console.error('FAIL: a Worker started by the page could reach the network'); process.exit(1); }
console.log('OK: Workers started by the page cannot reach the network in any engine.');
