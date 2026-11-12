import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import { chromium } from 'playwright';

const root = resolve('.');
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8' };
const server = createServer(async (req, res) => {
  try {
    const path = resolve(root, '.' + decodeURIComponent(new URL(req.url, 'http://localhost').pathname));
    if (path !== root && !path.startsWith(root + sep)) throw new Error('path traversal');
    const body = await readFile(path);
    res.writeHead(200, { 'content-type': mime[extname(path)] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(body);
  } catch {
    res.writeHead(404); res.end('not found');
  }
});
await new Promise((resolveListen) => server.listen(4173, '127.0.0.1', resolveListen));
let browser;
try {
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('http://127.0.0.1:4173/test/e2ee-browser/index.html');
  const first = await page.evaluate(async () => {
    const { IdbStore } = await import('/public/e2ee/idb-store.js');
    const store = await IdbStore.open('vzon-e2ee-browser-ci');
    const key = await store.pickleKeyHex();
    const sealed = await store.seal({ marker: 'survives-reopen' });
    const a = await IdbStore.open('vzon-e2ee-browser-ci');
    const b = await IdbStore.open('vzon-e2ee-browser-ci');
    const results = await Promise.all([
      a.putIfAbsent('meta', 'atomic-race', 'writer-a'),
      b.putIfAbsent('meta', 'atomic-race', 'writer-b')
    ]);
    const winner = await store.get('meta', 'atomic-race');
    const wrapKey = await store.get('meta', 'wrapKey');
    store.close(); a.close(); b.close();
    return { key, sealed, results, winner, extractable: wrapKey.extractable, type: wrapKey.type, algorithm: wrapKey.algorithm.name };
  });
  if (first.results.filter(Boolean).length !== 1) throw new Error('putIfAbsent did not have exactly one winner');
  if (!['writer-a', 'writer-b'].includes(first.winner)) throw new Error('atomic race stored an unexpected value');
  if (first.extractable !== false || first.type !== 'secret' || first.algorithm !== 'AES-GCM') throw new Error('wrapping key is not a non-extractable AES-GCM secret key');

  await page.reload();
  const reopened = await page.evaluate(async () => {
    const { IdbStore } = await import('/public/e2ee/idb-store.js');
    const store = await IdbStore.open('vzon-e2ee-browser-ci');
    const key = await store.pickleKeyHex();
    const sealed = await store.get('meta', 'persist-check');
    const value = await store.unseal(sealed);
    store.close();
    return { key, value };
  }).catch(async () => null);
  // Save a sealed persistence probe before reload, then validate it after reload.
  if (reopened !== null) throw new Error('persistence probe unexpectedly existed before it was written');

  const probePage = await context.newPage();
  await probePage.goto('http://127.0.0.1:4173/test/e2ee-browser/index.html');
  await probePage.evaluate(async ({ key }) => {
    const { IdbStore } = await import('/public/e2ee/idb-store.js');
    const store = await IdbStore.open('vzon-e2ee-browser-ci');
    await store.batch([{ store: 'meta', key: 'persist-check', value: await store.seal({ key, marker: 'persisted' }) }]);
    store.close();
  }, { key: first.key });
  await probePage.reload();
  const persisted = await probePage.evaluate(async () => {
    const { IdbStore } = await import('/public/e2ee/idb-store.js');
    const store = await IdbStore.open('vzon-e2ee-browser-ci');
    const key = await store.pickleKeyHex();
    const value = await store.unseal(await store.get('meta', 'persist-check'));
    store.close();
    return { key, value };
  });
  if (persisted.key !== first.key || persisted.value.key !== first.key || persisted.value.marker !== 'persisted') {
    throw new Error('IndexedDB identity or sealed data did not survive page reload');
  }

  const pageA = await context.newPage();
  const pageB = await context.newPage();
  await Promise.all([pageA.goto('http://127.0.0.1:4173/test/e2ee-browser/index.html'), pageB.goto('http://127.0.0.1:4173/test/e2ee-browser/index.html')]);
  const lockResults = await Promise.all([pageA, pageB].map((p) => p.evaluate(async () => {
    const { IdbStore } = await import('/public/e2ee/idb-store.js');
    const store = await IdbStore.open('vzon-e2ee-browser-ci');
    await store.withLock('cross-tab-test', async () => {
      const active = Number(localStorage.getItem('vzon-lock-active') || '0') + 1;
      localStorage.setItem('vzon-lock-active', String(active));
      const max = Math.max(active, Number(localStorage.getItem('vzon-lock-max') || '0'));
      localStorage.setItem('vzon-lock-max', String(max));
      await new Promise((r) => setTimeout(r, 120));
      localStorage.setItem('vzon-lock-active', String(Number(localStorage.getItem('vzon-lock-active')) - 1));
    });
    store.close();
    return true;
  })));
  const maxConcurrent = await pageA.evaluate(() => Number(localStorage.getItem('vzon-lock-max') || '0'));
  if (!lockResults.every(Boolean) || maxConcurrent !== 1) throw new Error('Web Lock did not serialize operations across tabs');

  console.log('E2EE_BROWSER_STORAGE_OK: IndexedDB persistence, non-extractable AES-GCM key, atomic first-writer-wins storage, and cross-tab Web Locks passed in Chromium');
} finally {
  if (browser) await browser.close();
  await new Promise((r) => server.close(r));
}
