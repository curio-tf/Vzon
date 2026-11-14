import { VzonError, b64, unb64, te, td, randomHex } from './util.js';
const STORES = ['meta', 'account', 'sessions', 'outbox', 'trust'];
export class IdbStore {
  constructor(db) { this.db = db; this.wrapKey = null; }
  static async open(name, idb = globalThis.indexedDB) {
    if (!idb) throw new VzonError('NO_INDEXEDDB', 'IndexedDB is unavailable; refusing E2EE without durable storage');
    const db = await new Promise((res, rej) => {
      const r = idb.open(name, 1);
      r.onupgradeneeded = () => { for (const s of STORES) r.result.createObjectStore(s); };
      r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
    });
    const st = new IdbStore(db); await st._initWrapKey(); return st;
  }
  async _initWrapKey() {
    let k = await this.get('meta', 'wrapKey');
    if (!k) { k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); await this.batch([{ store: 'meta', key: 'wrapKey', value: k }]); }
    if (k.extractable) throw new VzonError('WEAK_KEY', 'Stored wrapping key is extractable');
    this.wrapKey = k;
  }
  get(store, key) { return new Promise((res, rej) => { const r = this.db.transaction(store).objectStore(store).get(key); r.onsuccess = () => res(r.result ?? null); r.onerror = () => rej(r.error); }); }
  keys(store) { return new Promise((res, rej) => { const r = this.db.transaction(store).objectStore(store).getAllKeys(); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
  putIfAbsent(store, key, value) {
    return new Promise((res, rej) => {
      const tx = this.db.transaction(store, 'readwrite'), os = tx.objectStore(store); let created = false; const get = os.get(key);
      get.onsuccess = () => { if (get.result === undefined) { os.put(value, key); created = true; } };
      get.onerror = () => rej(get.error); tx.oncomplete = () => res(created); tx.onerror = () => rej(tx.error); tx.onabort = () => rej(tx.error || new Error('transaction aborted'));
    });
  }
  batch(ops) {
    return new Promise((res, rej) => {
      const tx = this.db.transaction([...new Set(ops.map(o => o.store))], 'readwrite');
      for (const o of ops) { const os = tx.objectStore(o.store); if (o.delete) os.delete(o.key); else os.put(o.value, o.key); }
      tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); tx.onabort = () => rej(tx.error || new Error('transaction aborted'));
    });
  }
  async seal(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12)), ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.wrapKey, te.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64(out);
  }
  async unseal(s) {
    const u = unb64(s);
    try { return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, this.wrapKey, u.slice(12)))); }
    catch { throw new VzonError('STORE_CORRUPT', 'Sealed local data failed authentication'); }
  }
  async pickleKeyHex() {
    const sealed = await this.get('meta', 'pickleKey');
    if (sealed) return (await this.unseal(sealed)).k;
    const k = randomHex(32); await this.batch([{ store: 'meta', key: 'pickleKey', value: await this.seal({ k }) }]); return k;
  }
  close() { this.db.close(); }
}
