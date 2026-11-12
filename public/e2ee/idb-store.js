// Device-local persistent storage on IndexedDB.
//
// Protection model (be honest about it):
//  * Olm account/session state is already encrypted by vodozemac with a random 32-byte "pickle key".
//  * That pickle key, and sealed objects such as outbox plaintext, are protected with an AES-256-GCM WebCrypto key that is
//    generated NON-EXTRACTABLE and kept in IndexedDB as a CryptoKey object. Copying the database files does not yield the key bytes,
//    and page JavaScript cannot export it. It does NOT stop code running in this origin (XSS, a malicious app update) from
//    *using* the key to decrypt. There is no user passphrase in this version.
import { VzonError, b64, unb64, te, td, randomHex } from './util.js';

const STORES = ['meta', 'account', 'sessions', 'outbox', 'trust'];

export class IdbStore {
  constructor(db) { this.db = db; this.wrapKey = null; }

  static async open(name, idb = globalThis.indexedDB) {
    if (!idb) throw new VzonError('NO_INDEXEDDB', 'IndexedDB is not available: refusing to run E2EE without durable encrypted storage');
    const db = await new Promise((res, rej) => {
      const r = idb.open(name, 1);
      r.onupgradeneeded = () => { for (const s of STORES) r.result.createObjectStore(s); };
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
    const st = new IdbStore(db);
    await st._initWrapKey();
    return st;
  }

  async _initWrapKey() {
    let k = await this.get('meta', 'wrapKey');
    if (!k) {
      const candidate = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await this.putIfAbsent('meta', 'wrapKey', candidate);
      k = await this.get('meta', 'wrapKey');
    }
    if (!k || k.extractable || k.type !== 'secret' || k.algorithm?.name !== 'AES-GCM' ||
        !Array.isArray(k.usages) || !k.usages.includes('encrypt') || !k.usages.includes('decrypt')) {
      throw new VzonError('WEAK_KEY', 'Stored wrapping key is invalid or extractable: refusing to use it');
    }
    this.wrapKey = k;
  }

  get(store, key) {
    return new Promise((res, rej) => { const r = this.db.transaction(store).objectStore(store).get(key); r.onsuccess = () => res(r.result ?? null); r.onerror = () => rej(r.error); });
  }
  keys(store) {
    return new Promise((res, rej) => { const r = this.db.transaction(store).objectStore(store).getAllKeys(); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  }
  /** Apply several puts/deletes in ONE IndexedDB transaction (all or nothing). Never await non-IDB work inside. */
  // Atomically create a record only if it does not already exist. This prevents two tabs
  // opening a fresh account at the same time from generating competing device identities.
  putIfAbsent(store, key, value) {
    return new Promise((res, rej) => {
      const tx = this.db.transaction(store, 'readwrite');
      const os = tx.objectStore(store);
      let created = false;
      const get = os.get(key);
      get.onsuccess = () => {
        if (get.result === undefined) { os.put(value, key); created = true; }
      };
      get.onerror = () => rej(get.error);
      tx.oncomplete = () => res(created);
      tx.onerror = () => rej(tx.error);
      tx.onabort = () => rej(tx.error || new Error('transaction aborted'));
    });
  }
  // Serialize stateful Olm operations across tabs/windows. If Web Locks is unavailable,
  // fail closed: a per-instance promise queue cannot protect a shared IndexedDB ratchet.
  async withLock(name, fn) {
    const locks = globalThis.navigator?.locks;
    if (!locks?.request) throw new VzonError('LOCK_UNAVAILABLE', 'This browser cannot safely coordinate E2EE state across tabs');
    return locks.request(`vzon-e2ee:${name}`, { mode: 'exclusive' }, fn);
  }

  batch(ops) {
    return new Promise((res, rej) => {
      const tx = this.db.transaction([...new Set(ops.map((o) => o.store))], 'readwrite');
      for (const o of ops) { const os = tx.objectStore(o.store); if (o.delete) os.delete(o.key); else os.put(o.value, o.key); }
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
      tx.onabort = () => rej(tx.error || new Error('transaction aborted'));
    });
  }

  async seal(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.wrapKey, te.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
    return b64(out);
  }
  async unseal(s) {
    const u = unb64(s);
    try { return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, this.wrapKey, u.slice(12)))); }
    catch { throw new VzonError('STORE_CORRUPT', 'Sealed local data failed authentication'); }
  }

  /** 32-byte vodozemac pickle key (hex), stored only in sealed form. */
  async pickleKeyHex() {
    let sealed = await this.get('meta', 'pickleKey');
    if (!sealed) {
      const candidate = await this.seal({ k: randomHex(32) });
      await this.putIfAbsent('meta', 'pickleKey', candidate);
      sealed = await this.get('meta', 'pickleKey');
    }
    if (!sealed) throw new VzonError('KEY_STORAGE_FAILED', 'could not persist the local pickle key');
    return (await this.unseal(sealed)).k;
  }

  /** Test/diagnostic: raw JSON dump of every store (the CryptoKey itself is reported as a descriptor). */
  async dumpRaw() {
    const out = {};
    for (const s of STORES) {
      out[s] = {};
      for (const k of await this.keys(s)) { const v = await this.get(s, k); out[s][k] = v && v.type === 'secret' ? { cryptoKey: true, extractable: v.extractable } : v; }
    }
    return JSON.stringify(out);
  }
  close() { this.db.close(); }
}