import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { exportRecoveryAttachmentInventory, restoreRecoveryAttachmentInventory, readRecoveryAttachmentCiphertext } from '../public/e2ee/recovery-attachments.js';
if (!globalThis.crypto) globalThis.crypto = webcrypto;

class MemoryStore {
  constructor() {
    this.meta = new Map();
    this.outbox = new Map();
  }
  async keys(name) { return [...this[name].keys()]; }
  async get(name, key) { return this[name].get(key) ?? null; }
  async unseal(value) { return value; }
}
class FakeIndexedDB {
  constructor() { this.databases = new Map(); }
  open(name) {
    const request = {};
    queueMicrotask(() => {
      let db = this.databases.get(name);
      const fresh = !db;
      if (!db) {
        db = {
          objectStoreNames: Object.assign(new Set(), { contains(name) { return this.has(name); } }),
          stores: new Map(),
          close() {},
          createObjectStore: (storeName, options) => {
            db.objectStoreNames.add(storeName);
            db.stores.set(storeName, new Map());
            return { keyPath: options?.keyPath };
          },
          transaction: (storeName) => {
            const tx = { error: null };
            tx.objectStore = () => ({
              put: (value) => { db.stores.get(storeName).set(value.id, value); },
              get: (key) => {
                const result = { result: undefined };
                queueMicrotask(() => { result.result = db.stores.get(storeName).get(key); result.onsuccess?.(); });
                return result;
              }
            });
            queueMicrotask(() => tx.oncomplete?.());
            return tx;
          }
        };
        this.databases.set(name, db);
      }
      request.result = db;
      if (fresh) request.onupgradeneeded?.();
      request.onsuccess?.();
    });
    return request;
  }
}

const store = new MemoryStore();
store.meta.set('history:conversation-1', [
  { id: 'm1', content: { type: 'attachment', blob: { id: 'blob-1' } } }
]);
store.outbox.set('queued-1', {
  conversationId: 'conversation-2',
  status: 'pending',
  sealed: { type: 'attachment', blob: { id: 'blob-2' } }
});
const bytesById = new Map([
  ['blob-1', new Uint8Array([1, 2, 3, 4])],
  ['blob-2', new Uint8Array([9, 8, 7])]
]);
const calls = [];
const inventory = await exportRecoveryAttachmentInventory(store, {
  async downloadAttachment(conversationId, id) {
    calls.push([conversationId, id]);
    return bytesById.get(id);
  }
});
assert.deepEqual(calls, [['conversation-1', 'blob-1'], ['conversation-2', 'blob-2']]);
assert.equal(inventory.items.length, 2);
assert.match(inventory.items[0].sha256, /^[0-9a-f]{64}$/);

const indexedDB = new FakeIndexedDB();
const restored = await restoreRecoveryAttachmentInventory(inventory, { indexedDB, namespace: 'device-A' });
assert.deepEqual(restored, { restored: 2 });
assert.deepEqual(await readRecoveryAttachmentCiphertext('blob-1', 'conversation-1', { indexedDB, namespace: 'device-A' }), bytesById.get('blob-1'));
assert.equal(await readRecoveryAttachmentCiphertext('blob-1', 'wrong-conversation', { indexedDB, namespace: 'device-A' }), null);
// A second restored device may reuse an attachment ID without overwriting the first device's media.
const deviceBBytes = new Uint8Array([5, 6, 7]);
const deviceBInventory = { items: [{ id: 'blob-1', conversationId: 'conversation-B', ciphertext: deviceBBytes, sha256: await (async () => {
  const digest = await crypto.subtle.digest('SHA-256', deviceBBytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
})() }] };
await restoreRecoveryAttachmentInventory(deviceBInventory, { indexedDB, namespace: 'device-B' });
assert.deepEqual(await readRecoveryAttachmentCiphertext('blob-1', 'conversation-1', { indexedDB, namespace: 'device-A' }), bytesById.get('blob-1'));
assert.deepEqual(await readRecoveryAttachmentCiphertext('blob-1', 'conversation-B', { indexedDB, namespace: 'device-B' }), deviceBBytes);
assert.equal(await readRecoveryAttachmentCiphertext('blob-1', 'conversation-1', { indexedDB }), null);

const corrupted = structuredClone(inventory);
corrupted.items[0].ciphertext[0] ^= 0xff;
await assert.rejects(() => restoreRecoveryAttachmentInventory(corrupted, { indexedDB }), { code: 'RECOVERY_ATTACHMENT_INVALID' });
console.log('E2EE recovery attachment export/restore tests passed');
