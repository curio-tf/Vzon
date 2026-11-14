import { VzonError } from './util.js';

const DB_NAME = 'vzon-e2ee-recovery-media-v1';
const STORE_NAME = 'attachments';
const MAX_CIPHERTEXT = 1024 * 1024 + 16;

function fail(code, message) { throw new VzonError(code, message); }
function isAttachment(content) { return content?.type === 'attachment'; }

async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function referencedAttachments(stores) {
  const refs = new Map();
  const add = (id, conversationId, message) => {
    if (typeof id !== 'string' || !id || typeof conversationId !== 'string' || !conversationId) {
      fail('BAD_RECOVERY_SNAPSHOT', message);
    }
    const prior = refs.get(id);
    if (prior && prior !== conversationId) {
      fail('BAD_RECOVERY_SNAPSHOT', 'Attachment ID is referenced from multiple conversations');
    }
    refs.set(id, conversationId);
  };
  for (const record of stores.meta || []) {
    if (!record.key.startsWith('history:')) continue;
    const conversationId = record.key.slice(8);
    for (const message of record.value || []) {
      const content = message?.content;
      if (isAttachment(content)) add(content.blob?.id, conversationId, 'Attachment history reference is invalid');
    }
  }
  for (const record of stores.outbox || []) {
    const content = record.value?.recoveryContent;
    if (isAttachment(content)) {
      add(content.blob?.id, record.value.conversationId, 'Queued attachment reference is invalid');
    }
  }
  return refs;
}

/** Download every referenced attachment as ciphertext while the engine mutation lock is held. */
export async function exportRecoveryAttachmentInventory(store, transport) {
  if (!store) fail('RECOVERY_ATTACHMENTS_UNAVAILABLE', 'E2EE store is unavailable');
  const stores = { meta: [], outbox: [] };
  for (const key of await store.keys('meta')) {
    if (!String(key).startsWith('history:')) continue;
    stores.meta.push({ key, value: await store.unseal(await store.get('meta', key)) });
  }
  for (const key of await store.keys('outbox')) {
    const value = await store.get('outbox', key);
    if (!value || value.status === 'failed') continue;
    const content = value.sealed ? await store.unseal(value.sealed) : null;
    stores.outbox.push({ key, value: { ...value, recoveryContent: content } });
  }
  const refs = referencedAttachments(stores);
  if (!refs.size) return { items: [] };
  if (!transport || typeof transport.downloadAttachment !== 'function') {
    fail('RECOVERY_ATTACHMENTS_UNAVAILABLE', 'Attachment backup requires the authenticated E2EE transport');
  }
  const items = [];
  for (const [id, conversationId] of refs) {
    const ciphertext = await transport.downloadAttachment(conversationId, id);
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length < 1 || ciphertext.length > MAX_CIPHERTEXT) {
      fail('RECOVERY_ATTACHMENT_INVALID', 'Attachment ciphertext is missing or outside the supported size limit');
    }
    items.push({ id, conversationId, ciphertext, sha256: await sha256(ciphertext) });
  }
  return { items };
}

function openRecoveryMediaDb(idb, namespace = 'default') {
  if (typeof namespace !== 'string' || !namespace || namespace.length > 256) {
    fail('RECOVERY_ATTACHMENTS_UNAVAILABLE', 'Recovery media namespace is invalid');
  }
  return new Promise((resolve, reject) => {
    const request = idb.open(`${DB_NAME}:${namespace}`, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE_NAME)) {
        request.result.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Recovery media database unavailable'));
  });
}

/** Validate all bytes before writing; one transaction installs the complete ciphertext set. */
export async function restoreRecoveryAttachmentInventory(attachments, { indexedDB = globalThis.indexedDB, namespace = 'default' } = {}) {
  if (!indexedDB || !attachments || !Array.isArray(attachments.items)) {
    fail('RECOVERY_ATTACHMENTS_UNAVAILABLE', 'Recovery media storage is unavailable');
  }
  const seen = new Set();
  const prepared = [];
  for (const item of attachments.items) {
    if (!item || typeof item.id !== 'string' || !item.id || typeof item.conversationId !== 'string' ||
        !item.conversationId || seen.has(item.id) || !(item.ciphertext instanceof Uint8Array) ||
        item.ciphertext.length < 1 || item.ciphertext.length > MAX_CIPHERTEXT ||
        typeof item.sha256 !== 'string' || await sha256(item.ciphertext) !== item.sha256) {
      fail('RECOVERY_ATTACHMENT_INVALID', 'Attachment ciphertext inventory failed validation');
    }
    seen.add(item.id);
    prepared.push({ id: item.id, conversationId: item.conversationId, ciphertext: new Blob([item.ciphertext], { type: 'application/octet-stream' }), sha256: item.sha256, restoredAt: Date.now() });
  }
  const db = await openRecoveryMediaDb(indexedDB, namespace);
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const os = tx.objectStore(STORE_NAME);
      for (const item of prepared) os.put(item);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Recovery media transaction failed'));
      tx.onabort = () => reject(tx.error || new Error('Recovery media transaction aborted'));
    });
  } finally { db.close(); }
  return { restored: prepared.length };
}

/** Read a previously restored ciphertext blob; callers must still authenticate/decrypt it. */
export async function readRecoveryAttachmentCiphertext(id, conversationId, { indexedDB = globalThis.indexedDB, namespace = 'default' } = {}) {
  if (!indexedDB) return null;
  const db = await openRecoveryMediaDb(indexedDB, namespace);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const request = tx.objectStore(STORE_NAME).get(String(id));
      request.onsuccess = async () => {
        const item = request.result;
        if (!item || item.conversationId !== conversationId) return resolve(null);
        try {
          const bytes = new Uint8Array(await item.ciphertext.arrayBuffer());
          if (await sha256(bytes) !== item.sha256) return reject(new VzonError('RECOVERY_ATTACHMENT_CORRUPT', 'Restored attachment ciphertext failed integrity verification'));
          resolve(bytes);
        } catch (error) { reject(error); }
      };
      request.onerror = () => reject(request.error || new Error('Recovery media read failed'));
    });
  } finally { db.close(); }
}
