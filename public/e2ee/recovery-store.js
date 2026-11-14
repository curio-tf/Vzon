import { VzonError } from './util.js';
import { restoreRecoveryAttachmentInventory } from './recovery-attachments.js';

const STORE_NAMES = ['meta', 'account', 'sessions', 'outbox', 'trust'];
const ID = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_32 = /^[0-9a-f]{64}$/;

function bad(message) {
  throw new VzonError('BAD_RECOVERY_SNAPSHOT', message);
}
function isObject(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}
function assertPristineStore(store) {
  return (async () => {
    if (!store?.wrapKey || store.wrapKey.extractable) {
      throw new VzonError('RECOVERY_TARGET_INVALID', 'Restore target must have a fresh non-extractable wrapping key');
    }
    for (const name of STORE_NAMES) {
      const keys = await store.keys(name);
      const unexpected = name === 'meta' ? keys.filter((key) => key !== 'wrapKey') : keys;
      if (unexpected.length) throw new VzonError('RECOVERY_TARGET_NOT_EMPTY', 'Restore requires a fresh, empty E2EE store');
    }
  })();
}

function validateSnapshot(snapshot) {
  if (!isObject(snapshot) || snapshot.schemaVersion !== 1 || !isObject(snapshot.stores)) bad('Unsupported or malformed recovery snapshot');
  const names = Object.keys(snapshot.stores);
  if (names.length !== STORE_NAMES.length || STORE_NAMES.some((name) => !Object.hasOwn(snapshot.stores, name))) {
    bad('Recovery snapshot must contain the complete E2EE store set');
  }
  const records = {};
  for (const name of STORE_NAMES) {
    const list = snapshot.stores[name];
    if (!Array.isArray(list)) bad('Missing or invalid recovery store: ' + name);
    const seen = new Set();
    for (const record of list) {
      if (!isObject(record) || typeof record.key !== 'string' || !record.key || !Object.hasOwn(record, 'value') || seen.has(record.key)) {
        bad('Invalid or duplicate record in ' + name);
      }
      seen.add(record.key);
      if (name === 'meta' && record.key === 'wrapKey') bad('Local wrapping keys must never appear in a recovery snapshot');
    }
    records[name] = new Map(list.map((record) => [record.key, record.value]));
  }

  const meta = records.meta;
  const account = records.account;
  if (!meta.has('pickleKey') || !isObject(meta.get('pickleKey')) || !HEX_32.test(meta.get('pickleKey').k || '')) bad('Missing or invalid Olm pickle key');
  if (!account.has('self') || typeof account.get('self') !== 'string' || !account.get('self')) bad('Missing or invalid Olm account pickle');
  for (const key of meta.keys()) {
    if (key === 'pickleKey' || key === 'seen' || key === 'sids') continue;
    if (!key.startsWith('history:') || !ID.test(key.slice(8))) bad('Unknown critical metadata record: ' + key);
    const history = meta.get(key);
    if (!Array.isArray(history) || history.some((item) => !isObject(item) || typeof item.id !== 'string' || !isObject(item.content))) {
      bad('Invalid message history record: ' + key);
    }
  }
  for (const key of ['seen', 'sids']) {
    const value = meta.get(key);
    if (!Array.isArray(value) || value.some((id) => typeof id !== 'string' || !id) || new Set(value).size !== value.length) {
      bad('Missing or invalid replay registry: ' + key);
    }
  }

  for (const [key, value] of account) {
    if (key !== 'self' || typeof value !== 'string' || !value) bad('Unknown or invalid account record');
  }
  for (const [key, value] of records.sessions) {
    if (!/^[A-Za-z0-9._-]{1,128}:[A-Za-z0-9._-]{1,128}$/.test(key) || !Array.isArray(value) ||
        value.some((entry) => !isObject(entry) || typeof entry.pickle !== 'string' || !entry.pickle ||
          !Number.isFinite(entry.lastUsed) || (entry.id !== undefined && typeof entry.id !== 'string'))) bad('Invalid Olm session record: ' + key);
  }
  for (const [key, value] of records.outbox) {
    if (!ID.test(key) || !isObject(value) || value.clientMsgId !== key || !ID.test(value.conversationId || '') ||
        !Array.isArray(value.memberUserIds) || !value.memberUserIds.length || value.memberUserIds.some((id) => !ID.test(id)) ||
        !Array.isArray(value.envelopes) || !Number.isFinite(value.createdAt) || !Number.isFinite(value.attempts) ||
        !['pending', 'retrying', 'blocked', 'failed'].includes(value.status)) bad('Invalid outbox record: ' + key);
    if (value.status === 'failed') {
      if (value.recoveryContent !== undefined || value.sealed !== null) bad('Invalid failed outbox record: ' + key);
    } else if (!Object.hasOwn(value, 'recoveryContent') || !isObject(value.recoveryContent)) bad('Outbox plaintext is missing from recovery snapshot: ' + key);
    if (value.envelopes.some((envelope) => !isObject(envelope) || typeof envelope.toUserId !== 'string' ||
      typeof envelope.toDeviceId !== 'string' || typeof envelope.body !== 'string' || !Number.isInteger(envelope.type))) {
      bad('Invalid encrypted outbox envelope: ' + key);
    }
  }
  for (const [key, value] of records.trust) {
    if (!ID.test(key) || !isObject(value) || !isObject(value.devices) ||
        (value.verifiedNumber !== null && value.verifiedNumber !== undefined && typeof value.verifiedNumber !== 'string')) bad('Invalid trust record: ' + key);
    for (const [deviceId, device] of Object.entries(value.devices)) {
      if (!ID.test(deviceId) || !isObject(device) || typeof device.ed25519 !== 'string' || typeof device.curve25519 !== 'string') {
        bad('Invalid trusted device record: ' + key + '/' + deviceId);
      }
    }
  }

  if (!isObject(snapshot.attachments) || !Array.isArray(snapshot.attachments.items)) bad('Attachment ciphertext inventory is required');
  const attachmentById = new Map();
  for (const item of snapshot.attachments.items) {
    if (!isObject(item) || typeof item.id !== 'string' || !item.id || attachmentById.has(item.id) ||
        typeof item.conversationId !== 'string' || !ID.test(item.conversationId) ||
        !(item.ciphertext instanceof Uint8Array) || item.ciphertext.length < 1 || item.ciphertext.length > 1024 * 1024 + 16 ||
        typeof item.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.sha256)) {
      bad('Invalid or duplicate attachment ciphertext record');
    }
    attachmentById.set(item.id, item.conversationId);
  }
  const referenced = new Map();
  const inspectContent = (content, conversationId) => {
    if (content?.type === 'attachment') {
      const id = content.blob?.id;
      if (typeof id !== 'string' || !id || !ID.test(conversationId || '')) bad('Attachment message has no valid blob reference');
      const priorConversation = referenced.get(id);
      if (priorConversation && priorConversation !== conversationId) bad('Attachment ID is referenced from multiple conversations');
      referenced.set(id, conversationId);
    }
  };
  for (const [key, list] of records.meta) {
    if (!key.startsWith('history:') || !Array.isArray(list)) continue;
    const conversationId = key.slice(8);
    for (const item of list) inspectContent(item?.content, conversationId);
  }
  for (const value of records.outbox.values()) {
    if (value?.recoveryContent) inspectContent(value.recoveryContent, value.conversationId);
  }
  for (const [id, conversationId] of referenced) {
    if (attachmentById.get(id) !== conversationId) bad('Missing ciphertext or conversation mismatch for attachment: ' + id);
  }
  return records;
}

export async function exportRecoveryStoreSnapshot(store, { attachments = { items: [] } } = {}) {
  if (!store?.wrapKey || store.wrapKey.extractable) throw new VzonError('RECOVERY_STORE_UNAVAILABLE', 'E2EE store is not initialized with a non-extractable wrapping key');
  const stores = {};
  for (const name of STORE_NAMES) {
    stores[name] = [];
    for (const key of await store.keys(name)) {
      if (name === 'meta' && key === 'wrapKey') continue;
      let value = await store.get(name, key);
      if (name === 'meta' && (key === 'pickleKey' || String(key).startsWith('history:'))) {
        value = await store.unseal(value);
      } else if (name === 'outbox' && value?.sealed) {
        value = { ...value, recoveryContent: await store.unseal(value.sealed) };
        delete value.sealed;
      }
      stores[name].push({ key, value });
    }
  }
  // An account that has not received any envelopes yet has no replay rows.
  // Represent those valid empty registries explicitly in the portable snapshot.
  for (const key of ['seen', 'sids']) {
    if (!stores.meta.some((record) => record.key === key)) stores.meta.push({ key, value: [] });
  }
  const snapshot = { schemaVersion: 1, stores, attachments };
  validateSnapshot(snapshot);
  return snapshot;
}

export async function importRecoveryStoreSnapshot(store, snapshot) {
  await assertPristineStore(store);
  validateSnapshot(snapshot);
  const ops = [];
  for (const name of STORE_NAMES) {
    for (const record of snapshot.stores[name]) {
      let value = record.value;
      if (name === 'meta' && (record.key === 'pickleKey' || record.key.startsWith('history:'))) {
        value = await store.seal(value);
      } else if (name === 'outbox' && Object.hasOwn(value, 'recoveryContent')) {
        value = { ...value, sealed: await store.seal(value.recoveryContent) };
        delete value.recoveryContent;
      }
      ops.push({ store: name, key: record.key, value });
    }
  }
  // Install and integrity-check ciphertext media before committing E2EE records.
  // A media failure therefore leaves the fresh E2EE target untouched. If the
  // subsequent E2EE transaction fails, only unreachable encrypted blobs remain.
  const attachmentRestore = snapshot.attachments.items.length
    ? await restoreRecoveryAttachmentInventory(snapshot.attachments, { namespace: store.db?.name || 'default' })
    : { restored: 0 };
  // All E2EE validation and re-sealing complete before this single transaction.
  await store.batch(ops);
  return { attachments: snapshot.attachments, attachmentRestore };
}
