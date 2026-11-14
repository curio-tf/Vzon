import { VzonError } from './util.js';

const STORE_NAMES = ['meta', 'account', 'sessions', 'outbox', 'trust'];

function assertPristineStore(store) {
  return (async () => {
    for (const name of STORE_NAMES) {
      const keys = await store.keys(name);
      const permitted = name === 'meta' ? keys.filter((key) => key !== 'wrapKey') : keys;
      if (permitted.length) throw new VzonError('RECOVERY_TARGET_NOT_EMPTY', 'Restore requires a fresh, empty E2EE store');
    }
    if (!store.wrapKey || store.wrapKey.extractable) throw new VzonError('RECOVERY_TARGET_INVALID', 'Restore target must have a fresh non-extractable wrapping key');
  })();
}

export async function exportRecoveryStoreSnapshot(store, { attachments = { items: [] } } = {}) {
  if (!store?.wrapKey) throw new VzonError('RECOVERY_STORE_UNAVAILABLE', 'E2EE store is not initialized');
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
  return { schemaVersion: 1, stores, attachments };
}

export async function importRecoveryStoreSnapshot(store, snapshot) {
  await assertPristineStore(store);
  if (!snapshot || snapshot.schemaVersion !== 1 || !snapshot.stores) throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Unsupported recovery snapshot');
  const ops = [];
  for (const name of STORE_NAMES) {
    const records = snapshot.stores[name];
    if (!Array.isArray(records)) throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Missing recovery store: ' + name);
    for (const record of records) {
      if (!record || typeof record.key !== 'string' || !Object.hasOwn(record, 'value') || (name === 'meta' && record.key === 'wrapKey')) {
        throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Invalid recovery record in ' + name);
      }
      let value = record.value;
      if (name === 'meta' && (record.key === 'pickleKey' || record.key.startsWith('history:'))) {
        value = await store.seal(value);
      } else if (name === 'outbox' && Object.hasOwn(value || {}, 'recoveryContent')) {
        value = { ...value, sealed: await store.seal(value.recoveryContent) };
        delete value.recoveryContent;
      }
      ops.push({ store: name, key: record.key, value });
    }
  }
  // One IndexedDB read-write transaction commits the complete restored state.
  await store.batch(ops);
  return true;
}
