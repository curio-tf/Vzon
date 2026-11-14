import { VzonError, b64, unb64, te, td } from './util.js';

// Portable E2EE archive envelope. The caller must supply a 32-byte key derived
// from a vetted recovery mnemonic; this module deliberately does not accept passwords.
export const RECOVERY_ARCHIVE_VERSION = 1;
export const RECOVERY_ARCHIVE_KDF = 'HKDF-SHA-256';
export const RECOVERY_ARCHIVE_MAX_BYTES = 64 * 1024 * 1024;
const DOMAIN = te.encode('vzon-e2ee-recovery-archive-v1');
const MAX_JSON_BYTES = RECOVERY_ARCHIVE_MAX_BYTES - 1024;

function assertKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new VzonError('BAD_RECOVERY_KEY', 'Recovery key must be exactly 32 bytes');
}
function canonicalHeader(h) {
  return te.encode(JSON.stringify({
    format: 'vzon-e2ee-recovery', version: h.version, kdf: h.kdf,
    salt: h.salt, nonce: h.nonce, ciphertextBytes: h.ciphertextBytes
  }));
}
function validateSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot) || snapshot.schemaVersion !== 1 ||
      !snapshot.stores || typeof snapshot.stores !== 'object' || Array.isArray(snapshot.stores)) {
    throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Unsupported or malformed recovery snapshot');
  }
  const allowed = ['meta', 'account', 'sessions', 'outbox', 'trust'];
  const names = Object.keys(snapshot.stores);
  if (names.length !== allowed.length || allowed.some((name) => !Object.hasOwn(snapshot.stores, name))) {
    throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Recovery snapshot must contain the complete E2EE store set');
  }
  for (const name of allowed) {
    if (!Array.isArray(snapshot.stores[name])) throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Invalid store records: ' + name);
    const seen = new Set();
    for (const record of snapshot.stores[name]) {
      if (!record || typeof record !== 'object' || typeof record.key !== 'string' || !Object.hasOwn(record, 'value') || seen.has(record.key)) {
        throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Invalid or duplicate record in ' + name);
      }
      seen.add(record.key);
    }
  }
  if (!snapshot.attachments || typeof snapshot.attachments !== 'object' || Array.isArray(snapshot.attachments) || !Array.isArray(snapshot.attachments.items)) {
    throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Attachment ciphertext inventory is required');
  }
  for (const item of snapshot.attachments.items) {
    if (!item || typeof item.id !== 'string' || !(item.ciphertext instanceof Uint8Array)) throw new VzonError('BAD_RECOVERY_SNAPSHOT', 'Invalid attachment ciphertext record');
  }
}

async function deriveArchiveKey(recoveryKey, salt) {
  const material = await crypto.subtle.importKey('raw', recoveryKey, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: DOMAIN }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function encryptRecoveryArchive(snapshot, recoveryKey) {
  assertKey(recoveryKey);
  validateSnapshot(snapshot);
  const json = JSON.stringify(snapshot, (_key, value) => value instanceof Uint8Array ? { $vzonBytes: b64(value) } : value);
  const plaintext = te.encode(json);
  if (plaintext.length > MAX_JSON_BYTES) throw new VzonError('RECOVERY_ARCHIVE_TOO_LARGE', 'Recovery archive exceeds the supported size limit');
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const header = { version: RECOVERY_ARCHIVE_VERSION, kdf: RECOVERY_ARCHIVE_KDF, salt: b64(salt), nonce: b64(nonce), ciphertextBytes: plaintext.length + 16 };
  const key = await deriveArchiveKey(recoveryKey, salt);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: canonicalHeader(header), tagLength: 128 }, key, plaintext));
  return { format: 'vzon-e2ee-recovery', ...header, ciphertext: b64(ciphertext) };
}

export async function decryptRecoveryArchive(envelope, recoveryKey) {
  assertKey(recoveryKey);
  if (!envelope || envelope.format !== 'vzon-e2ee-recovery' || envelope.version !== RECOVERY_ARCHIVE_VERSION ||
      envelope.kdf !== RECOVERY_ARCHIVE_KDF || !Number.isSafeInteger(envelope.ciphertextBytes) ||
      envelope.ciphertextBytes < 17 || envelope.ciphertextBytes > RECOVERY_ARCHIVE_MAX_BYTES ||
      typeof envelope.salt !== 'string' || typeof envelope.nonce !== 'string' || typeof envelope.ciphertext !== 'string') {
    throw new VzonError('BAD_RECOVERY_ARCHIVE', 'Unsupported or malformed recovery archive');
  }
  let salt, nonce, ciphertext;
  try { salt = unb64(envelope.salt); nonce = unb64(envelope.nonce); ciphertext = unb64(envelope.ciphertext); }
  catch { throw new VzonError('BAD_RECOVERY_ARCHIVE', 'Malformed archive encoding'); }
  if (salt.length !== 32 || nonce.length !== 12 || ciphertext.length !== envelope.ciphertextBytes || ciphertext.length > RECOVERY_ARCHIVE_MAX_BYTES) {
    throw new VzonError('BAD_RECOVERY_ARCHIVE', 'Archive lengths are invalid');
  }
  const header = { version: envelope.version, kdf: envelope.kdf, salt: envelope.salt, nonce: envelope.nonce, ciphertextBytes: envelope.ciphertextBytes };
  try {
    const key = await deriveArchiveKey(recoveryKey, salt);
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: canonicalHeader(header), tagLength: 128 }, key, ciphertext);
    if (plaintext.byteLength > MAX_JSON_BYTES) throw new Error('archive too large');
    const snapshot = JSON.parse(td.decode(plaintext), (_key, value) => value && typeof value === 'object' && Object.keys(value).length === 1 && typeof value.$vzonBytes === 'string' ? unb64(value.$vzonBytes) : value);
    validateSnapshot(snapshot);
    return snapshot;
  } catch (error) {
    if (error?.code === 'BAD_RECOVERY_SNAPSHOT') throw error;
    throw new VzonError('RECOVERY_AUTH_FAILED', 'Recovery phrase is incorrect or the archive is damaged');
  }
}