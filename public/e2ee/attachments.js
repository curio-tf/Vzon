import { VzonError, b64, unb64, te } from './util.js';
export const KINDS = ['image', 'video', 'audio', 'voice', 'document', 'sticker'];
// Match the relay's 1 MiB plaintext cap; AES-GCM adds a 16-byte authentication tag.
export const ATTACHMENT_DEFAULTS = { maxBytes: 1024 * 1024 };
const AAD = te.encode('vzon-attachment-v1');
export async function encryptAttachment(bytes, { name, mime, kind, extra = {} }, opts = {}) {
  // Callers may impose a smaller limit, but cannot exceed the relay's hard cap.
  const requestedMax = opts.maxBytes ?? ATTACHMENT_DEFAULTS.maxBytes;
  const max = Math.min(requestedMax, ATTACHMENT_DEFAULTS.maxBytes);
  if (!(bytes instanceof Uint8Array)) throw new VzonError('BAD_INPUT', 'attachment must be a Uint8Array');
  if (!KINDS.includes(kind)) throw new VzonError('BAD_INPUT', 'unsupported attachment kind');
  if (bytes.length > max) throw new VzonError('ATTACHMENT_TOO_LARGE', 'Attachment exceeds the encrypted upload limit.');
  const rawKey = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, key, bytes));
  return { ciphertext, descriptor: { v: 1, key: b64(rawKey), iv: b64(iv), size: bytes.length, name: String(name ?? ''), mime: String(mime ?? ''), kind, extra } };
}
export async function decryptAttachment(ciphertext, d) {
  if (!d || d.v !== 1) throw new VzonError('BAD_DESCRIPTOR', 'unsupported attachment descriptor');
  try {
    const key = await crypto.subtle.importKey('raw', unb64(d.key), 'AES-GCM', false, ['decrypt']);
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(d.iv), additionalData: AAD }, key, ciphertext));
    if (pt.length !== d.size) throw new Error('size mismatch');
    return pt;
  } catch { throw new VzonError('ATTACHMENT_AUTH_FAILED', 'Attachment failed authentication'); }
}
