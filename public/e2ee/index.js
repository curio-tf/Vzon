export { E2EEEngine, DEFAULTS, validateContent } from './engine.js';
export { IdbStore } from './idb-store.js';
export { HttpTransport } from './transport-http.js';
export { encryptAttachment, decryptAttachment, KINDS } from './attachments.js';
export { VzonError } from './util.js';
import { E2EEEngine } from './engine.js';
import { IdbStore } from './idb-store.js';
import { HttpTransport } from './transport-http.js';
export async function createVzonE2EE({ wasmJs, wasmUrl, userId, deviceId, headers, onEvent, options, baseUrl = '', dbName }) {
  if (!globalThis.isSecureContext) throw new Error('E2EE requires a secure context (HTTPS): refusing to start');
  const wasm = await import(/* @vite-ignore */ wasmJs);
  await wasm.default({ module_or_path: wasmUrl });
  const store = await IdbStore.open(dbName || `vzon-e2ee:${userId}:${deviceId}`);
  const transport = new HttpTransport({ baseUrl, headers });
  return E2EEEngine.create({ wasm, store, transport, userId, deviceId, options, onEvent });
}
