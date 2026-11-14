import init, * as wasm from './pkg/vzon_olm_wasm.js';
import { E2EEEngine } from './engine.js';
import { IdbStore } from './idb-store.js';
import { HttpTransport } from './transport-http.js';

let wasmReady;
let runtime;

export async function getVzonE2EE({ userId, deviceId, token, conversationId, onEvent = () => {} }) {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    const error = new Error('V.ZON E2EE requires HTTPS and WebCrypto.');
    error.code = 'INSECURE_CONTEXT';
    throw error;
  }
  if (!userId || !deviceId || !token || !conversationId) {
    const error = new Error('Authenticated user, device, session and conversation are required.');
    error.code = 'BAD_E2EE_CONTEXT';
    throw error;
  }
  if (!wasmReady) wasmReady = init({ module_or_path: '/e2ee/pkg/vzon_olm_wasm_bg.wasm' });
  await wasmReady;
  if (runtime && (runtime.userId !== userId || runtime.deviceId !== deviceId)) {
    runtime.store.close();
    runtime = null;
  }
  if (runtime) {
    runtime.engine.emit = onEvent;
    runtime.transport.headers = async () => ({ authorization: `Bearer ${token}` });
    return runtime;
  }
  const store = await IdbStore.open(`vzon-e2ee:${userId}:${deviceId}`);
  const transport = new HttpTransport({
    headers: async () => ({ authorization: `Bearer ${token}` })
  });
  try {
    const engine = await E2EEEngine.create({
      wasm, store, transport, userId, deviceId, conversationId, onEvent
    });
    runtime = { engine, store, transport, userId, deviceId };
    return runtime;
  } catch (error) {
    store.close();
    throw error;
  }
}

export function closeVzonE2EE() {
  if (runtime?.store) runtime.store.close();
  runtime = null;
}
