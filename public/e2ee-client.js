const DB_NAME = "vzon-e2ee-v1";
const STORE = "state";
const STATE_KEY = "encrypted-protocol-state";
const DEVICE_KEY = "local-state-aes-key";

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB request failed."));
  });
}

function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed."));
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted."));
  });
}

async function openStateDb() {
  if (!globalThis.indexedDB || !globalThis.crypto?.subtle) {
    throw new Error("This browser cannot securely persist E2EE state.");
  }
  const request = indexedDB.open(DB_NAME, 1);
  request.onupgradeneeded = () => {
    const db = request.result;
    if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
  };
  return requestResult(request);
}

async function getOrCreateStorageKey(db, storageKeyId = DEVICE_KEY) {
  const readTx = db.transaction(STORE, "readonly");
  const existing = await requestResult(readTx.objectStore(STORE).get(storageKeyId));
  await transactionDone(readTx);
  if (existing) return existing;

  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  const writeTx = db.transaction(STORE, "readwrite");
  const writeDone = transactionDone(writeTx);
  try {
    await requestResult(writeTx.objectStore(STORE).add(key, storageKeyId));
    await writeDone;
    return key;
  } catch (error) {
    await writeDone.catch(() => {});
    const retryTx = db.transaction(STORE, "readonly");
    const winner = await requestResult(retryTx.objectStore(STORE).get(storageKeyId));
    await transactionDone(retryTx);
    if (winner) return winner;
    throw error;
  }
}

async function loadEncryptedState(db, key, stateKeyId = STATE_KEY) {
  const tx = db.transaction(STORE, "readonly");
  const record = await requestResult(tx.objectStore(STORE).get(stateKeyId));
  await transactionDone(tx);
  if (!record) return null;
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: record.iv },
    key,
    record.ciphertext
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

async function saveEncryptedState(db, key, value, stateKeyId = STATE_KEY) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  const tx = db.transaction(STORE, "readwrite");
  tx.objectStore(STORE).put({ iv, ciphertext }, stateKeyId);
  await transactionDone(tx);
}

async function sha256Fingerprint(ed25519, curve25519) {
  const bytes = new TextEncoder().encode("VZON-E2EE-IDENTITY-v1|" + ed25519 + "|" + curve25519);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export async function createVzonE2EE({ authToken, deviceId, userId, wasmUrl = "/crypto-wasm/vzon_crypto_wasm.js" }) {
  if (!authToken || !deviceId || !userId) throw new Error("An authenticated session, user ID and device ID are required.");

  const module = await import(wasmUrl);
  await module.default();
  const db = await openStateDb();
  // Each V.ZON account/device gets an isolated local key and protocol-state record.
  // This prevents signing into another account in the same browser from loading
  // or overwriting the previous account's Olm identity and sessions.
  const storageScope = String(userId) + ":" + String(deviceId);
  const storageKeyId = DEVICE_KEY + ":" + storageScope;
  const stateKeyId = STATE_KEY + ":" + storageScope;
  const storageKey = await getOrCreateStorageKey(db, storageKeyId);

  let persisted = await loadEncryptedState(db, storageKey, stateKeyId);
  let crypto = persisted?.cryptoState
    ? module.VzonCrypto.import_state(persisted.cryptoState)
    : new module.VzonCrypto();

  const localIdentity = JSON.parse(crypto.public_identity());
  const localFingerprint = await sha256Fingerprint(localIdentity.ed25519_identity_key, localIdentity.curve25519_identity_key);
  const sessionsByDevice = persisted?.sessionsByDevice || {};
  const identityPins = persisted?.identityPins || {};
  const pendingOutbox = persisted?.pendingOutbox || {};
  // Cache successfully decrypted ciphertexts so repeated inbox polling cannot
  // consume the same Olm prekey twice or advance a ratchet twice.
  const decryptedEnvelopeCache = persisted?.decryptedEnvelopeCache || {};
  let keysPublished = !!persisted?.keysPublished;
  let pendingKeyPublication = persisted?.pendingKeyPublication || null;

  async function persist() {
    const cryptoState = crypto.export_state();
    await saveEncryptedState(db, storageKey, {
      version: 1,
      cryptoState,
      sessionsByDevice,
      identityPins,
      pendingOutbox,
      decryptedEnvelopeCache,
      keysPublished,
      pendingKeyPublication
    }, stateKeyId);
  }

  async function api(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      cache: "no-store",
      headers: {
        ...(options.headers || {}),
        Authorization: "Bearer " + authToken,
        ...(options.body ? { "Content-Type": "application/json" } : {})
      }
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "E2EE key service request failed.");
      error.status = response.status;
      throw error;
    }
    return data;
  }

  async function publishKeys(count = 50) {
    // Persist private OTK state and the exact public bundle before the server
    // can claim any of these keys. A lost response can then be retried safely.
    if (!pendingKeyPublication) {
      pendingKeyPublication = JSON.parse(crypto.public_bundle(count));
      await persist();
    }
    const bundle = pendingKeyPublication;
    await api("/api/e2ee/keys/publish", {
      method: "POST",
      body: JSON.stringify({
        protocol: bundle.protocol,
        ed25519IdentityKey: bundle.ed25519_identity_key,
        curve25519IdentityKey: bundle.curve25519_identity_key,
        oneTimeKeys: bundle.one_time_keys
      })
    });
    crypto.mark_public_keys_uploaded();
    keysPublished = true;
    pendingKeyPublication = null;
    await persist();
    return { published: bundle.one_time_keys.length };
  }

  async function getDeviceBundles(targetUserId, { identityOnly = false, deviceId: targetDeviceId = "" } = {}) {
    if (!/^[a-f0-9-]{36}$/i.test(String(targetUserId))) throw new Error("Invalid V.ZON user ID.");
    if (targetDeviceId && !/^[a-f0-9-]{36}$/i.test(String(targetDeviceId))) throw new Error("Invalid V.ZON device ID.");
    const query = "?userId=" + encodeURIComponent(targetUserId) +
      (identityOnly ? "&identityOnly=1" : "") +
      (targetDeviceId ? "&deviceId=" + encodeURIComponent(targetDeviceId) : "");
    const result = await api("/api/e2ee/bundle" + query);
    return Promise.all((result.devices || []).map(async device => {
      const fingerprint = await sha256Fingerprint(
        device.ed25519IdentityKey,
        device.curve25519IdentityKey
      );
      const existing = identityPins[device.deviceId];
      if (existing && (
        existing.ed25519IdentityKey !== device.ed25519IdentityKey ||
        existing.curve25519IdentityKey !== device.curve25519IdentityKey
      )) {
        throw new Error("KEY_CHANGED: This device's encryption identity changed. Stop and verify it out of band.");
      }
      if (!existing) {
        identityPins[device.deviceId] = {
          ed25519IdentityKey: device.ed25519IdentityKey,
          curve25519IdentityKey: device.curve25519IdentityKey,
          fingerprint,
          userId: String(targetUserId),
          trusted: false
        };
        await persist();
      }
      const pin = identityPins[device.deviceId];
      if (pin.userId && pin.userId !== String(targetUserId)) {
        throw new Error("KEY_ACCOUNT_MISMATCH: This device identity is already bound to a different V.ZON account.");
      }
      if (!pin.userId) {
        // Old pins did not record the owning account. Rebind only after the
        // user verifies the fingerprint again; never silently preserve trust.
        pin.userId = String(targetUserId);
        pin.trusted = false;
        await persist();
      }
      return { ...device, userId: String(targetUserId), fingerprint, trusted: !!pin.trusted };
    }));
  }

  async function trustDevice(deviceId, expectedFingerprint) {
    const pin = identityPins[deviceId];
    if (!pin) throw new Error("No identity key has been observed for this device.");
    if (String(expectedFingerprint).replace(/\s+/g, "").toUpperCase() !== pin.fingerprint) {
      throw new Error("Fingerprint mismatch. The device was not trusted.");
    }
    pin.trusted = true;
    await persist();
  }

  async function createSession(device, persistAfter = true) {
    const pin = identityPins[device.deviceId];
    if (!pin || !pin.trusted) throw new Error("Verify and trust this device's fingerprint before messaging.");
    if (!device.oneTimeKey) throw new Error("This device has no unused one-time prekey. Ask it to replenish its keys.");
    const sessionId = crypto.start_session(
      device.ed25519IdentityKey,
      device.curve25519IdentityKey,
      device.oneTimeKey.key,
      device.oneTimeKey.id,
      device.oneTimeKey.signature
    );
    sessionsByDevice[device.deviceId] = sessionId;
    if (persistAfter) await persist();
    return sessionId;
  }

  function hasSession(recipientDeviceId) {
    return !!sessionsByDevice[recipientDeviceId];
  }

  async function encryptLocal(plaintext) {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const bytes = new TextEncoder().encode(String(plaintext));
    const ciphertext = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, storageKey, bytes);
    return { version: 1, algorithm: "AES-256-GCM-LOCAL", iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
  }

  async function decryptLocal(record) {
    if (!record || record.version !== 1 || record.algorithm !== "AES-256-GCM-LOCAL" ||
        typeof record.iv !== "string" || typeof record.ciphertext !== "string") {
      throw new Error("Invalid local encrypted message copy.");
    }
    const clear = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(record.iv) },
      storageKey,
      base64ToBytes(record.ciphertext)
    );
    return new TextDecoder().decode(clear);
  }

  async function prepareOutgoingMessage(peerUserId, plaintext, clientMessageId = "") {
    if (clientMessageId && pendingOutbox[clientMessageId]) return pendingOutbox[clientMessageId];

    const peerDevices = await getDeviceBundles(peerUserId, { identityOnly: true });
    if (!peerDevices.length) throw new Error("The recipient has no registered E2EE device yet.");
    const ownDevices = await getDeviceBundles(userId, { identityOnly: true });
    const allDevices = [...peerDevices, ...ownDevices];
    const uniqueDevices = [...new Map(allDevices.map(device => [device.deviceId, device])).values()];

    // Preflight every identity and every required prekey before advancing any
    // message ratchet. This avoids partially encrypted fan-out when one device
    // has no usable signed prekey.
    const missingSessions = [];
    for (const device of uniqueDevices) {
      if (!device.trusted) {
        const error = new Error("UNTRUSTED_DEVICE: Verify this device fingerprint before sending: " + device.fingerprint);
        error.code = "UNTRUSTED_DEVICE";
        error.device = device;
        throw error;
      }
      if (!hasSession(device.deviceId)) {
        if (Number(device.availablePrekeys || 0) < 1) {
          throw new Error("No unused signed prekey is available for device " + device.deviceId + ".");
        }
        const [bundle] = await getDeviceBundles(device.userId, { deviceId: device.deviceId });
        if (!bundle?.oneTimeKey) throw new Error("No unused signed prekey is available for device " + device.deviceId + ".");
        missingSessions.push(bundle);
      }
    }

    for (const bundle of missingSessions) await createSession(bundle, false);
    const envelopes = [];
    for (const device of uniqueDevices) {
      envelopes.push(await encryptForDevice(device.deviceId, plaintext, false));
    }

    const payload = {
      version: 1,
      protocol: "vzon-olm-v1",
      senderDeviceId: deviceId,
      envelopes,
      localCopy: await encryptLocal(plaintext)
    };
    if (clientMessageId) pendingOutbox[clientMessageId] = payload;
    await persist();
    return payload;
  }

  async function acknowledgeOutgoingMessage(clientMessageId) {
    if (!clientMessageId || !pendingOutbox[clientMessageId]) return;
    delete pendingOutbox[clientMessageId];
    await persist();
  }

  async function discardOutgoingMessage(clientMessageId) {
    if (!clientMessageId || !pendingOutbox[clientMessageId]) return;
    delete pendingOutbox[clientMessageId];
    await persist();
  }

  async function openIncomingMessage(payload, expectedSenderUserId) {
    if (!payload || payload.version !== 1 || payload.protocol !== "vzon-olm-v1" ||
        typeof payload.senderDeviceId !== "string" || !Array.isArray(payload.envelopes) ||
        !expectedSenderUserId) {
      throw new Error("Invalid E2EE message envelope or missing authenticated sender account.");
    }
    if (payload.senderDeviceId === deviceId && payload.localCopy) {
      if (String(expectedSenderUserId) !== String(userId)) {
        throw new Error("E2EE sender account does not match this device's local message copy.");
      }
      return decryptLocal(payload.localCopy);
    }
    const envelope = payload.envelopes.find(item => item?.recipientDeviceId === deviceId);
    if (!envelope) throw new Error("This encrypted message has no envelope for the current device.");
    return decryptEnvelope(envelope, expectedSenderUserId);
  }

  async function encryptForDevice(recipientDeviceId, plaintext, persistAfter = true) {
    const sessionId = sessionsByDevice[recipientDeviceId];
    if (!sessionId) throw new Error("No established E2EE session for this device.");
    const body = JSON.parse(crypto.encrypt(sessionId, String(plaintext)));
    if (persistAfter) await persist();
    return {
      version: 1,
      protocol: "vzon-olm-v1",
      senderDeviceId: deviceId,
      recipientDeviceId,
      sessionId,
      body
    };
  }

  function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  function base64ToBytes(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  async function prepareAttachment(file) {
    if (!file || typeof file.arrayBuffer !== "function") throw new Error("A readable file or Blob is required.");
    const plain = new Uint8Array(await file.arrayBuffer());
    if (!plain.length || plain.length > 1048560) throw new Error("Attachment must be between 1 byte and 1 MB before encryption.");
    const rawKey = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const key = await globalThis.crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
    const ciphertext = new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
    if (ciphertext.length > 1048576) throw new Error("Encrypted attachment exceeds the server's 1 MB limit.");
    return {
      upload: {
        fileName: "encrypted.bin",
        mimeType: "application/octet-stream",
        dataBase64: bytesToBase64(ciphertext)
      },
      descriptor: {
        version: 1,
        kind: "attachment",
        algorithm: "AES-256-GCM",
        key: bytesToBase64(rawKey),
        iv: bytesToBase64(iv),
        fileName: String(file.name || "attachment").slice(0, 180),
        mimeType: String(file.type || "application/octet-stream").slice(0, 120),
        byteSize: plain.length
      }
    };
  }

  async function createAttachmentEnvelope(recipientDeviceId, mediaId, prepared) {
    if (!mediaId || !prepared?.descriptor) throw new Error("Uploaded encrypted media and its descriptor are required.");
    const descriptor = {
      ...prepared.descriptor,
      mediaId: String(mediaId)
    };
    return encryptForDevice(recipientDeviceId, JSON.stringify(descriptor));
  }

  async function openAttachmentDescriptor(descriptor) {
    if (descriptor?.version !== 1 || descriptor.kind !== "attachment" ||
        descriptor.algorithm !== "AES-256-GCM" ||
        typeof descriptor.mediaId !== "string" ||
        typeof descriptor.key !== "string" || typeof descriptor.iv !== "string" ||
        typeof descriptor.fileName !== "string" || typeof descriptor.mimeType !== "string") {
      throw new Error("Unsupported or incomplete encrypted attachment descriptor.");
    }

    const response = await fetch("/api/media/" + encodeURIComponent(descriptor.mediaId), {
      cache: "no-store",
      headers: { Authorization: "Bearer " + authToken }
    });
    if (!response.ok) throw new Error("Encrypted attachment download failed (" + response.status + ").");
    const ciphertext = await response.arrayBuffer();
    if (!ciphertext.byteLength || ciphertext.byteLength > 1048576) {
      throw new Error("Encrypted attachment is empty or exceeds the 1 MB limit.");
    }
    const key = await globalThis.crypto.subtle.importKey("raw", base64ToBytes(descriptor.key), "AES-GCM", false, ["decrypt"]);
    const plain = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(descriptor.iv) },
      key,
      ciphertext
    );
    if (plain.byteLength !== Number(descriptor.byteSize)) {
      throw new Error("Decrypted attachment size does not match its authenticated descriptor.");
    }
    return {
      blob: new Blob([plain], { type: descriptor.mimeType }),
      fileName: descriptor.fileName,
      mimeType: descriptor.mimeType,
      byteSize: plain.byteLength
    };
  }

  async function openAttachmentEnvelope(envelope, expectedSenderUserId) {
    const plaintext = await decryptEnvelope(envelope, expectedSenderUserId);
    let descriptor;
    try { descriptor = JSON.parse(plaintext); }
    catch { throw new Error("Decrypted attachment descriptor is invalid."); }
    return openAttachmentDescriptor(descriptor);
  }

  async function decryptEnvelope(envelope, expectedSenderUserId) {
    if (!envelope || envelope.version !== 1 || envelope.protocol !== "vzon-olm-v1" ||
        envelope.recipientDeviceId !== deviceId || typeof envelope.senderDeviceId !== "string" ||
        !expectedSenderUserId) {
      throw new Error("Invalid or misrouted E2EE envelope.");
    }
    // Inbox polling, retries, and history reconciliation can deliver identical
    // ciphertext more than once. Never feed an already-consumed prekey message
    // or already-advanced ratchet message into Olm a second time.
    const encodedEnvelope = JSON.stringify(envelope);
    const digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(encodedEnvelope)
    ));
    const replayKey = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
    if (Object.prototype.hasOwnProperty.call(decryptedEnvelopeCache, replayKey)) {
      return decryptedEnvelopeCache[replayKey];
    }
    const pin = identityPins[envelope.senderDeviceId];
    if (!pin || !pin.trusted) throw new Error("Untrusted sender device. Verify its identity before decrypting.");
    if (pin.userId !== String(expectedSenderUserId)) {
      throw new Error("E2EE sender device does not belong to the account identified as the sender.");
    }
    const opened = JSON.parse(crypto.decrypt(
      envelope.sessionId || "",
      pin.curve25519IdentityKey,
      JSON.stringify(envelope.body)
    ));
    sessionsByDevice[envelope.senderDeviceId] = opened.session_id;
    decryptedEnvelopeCache[replayKey] = opened.plaintext;
    const cachedKeys = Object.keys(decryptedEnvelopeCache);
    while (cachedKeys.length > 500) {
      delete decryptedEnvelopeCache[cachedKeys.shift()];
    }
    await persist();
    return opened.plaintext;
  }

  return {
    getLocalFingerprint() { return localFingerprint; },
    publishKeys,
    async ensurePublished() {
      // Retry an ambiguous previous publication even if the server already
      // reports the keys as available; the matching private state is local.
      if (pendingKeyPublication) {
        const result = await publishKeys();
        const status = await api("/api/e2ee/keys/status");
        return { ...result, available: Number(status.availableCount || 0) };
      }
      const status = await api("/api/e2ee/keys/status");
      const available = Number(status.availableCount || 0);
      if (available >= 10) return { published: 0, available };
      const count = Math.min(50, Math.max(0, 100 - available));
      if (count < 1) return { published: 0, available };
      const result = await publishKeys(count);
      const updated = await api("/api/e2ee/keys/status");
      return { ...result, available: Number(updated.availableCount || 0) };
    },
    getDeviceBundles,
    trustDevice,
    createSession,
    hasSession,
    prepareOutgoingMessage,
    acknowledgeOutgoingMessage,
    discardOutgoingMessage,
    openIncomingMessage,
    encryptLocal,
    decryptLocal,
    encryptForDevice,
    decryptEnvelope,
    prepareAttachment,
    createAttachmentEnvelope,
    openAttachmentEnvelope,
    openAttachmentDescriptor,
    async replenishKeys(count = 50) { return publishKeys(count); },
    async close() { db.close(); }
  };
}
