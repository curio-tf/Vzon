import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const publicDir = path.join(root, "public");
const userA = "11111111-1111-4111-8111-111111111111";
const userB = "22222222-2222-4222-8222-222222222222";
const deviceA = "33333333-3333-4333-8333-333333333333";
const deviceA2 = "55555555-5555-4555-8555-555555555555";
const deviceB = "44444444-4444-4444-8444-444444444444";
const deviceC = "66666666-6666-4666-8666-666666666666";
const deviceD = "77777777-7777-4777-8777-777777777777";
const tokens = {
  "test-token-alice": { userId: userA, deviceId: deviceA },
  "test-token-alice-2": { userId: userA, deviceId: deviceA2 },
  "test-token-bob": { userId: userB, deviceId: deviceB },
  "test-token-charlie": { userId: userB, deviceId: deviceC },
  "test-token-recovery": { userId: userB, deviceId: deviceD }
};
const devices = new Map();
const media = new Map();
let failNextPublishResponse = false;

function sendJson(res, status, value) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(value));
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => { body += chunk; if (body.length > 2_000_000) reject(new Error("Body too large")); });
    req.on("end", () => { try { resolve(JSON.parse(body || "{}")); } catch (e) { reject(e); } });
    req.on("error", reject);
  });
}
function authenticated(req) {
  const header = req.headers.authorization || "";
  return tokens[header.replace(/^Bearer\s+/i, "")] || null;
}
function staticFile(req, res, pathname) {
  let file;
  if (pathname === "/browser-test.html") file = path.join(root, "crypto-wasm/browser-test.html");
  else if (pathname === "/e2ee-client.js") file = path.join(publicDir, "e2ee-client.js");
  else if (pathname.startsWith("/crypto-wasm/")) file = path.join(publicDir, pathname.slice(1));
  else return false;
  if (!file.startsWith(publicDir) && !file.startsWith(path.join(root, "crypto-wasm"))) return false;
  if (!fs.existsSync(file)) return false;
  const ext = path.extname(file);
  const type = ext === ".wasm" ? "application/wasm" :
    ext === ".js" ? "text/javascript" : ext === ".html" ? "text/html" : "application/octet-stream";
  res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-store" });
  fs.createReadStream(file).pipe(res);
  return true;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    if (req.method === "POST" && url.pathname === "/api/e2ee/keys/publish") {
      const auth = authenticated(req);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      const body = await readJson(req);
      if (body.protocol !== "vzon-olm-v1" || !Array.isArray(body.oneTimeKeys)) {
        return sendJson(res, 400, { error: "Invalid key bundle." });
      }
      let device = devices.get(auth.deviceId);
      if (device && (device.ed25519IdentityKey !== body.ed25519IdentityKey ||
          device.curve25519IdentityKey !== body.curve25519IdentityKey)) {
        return sendJson(res, 409, { error: "Identity changed." });
      }
      if (!device) {
        device = {
          userId: auth.userId, deviceId: auth.deviceId, deviceName: "Browser test",
          protocol: body.protocol, ed25519IdentityKey: body.ed25519IdentityKey,
          curve25519IdentityKey: body.curve25519IdentityKey, keys: []
        };
        devices.set(auth.deviceId, device);
      }
      const ids = new Set(device.keys.map(k => k.id));
      for (const key of body.oneTimeKeys) if (!ids.has(key.id)) device.keys.push({ ...key, claimed: false });
      if (failNextPublishResponse) {
        failNextPublishResponse = false;
        return sendJson(res, 503, { error: "Injected response loss after key storage." });
      }
      return sendJson(res, 200, { success: true, published: body.oneTimeKeys.length });
    }

    if (req.method === "POST" && url.pathname === "/__test/fail-next-publish") {
      failNextPublishResponse = true;
      return sendJson(res, 200, { success: true });
    }

    if (req.method === "GET" && url.pathname === "/api/e2ee/keys/status") {
      const auth = authenticated(req);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      const device = devices.get(auth.deviceId);
      return sendJson(res, 200, { availableCount: device?.keys.filter(k => !k.claimed).length || 0 });
    }

    if (req.method === "GET" && url.pathname === "/api/e2ee/bundle") {
      const auth = authenticated(req);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      const userId = url.searchParams.get("userId");
      const identityOnly = url.searchParams.get("identityOnly") === "1";
      const result = [];
      for (const device of devices.values()) {
        if (device.userId !== userId || device.deviceId === auth.deviceId) continue;
        const key = identityOnly ? null : device.keys.find(k => !k.claimed);
        if (key) key.claimed = true;
        result.push({
          deviceId: device.deviceId, deviceName: device.deviceName, protocol: device.protocol,
          ed25519IdentityKey: device.ed25519IdentityKey,
          curve25519IdentityKey: device.curve25519IdentityKey,
          availablePrekeys: device.keys.filter(item => !item.claimed).length,
          oneTimeKey: key ? { id: key.id, key: key.key, signature: key.signature } : null
        });
      }
      return sendJson(res, 200, { userId, devices: result });
    }

    const uploadMatch = url.pathname.match(/^\/api\/conversations\/([a-f0-9-]{36})\/media$/i);
    if (req.method === "POST" && uploadMatch) {
      const auth = authenticated(req);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      const body = await readJson(req);
      const id = crypto.randomUUID();
      media.set(id, Buffer.from(body.dataBase64, "base64"));
      return sendJson(res, 201, { mediaId: id, fileName: body.fileName, mimeType: body.mimeType });
    }
    const mediaMatch = url.pathname.match(/^\/api\/media\/([a-f0-9-]{36})$/i);
    if (req.method === "GET" && mediaMatch) {
      const auth = authenticated(req);
      const bytes = media.get(mediaMatch[1]);
      if (!auth) return sendJson(res, 401, { error: "Authentication required." });
      if (!bytes) return sendJson(res, 404, { error: "Media not found." });
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" });
      return res.end(bytes);
    }

    if (req.method === "GET" && staticFile(req, res, url.pathname)) return;
    sendJson(res, 404, { error: "Not found." });
  } catch (error) {
    sendJson(res, 500, { error: String(error?.message || error) });
  }
});

await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const base = "http://127.0.0.1:" + server.address().port;
const browser = await chromium.launch({ headless: true });
const contextA = await browser.newContext();
const contextA2 = await browser.newContext();
const contextB = await browser.newContext();
const pageA = await contextA.newPage();
const pageA2 = await contextA2.newPage();
const pageB = await contextB.newPage();

async function openDevice(page, authToken, deviceId, userId) {
  await page.addInitScript(config => { window.__E2EE_TEST_CONFIG__ = config; }, { authToken, deviceId, userId });
  await page.goto(base + "/browser-test.html");
  await page.waitForFunction(() => !!window.e2ee || !!window.__e2eeError, { timeout: 30000 });
  const error = await page.evaluate(() => window.__e2eeError || null);
  if (error) throw new Error("Browser E2EE init failed: " + error);
}
async function evaluate(page, fn, arg) { return page.evaluate(fn, arg); }

try {
  await openDevice(pageA, "test-token-alice", deviceA, userA);
  await openDevice(pageA2, "test-token-alice-2", deviceA2, userA);
  await openDevice(pageB, "test-token-bob", deviceB, userB);

  const bobIdentity = await evaluate(pageA, async userId => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true }))[0];
  }, userB);
  const aliceIdentity = await evaluate(pageB, async ({ userId, deviceId }) => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true })).find(device => device.deviceId === deviceId);
  }, { userId: userA, deviceId: deviceA });
  const aliceSecondDeviceIdentity = await evaluate(pageA, async ({ userId, deviceId }) => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true })).find(device => device.deviceId === deviceId);
  }, { userId: userA, deviceId: deviceA2 });
  const alicePrimaryIdentityOnSecond = await evaluate(pageA2, async ({ userId, deviceId }) => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true })).find(device => device.deviceId === deviceId);
  }, { userId: userA, deviceId: deviceA });
  const aliceSecondIdentityOnBob = await evaluate(pageB, async ({ userId, deviceId }) => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true })).find(device => device.deviceId === deviceId);
  }, { userId: userA, deviceId: deviceA2 });
  const bobIdentityOnAliceSecond = await evaluate(pageA2, async userId => {
    return (await e2ee.getDeviceBundles(userId, { identityOnly: true }))[0];
  }, userB);
  if (!bobIdentity || !aliceIdentity || !aliceSecondDeviceIdentity ||
      !alicePrimaryIdentityOnSecond || !aliceSecondIdentityOnBob || !bobIdentityOnAliceSecond) {
    throw new Error("Peer or linked-device identity was not published.");
  }

  const untrustedResult = await evaluate(pageA, async device => {
    try { await e2ee.createSession(device); return "unexpectedly-created"; }
    catch (error) { return String(error.message || error); }
  }, bobIdentity);
  if (!untrustedResult.includes("Verify and trust")) throw new Error("Untrusted identity was not blocked.");

  await evaluate(pageA, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), bobIdentity);
  await evaluate(pageA, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), aliceSecondDeviceIdentity);
  await evaluate(pageA2, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), alicePrimaryIdentityOnSecond);
  await evaluate(pageA2, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), bobIdentityOnAliceSecond);
  await evaluate(pageB, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), aliceIdentity);
  await evaluate(pageB, async v => e2ee.trustDevice(v.deviceId, v.fingerprint), aliceSecondIdentityOnBob);

  const firstEnvelope = await evaluate(pageA, async userId =>
    e2ee.prepareOutgoingMessage(userId, "Alice to Bob", "browser-test-message-001"), userB);
  if (JSON.stringify(firstEnvelope).includes("Alice to Bob")) {
    throw new Error("Plaintext appeared in the outgoing E2EE envelope.");
  }
  const exactRetryEnvelope = await evaluate(pageA, async userId =>
    e2ee.prepareOutgoingMessage(userId, "Alice to Bob", "browser-test-message-001"), userB);
  if (JSON.stringify(firstEnvelope) !== JSON.stringify(exactRetryEnvelope)) {
    throw new Error("A retry changed the already-prepared ciphertext envelope.");
  }
  const alteredEnvelope = JSON.parse(JSON.stringify(firstEnvelope));
  const cipher = alteredEnvelope.envelopes[0].body.ciphertext;
  alteredEnvelope.envelopes[0].body.ciphertext = (cipher[0] === "A" ? "B" : "A") + cipher.slice(1);
  const tamperResult = await evaluate(pageB, async ({ envelope, senderUserId }) => {
    try { await e2ee.openIncomingMessage(envelope, senderUserId); return "unexpectedly-decrypted"; }
    catch (error) { return String(error.message || error); }
  }, { envelope: alteredEnvelope, senderUserId: userA });
  if (tamperResult === "unexpectedly-decrypted") throw new Error("Tampered Olm ciphertext was accepted.");
  const firstText = await evaluate(pageB, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: firstEnvelope, senderUserId: userA });
  if (firstText !== "Alice to Bob") throw new Error("Valid message failed after tamper attempt.");
  const firstTextOnAliceSecondDevice = await evaluate(pageA2, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: firstEnvelope, senderUserId: userA });
  if (firstTextOnAliceSecondDevice !== "Alice to Bob") throw new Error("Sender's linked device did not receive the encrypted self-sync copy.");

  const replyEnvelope = await evaluate(pageB, async userId => e2ee.prepareOutgoingMessage(userId, "Bob to Alice"), userA);
  const misattributed = await evaluate(pageA, async ({ envelope, senderUserId }) => {
    try { await e2ee.openIncomingMessage(envelope, senderUserId); return "unexpectedly-accepted"; }
    catch (error) { return String(error.message || error); }
  }, { envelope: replyEnvelope, senderUserId: userA });
  if (!misattributed.includes("does not belong to the account")) {
    throw new Error("A trusted device identity was accepted under the wrong sender account.");
  }
  const replyText = await evaluate(pageA, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: replyEnvelope, senderUserId: userB });
  if (replyText !== "Bob to Alice") throw new Error("Bob-to-Alice decryption failed.");
  const replyTextOnAliceSecond = await evaluate(pageA2, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: replyEnvelope, senderUserId: userB });
  if (replyTextOnAliceSecond !== "Bob to Alice") throw new Error("Reply did not fan out to the sender's linked device.");

  const prepared = await evaluate(pageA, async () => {
    return e2ee.prepareAttachment(new File(["secret attachment payload"], "private-note.txt", { type: "text/plain" }));
  });
  if (JSON.stringify(prepared.upload).includes("secret attachment payload") ||
      prepared.upload.fileName !== "encrypted.bin" ||
      prepared.upload.mimeType !== "application/octet-stream") {
    throw new Error("Attachment plaintext or identifying metadata leaked into the upload.");
  }
  const upload = await pageA.evaluate(async ({ upload, token }) => {
    const response = await fetch("/api/conversations/55555555-5555-4555-8555-555555555555/media", {
      method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify(upload)
    });
    if (!response.ok) throw new Error("Mock media upload failed.");
    return response.json();
  }, { upload: prepared.upload, token: "test-token-alice" });
  const attachmentDescriptor = {
    ...prepared.descriptor,
    mediaId: upload.mediaId,
    type: "file",
    duration: ""
  };
  const attachmentEnvelope = await evaluate(pageA, async ({ userId, descriptor }) =>
    e2ee.prepareOutgoingMessage(userId, JSON.stringify(descriptor), "browser-attachment-0001"), {
      userId: userB, descriptor: attachmentDescriptor
    });
  const attachment = await evaluate(pageB, async ({ envelope, senderUserId }) => {
    const descriptor = JSON.parse(await e2ee.openIncomingMessage(envelope, senderUserId));
    const result = await e2ee.openAttachmentDescriptor(descriptor);
    return { text: await result.blob.text(), fileName: result.fileName, mimeType: result.mimeType };
  }, { envelope: attachmentEnvelope, senderUserId: userA });
  if (attachment.text !== "secret attachment payload" ||
      attachment.fileName !== "private-note.txt" || attachment.mimeType !== "text/plain") {
    throw new Error("Encrypted attachment round-trip failed.");
  }
  const attachmentOnLinkedDevice = await evaluate(pageA2, async ({ envelope, senderUserId }) => {
    const descriptor = JSON.parse(await e2ee.openIncomingMessage(envelope, senderUserId));
    const result = await e2ee.openAttachmentDescriptor(descriptor);
    return await result.blob.text();
  }, { envelope: attachmentEnvelope, senderUserId: userA });
  if (attachmentOnLinkedDevice !== "secret attachment payload") {
    throw new Error("Encrypted attachment did not fan out to the sender's linked device.");
  }
  await evaluate(pageA, async id => e2ee.acknowledgeOutgoingMessage(id), "browser-attachment-0001");

  const retryClientMessageId = "browser-retry-0001";
  const retryEnvelopeBeforeReload = await evaluate(pageA, async ({ userId, id }) =>
    e2ee.prepareOutgoingMessage(userId, "Retry must reuse identical ciphertext", id), {
      userId: userB, id: retryClientMessageId
    });

  await pageA.reload();
  await pageA2.reload();
  await pageB.reload();
  await pageA.waitForFunction(() => !!window.e2ee || !!window.__e2eeError, { timeout: 30000 });
  await pageA2.waitForFunction(() => !!window.e2ee || !!window.__e2eeError, { timeout: 30000 });
  await pageB.waitForFunction(() => !!window.e2ee || !!window.__e2eeError, { timeout: 30000 });
  const retryEnvelopeAfterReload = await evaluate(pageA, async ({ userId, id }) =>
    e2ee.prepareOutgoingMessage(userId, "Retry must reuse identical ciphertext", id), {
      userId: userB, id: retryClientMessageId
    });
  if (JSON.stringify(retryEnvelopeBeforeReload) !== JSON.stringify(retryEnvelopeAfterReload)) {
    throw new Error("Retry after reload did not reuse the exact pending ciphertext.");
  }
  const retryText = await evaluate(pageB, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: retryEnvelopeAfterReload, senderUserId: userA });
  if (retryText !== "Retry must reuse identical ciphertext") throw new Error("Persisted outbox envelope failed to decrypt.");
  const retryTextOnLinkedDevice = await evaluate(pageA2, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: retryEnvelopeAfterReload, senderUserId: userA });
  if (retryTextOnLinkedDevice !== "Retry must reuse identical ciphertext") throw new Error("Retry envelope did not reach the sender's linked device.");
  await evaluate(pageA, async id => e2ee.acknowledgeOutgoingMessage(id), retryClientMessageId);

  const retryAfterReload = await evaluate(pageA, async userId =>
    e2ee.prepareOutgoingMessage(userId, "Alice to Bob", "browser-test-message-001"), userB);
  if (JSON.stringify(firstEnvelope) !== JSON.stringify(retryAfterReload)) {
    throw new Error("The exact retry envelope did not survive browser reload.");
  }
  const localCopyText = await evaluate(pageA, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: firstEnvelope, senderUserId: userA });
  if (localCopyText !== "Alice to Bob") throw new Error("Encrypted local sender copy failed after reload.");
  const afterReloadEnvelope = await evaluate(pageA, async userId =>
    e2ee.prepareOutgoingMessage(userId, "Session survived reload"), userB);
  const afterReloadText = await evaluate(pageB, async ({ envelope, senderUserId }) => e2ee.openIncomingMessage(envelope, senderUserId), { envelope: afterReloadEnvelope, senderUserId: userA });
  if (afterReloadText !== "Session survived reload") throw new Error("Persisted sessions failed after reload.");

  const storedBob = devices.get(deviceB);
  storedBob.ed25519IdentityKey = (storedBob.ed25519IdentityKey[0] === "A" ? "B" : "A") + storedBob.ed25519IdentityKey.slice(1);
  const changedIdentity = await evaluate(pageA, async userId => {
    try { await e2ee.getDeviceBundles(userId, { identityOnly: true }); return "unexpectedly-accepted"; }
    catch (error) { return String(error.message || error); }
  }, userB);
  if (!changedIdentity.includes("KEY_CHANGED")) throw new Error("Changed peer identity was not detected.");

  const aliceFingerprintBeforeSwitch = await evaluate(pageA, () => e2ee.getLocalFingerprint());
  const charlieFingerprint = await evaluate(pageA, async config => {
    const { createVzonE2EE } = await import("/e2ee-client.js");
    const otherAccountDevice = await createVzonE2EE(config);
    await otherAccountDevice.ensurePublished();
    return otherAccountDevice.getLocalFingerprint();
  }, { authToken: "test-token-charlie", deviceId: deviceC, userId: userB });
  const aliceFingerprintAfterSwitch = await evaluate(pageA, () => e2ee.getLocalFingerprint());
  if (aliceFingerprintBeforeSwitch !== aliceFingerprintAfterSwitch ||
      aliceFingerprintBeforeSwitch === charlieFingerprint) {
    throw new Error("Two accounts/devices in one browser context shared E2EE identity storage.");
  }

  // Simulate the server committing public prekeys while the HTTP response is
  // lost. The browser reload must retry the same bundle with the same private
  // key state rather than silently skipping publication or generating new keys.
  await pageA.evaluate(async () => fetch("/__test/fail-next-publish", { method: "POST" }));
  const recoveryConfig = { authToken: "test-token-recovery", deviceId: deviceD, userId: userB };
  const failedPublication = await evaluate(pageA, async config => {
    const { createVzonE2EE } = await import("/e2ee-client.js");
    const client = await createVzonE2EE(config);
    const fingerprint = client.getLocalFingerprint();
    try { await client.ensurePublished(); return { failed: false, fingerprint }; }
    catch (error) { await client.close(); return { failed: true, fingerprint, message: String(error.message || error) }; }
  }, recoveryConfig);
  if (!failedPublication.failed || !failedPublication.message.includes("Injected response loss")) {
    throw new Error("The ambiguous key-publication failure was not injected as expected.");
  }
  const storedBeforeRetry = devices.get(deviceD);
  if (!storedBeforeRetry || storedBeforeRetry.keys.length !== 50) {
    throw new Error("The mock server did not retain the first key publication before losing its response.");
  }
  await pageA.reload();
  await pageA.waitForFunction(() => !!window.e2ee || !!window.__e2eeError, { timeout: 30000 });
  const recoveredPublication = await evaluate(pageA, async config => {
    const { createVzonE2EE } = await import("/e2ee-client.js");
    const client = await createVzonE2EE(config);
    const result = await client.ensurePublished();
    return { fingerprint: client.getLocalFingerprint(), result };
  }, recoveryConfig);
  if (recoveredPublication.fingerprint !== failedPublication.fingerprint ||
      recoveredPublication.result.available !== 50 ||
      devices.get(deviceD)?.keys.length !== 50) {
    throw new Error("Private one-time prekeys or the exact pending publication were not recovered after reload.");
  }

  console.log("PASS: three isolated browser devices with multi-device fan-out, sender-account binding, untrusted-key blocking, signed prekeys, ciphertext tamper rejection and recovery, two-way Olm messaging, AES-GCM attachment encryption, encrypted session persistence, identity-change detection, ambiguous prekey-publication recovery, and per-account/device local-storage isolation.");
} finally {
  await contextA.close();
  await contextA2.close();
  await contextB.close();
  await browser.close();
  await new Promise(resolve => server.close(resolve));
}
