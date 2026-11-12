import { spawn, execFileSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import fs from "node:fs";
import path from "node:path";
import { webcrypto } from "node:crypto";
import { chromium } from "playwright";

const root = process.cwd();
const stateDir = path.join(root, ".wrangler", "e2ee-worker-test");
const base = "http://127.0.0.1:8787";
fs.rmSync(stateDir, { recursive: true, force: true });

function run(command, args) {
  execFileSync(command, args, { cwd: root, stdio: "inherit" });
}
async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch {}
  return { response, body, text };
}
function base64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}
async function registerAndLogin(username) {
  const identity = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
  );
  const device = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
  );
  const identityPublic = JSON.stringify(await webcrypto.subtle.exportKey("jwk", identity.publicKey));
  const devicePublic = JSON.stringify(await webcrypto.subtle.exportKey("jwk", device.publicKey));
  const registered = await requestJson(base + "/api/register", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username, displayName: username, deviceName: "E2EE Worker CI",
      identityPublicKey: identityPublic, devicePublicKey: devicePublic
    })
  });
  if (registered.response.status !== 201) {
    throw new Error("Registration failed: " + registered.response.status + " " + registered.text);
  }
  const deviceId = registered.body.device.id;
  const challenge = await requestJson(base + "/api/auth/challenge", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ deviceId })
  });
  if (!challenge.response.ok) throw new Error("Challenge failed: " + challenge.text);
  const signature = await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    device.privateKey,
    new TextEncoder().encode(challenge.body.nonce)
  );
  const verified = await requestJson(base + "/api/auth/verify", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ challengeId: challenge.body.challengeId, signature: base64url(signature) })
  });
  if (!verified.response.ok || !verified.body.token) throw new Error("Device login failed: " + verified.text);
  return { userId: registered.body.user.id, deviceId, token: verified.body.token };
}
async function api(account, path, options = {}) {
  return requestJson(base + path, {
    ...options,
    headers: {
      ...(options.headers || {}),
      Authorization: "Bearer " + account.token,
      ...(options.body ? { "Content-Type": "application/json" } : {})
    }
  });
}
function fakeKey(seed, length = 32) {
  return Buffer.alloc(length, seed).toString("base64");
}
function keyBundle(seed, ids) {
  return {
    protocol: "vzon-olm-v1",
    ed25519IdentityKey: fakeKey(seed),
    curve25519IdentityKey: fakeKey(seed + 1),
    oneTimeKeys: ids.map((id, index) => ({
      id,
      key: fakeKey(seed + 10 + index),
      signature: fakeKey(seed + 30 + index, 64)
    }))
  };
}

run("npx", [
  "wrangler", "d1", "migrations", "apply", "vzon-staging-db",
  "--local", "--persist-to", stateDir, "--config", "wrangler.jsonc"
]);

const worker = spawn("npx", [
  "wrangler", "dev", "--local", "--ip", "127.0.0.1", "--port", "8787",
  "--persist-to", stateDir, "--config", "wrangler.jsonc"
], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
let workerOutput = "";
let browser = null;
let contextAlice = null;
let contextBob = null;
worker.stdout.on("data", chunk => { workerOutput = (workerOutput + chunk.toString()).slice(-6000); });
worker.stderr.on("data", chunk => { workerOutput = (workerOutput + chunk.toString()).slice(-6000); });

try {
  let ready = false;
  for (let attempt = 0; attempt < 60; attempt++) {
    if (worker.exitCode !== null) throw new Error("wrangler dev exited before becoming ready.\\n" + workerOutput);
    try {
      const health = await fetch(base + "/health/db");
      if (health.ok) { ready = true; break; }
    } catch {}
    await delay(1000);
  }
  if (!ready) throw new Error("Local Worker did not become ready within 60 seconds.\\n" + workerOutput);

  const alice = await registerAndLogin("e2eealice");
  const bob = await registerAndLogin("e2eebob");

  const bobPublicBundle = keyBundle(40, ["bob-otk-1", "bob-otk-2"]);
  const published = await api(bob, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(bobPublicBundle)
  });
  if (!published.response.ok || published.body.published !== 2) {
    throw new Error("Signed prekey publication failed: " + published.text);
  }

  const status = await api(bob, "/api/e2ee/keys/status");
  if (status.body.availableCount !== 2) throw new Error("Prekey inventory count was incorrect.");

  const identityOnly = await api(alice, "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId) + "&identityOnly=1");
  const peer = identityOnly.body.devices?.[0];
  if (!identityOnly.response.ok || !peer || peer.oneTimeKey !== null || peer.availablePrekeys !== 2) {
    throw new Error("Identity-only bundle lookup consumed or omitted a prekey.");
  }
  const blockedClaim = await api(alice, "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId) + "&deviceId=" + encodeURIComponent(bob.deviceId));
  if (blockedClaim.response.status !== 403) throw new Error("Server allowed prekey consumption before a direct conversation existed.");

  const directConversation = await api(alice, "/api/conversations/direct", {
    method: "POST", body: JSON.stringify({ peerUserId: bob.userId })
  });
  if (!directConversation.response.ok || !directConversation.body.conversationId) {
    throw new Error("Could not create direct conversation before prekey claim: " + directConversation.text);
  }

  const claims = await Promise.all([
    api(alice, "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId) + "&deviceId=" + encodeURIComponent(bob.deviceId)),
    api(alice, "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId) + "&deviceId=" + encodeURIComponent(bob.deviceId))
  ]);
  const claimedIds = claims.map(result => result.body.devices?.[0]?.oneTimeKey?.id);
  if (claims.some(result => !result.response.ok) ||
      claimedIds.some(id => !id) || claimedIds[0] === claimedIds[1]) {
    throw new Error("Concurrent bundle requests did not claim distinct one-time prekeys: " + JSON.stringify(claimedIds));
  }

  const afterClaims = await api(bob, "/api/e2ee/keys/status");
  if (afterClaims.body.availableCount !== 0) throw new Error("Claimed prekeys remained available.");
  const emptyClaim = await api(alice, "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId) + "&deviceId=" + encodeURIComponent(bob.deviceId));
  if (emptyClaim.body.devices?.[0]?.oneTimeKey !== null) throw new Error("A claimed prekey was returned a second time.");

  // Use a separate device to fill the 100-key inventory in two normal
  // 50-key client batches, then retry the second batch at full capacity.
  const fullInventoryAccount = await registerAndLogin("e2eefull");
  const fullBundleFirst = keyBundle(60, Array.from({ length: 50 }, (_, index) => "full-otk-a-" + index));
  const fullBundleSecond = {
    ...fullBundleFirst,
    oneTimeKeys: Array.from({ length: 50 }, (_, index) => ({
      id: "full-otk-b-" + index,
      key: fakeKey(200 + index),
      signature: fakeKey(300 + index, 64)
    }))
  };
  const fullPublishFirst = await api(fullInventoryAccount, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(fullBundleFirst)
  });
  const fullPublishSecond = await api(fullInventoryAccount, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(fullBundleSecond)
  });
  if (!fullPublishFirst.response.ok || fullPublishFirst.body.stored !== 50 ||
      !fullPublishSecond.response.ok || fullPublishSecond.body.stored !== 50) {
    throw new Error("Could not fill the 100-key prekey inventory in two batches: " +
      fullPublishFirst.text + " / " + fullPublishSecond.text + "\\n" + workerOutput);
  }
  const fullRetry = await api(fullInventoryAccount, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(fullBundleSecond)
  });
  if (!fullRetry.response.ok || fullRetry.body.published !== 0 || fullRetry.body.stored !== 50) {
    throw new Error("A duplicate prekey publication failed at full inventory: " + fullRetry.text + "\\n" + workerOutput);
  }

  const changedIdentity = await api(bob, "/api/e2ee/keys/publish", {
    method: "POST",
    body: JSON.stringify({
      ...keyBundle(90, ["bob-new-identity-otk"]),
      ed25519IdentityKey: fakeKey(91),
      curve25519IdentityKey: fakeKey(92)
    })
  });
  if (changedIdentity.response.status !== 409) throw new Error("Server accepted a silent E2EE identity replacement.");

  const unauthorized = await requestJson(base + "/api/e2ee/bundle?userId=" + encodeURIComponent(bob.userId));
  if (unauthorized.response.status !== 401) throw new Error("E2EE bundle endpoint did not require authentication.");

  const encryptedContent = JSON.stringify({
    version: 1, protocol: "vzon-olm-v1",
    senderDeviceId: alice.deviceId,
    envelopes: [{
      version: 1, protocol: "vzon-olm-v1", senderDeviceId: alice.deviceId,
      recipientDeviceId: bob.deviceId, sessionId: "test-olm-session",
      body: { version: 1, algorithm: "vzon-olm-v1", session_id: "test-olm-session", message_type: 0, ciphertext: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" }
    }],
    localCopy: { version: 1, algorithm: "AES-256-GCM-LOCAL", iv: "MDEyMzQ1Njc4OWFiY2RlZg==", ciphertext: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" }
  });
  const plaintextAttempt = await api(alice, "/api/messages/send", {
    method: "POST",
    body: JSON.stringify({
      peerUserId: bob.userId,
      clientMessageId: "worker-plaintext-0001",
      encryptedContent: "vzon-plain-v1:dGhpcyBpcyBub3QgZW5jcnlwdGVk",
      contentType: "text"
    })
  });
  if (plaintextAttempt.response.status !== 400) {
    throw new Error("Worker accepted a legacy plaintext message on the authenticated send route.");
  }

  const spoofedPayload = JSON.parse(encryptedContent);
  spoofedPayload.senderDeviceId = "00000000-0000-4000-8000-000000000000";
  spoofedPayload.envelopes[0].senderDeviceId = spoofedPayload.senderDeviceId;
  const spoofedAttempt = await api(alice, "/api/messages/send", {
    method: "POST",
    body: JSON.stringify({
      peerUserId: bob.userId,
      clientMessageId: "worker-spoofed-device-0001",
      encryptedContent: JSON.stringify(spoofedPayload),
      contentType: "text"
    })
  });
  if (spoofedAttempt.response.status !== 400) {
    throw new Error("Worker accepted an E2EE payload claiming a different sender device.");
  }

  const sent = await api(alice, "/api/messages/send", {
    method: "POST",
    body: JSON.stringify({
      peerUserId: bob.userId,
      clientMessageId: "worker-e2ee-msg-0001",
      encryptedContent,
      contentType: "text"
    })
  });
  if (!sent.response.ok || !sent.body.success || !sent.body.conversationId) {
    throw new Error("Worker did not accept the opaque E2EE message: " + sent.text);
  }
  const plaintextConversationAttempt = await api(alice,
    "/api/conversations/" + encodeURIComponent(sent.body.conversationId) + "/messages", {
      method: "POST",
      body: JSON.stringify({
        clientMessageId: "worker-plaintext-conversation-0001",
        encryptedContent: "vzon-plain-v1:dGhpcyBpcyBub3QgZW5jcnlwdGVk",
        contentType: "text"
      })
    });
  if (plaintextConversationAttempt.response.status !== 400) {
    throw new Error("Worker accepted a plaintext message on the conversation send route.");
  }
  const history = await api(bob, "/api/conversations/" + encodeURIComponent(sent.body.conversationId) + "/messages?limit=10");
  const stored = history.body.messages?.find(message => message.clientMessageId === "worker-e2ee-msg-0001");
  if (!history.response.ok || stored?.encryptedContent !== encryptedContent) {
    throw new Error("Worker changed or exposed the opaque E2EE message payload.");
  }

  // Use fresh accounts for the real Olm browser exchange; the accounts
  // above intentionally contain fake public keys for API-boundary tests.
  const realAlice = await registerAndLogin("realalice");
  const carol = await registerAndLogin("realbob");

  // Run the real browser adapter against this same Worker/D1 instance.
  browser = await chromium.launch({ headless: true });
  contextAlice = await browser.newContext();
  contextBob = await browser.newContext();
  const pageAlice = await contextAlice.newPage();
  const pageBob = await contextBob.newPage();

  async function openRealDevice(page, account) {
    await page.goto(base + "/");
    return page.evaluate(async config => {
      const { createVzonE2EE } = await import("/e2ee-client.js");
      window.realE2EE = await createVzonE2EE(config);
      const publication = await window.realE2EE.ensurePublished();
      return { fingerprint: window.realE2EE.getLocalFingerprint(), publication };
    }, { authToken: account.token, deviceId: account.deviceId, userId: account.userId });
  }

  await openRealDevice(pageAlice, realAlice);
  await openRealDevice(pageBob, carol);
  const realDirectConversation = await api(realAlice, "/api/conversations/direct", {
    method: "POST", body: JSON.stringify({ peerUserId: carol.userId })
  });
  if (!realDirectConversation.response.ok || !realDirectConversation.body.conversationId) {
    throw new Error("Could not create the real E2EE direct conversation: " + realDirectConversation.text);
  }

  const bobBundle = await pageAlice.evaluate(async userId =>
    (await realE2EE.getDeviceBundles(userId, { identityOnly: true }))[0], carol.userId);
  const aliceBundle = await pageBob.evaluate(async userId =>
    (await realE2EE.getDeviceBundles(userId, { identityOnly: true }))[0], realAlice.userId);
  if (!bobBundle || !aliceBundle) throw new Error("Real Worker did not return both browser device identities.");
  await pageAlice.evaluate(({ id, fingerprint }) => realE2EE.trustDevice(id, fingerprint), {
    id: bobBundle.deviceId, fingerprint: bobBundle.fingerprint
  });
  await pageBob.evaluate(({ id, fingerprint }) => realE2EE.trustDevice(id, fingerprint), {
    id: aliceBundle.deviceId, fingerprint: aliceBundle.fingerprint
  });

  const textPayload = await pageAlice.evaluate(async userId =>
    realE2EE.prepareOutgoingMessage(userId, JSON.stringify({
      version: 1, kind: "text", text: "REAL WORKER E2EE TEST"
    }), "real-worker-text-001"), carol.userId);
  if (JSON.stringify(textPayload).includes("REAL WORKER E2EE TEST")) {
    throw new Error("Plaintext appeared in the real Worker test envelope.");
  }
  const realSend = await pageAlice.evaluate(async data => {
    const response = await fetch("/api/messages/send", {
      method: "POST", headers: {
        Authorization: "Bearer " + data.token, "Content-Type": "application/json"
      },
      body: JSON.stringify({
        peerUserId: data.peerUserId, peerUsername: "realbob",
        clientMessageId: data.clientMessageId,
        encryptedContent: data.encryptedContent, contentType: "text"
      })
    });
    return { status: response.status, body: await response.json() };
  }, {
    token: realAlice.token, peerUserId: carol.userId,
    clientMessageId: "real-worker-text-001",
    encryptedContent: JSON.stringify(textPayload)
  });
  if (realSend.status !== 201 || !realSend.body.success || !realSend.body.conversationId) {
    throw new Error("Real Worker rejected encrypted text: " + JSON.stringify(realSend));
  }
  const realHistory = await pageBob.evaluate(async data => {
    const response = await fetch("/api/conversations/" + encodeURIComponent(data.conversationId) + "/messages?limit=20", {
      headers: { Authorization: "Bearer " + data.token }, cache: "no-store"
    });
    return { status: response.status, body: await response.json() };
  }, { conversationId: realSend.body.conversationId, token: carol.token });
  const storedEncryptedText = realHistory.body.messages?.find(message => message.clientMessageId === "real-worker-text-001");
  if (realHistory.status !== 200 || storedEncryptedText?.encryptedContent !== JSON.stringify(textPayload)) {
    throw new Error("Real Worker did not persist the exact opaque Olm envelope.");
  }
  const decryptedRealText = await pageBob.evaluate(async row =>
    realE2EE.openIncomingMessage(JSON.parse(row.encryptedContent), row.senderId), storedEncryptedText);
  if (JSON.parse(decryptedRealText).text !== "REAL WORKER E2EE TEST") {
    throw new Error("Recipient browser could not decrypt text retrieved from real Worker history.");
  }

  const senderSessionAfterText = await pageAlice.evaluate(deviceId => realE2EE.hasSession(deviceId), carol.deviceId);
  const recipientSessionAfterText = await pageBob.evaluate(deviceId => realE2EE.hasSession(deviceId), realAlice.deviceId);
  if (!senderSessionAfterText || !recipientSessionAfterText) {
    throw new Error("Olm session did not persist after the first real Worker message: sender=" +
      senderSessionAfterText + ", recipient=" + recipientSessionAfterText);
  }

  const preparedRealMedia = await pageAlice.evaluate(async () =>
    realE2EE.prepareAttachment(new File(["real Worker encrypted media"], "private-file.txt", { type: "text/plain" })));
  const uploadedRealMedia = await pageAlice.evaluate(async data => {
    const response = await fetch("/api/conversations/" + encodeURIComponent(data.conversationId) + "/media", {
      method: "POST", headers: {
        Authorization: "Bearer " + data.token, "Content-Type": "application/json"
      }, body: JSON.stringify(data.upload)
    });
    return { status: response.status, body: await response.json() };
  }, {
    conversationId: realSend.body.conversationId, token: realAlice.token,
    upload: preparedRealMedia.upload
  });
  if (uploadedRealMedia.status !== 201 || !uploadedRealMedia.body.mediaId) {
    throw new Error("Real Worker rejected encrypted media upload: " + JSON.stringify(uploadedRealMedia));
  }
  const mediaDescriptor = {
    ...preparedRealMedia.descriptor,
    mediaId: uploadedRealMedia.body.mediaId,
    type: "file",
    duration: ""
  };
  const mediaPayload = await pageAlice.evaluate(async data =>
    realE2EE.prepareOutgoingMessage(data.peerUserId, JSON.stringify(data.descriptor), data.clientMessageId), {
      peerUserId: carol.userId, descriptor: mediaDescriptor, clientMessageId: "real-worker-media-001"
    });
  const textSessionId = textPayload.envelopes.find(envelope => envelope.recipientDeviceId === carol.deviceId)?.sessionId;
  const mediaSessionId = mediaPayload.envelopes.find(envelope => envelope.recipientDeviceId === carol.deviceId)?.sessionId;
  if (!textSessionId || mediaSessionId !== textSessionId) {
    throw new Error("Sender replaced its Olm session between text and attachment: text=" +
      textSessionId + ", media=" + mediaSessionId);
  }
  const mediaSent = await pageAlice.evaluate(async data => {
    const response = await fetch("/api/conversations/" + encodeURIComponent(data.conversationId) + "/messages", {
      method: "POST", headers: {
        Authorization: "Bearer " + data.token, "Content-Type": "application/json"
      }, body: JSON.stringify({
        clientMessageId: data.clientMessageId,
        encryptedContent: data.encryptedContent,
        contentType: "file"
      })
    });
    return { status: response.status, body: await response.json() };
  }, {
    conversationId: realSend.body.conversationId, token: realAlice.token,
    clientMessageId: "real-worker-media-001", encryptedContent: JSON.stringify(mediaPayload)
  });
  if (mediaSent.status !== 201 || !mediaSent.body.message?.id) {
    throw new Error("Real Worker rejected encrypted attachment descriptor: " + JSON.stringify(mediaSent));
  }
  const mediaRow = await pageBob.evaluate(async data => {
    const response = await fetch("/api/conversations/" + encodeURIComponent(data.conversationId) + "/messages?limit=20", {
      headers: { Authorization: "Bearer " + data.token }, cache: "no-store"
    });
    const body = await response.json();
    return body.messages?.find(message => message.clientMessageId === data.clientMessageId);
  }, {
    conversationId: realSend.body.conversationId, token: carol.token,
    clientMessageId: "real-worker-media-001"
  });
  const mediaEnvelopeForBob = mediaPayload.envelopes.find(envelope => envelope.recipientDeviceId === carol.deviceId);
  const textEnvelopeForBob = textPayload.envelopes.find(envelope => envelope.recipientDeviceId === carol.deviceId);
  console.log("E2EE ratchet diagnostics:", JSON.stringify({
    textSessionId: textEnvelopeForBob?.sessionId,
    textMessageType: textEnvelopeForBob?.body?.message_type,
    mediaSessionId: mediaEnvelopeForBob?.sessionId,
    mediaMessageType: mediaEnvelopeForBob?.body?.message_type,
    senderSessionAfterMedia: await pageAlice.evaluate(id => realE2EE.hasSession(id), carol.deviceId),
    recipientSessionBeforeMedia: await pageBob.evaluate(id => realE2EE.hasSession(id), realAlice.deviceId)
  }));
  const openedDescriptor = await pageBob.evaluate(async row =>
    JSON.parse(await realE2EE.openIncomingMessage(JSON.parse(row.encryptedContent), row.senderId)), mediaRow);
  const openedRealMedia = await pageBob.evaluate(async descriptor => {
    const opened = await realE2EE.openAttachmentDescriptor(descriptor);
    return { text: await opened.blob.text(), fileName: opened.fileName, mimeType: opened.mimeType };
  }, openedDescriptor);
  if (openedRealMedia.text !== "real Worker encrypted media" ||
      openedRealMedia.fileName !== "private-file.txt" || openedRealMedia.mimeType !== "text/plain") {
    throw new Error("Real Worker encrypted media failed its recipient-side decrypt test.");
  }

  console.log("PASS: actual Worker + local D1 key publication, atomic prekey claims, identity-bound browser Olm text exchange, opaque message persistence, and AES-GCM attachment upload/download/decryption.");
} finally {
  await contextAlice?.close();
  await contextBob?.close();
  await browser?.close();
  worker.kill("SIGTERM");
  await delay(500);
}
