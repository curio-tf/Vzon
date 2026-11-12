import { spawn, execFileSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import fs from "node:fs";
import path from "node:path";
import { webcrypto } from "node:crypto";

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

  const published = await api(bob, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(keyBundle(40, ["bob-otk-1", "bob-otk-2"]))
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

  // Replaying the exact same 100-key publication at a full inventory must
  // succeed idempotently rather than being mistaken for an over-cap upload.
  const fullBundle = keyBundle(60, Array.from({ length: 100 }, (_, index) => "bob-full-" + index));
  const fullPublish = await api(bob, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(fullBundle)
  });
  if (!fullPublish.response.ok || fullPublish.body.stored !== 100) {
    throw new Error("Could not fill the prekey inventory for the idempotency test: " + fullPublish.text);
  }
  const fullRetry = await api(bob, "/api/e2ee/keys/publish", {
    method: "POST", body: JSON.stringify(fullBundle)
  });
  if (!fullRetry.response.ok || fullRetry.body.published !== 0 || fullRetry.body.stored !== 100) {
    throw new Error("A duplicate prekey publication failed at full inventory: " + fullRetry.text);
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
    envelopes: [{ recipientDeviceId: bob.deviceId, body: { ciphertext: "OPAQUE-CIPHERTEXT-ONLY" } }],
    localCopy: { algorithm: "AES-256-GCM-LOCAL", ciphertext: "LOCAL-OPAQUE-COPY" }
  });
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
  const history = await api(bob, "/api/conversations/" + encodeURIComponent(sent.body.conversationId) + "/messages?limit=10");
  const stored = history.body.messages?.find(message => message.clientMessageId === "worker-e2ee-msg-0001");
  if (!history.response.ok || stored?.encryptedContent !== encryptedContent) {
    throw new Error("Worker changed or exposed the opaque E2EE message payload.");
  }

  console.log("PASS: real Worker + local D1 auth, E2EE key publication, identity-only lookup, concurrent one-time-key claims, full-inventory idempotent prekey retries, identity replacement rejection, authenticated bundle access, and opaque ciphertext persistence.");
} finally {
  worker.kill("SIGTERM");
  await delay(500);
}
