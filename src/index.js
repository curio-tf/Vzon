
import { DurableObject } from "cloudflare:workers";
import { handleE2EE } from "./e2ee/worker.js";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Cache-Control, Pragma",
  "Access-Control-Expose-Headers": "X-Vzon-File-Name, X-Vzon-Storage-Provider"
};

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      ...corsHeaders,
      "Cache-Control": "no-store, no-cache, must-revalidate, proxy-revalidate",
      "Pragma": "no-cache",
      "Expires": "0"
    }
  });
}

function base64Url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeBase64Url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}


async function deterministicDirectConversationId(userA, userB) {
  // RFC 4122 UUIDv5 using the DNS namespace and a stable, sorted account pair.
  const namespace = Uint8Array.from([
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8
  ]);
  const pair = [userA, userB].sort().join("\0");
  const name = new TextEncoder().encode(pair);
  const input = new Uint8Array(namespace.length + name.length);
  input.set(namespace, 0);
  input.set(name, namespace.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", input));
  const bytes = digest.slice(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
  return hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20);
}

async function readBodyLimited(request, maxBytes) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("BODY_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

async function getAuthenticatedSession(request, env) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return null;

  const token = header.slice(7).trim();
  if (token.length < 20 || token.length > 200) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(
    `SELECT
       s.id AS sessionId,
       s.user_id AS userId,
       s.device_id AS deviceId,
       u.username,
       u.display_name AS displayName,
       d.device_name AS deviceName
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN devices d ON d.id = s.device_id
     WHERE s.token_hash = ?
       AND s.revoked_at IS NULL
       AND julianday(s.expires_at) > julianday('now')
     LIMIT 1`
  ).bind(tokenHash).first();

  if (session) {
    await env.DB.prepare(
      "UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?"
    ).bind(session.sessionId).run();
  }

  return session;
}

async function notifyConversationMessage(env, conversationId, senderId, messageId) {
  try {
    const room = env.CHAT_ROOMS.get(env.CHAT_ROOMS.idFromName(conversationId));
    await room.fetch(new Request("https://vzon-chat-room.internal/message", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ senderId, messageId })
    }));
  } catch (error) {
    console.warn("Live message notification unavailable; inbox sync will recover it.", error);
  }
}


// Google Drive test integration. Disabled unless explicitly enabled by a Worker secret/var.
// OAuth tokens are encrypted at rest with AES-GCM; never return them to the browser.
function googleDriveEnabled(env) {
  return env.GOOGLE_DRIVE_TEST_ENABLED === "true";
}

function googleDriveConfig(env) {
  const clientId = String(env.GOOGLE_DRIVE_CLIENT_ID || "");
  const clientSecret = String(env.GOOGLE_DRIVE_CLIENT_SECRET || "");
  const redirectUri = String(env.GOOGLE_DRIVE_REDIRECT_URI || "");
  const encodedKey = String(env.GOOGLE_TOKEN_ENCRYPTION_KEY || "");
  if (!clientId || !clientSecret || !redirectUri || !encodedKey) {
    throw new Error("Google Drive integration is not configured.");
  }
  const keyBytes = decodeBase64Url(encodedKey);
  if (keyBytes.length !== 32) throw new Error("Google token encryption key must decode to 32 bytes.");
  return { clientId, clientSecret, redirectUri, keyBytes };
}

async function encryptGoogleTokenPayload(value, keyBytes, userId) {
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(String(userId)) }, key, plaintext);
  return base64Url(iv) + "." + base64Url(new Uint8Array(ciphertext));
}

async function decryptGoogleTokenPayload(value, keyBytes, userId) {
  const [ivPart, ciphertextPart] = String(value || "").split(".");
  if (!ivPart || !ciphertextPart) throw new Error("Stored Google token is invalid.");
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: decodeBase64Url(ivPart), additionalData: new TextEncoder().encode(String(userId)) },
    key,
    decodeBase64Url(ciphertextPart)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

async function googleTokenRequest(params) {
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    console.error("Google OAuth token exchange failed:", response.status, data.error || "unknown error");
    throw new Error("Google authorization could not be completed.");
  }
  return data;
}
async function googleDriveAccessToken(env, userId) {
  const config = googleDriveConfig(env);
  const row = await env.DB.prepare(
    "SELECT encrypted_tokens AS encryptedTokens FROM google_drive_connections WHERE user_id = ? LIMIT 1"
  ).bind(userId).first();
  if (!row?.encryptedTokens) throw new Error("Connect Google Drive before sending larger attachments.");
  const tokens = await decryptGoogleTokenPayload(row.encryptedTokens, config.keyBytes, userId);
  if (tokens.accessToken && Number(tokens.expiresAt || 0) > Date.now() + 60000) return tokens.accessToken;
  if (!tokens.refreshToken) throw new Error("Google Drive authorization expired. Reconnect your account.");
  const refreshed = await googleTokenRequest({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    refresh_token: tokens.refreshToken,
    grant_type: "refresh_token"
  });
  if (!refreshed.access_token) throw new Error("Google did not return a refreshed access token. Reconnect your account.");
  const next = {
    refreshToken: refreshed.refresh_token || tokens.refreshToken,
    accessToken: refreshed.access_token,
    expiresAt: Date.now() + Math.max(0, Number(refreshed.expires_in || 0)) * 1000
  };
  const encrypted = await encryptGoogleTokenPayload(next, config.keyBytes, userId);
  await env.DB.prepare(
    "UPDATE google_drive_connections SET encrypted_tokens = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?"
  ).bind(encrypted, userId).run();
  return next.accessToken;
}

function safeDriveFileName(value) {
  const name = String(value || "attachment").replace(/[\\/"\r\n\u0000-\u001f]/g, "_").trim().slice(0, 160);
  return name || "attachment";
}

function allowedDriveTestMime(value) {
  const mime = String(value || "application/octet-stream").split(";")[0].trim().toLowerCase();
  return /^(image\/(jpeg|png|webp|gif)|audio\/(webm|ogg|mpeg|mp4|wav|aac|3gpp)|video\/(mp4|webm|quicktime)|application\/(pdf|zip|octet-stream)|text\/plain)$/i.test(mime) ? mime : "";
}

async function readBytesLimited(request, maxBytes) {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("BODY_TOO_LARGE");
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const result = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

async function googleDriveUploadTestFile(env, userId, fileName, mimeType, bytes, attachmentId) {
  const accessToken = await googleDriveAccessToken(env, userId);
  const boundary = "vzon_" + crypto.randomUUID().replace(/-/g, "");
  const metadata = JSON.stringify({
    name: "VZON-TEST-" + fileName,
    mimeType,
    appProperties: { vzonTest: "true", vzonAttachmentId: attachmentId }
  });
  const body = new Blob([
    "--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n",
    metadata,
    "\r\n--" + boundary + "\r\nContent-Type: " + mimeType + "\r\n\r\n",
    bytes,
    "\r\n--" + boundary + "--"
  ]);
  const response = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,mimeType,size", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + accessToken,
      "Content-Type": "multipart/related; boundary=" + boundary
    },
    body
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.id) {
    console.error("Google Drive test upload failed:", response.status, data.error?.status || "unknown");
    throw new Error("Google Drive could not store this test attachment.");
  }
  return data;
}

async function googleDriveDeleteTestFile(env, userId, driveFileId) {
  const accessToken = await googleDriveAccessToken(env, userId);
  const response = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(driveFileId), {
    method: "DELETE",
    headers: { Authorization: "Bearer " + accessToken }
  });
  if (!response.ok && response.status !== 404) throw new Error("Google Drive could not delete the test attachment.");
}


export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    // E2EE v2 routes are authenticated by the existing V.ZON session AND device.
    // Authorization is limited to users sharing a direct conversation; self-device sync is allowed.
    const e2eeResponse = await handleE2EE(request, env, {
      auth: async (req, workerEnv) => {
        const session = await getAuthenticatedSession(req, workerEnv);
        return session ? { userId: String(session.userId), deviceId: String(session.deviceId) } : null;
      },
      canMessage: async (fromUserId, toUserId, workerEnv) => {
        if (fromUserId === toUserId) return true;
        const shared = await workerEnv.DB.prepare(
          `SELECT 1 AS allowed
           FROM conversation_members a
           JOIN conversation_members b ON b.conversation_id = a.conversation_id
           JOIN conversations c ON c.id = a.conversation_id
           WHERE c.type = 'direct' AND a.user_id = ? AND b.user_id = ?
           LIMIT 1`
        ).bind(fromUserId, toUserId).first();
        return !!shared;
      }
    });
    if (e2eeResponse) return e2eeResponse;

    // Minimal database health check; never disclose internal schema.
    if (url.pathname === "/health/db") {
      try {
        await env.DB.prepare("SELECT 1 AS ok").first();
        return json({ app: "V.ZON", database: "connected" });
      } catch (error) {
        return json({ app: "V.ZON", database: "error" }, 500);
      }
    }

    // Username availability
    if (
      url.pathname === "/api/username/check" &&
      request.method === "GET"
    ) {
      const username = (
        url.searchParams.get("username") || ""
      ).trim().toLowerCase();

      if (!/^[a-z0-9_]{3,24}$/.test(username)) {
        return json({
          available: false,
          error: "Invalid username"
        }, 400);
      }

      try {
        const existing = await env.DB.prepare(
          "SELECT id FROM users WHERE username = ? LIMIT 1"
        ).bind(username).first();

        return json({
          username,
          available: !existing
        });
      } catch (error) {
        return json({
          error: "Username check failed."
        }, 500);
      }
    }

    // Search existing V.ZON accounts. Directory access requires a valid session.
    if (
      url.pathname === "/api/users/search" &&
      request.method === "GET"
    ) {
      const session = await getAuthenticatedSession(request, env);
      if (!session) {
        return json({ users: [], error: "Authentication required." }, 401);
      }

      const query = (
        url.searchParams.get("q") || ""
      ).trim().toLowerCase();

      if (query.length < 2 || query.length > 40) {
        return json({
          users: [],
          error: "Search must contain 2–40 characters."
        }, 400);
      }

      try {
        const escaped = query.replace(/[\\%_]/g, "\\$&");
        const pattern = `%${escaped}%`;
        const prefix = `${escaped}%`;

        const result = await env.DB.prepare(
          `SELECT
             id,
             username,
             display_name AS displayName,
             about,
             avatar_data_url AS photo,
             EXISTS (
               SELECT 1 FROM sessions s
               WHERE s.user_id = users.id
                 AND s.revoked_at IS NULL
                 AND julianday(s.expires_at) > julianday('now')
                 AND julianday(s.last_used_at) >= julianday('now', '-15 seconds')
             ) AS isOnline,
             (SELECT MAX(s.last_used_at) FROM sessions s WHERE s.user_id = users.id) AS lastSeenAt
           FROM users
           WHERE username LIKE ? ESCAPE '\\'
              OR COALESCE(display_name, '') LIKE ? ESCAPE '\\'
           ORDER BY
             CASE
               WHEN username = ? THEN 0
               WHEN username LIKE ? ESCAPE '\\' THEN 1
               ELSE 2
             END,
             username
           LIMIT 20`
        ).bind(
          pattern,
          pattern,
          query,
          prefix
        ).all();

        return json({
          users: result.results
        });
      } catch (error) {
        return json({
          users: [],
          error: "Account search failed."
        }, 500);
      }
    }

    // Update the authenticated user's public profile.
    if (url.pathname === "/api/profile" && request.method === "PUT") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const body = await request.json();
        const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
        const displayName = typeof body.displayName === "string" ? body.displayName.trim() : "";
        const about = typeof body.about === "string" ? body.about.trim() : "";
        const photo = body.photo === null || body.photo === "" ? null : body.photo;
        if (!/^[a-z0-9_]{3,24}$/.test(username)) return json({ error: "Username must be 3–24 characters using letters, numbers or underscores." }, 400);
        if (displayName.length < 1 || displayName.length > 60 || about.length > 120) return json({ error: "Display name or about text is invalid." }, 400);
        if (photo !== null && (typeof photo !== "string" || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(photo) || photo.length > 650000)) {
          return json({ error: "Profile photo must be a supported image smaller than 475 KB." }, 400);
        }
        await env.DB.prepare(
          "UPDATE users SET username = ?, display_name = ?, about = ?, avatar_data_url = ? WHERE id = ?"
        ).bind(username, displayName, about, photo, session.userId).run();
        return json({ success: true, user: { id: session.userId, username, displayName, about, photo } });
      } catch (error) {
        if (String(error?.message || "").toLowerCase().includes("unique")) return json({ error: "That username is already taken." }, 409);
        return json({ error: "Could not update profile." }, 500);
      }
    }

    // Resolve a QR profile against the authenticated account directory.
    if (url.pathname === "/api/users/profile" && request.method === "GET") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const id = (url.searchParams.get("id") || "").trim();
        const username = (url.searchParams.get("username") || "").trim().toLowerCase();
        if ((!id && !username) || id.length > 80 || username.length > 24) {
          return json({ error: "A valid V.ZON account ID or username is required." }, 400);
        }
        const user = await env.DB.prepare(
          `SELECT id, username, display_name AS displayName, about, avatar_data_url AS photo,
             EXISTS (
               SELECT 1 FROM sessions s
               WHERE s.user_id = users.id
                 AND s.revoked_at IS NULL
                 AND julianday(s.expires_at) > julianday('now')
                 AND julianday(s.last_used_at) >= julianday('now', '-15 seconds')
             ) AS isOnline,
             (SELECT MAX(s.last_used_at) FROM sessions s WHERE s.user_id = users.id) AS lastSeenAt
           FROM users
           WHERE (? <> '' AND id = ?) OR (? <> '' AND username = ?)
           LIMIT 1`
        ).bind(id, id, username, username).first();
        if (!user) return json({ error: "V.ZON account not found." }, 404);
        return json({ user });
      } catch (error) {
        return json({ error: "Could not resolve V.ZON profile." }, 500);
      }
    }

    // Account registration
    if (
      url.pathname === "/api/register" &&
      request.method === "POST"
    ) {
      try {
        const body = await request.json();

        const username = (
          body.username || ""
        ).trim().toLowerCase();

        const displayName = (
          body.displayName || ""
        ).trim();

        const identityKey = body.identityPublicKey;
        const deviceKey = body.devicePublicKey;

        const deviceName = (
          body.deviceName || "Unknown device"
        ).trim();

        if (!/^[a-z0-9_]{3,24}$/.test(username)) {
          return json({
            error: "Username must be 3–24 characters using letters, numbers or underscores."
          }, 400);
        }

        if (
          typeof identityKey !== "string" ||
          identityKey.length < 32 ||
          identityKey.length > 2048 ||
          typeof deviceKey !== "string" ||
          deviceKey.length < 32 ||
          deviceKey.length > 2048
        ) {
          return json({
            error: "Valid identity and device public keys are required."
          }, 400);
        }

        if (
          displayName.length > 60 ||
          deviceName.length > 80
        ) {
          return json({
            error: "Display name or device name is too long."
          }, 400);
        }

        const userId = crypto.randomUUID();
        const deviceId = crypto.randomUUID();

        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO users
             (id, username, display_name, identity_public_key)
             VALUES (?, ?, ?, ?)`
          ).bind(
            userId,
            username,
            displayName || null,
            identityKey
          ),

          env.DB.prepare(
            `INSERT INTO devices
             (id, user_id, device_name, public_key)
             VALUES (?, ?, ?, ?)`
          ).bind(
            deviceId,
            userId,
            deviceName,
            deviceKey
          )
        ]);

        return json({
          success: true,
          message: "Account created",
          user: {
            id: userId,
            username,
            displayName: displayName || null
          },
          device: {
            id: deviceId,
            name: deviceName
          }
        }, 201);

      } catch (error) {
        if (
          error.message &&
          error.message.toLowerCase().includes("unique")
        ) {
          return json({
            error: "Username is already taken."
          }, 409);
        }

        return json({
          error: "Registration failed."
        }, 500);
      }
    }

    // Request a device authentication challenge
    if (
      url.pathname === "/api/auth/challenge" &&
      request.method === "POST"
    ) {
      try {
        const body = await request.json();
        const deviceId = body.deviceId;

        if (
          typeof deviceId !== "string" ||
          deviceId.length < 10 ||
          deviceId.length > 80
        ) {
          return json({ error: "Valid device ID required." }, 400);
        }

        const device = await env.DB.prepare(
          `SELECT
             d.id AS deviceId,
             d.user_id AS userId
           FROM devices d
           WHERE d.id = ?
           LIMIT 1`
        ).bind(deviceId).first();

        if (!device) {
          return json({ error: "Device not found." }, 404);
        }

        const bytes = crypto.getRandomValues(new Uint8Array(32));
        const nonce = base64Url(bytes);
        const challengeId = crypto.randomUUID();
        const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

        await env.DB.prepare(
          `INSERT INTO auth_challenges
           (id, user_id, device_id, nonce, purpose, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).bind(
          challengeId,
          device.userId,
          device.deviceId,
          nonce,
          "login",
          expiresAt
        ).run();

        return json({
          challengeId,
          nonce,
          expiresAt
        });

      } catch (error) {
        return json({
          error: "Could not create authentication challenge."
        }, 500);
      }
    }

    // Verify device signature and create a session
    if (
      url.pathname === "/api/auth/verify" &&
      request.method === "POST"
    ) {
      try {
        const body = await request.json();
        const challengeId = body.challengeId;
        const signature = body.signature;

        if (
          typeof challengeId !== "string" ||
          challengeId.length > 80 ||
          typeof signature !== "string" ||
          signature.length > 200
        ) {
          return json({ error: "Invalid authentication request." }, 400);
        }

        const challenge = await env.DB.prepare(
          `SELECT
             id,
             user_id AS userId,
             device_id AS deviceId,
             nonce,
             purpose,
             expires_at AS expiresAt,
             used_at AS usedAt
           FROM auth_challenges
           WHERE id = ?
           LIMIT 1`
        ).bind(challengeId).first();

        if (
          !challenge ||
          challenge.purpose !== "login" ||
          challenge.usedAt ||
          !Number.isFinite(Date.parse(challenge.expiresAt)) ||
          Date.parse(challenge.expiresAt) <= Date.now()
        ) {
          return json({ error: "Challenge expired or already used." }, 401);
        }

        const device = await env.DB.prepare(
          `SELECT public_key AS publicKey
           FROM devices
           WHERE id = ? AND user_id = ?
           LIMIT 1`
        ).bind(
          challenge.deviceId,
          challenge.userId
        ).first();

        if (!device) {
          return json({ error: "Device not found." }, 401);
        }

        let publicJwk;
        let signatureBytes;

        try {
          publicJwk = JSON.parse(device.publicKey);
          signatureBytes = decodeBase64Url(signature);
        } catch (error) {
          return json({ error: "Invalid key or signature format." }, 400);
        }

        if (signatureBytes.length !== 64) {
          return json({ error: "Invalid signature." }, 400);
        }

        const publicKey = await crypto.subtle.importKey(
          "jwk",
          publicJwk,
          {
            name: "ECDSA",
            namedCurve: "P-256"
          },
          false,
          ["verify"]
        );

        const valid = await crypto.subtle.verify(
          {
            name: "ECDSA",
            hash: "SHA-256"
          },
          publicKey,
          signatureBytes,
          new TextEncoder().encode(challenge.nonce)
        );

        if (!valid) {
          return json({ error: "Device signature verification failed." }, 401);
        }

        // Consume the challenge exactly once
        const consumed = await env.DB.prepare(
          `UPDATE auth_challenges
           SET used_at = CURRENT_TIMESTAMP
           WHERE id = ?
             AND used_at IS NULL
             AND julianday(expires_at) > julianday('now')`
        ).bind(challengeId).run();

        if (consumed.meta.changes !== 1) {
          return json({ error: "Challenge expired or already used." }, 401);
        }

        const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
        const token = base64Url(tokenBytes);
        const tokenHash = await sha256(token);
        const sessionId = crypto.randomUUID();
        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

        await env.DB.prepare(
          `INSERT INTO sessions
           (id, user_id, device_id, token_hash, expires_at)
           VALUES (?, ?, ?, ?, ?)`
        ).bind(
          sessionId,
          challenge.userId,
          challenge.deviceId,
          tokenHash,
          expiresAt
        ).run();

        const user = await env.DB.prepare(
          `SELECT id, username, display_name AS displayName
           FROM users WHERE id = ?`
        ).bind(challenge.userId).first();

        return json({
          success: true,
          token,
          expiresAt,
          user,
          deviceId: challenge.deviceId
        });

      } catch (error) {
        return json({
          error: "Authentication failed."
        }, 500);
      }
    }

    // Check the current authenticated session
    if (
      url.pathname === "/api/auth/me" &&
      request.method === "GET"
    ) {
      try {
        const session = await getAuthenticatedSession(request, env);

        if (!session) {
          return json({ error: "Authentication required." }, 401);
        }

        return json({
          authenticated: true,
          user: {
            id: session.userId,
            username: session.username,
            displayName: session.displayName
          },
          device: {
            id: session.deviceId,
            name: session.deviceName
          }
        });
      } catch (error) {
        return json({ error: "Session check failed." }, 500);
      }
    }

    // Revoke the current session
    if (
      url.pathname === "/api/auth/logout" &&
      request.method === "POST"
    ) {
      try {
        const header = request.headers.get("Authorization") || "";
        if (!header.startsWith("Bearer ")) {
          return json({ error: "Authentication required." }, 401);
        }

        const token = header.slice(7).trim();
        if (token.length < 20 || token.length > 200) {
          return json({ error: "Invalid session." }, 401);
        }

        const tokenHash = await sha256(token);

        await env.DB.prepare(
          `UPDATE sessions
           SET revoked_at = CURRENT_TIMESTAMP
           WHERE token_hash = ?
             AND revoked_at IS NULL`
        ).bind(tokenHash).run();

        return json({ success: true });
      } catch (error) {
        return json({ error: "Logout failed." }, 500);
      }
    }

    // Google Drive account linking is test-only and disabled by default.
    if (url.pathname === "/api/integrations/google-drive/test-files" && request.method === "GET") {
      try {
        if (!googleDriveEnabled(env)) return json({ files: [] });
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const result = await env.DB.prepare(
          "SELECT id, file_name AS fileName, mime_type AS mimeType, byte_size AS byteSize, created_at AS createdAt, CASE WHEN deleted_at IS NOT NULL AND drive_deleted_at IS NULL THEN 1 ELSE 0 END AS deletionPending, CASE WHEN linked_at IS NULL THEN 1 ELSE 0 END AS uploadPending FROM google_drive_test_attachments WHERE owner_id = ? AND (deleted_at IS NULL OR drive_deleted_at IS NULL) ORDER BY created_at DESC LIMIT 50"
        ).bind(session.userId).all();
        return json({ files: result.results || [] });
      } catch (error) {
        console.error("Google Drive test file listing failed:", error);
        return json({ error: "Could not list your test attachments." }, 500);
      }
    }

    if (url.pathname === "/api/integrations/google-drive/status" && request.method === "GET") {
      try {
        if (!googleDriveEnabled(env)) return json({ enabled: false, connected: false, mode: "disabled" });
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const connection = await env.DB.prepare(
          "SELECT google_email AS googleEmail, connected_at AS connectedAt FROM google_drive_connections WHERE user_id = ? LIMIT 1"
        ).bind(session.userId).first();
        return json({ enabled: true, connected: !!connection, connection: connection || null, mode: "test" });
      } catch (error) {
        console.error("Google Drive status failed:", error);
        return json({ error: "Could not check Google Drive connection." }, 500);
      }
    }

    if (url.pathname === "/api/integrations/google-drive/connect" && request.method === "POST") {
      try {
        if (!googleDriveEnabled(env)) return json({ error: "Google Drive test integration is disabled." }, 503);
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const config = googleDriveConfig(env);
        await env.DB.prepare(
          "DELETE FROM google_drive_oauth_states WHERE julianday(expires_at) <= julianday('now') OR used_at IS NOT NULL"
        ).run();
        const state = base64Url(crypto.getRandomValues(new Uint8Array(32)));
        const stateHash = await sha256(state);
        const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
        const challengeBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
        const challenge = base64Url(new Uint8Array(challengeBytes));
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
        await env.DB.prepare(
          "INSERT INTO google_drive_oauth_states (id, user_id, state_hash, code_verifier, expires_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(crypto.randomUUID(), session.userId, stateHash, verifier, expiresAt).run();
        const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
        authUrl.search = new URLSearchParams({
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          response_type: "code",
          scope: "https://www.googleapis.com/auth/drive.file",
          access_type: "offline",
          prompt: "consent",
          state,
          code_challenge: challenge,
          code_challenge_method: "S256"
        }).toString();
        return json({ authorizationUrl: authUrl.toString(), expiresAt });
      } catch (error) {
        console.error("Google Drive connect initiation failed:", error);
        return json({ error: error.message || "Could not start Google authorization." }, 500);
      }
    }

    if (url.pathname === "/api/integrations/google-drive/callback" && request.method === "GET") {
      try {
        if (!googleDriveEnabled(env)) return new Response("Google Drive integration is disabled.", { status: 503 });
        const oauthError = url.searchParams.get("error");
        if (oauthError) return new Response("Google Drive authorization was not completed. You can close this tab.", { status: 400 });
        const code = url.searchParams.get("code") || "";
        const state = url.searchParams.get("state") || "";
        if (!code || code.length > 4096 || !state || state.length > 200) {
          return new Response("Invalid Google authorization response.", { status: 400 });
        }
        const stateHash = await sha256(state);
        const oauthState = await env.DB.prepare(
          "SELECT id, user_id AS userId, code_verifier AS codeVerifier FROM google_drive_oauth_states WHERE state_hash = ? AND used_at IS NULL AND julianday(expires_at) > julianday('now') LIMIT 1"
        ).bind(stateHash).first();
        if (!oauthState) return new Response("Google authorization expired or was already used. Return to V.ZON and try again.", { status: 400 });
        const consumed = await env.DB.prepare(
          "UPDATE google_drive_oauth_states SET used_at = CURRENT_TIMESTAMP WHERE id = ? AND used_at IS NULL AND julianday(expires_at) > julianday('now')"
        ).bind(oauthState.id).run();
        if (Number(consumed?.meta?.changes || 0) !== 1) return new Response("Google authorization was already used.", { status: 409 });

        const config = googleDriveConfig(env);
        const tokens = await googleTokenRequest({
          code,
          client_id: config.clientId,
          client_secret: config.clientSecret,
          redirect_uri: config.redirectUri,
          grant_type: "authorization_code",
          code_verifier: oauthState.codeVerifier
        });
        const existing = await env.DB.prepare(
          "SELECT encrypted_tokens AS encryptedTokens FROM google_drive_connections WHERE user_id = ? LIMIT 1"
        ).bind(oauthState.userId).first();
        let previous = {};
        if (existing?.encryptedTokens) previous = await decryptGoogleTokenPayload(existing.encryptedTokens, config.keyBytes, oauthState.userId);
        const refreshToken = tokens.refresh_token || previous.refreshToken;
        if (!refreshToken) return new Response("Google did not return a refresh token. Disconnect the existing V.ZON app permission in your Google Account and try again.", { status: 400 });
        const encryptedTokens = await encryptGoogleTokenPayload({
          refreshToken,
          accessToken: tokens.access_token || null,
          expiresAt: Date.now() + Math.max(0, Number(tokens.expires_in || 0)) * 1000
        }, config.keyBytes, oauthState.userId);
        await env.DB.prepare(
          "INSERT INTO google_drive_connections (user_id, encrypted_tokens, token_type, scope, connected_at, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET encrypted_tokens = excluded.encrypted_tokens, token_type = excluded.token_type, scope = excluded.scope, updated_at = CURRENT_TIMESTAMP"
        ).bind(oauthState.userId, encryptedTokens, tokens.token_type || "Bearer", tokens.scope || "https://www.googleapis.com/auth/drive.file").run();
        return new Response("<!doctype html><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>V.ZON Drive</title><main style=\"font:16px system-ui;max-width:420px;margin:12vh auto;padding:24px;text-align:center\"><h2>Google Drive connected</h2><p>You can return to V.ZON. Test attachments are not end-to-end encrypted. Use dummy files only.</p><button onclick=\"window.close()\">Close</button></main><script>if(window.opener){window.opener.postMessage({type:\"vzon-google-drive-connected\"},location.origin);setTimeout(()=>window.close(),700)}</script>", {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
        });
      } catch (error) {
        console.error("Google Drive callback failed:", error);
        return new Response("Google Drive connection failed. Return to V.ZON and try again.", { status: 500 });
      }
    }

    if (url.pathname === "/api/integrations/google-drive/disconnect" && request.method === "POST") {
      try {
        if (!googleDriveEnabled(env)) return json({ error: "Google Drive test integration is disabled." }, 503);
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const config = googleDriveConfig(env);
        const connection = await env.DB.prepare(
          "SELECT encrypted_tokens AS encryptedTokens FROM google_drive_connections WHERE user_id = ? LIMIT 1"
        ).bind(session.userId).first();
        if (connection?.encryptedTokens) {
          try {
            const tokens = await decryptGoogleTokenPayload(connection.encryptedTokens, config.keyBytes, session.userId);
            if (tokens.refreshToken) {
              await fetch("https://oauth2.googleapis.com/revoke", {
                method: "POST",
                headers: { "Content-Type": "application/x-www-form-urlencoded" },
                body: new URLSearchParams({ token: tokens.refreshToken })
              });
            }
          } catch (error) {
            console.warn("Google token revocation could not be confirmed:", error);
          }
        }
        await env.DB.prepare("DELETE FROM google_drive_connections WHERE user_id = ?").bind(session.userId).run();
        return json({ success: true, connected: false });
      } catch (error) {
        console.error("Google Drive disconnect failed:", error);
        return json({ error: "Could not disconnect Google Drive." }, 500);
      }
    }

    // Authenticated direct conversations and opaque encrypted-message storage
    if (
      url.pathname === "/api/conversations/direct" &&
      request.method === "POST"
    ) {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);

        const body = await request.json();
        const peerUserId = typeof body.peerUserId === "string" ? body.peerUserId.trim() : "";
        if (!peerUserId || peerUserId.length > 80 || peerUserId === session.userId) {
          return json({ error: "A valid other account is required." }, 400);
        }

        const peer = await env.DB.prepare(
          "SELECT id FROM users WHERE id = ? LIMIT 1"
        ).bind(peerUserId).first();
        if (!peer) return json({ error: "Account not found." }, 404);

        const existing = await env.DB.prepare(
          `SELECT c.id
           FROM conversations c
           WHERE c.type = 'direct'
             AND EXISTS (
               SELECT 1 FROM conversation_members
               WHERE conversation_id = c.id AND user_id = ?
             )
             AND EXISTS (
               SELECT 1 FROM conversation_members
               WHERE conversation_id = c.id AND user_id = ?
             )
             AND (
               SELECT COUNT(*) FROM conversation_members
               WHERE conversation_id = c.id
             ) = 2
           ORDER BY c.created_at ASC, c.id DESC
           LIMIT 1`
        ).bind(session.userId, peer.id).first();

        if (existing) return json({ conversationId: existing.id, existing: true });

        // A deterministic ID makes concurrent create requests for the same pair converge.
        const conversationId = await deterministicDirectConversationId(session.userId, peerUserId);
        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO conversations (id, type, created_by) VALUES (?, 'direct', ?) ON CONFLICT(id) DO NOTHING"
          ).bind(conversationId, session.userId),
          env.DB.prepare(
            "INSERT INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, 'member') ON CONFLICT(conversation_id, user_id) DO NOTHING"
          ).bind(conversationId, session.userId),
          env.DB.prepare(
            "INSERT INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, 'member') ON CONFLICT(conversation_id, user_id) DO NOTHING"
          ).bind(conversationId, peer.id)
        ]);

        const verified = await env.DB.prepare(
          "SELECT id FROM conversations WHERE id = ? AND type = 'direct' LIMIT 1"
        ).bind(conversationId).first();
        if (!verified) return json({ error: "Could not create conversation." }, 500);

        return json({ conversationId, existing: false }, 201);
      } catch (error) {
        return json({ error: "Could not create conversation." }, 500);
      }
    }

    if (
      url.pathname === "/api/conversations" &&
      request.method === "GET"
    ) {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);

        const result = await env.DB.prepare(
          `SELECT c.id, c.type, c.created_at AS createdAt,
                  self.role AS role,
                  u.id AS memberId, u.username AS memberUsername,
                  u.display_name AS memberDisplayName, u.about AS memberAbout, u.avatar_data_url AS memberPhoto,
                  EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND julianday(s.expires_at) > julianday('now') AND julianday(s.last_used_at) >= julianday('now', '-15 seconds')) AS memberOnline,
                  (SELECT MAX(s.last_used_at) FROM sessions s WHERE s.user_id = u.id) AS memberLastSeenAt,
                  member.role AS memberRole
           FROM conversations c
           JOIN conversation_members self
             ON self.conversation_id = c.id AND self.user_id = ?
           JOIN conversation_members member ON member.conversation_id = c.id
           JOIN users u ON u.id = member.user_id
           ORDER BY c.created_at DESC, c.id,
                    CASE WHEN u.id = ? THEN 0 ELSE 1 END, u.username
           LIMIT 2000`
        ).bind(session.userId, session.userId).all();

        const byId = new Map();
        for (const row of result.results || []) {
          let conversation = byId.get(row.id);
          if (!conversation) {
            if (byId.size >= 200) continue;
            conversation = {
              id: row.id,
              type: row.type,
              createdAt: row.createdAt,
              role: row.role,
              members: []
            };
            byId.set(row.id, conversation);
          }
          conversation.members.push({
            id: row.memberId,
            username: row.memberUsername,
            displayName: row.memberDisplayName,
            about: row.memberAbout,
            photo: row.memberPhoto,
            isOnline: !!row.memberOnline,
            lastSeenAt: row.memberLastSeenAt || null,
            role: row.memberRole
          });
        }

        return json({ currentUserId: session.userId, conversations: Array.from(byId.values()) });
      } catch (error) {
        return json({ error: "Could not load conversations." }, 500);
      }
    }

    // Recipient inbox: discover messages through the authenticated user's
    // membership rows, independently of the client's conversation list.
    if (url.pathname === "/api/messages/inbox" && request.method === "GET") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const rawLimit = Number(url.searchParams.get("limit") || 100);
        const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 100;
        const result = await env.DB.prepare(
          `SELECT m.id, m.conversation_id AS conversationId,
                  m.sender_id AS senderId,
                  m.client_message_id AS clientMessageId,
                  m.encrypted_content AS encryptedContent,
                  m.content_type AS contentType,
                  m.created_at AS createdAt,
                  m.delivered_at AS deliveredAt,
                  m.read_at AS readAt,
                  peer.id AS peerUserId,
                  peer.username AS peerUsername,
                  peer.display_name AS peerDisplayName,
                  peer.avatar_data_url AS peerPhoto
           FROM messages m
           JOIN conversations c ON c.id = m.conversation_id AND c.type = 'direct'
           JOIN conversation_members mine
             ON mine.conversation_id = c.id AND mine.user_id = ?
           JOIN conversation_members other
             ON other.conversation_id = c.id AND other.user_id <> ?
           JOIN users peer ON peer.id = other.user_id
           WHERE EXISTS (
             SELECT 1 FROM conversation_members sender_member
             WHERE sender_member.conversation_id = c.id
               AND sender_member.user_id = m.sender_id
           )
           ORDER BY m.created_at DESC, m.id DESC
           LIMIT ?`
        ).bind(session.userId, session.userId, limit).all();
        const rows = result.results || [];
        return json({ currentUserId: session.userId, messages: rows });
      } catch (error) {
        console.error("Inbox retrieval failed:", error);
        return json({ error: "Could not load the message inbox." }, 500);
      }
    }


    const googleDriveTestUploadRoute = url.pathname.match(/^\/api\/conversations\/([a-f0-9-]{36})\/media\/google-drive-test$/i);
    if (googleDriveTestUploadRoute && request.method === "POST") {
      try {
        if (!googleDriveEnabled(env)) return json({ error: "Google Drive test transfer is disabled." }, 503);
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const conversationId = googleDriveTestUploadRoute[1];
        const membership = await env.DB.prepare(
          "SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1"
        ).bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);
        const connection = await env.DB.prepare(
          "SELECT 1 AS connected FROM google_drive_connections WHERE user_id = ? LIMIT 1"
        ).bind(session.userId).first();
        if (!connection) return json({ error: "Connect your own Google Drive to use larger test attachments." }, 403);
        const declaredLength = Number(request.headers.get("Content-Length") || 0);
        if (declaredLength > 10 * 1024 * 1024) return json({ error: "Test attachments are limited to 10 MB." }, 413);
        let bytes;
        try { bytes = await readBytesLimited(request, 10 * 1024 * 1024); }
        catch (error) {
          if (error.message === "BODY_TOO_LARGE") return json({ error: "Test attachments are limited to 10 MB." }, 413);
          return json({ error: "Could not read the test attachment." }, 400);
        }
        if (!bytes.length) return json({ error: "The attachment is empty." }, 400);
        const mimeType = allowedDriveTestMime(request.headers.get("Content-Type"));
        if (!mimeType) return json({ error: "This test file type is not supported." }, 415);
        const fileName = safeDriveFileName(url.searchParams.get("fileName"));
        const attachmentId = crypto.randomUUID();
        const driveFile = await googleDriveUploadTestFile(env, session.userId, fileName, mimeType, bytes, attachmentId);
        try {
          await env.DB.prepare(
            "INSERT INTO google_drive_test_attachments (id, conversation_id, owner_id, drive_file_id, file_name, mime_type, byte_size) VALUES (?, ?, ?, ?, ?, ?, ?)"
          ).bind(attachmentId, conversationId, session.userId, driveFile.id, fileName, mimeType, bytes.byteLength).run();
        } catch (metadataError) {
          // D1 can report a failed write after the row was committed. Reconcile before
          // deleting the Drive object, otherwise a valid attachment could be broken.
          try {
            const persisted = await env.DB.prepare(
              "SELECT 1 AS saved FROM google_drive_test_attachments WHERE id = ? AND owner_id = ? AND drive_file_id = ? LIMIT 1"
            ).bind(attachmentId, session.userId, driveFile?.id || "").first();
            if (persisted) {
              console.warn("Google Drive attachment metadata write returned an error, but the row exists.");
            } else {
              if (driveFile?.id) await googleDriveDeleteTestFile(env, session.userId, driveFile.id);
              throw metadataError;
            }
          } catch (reconciliationError) {
            if (reconciliationError === metadataError) throw metadataError;
            // If D1 cannot be queried, preserve the Drive file: deleting it could
            // invalidate a row whose commit status is unknown.
            console.error("Google Drive attachment metadata reconciliation failed; preserving uploaded file:", reconciliationError);
            throw metadataError;
          }
        }
        return json({ mediaId: attachmentId, fileName, mimeType, byteSize: bytes.byteLength, storage: "google-drive-test" }, 201);
      } catch (error) {
        console.error("Google Drive test upload failed:", error);
        return json({ error: error.message || "Could not upload the test attachment to Google Drive." }, 500);
      }
    }

    const mediaUploadRoute = url.pathname.match(/^\/api\/conversations\/([a-f0-9-]{36})\/media$/i);
    if (mediaUploadRoute && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const conversationId = mediaUploadRoute[1];
        const membership = await env.DB.prepare("SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1").bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);
        const length = Number(request.headers.get("Content-Length") || 0);
        if (length > 1500000) return json({ error: "Media upload exceeds the 1 MB limit." }, 413);
        let raw;
        try { raw = await readBodyLimited(request, 1500000); } catch (error) {
          if (error.message === "BODY_TOO_LARGE") return json({ error: "Media upload exceeds the 1 MB limit." }, 413);
          return json({ error: "Invalid upload body." }, 400);
        }
        let body; try { body = JSON.parse(raw); } catch { return json({ error: "Invalid upload data." }, 400); }
        const fileName = typeof body.fileName === "string" ? body.fileName.trim().slice(0, 180) : "attachment";
        const mimeType = typeof body.mimeType === "string" ? body.mimeType.split(";")[0].trim().toLowerCase().slice(0, 120) : "application/octet-stream";
        const dataBase64 = typeof body.dataBase64 === "string" ? body.dataBase64 : "";
        if (!dataBase64 || dataBase64.length > 1400000 || !/^[A-Za-z0-9+/]*={0,2}$/.test(dataBase64)) return json({ error: "Invalid media data." }, 400);
        const allowedMime = /^(image\/(jpeg|png|webp|gif)|audio\/(webm|ogg|mpeg|mp4|wav|aac|3gpp)|video\/(mp4|webm|quicktime)|application\/pdf|text\/plain|application\/zip|application\/octet-stream)$/i;
        if (!allowedMime.test(mimeType)) return json({ error: "This file type is not supported." }, 415);
        const byteLength = Math.floor(dataBase64.replace(/=+$/, "").length * 3 / 4);
        if (byteLength < 1 || byteLength > 1048576) return json({ error: "Media must be 1 MB or smaller." }, 413);
        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO media_attachments (id, conversation_id, owner_id, file_name, mime_type, data_base64, byte_size) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(id, conversationId, session.userId, fileName, mimeType, dataBase64, byteLength).run();
        return json({ mediaId: id, fileName, mimeType, byteSize: byteLength }, 201);
      } catch (error) {
        console.error("Media upload failed:", error);
        return json({ error: "Could not upload media. Confirm the staging media migration has been applied." }, 500);
      }
    }


    // Atomically resolve a direct conversation and persist a text message.
    // The client does not need a separate conversation-create request.
    if (url.pathname === "/api/messages/send" && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);

        let rawBody;
        try {
          rawBody = await readBodyLimited(request, 140000);
        } catch (error) {
          if (error.message === "BODY_TOO_LARGE") return json({ error: "Message is too large." }, 413);
          return json({ error: "Invalid request body." }, 400);
        }

        let body;
        try {
          body = JSON.parse(rawBody);
        } catch {
          return json({ error: "Invalid JSON body." }, 400);
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return json({ error: "Invalid message body." }, 400);
        }

        const peerUserId = typeof body.peerUserId === "string" ? body.peerUserId.trim() : "";
        const peerUsername = typeof body.peerUsername === "string"
          ? body.peerUsername.trim().replace(/^@/, "").toLowerCase()
          : "";
        const clientMessageId = typeof body.clientMessageId === "string" ? body.clientMessageId : "";
        const encryptedContent = typeof body.encryptedContent === "string" ? body.encryptedContent : "";
        const contentType = typeof body.contentType === "string" ? body.contentType : "text";
        if ((!peerUserId && !/^[a-z0-9_]{3,24}$/.test(peerUsername)) ||
            peerUserId.length > 80 || peerUserId === session.userId) {
          return json({ error: "A valid recipient account or username is required." }, 400);
        }
        if (!/^[a-zA-Z0-9_-]{8,100}$/.test(clientMessageId)) {
          return json({ error: "A valid client message ID is required." }, 400);
        }
        if (encryptedContent.length < 16 || encryptedContent.length > 120000) {
          return json({ error: "Message payload is invalid or too large." }, 400);
        }
        if (contentType !== "text") {
          return json({ error: "This endpoint currently accepts text messages only." }, 415);
        }

        const peer = peerUserId
          ? await env.DB.prepare(
              "SELECT id, username, display_name AS displayName, avatar_data_url AS photo FROM users WHERE id = ? LIMIT 1"
            ).bind(peerUserId).first()
          : await env.DB.prepare(
              "SELECT id, username, display_name AS displayName, avatar_data_url AS photo FROM users WHERE username = ? LIMIT 1"
            ).bind(peerUsername).first();
        if (!peer) return json({ error: "Recipient V.ZON account not found." }, 404);
        if (peer.id === session.userId) return json({ error: "You cannot message your own account." }, 400);

        const existing = await env.DB.prepare(
          `SELECT c.id
           FROM conversations c
           WHERE c.type = 'direct'
             AND EXISTS (
               SELECT 1 FROM conversation_members
               WHERE conversation_id = c.id AND user_id = ?
             )
             AND EXISTS (
               SELECT 1 FROM conversation_members
               WHERE conversation_id = c.id AND user_id = ?
             )
             AND (
               SELECT COUNT(*) FROM conversation_members
               WHERE conversation_id = c.id
             ) = 2
           ORDER BY c.created_at ASC, c.id DESC
           LIMIT 1`
        ).bind(session.userId, peer.id).first();

        const conversationId = existing
          ? existing.id
          : await deterministicDirectConversationId(session.userId, peer.id);

        const insertMessage = env.DB.prepare(
          `INSERT INTO messages
           (id, conversation_id, sender_id, client_message_id, encrypted_content, content_type, created_at)
           VALUES (?, ?, ?, ?, ?, 'text', strftime('%Y-%m-%d %H:%M:%f', 'now'))
           ON CONFLICT(sender_id, client_message_id) DO NOTHING`
        ).bind(
          crypto.randomUUID(),
          conversationId,
          session.userId,
          clientMessageId,
          encryptedContent
        );

        const statements = [];
        if (!existing) {
          statements.push(
            env.DB.prepare(
              "INSERT INTO conversations (id, type, created_by) VALUES (?, 'direct', ?) ON CONFLICT(id) DO NOTHING"
            ).bind(conversationId, session.userId),
            env.DB.prepare(
              "INSERT INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, 'member') ON CONFLICT(conversation_id, user_id) DO NOTHING"
            ).bind(conversationId, session.userId),
            env.DB.prepare(
              "INSERT INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, 'member') ON CONFLICT(conversation_id, user_id) DO NOTHING"
            ).bind(conversationId, peer.id)
          );
        }
        statements.push(insertMessage);
        await env.DB.batch(statements);

        const saved = await env.DB.prepare(
          `SELECT id, sender_id AS senderId,
                  client_message_id AS clientMessageId,
                  encrypted_content AS encryptedContent,
                  content_type AS contentType,
                  conversation_id AS conversationId,
                  created_at AS createdAt
           FROM messages
           WHERE sender_id = ? AND client_message_id = ?
           LIMIT 1`
        ).bind(session.userId, clientMessageId).first();

        if (!saved) return json({ error: "Message was not persisted." }, 500);
        if (saved.conversationId !== conversationId ||
            saved.encryptedContent !== encryptedContent ||
            saved.contentType !== "text") {
          return json({ error: "Message ID was already used for a different message." }, 409);
        }

        await notifyConversationMessage(env, conversationId, session.userId, saved.id);
        return json({
          success: true,
          conversationId,
          recipient: peer,
          message: saved
        }, 201);
      } catch (error) {
        console.error("Authenticated text-message send failed:", error);
        return json({ error: "The server could not persist this message. Check the staging Worker logs." }, 500);
      }
    }

    const mediaDownloadRoute = url.pathname.match(/^\/api\/media\/([a-f0-9-]{36})$/i);
    if (mediaDownloadRoute && request.method === "GET") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const mediaId = mediaDownloadRoute[1];
        const media = await env.DB.prepare(
          `SELECT m.file_name AS fileName, m.mime_type AS mimeType, m.data_base64 AS dataBase64, m.byte_size AS byteSize
           FROM media_attachments m JOIN conversation_members cm ON cm.conversation_id = m.conversation_id
           WHERE m.id = ? AND cm.user_id = ? AND m.linked_at IS NOT NULL
             AND (m.message_id IS NULL OR EXISTS (
               SELECT 1 FROM messages linked_message
               WHERE linked_message.id = m.message_id
                 AND linked_message.conversation_id = m.conversation_id
                 AND linked_message.sender_id = m.owner_id
             ))
           LIMIT 1`
        ).bind(mediaId, session.userId).first();
        if (media) {
          const encoded = String(media.dataBase64 || "");
          if (!encoded || encoded.length > 1400000) return json({ error: "Stored media is empty or invalid." }, 500);
          const binary = atob(encoded);
          const bytes = new Uint8Array(binary.length);
          for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
          const safeName = safeDriveFileName(media.fileName);
          return new Response(bytes, {
            status: 200,
            headers: {
              ...corsHeaders,
              "Content-Type": String(media.mimeType || "application/octet-stream"),
              "Content-Disposition": "inline; filename=\"" + safeName + "\"",
              "X-Vzon-File-Name": encodeURIComponent(safeName),
              "X-Vzon-Storage-Provider": "d1-legacy",
              "Cache-Control": "private, no-store",
              "X-Content-Type-Options": "nosniff"
            }
          });
        }
        if (!googleDriveEnabled(env)) return json({ error: "Media not found." }, 404);
        const driveMedia = await env.DB.prepare(
          `SELECT a.owner_id AS ownerId, a.drive_file_id AS driveFileId, a.file_name AS fileName, a.mime_type AS mimeType, a.byte_size AS byteSize
           FROM google_drive_test_attachments a
           WHERE a.id = ?
             AND a.deleted_at IS NULL
             AND a.linked_at IS NOT NULL
             AND (a.message_id IS NULL OR EXISTS (
               SELECT 1 FROM messages linked_message
               WHERE linked_message.id = a.message_id
                 AND linked_message.conversation_id = a.conversation_id
                 AND linked_message.sender_id = a.owner_id
             ))
             AND EXISTS (
               SELECT 1 FROM conversation_members recipient_member
               WHERE recipient_member.conversation_id = a.conversation_id
                 AND recipient_member.user_id = ?
             )
             AND EXISTS (
               SELECT 1 FROM conversation_members sender_member
               WHERE sender_member.conversation_id = a.conversation_id
                 AND sender_member.user_id = a.owner_id
             )
           LIMIT 1`
        ).bind(mediaId, session.userId).first();
        if (!driveMedia) return json({ error: "Media not found or deleted by its sender." }, 404);
        const accessToken = await googleDriveAccessToken(env, driveMedia.ownerId);
        const upstream = await fetch("https://www.googleapis.com/drive/v3/files/" + encodeURIComponent(driveMedia.driveFileId) + "?alt=media", {
          headers: { Authorization: "Bearer " + accessToken }
        });
        if (!upstream.ok || !upstream.body) {
          console.error("Google Drive test download failed:", upstream.status);
          return json({ error: "The sender's Google Drive file is currently unavailable." }, 502);
        }
        const safeName = safeDriveFileName(driveMedia.fileName);
        return new Response(upstream.body, {
          status: 200,
          headers: {
            ...corsHeaders,
            "Content-Type": String(driveMedia.mimeType || "application/octet-stream"),
            "Content-Length": String(driveMedia.byteSize),
            "Content-Disposition": "inline; filename=\"" + safeName + "\"",
            "X-Vzon-File-Name": encodeURIComponent(safeName),
            "X-Vzon-Storage-Provider": "google-drive-test",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff"
          }
        });
      } catch (error) {
        console.error("Media download failed:", error);
        return json({ error: "Could not download media." }, 500);
      }
    }

    const mediaDeleteRoute = url.pathname.match(/^\/api\/media\/([a-f0-9-]{36})\/delete$/i);
    if (mediaDeleteRoute && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const mediaId = mediaDeleteRoute[1];

        // Legacy D1-backed media can also be removed by its uploader when a
        // message send fails. This is owner-only and does not affect other users.
        const legacy = await env.DB.prepare(
          "SELECT id FROM media_attachments WHERE id = ? AND owner_id = ? LIMIT 1"
        ).bind(mediaId, session.userId).first();
        if (legacy) {
          await env.DB.prepare(
            "DELETE FROM media_attachments WHERE id = ? AND owner_id = ?"
          ).bind(mediaId, session.userId).run();
          return json({ success: true, storage: "d1", futureDownloadsBlocked: true });
        }

        if (!googleDriveEnabled(env)) return json({ error: "Attachment not found." }, 404);
        const file = await env.DB.prepare(
          "SELECT drive_file_id AS driveFileId, deleted_at AS deletedAt, drive_deleted_at AS driveDeletedAt FROM google_drive_test_attachments WHERE id = ? AND owner_id = ? LIMIT 1"
        ).bind(mediaId, session.userId).first();
        if (!file) return json({ error: "Attachment not found." }, 404);

        // Tombstone first. Never restore download access after an ambiguous
        // upstream error: Google may have deleted the object before timing out.
        if (!file.deletedAt) {
          const marked = await env.DB.prepare(
            "UPDATE google_drive_test_attachments SET deleted_at = CURRENT_TIMESTAMP WHERE id = ? AND owner_id = ? AND deleted_at IS NULL"
          ).bind(mediaId, session.userId).run();
          if (Number(marked?.meta?.changes || 0) !== 1) {
            return json({ error: "Attachment is already being deleted." }, 409);
          }
        }
        if (!file.driveDeletedAt) {
          await googleDriveDeleteTestFile(env, session.userId, file.driveFileId);
          await env.DB.prepare(
            "UPDATE google_drive_test_attachments SET drive_deleted_at = COALESCE(drive_deleted_at, CURRENT_TIMESTAMP) WHERE id = ? AND owner_id = ? AND deleted_at IS NOT NULL"
          ).bind(mediaId, session.userId).run();
        }
        return json({ success: true, futureDownloadsBlocked: true, cleanupComplete: true });
      } catch (error) {
        console.error("Attachment deletion/cleanup failed:", error);
        return json({ error: "Attachment is blocked from downloads; remote cleanup can be retried." }, 502);
      }
    }

    const messageRoute = url.pathname.match(/^\/api\/conversations\/([a-f0-9-]{36})\/messages$/i);
    const receiptRoute = url.pathname.match(/^\/api\/conversations\/([a-f0-9-]{36})\/messages\/receipts$/i);
    if (receiptRoute && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const conversationId = receiptRoute[1];
        const membership = await env.DB.prepare(
          "SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1"
        ).bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);
        const body = await request.json();
        const status = body?.status;
        const messageIds = Array.isArray(body?.messageIds)
          ? [...new Set(body.messageIds.filter(id => typeof id === "string" && id.length <= 80))].slice(0, 100)
          : [];
        if (!["delivered", "read"].includes(status) || !messageIds.length) {
          return json({ error: "A valid receipt status and message IDs are required." }, 400);
        }
        const placeholders = messageIds.map(() => "?").join(",");
        const sql = status === "read"
          ? "UPDATE messages SET delivered_at = COALESCE(delivered_at, CURRENT_TIMESTAMP), read_at = COALESCE(read_at, CURRENT_TIMESTAMP) WHERE conversation_id = ? AND sender_id <> ? AND id IN (" + placeholders + ")"
          : "UPDATE messages SET delivered_at = COALESCE(delivered_at, CURRENT_TIMESTAMP) WHERE conversation_id = ? AND sender_id <> ? AND id IN (" + placeholders + ")";
        await env.DB.prepare(sql).bind(conversationId, session.userId, ...messageIds).run();
        try {
          const senders = await env.DB.prepare(
            "SELECT DISTINCT sender_id AS senderId FROM messages WHERE conversation_id = ? AND sender_id <> ? AND id IN (" + placeholders + ")"
          ).bind(conversationId, session.userId, ...messageIds).all();
          const senderIds = (senders.results || []).map(row => row.senderId).filter(Boolean);
          if (senderIds.length) {
            const room = env.CHAT_ROOMS.get(env.CHAT_ROOMS.idFromName(conversationId));
            await room.fetch(new Request("https://vzon-chat-room.internal/receipt", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ status, messageIds, senderIds })
            }));
          }
        } catch (error) {
          console.warn("Live receipt notification unavailable; polling will recover it.", error);
        }
        return json({ success: true, status });
      } catch (error) {
        console.error("Message receipt update failed:", error);
        return json({ error: "Could not update message receipts." }, 500);
      }
    }

    if (messageRoute && request.method === "GET") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);

        const conversationId = messageRoute[1];
        const membership = await env.DB.prepare(
          "SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1"
        ).bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);

        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(100, Math.floor(rawLimit))) : 50;
        const before = url.searchParams.get("before");
        if (before && (
          before.length > 160 ||
          (before.includes("|")
            ? (!before.slice(0, before.indexOf("|")) || !before.slice(before.indexOf("|") + 1) || before.slice(before.indexOf("|") + 1).length > 80)
            : before.length > 40)
        )) {
          return json({ error: "Invalid message cursor." }, 400);
        }
        let result;
        const columns = `SELECT id, sender_id AS senderId,
                                client_message_id AS clientMessageId,
                                encrypted_content AS encryptedContent,
                                content_type AS contentType,
                                created_at AS createdAt
                         FROM messages
                         WHERE conversation_id = ?`;
        if (before && before.length <= 160 && before.includes("|")) {
          const splitAt = before.indexOf("|");
          const beforeTime = before.slice(0, splitAt);
          const beforeId = before.slice(splitAt + 1);
          if (!beforeTime || !beforeId || beforeId.length > 80) {
            return json({ error: "Invalid message cursor." }, 400);
          }
          result = await env.DB.prepare(
            columns + ` AND (created_at < ? OR (created_at = ? AND id < ?))
                        ORDER BY created_at DESC, id DESC LIMIT ?`
          ).bind(conversationId, beforeTime, beforeTime, beforeId, limit).all();
        } else if (before && before.length <= 40) {
          // Backward compatibility for timestamp-only cursors.
          result = await env.DB.prepare(
            columns + ` AND created_at < ?
                        ORDER BY created_at DESC, id DESC LIMIT ?`
          ).bind(conversationId, before, limit).all();
        } else {
          result = await env.DB.prepare(
            columns + ` ORDER BY created_at DESC, id DESC LIMIT ?`
          ).bind(conversationId, limit).all();
        }

        const rows = (result.results || []).reverse();
        if (rows.length) {
          try {
            const ids = rows.map(row => row.id);
            const placeholders = ids.map(() => "?").join(",");
            const receipts = await env.DB.prepare(
              "SELECT id, delivered_at AS deliveredAt, read_at AS readAt FROM messages WHERE conversation_id = ? AND id IN (" + placeholders + ")"
            ).bind(conversationId, ...ids).all();
            const receiptById = new Map((receipts.results || []).map(row => [row.id, row]));
            for (const row of rows) {
              const receipt = receiptById.get(row.id);
              if (receipt) {
                row.deliveredAt = receipt.deliveredAt || null;
                row.readAt = receipt.readAt || null;
              }
            }
          } catch (error) {
            // Keep message delivery working while the receipt migration is being applied.
            console.warn("Message receipt columns are not available yet.");
          }
        }
        const oldest = rows[0];
        const nextCursor = oldest ? oldest.createdAt + "|" + oldest.id : null;
        return json({ messages: rows, nextCursor });
      } catch (error) {
        return json({ error: "Could not load messages." }, 500);
      }
    }

    if (messageRoute && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);

        const conversationId = messageRoute[1];
        const membership = await env.DB.prepare(
          "SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1"
        ).bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);

        const declaredLength = Number(request.headers.get("Content-Length") || 0);
        if (declaredLength > 140000) return json({ error: "Message is too large." }, 413);
        let rawBody;
        try { rawBody = await readBodyLimited(request, 140000); }
        catch (error) {
          if (error.message === "BODY_TOO_LARGE") return json({ error: "Message is too large." }, 413);
          return json({ error: "Invalid request body." }, 400);
        }
        let body;
        try { body = JSON.parse(rawBody); }
        catch { return json({ error: "Invalid JSON body." }, 400); }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return json({ error: "Invalid message body." }, 400);
        }
        const clientMessageId = typeof body.clientMessageId === "string" ? body.clientMessageId : "";
        const encryptedContent = typeof body.encryptedContent === "string" ? body.encryptedContent : "";
        const contentType = typeof body.contentType === "string" ? body.contentType : "text";

        const mediaId = typeof body.mediaId === "string" ? body.mediaId : "";
        if (mediaId && !/^[a-f0-9-]{36}$/i.test(mediaId)) {
          return json({ error: "Invalid attachment reference." }, 400);
        }
        const priorMessage = mediaId ? await env.DB.prepare(
          "SELECT id FROM messages WHERE sender_id = ? AND client_message_id = ? LIMIT 1"
        ).bind(session.userId, clientMessageId).first() : null;
        let attachmentStore = "";
        if (mediaId) {
          const driveAttachment = await env.DB.prepare(
            "SELECT id, message_id AS messageId FROM google_drive_test_attachments WHERE id = ? AND conversation_id = ? AND owner_id = ? AND deleted_at IS NULL AND (linked_at IS NULL OR message_id = ?) LIMIT 1"
          ).bind(mediaId, conversationId, session.userId, priorMessage?.id || "").first();
          if (driveAttachment) attachmentStore = "drive";
          else {
            const localAttachment = await env.DB.prepare(
              "SELECT id, message_id AS messageId FROM media_attachments WHERE id = ? AND conversation_id = ? AND owner_id = ? AND (linked_at IS NULL OR message_id = ?) LIMIT 1"
            ).bind(mediaId, conversationId, session.userId, priorMessage?.id || "").first();
            if (localAttachment) attachmentStore = "d1";
          }
          if (!attachmentStore) return json({ error: "Attachment is missing, already linked, or belongs to another conversation." }, 409);
        }

        if (!/^[a-zA-Z0-9_-]{8,100}$/.test(clientMessageId)) {
          return json({ error: "A valid client message ID is required." }, 400);
        }
        if (encryptedContent.length < 16 || encryptedContent.length > 120000) {
          return json({ error: "Encrypted message payload is invalid or too large." }, 400);
        }
        if (!["text", "image", "video", "audio", "file", "sticker", "reaction"].includes(contentType)) {
          return json({ error: "Unsupported message type." }, 400);
        }

        const messageId = crypto.randomUUID();
        const insertResult = await env.DB.prepare(
          `INSERT INTO messages
           (id, conversation_id, sender_id, client_message_id, encrypted_content, content_type, created_at)
           VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%d %H:%M:%f', 'now'))
           ON CONFLICT(sender_id, client_message_id) DO NOTHING`
        ).bind(
          messageId,
          conversationId,
          session.userId,
          clientMessageId,
          encryptedContent,
          contentType
        ).run();

        const saved = await env.DB.prepare(
          `SELECT id, sender_id AS senderId,
                  client_message_id AS clientMessageId,
                  encrypted_content AS encryptedContent,
                  content_type AS contentType,
                  conversation_id AS conversationId,
                  created_at AS createdAt
           FROM messages
           WHERE sender_id = ? AND client_message_id = ?
           LIMIT 1`
        ).bind(session.userId, clientMessageId).first();

        if (!saved) return json({ error: "Message could not be saved." }, 500);
        if (saved.conversationId && saved.conversationId !== conversationId) {
          return json({ error: "Message ID conflict." }, 409);
        }
        if (saved.encryptedContent !== encryptedContent || saved.contentType !== contentType) {
          return json({ error: "Message ID was already used with different content." }, 409);
        }

        if (mediaId) {
          const existingLink = priorMessage?.id && priorMessage.id === saved.id
            ? (attachmentStore === "drive"
              ? await env.DB.prepare("SELECT 1 AS linked FROM google_drive_test_attachments WHERE id = ? AND message_id = ? AND linked_at IS NOT NULL LIMIT 1").bind(mediaId, saved.id).first()
              : await env.DB.prepare("SELECT 1 AS linked FROM media_attachments WHERE id = ? AND message_id = ? AND linked_at IS NOT NULL LIMIT 1").bind(mediaId, saved.id).first())
            : null;
          if (!existingLink) {
            const linked = attachmentStore === "drive"
              ? await env.DB.prepare(
                  "UPDATE google_drive_test_attachments SET message_id = ?, linked_at = CURRENT_TIMESTAMP WHERE id = ? AND conversation_id = ? AND owner_id = ? AND deleted_at IS NULL AND linked_at IS NULL"
                ).bind(saved.id, mediaId, conversationId, session.userId).run()
              : await env.DB.prepare(
                  "UPDATE media_attachments SET message_id = ?, linked_at = CURRENT_TIMESTAMP WHERE id = ? AND conversation_id = ? AND owner_id = ? AND linked_at IS NULL"
                ).bind(saved.id, mediaId, conversationId, session.userId).run();
            if (Number(linked?.meta?.changes || 0) !== 1) {
              return json({ error: "Message was saved, but attachment linking needs a retry with the same message ID." }, 500);
            }
          }
        }

        const inserted = Number(insertResult?.meta?.changes || 0) > 0;
        if (inserted) await notifyConversationMessage(env, conversationId, session.userId, saved.id);
        return json({ message: saved, duplicate: !inserted }, inserted ? 201 : 200);
      } catch (error) {
        return json({ error: "Could not save message." }, 500);
      }
    }

    // Short-lived, conversation-scoped tickets authenticate typing WebSockets
    // without putting a long-lived session token in the WebSocket URL.
    const typingTicketRoute = url.pathname.match(/^\/api\/typing\/([a-f0-9-]{36})\/ticket$/i);
    if (typingTicketRoute && request.method === "POST") {
      try {
        const session = await getAuthenticatedSession(request, env);
        if (!session) return json({ error: "Authentication required." }, 401);
        const conversationId = typingTicketRoute[1];
        const membership = await env.DB.prepare(
          "SELECT 1 AS allowed FROM conversation_members WHERE conversation_id = ? AND user_id = ? LIMIT 1"
        ).bind(conversationId, session.userId).first();
        if (!membership) return json({ error: "Conversation not found." }, 404);
        const roomId = env.CHAT_ROOMS.idFromName(conversationId);
        const room = env.CHAT_ROOMS.get(roomId);
        return room.fetch(new Request("https://vzon-chat-room.internal/ticket", {
          method: "POST",
          headers: { "X-Vzon-User-Id": session.userId }
        }));
      } catch (error) {
        console.error("Typing ticket request failed:", error);
        return json({ error: "Could not start typing presence." }, 500);
      }
    }

    const typingSocketRoute = url.pathname.match(/^\/api\/typing\/([a-f0-9-]{36})$/i);
    if (typingSocketRoute && request.method === "GET" && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const protocols = (request.headers.get("Sec-WebSocket-Protocol") || "").split(",").map(value => value.trim()).filter(Boolean);
      if (!protocols.includes("vzon-typing") || !protocols.some(value => value.startsWith("vzon-ticket."))) {
        return new Response("A valid typing ticket is required.", { status: 401 });
      }
      const roomId = env.CHAT_ROOMS.idFromName(typingSocketRoute[1]);
      const room = env.CHAT_ROOMS.get(roomId);
      return room.fetch(request);
    }

    // Legacy unauthenticated room relay is disabled until it has authenticated,
    // membership-checked, encrypted message handling.
    if (url.pathname === "/ws") {
      return new Response("WebSocket relay is disabled. Use authenticated message APIs.", {
        status: 410,
        headers: corsHeaders
      });
    }

    // Serve the website from public/index.html
    return env.ASSETS.fetch(request);
  }
};

export class ChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/ticket" && request.method === "POST") {
      const userId = request.headers.get("X-Vzon-User-Id") || "";
      if (!userId) return new Response("Unauthorized", { status: 401 });
      const ticket = crypto.randomUUID();
      await this.ctx.storage.put("typing-ticket:" + ticket, {
        userId,
        expiresAt: Date.now() + 20000
      });
      return Response.json({ ticket }, {
        headers: { "Cache-Control": "no-store" }
      });
    }

    if (url.pathname === "/message" && request.method === "POST") {
      try {
        const payload = await request.json();
        if (typeof payload?.senderId !== "string" || typeof payload?.messageId !== "string") {
          return new Response("Invalid message event", { status: 400 });
        }
        const event = JSON.stringify({ type: "message", messageId: payload.messageId });
        for (const socket of this.ctx.getWebSockets()) {
          const attachment = socket.deserializeAttachment();
          if (attachment?.userId && attachment.userId !== payload.senderId && socket.readyState === WebSocket.OPEN) {
            try { socket.send(event); } catch (_) {}
          }
        }
        return Response.json({ success: true });
      } catch (_) {
        return new Response("Invalid message event", { status: 400 });
      }
    }

    if (url.pathname === "/receipt" && request.method === "POST") {
      try {
        const payload = await request.json();
        if (!["delivered", "read"].includes(payload?.status) ||
            !Array.isArray(payload?.messageIds) ||
            !Array.isArray(payload?.senderIds)) {
          return new Response("Invalid receipt event", { status: 400 });
        }
        const message = JSON.stringify({
          type: "receipt",
          status: payload.status,
          messageIds: payload.messageIds.filter(id => typeof id === "string").slice(0, 100)
        });
        const senderIds = new Set(payload.senderIds.filter(id => typeof id === "string"));
        for (const socket of this.ctx.getWebSockets()) {
          const attachment = socket.deserializeAttachment();
          if (senderIds.has(attachment?.userId) && socket.readyState === WebSocket.OPEN) {
            try { socket.send(message); } catch (_) {}
          }
        }
        return Response.json({ success: true });
      } catch (_) {
        return new Response("Invalid receipt event", { status: 400 });
      }
    }

    if (request.method !== "GET" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Not found", { status: 404 });
    }
    const protocols = (request.headers.get("Sec-WebSocket-Protocol") || "").split(",").map(value => value.trim());
    const ticketProtocol = protocols.find(value => value.startsWith("vzon-ticket."));
    const ticket = ticketProtocol?.slice("vzon-ticket.".length) || "";
    if (!protocols.includes("vzon-typing") || !ticket) {
      return new Response("Typing ticket required", { status: 401 });
    }
    const ticketKey = "typing-ticket:" + ticket;
    const record = await this.ctx.storage.get(ticketKey);
    await this.ctx.storage.delete(ticketKey);
    if (!record?.userId || record.expiresAt < Date.now()) {
      return new Response("Typing ticket expired", { status: 401 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ userId: record.userId });
    server.send(JSON.stringify({ type: "connected" }));
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "vzon-typing" }
    });
  }

  broadcastTyping(type, userId) {
    const payload = JSON.stringify({ type, userId });
    for (const socket of this.ctx.getWebSockets()) {
      const recipient = socket.deserializeAttachment()?.userId;
      if (recipient && recipient !== userId && socket.readyState === WebSocket.OPEN) {
        try { socket.send(payload); } catch (_) {}
      }
    }
  }

  async webSocketMessage(ws, message) {
    const userId = ws.deserializeAttachment()?.userId;
    if (!userId) return;
    let payload;
    try { payload = JSON.parse(typeof message === "string" ? message : await new Response(message).text()); }
    catch { return; }
    if (payload?.type !== "typing" && payload?.type !== "stopped") return;
    this.broadcastTyping(payload.type, userId);
  }

  async webSocketClose(ws) {
    const userId = ws.deserializeAttachment()?.userId;
    if (userId) this.broadcastTyping("stopped", userId);
  }

  async webSocketError(ws) {
    const userId = ws.deserializeAttachment()?.userId;
    if (userId) this.broadcastTyping("stopped", userId);
  }
}
