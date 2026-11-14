// V.ZON E2EE relay. Uses the existing bearer-session/device identity and the additive 0005 schema.
// Ciphertext only. Every conversation-scoped operation checks the exact active conversation.
const PREFIX = "/api/e2ee/";
const ID = /^[A-Za-z0-9._-]{1,128}$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_REQUEST = 8 * 1024 * 1024;
const MAX_CIPHER = 72 * 1024; // base64 fits the migration's 96 KiB TEXT constraint
const MAX_ENVELOPES = 64;
const MAX_ATTACHMENT_BYTES = 1024 * 1024 + 16;
const MAX_CONVERSATION_ATTACHMENTS = 50 * 1024 * 1024;
const MAX_KEYS = 100;

const response = (status, body) => Response.json(body, {
  status,
  headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
});
const error = (status, code) => response(status, { error: code });
const decode = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));

async function readJson(request, max = MAX_REQUEST) {
  if (!request.body) return {};
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        await reader.cancel();
        throw Object.assign(new Error("too large"), { status: 413 });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
  catch { throw Object.assign(new Error("invalid JSON"), { status: 400 }); }
}

async function verify(ed, message, signature) {
  try {
    const key = await crypto.subtle.importKey("raw", decode(ed), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, decode(signature), new TextEncoder().encode(message));
  } catch { return false; }
}
const identityMessage = (u, d, curve, ed) => `vzon-identity-v2|${u}|${d}|${curve}|${ed}`;
const otkMessage = (u, d, curve, id, key) => `vzon-otk-v2|${u}|${d}|${curve}|${id}|${key}`;
const fallbackMessage = (u, d, curve, id, key) => `vzon-fallback-v2|${u}|${d}|${curve}|${id}|${key}`;

async function validKeyMap(map, kind, me, curve, ed, max) {
  if (!map || typeof map !== "object" || Array.isArray(map)) return false;
  const entries = Object.entries(map);
  if (entries.length > max) return false;
  for (const [id, item] of entries) {
    if (!ID.test(id) || !item || typeof item.key !== "string" || !B64.test(item.key) ||
        typeof item.sig !== "string" || !B64.test(item.sig)) return false;
    try {
      if (decode(item.key).byteLength !== 32 || decode(item.sig).byteLength !== 64) return false;
    } catch { return false; }
    const msg = kind === "fallback"
      ? fallbackMessage(me.userId, me.deviceId, curve, id, item.key)
      : otkMessage(me.userId, me.deviceId, curve, id, item.key);
    if (!(await verify(ed, msg, item.sig))) return false;
  }
  return true;
}

async function activeConversation(DB, conversationId, userId) {
  if (!ID.test(conversationId || "")) return false;
  return !!(await DB.prepare(`SELECT 1 AS ok FROM e2ee_conversations ec
    JOIN conversation_members cm ON cm.conversation_id=ec.conversation_id AND cm.user_id=?
    WHERE ec.conversation_id=? AND ec.state='active'`).bind(userId, conversationId).first());
}
async function member(DB, conversationId, userId) {
  return !!(await DB.prepare("SELECT 1 AS ok FROM conversation_members WHERE conversation_id=? AND user_id=?")
    .bind(conversationId, userId).first());
}
async function liveDevices(DB, userId) {
  const result = await DB.prepare("SELECT device_id FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL")
    .bind(userId).all();
  return result.results.map(row => row.device_id);
}
async function keyStatements(DB, me, otks, fallback) {
  const statements = [];
  for (const [id, value] of Object.entries(otks || {})) {
    statements.push(DB.prepare("INSERT OR IGNORE INTO e2ee_otks(user_id,device_id,key_id,key,sig) VALUES(?,?,?,?,?)")
      .bind(me.userId, me.deviceId, id, value.key, value.sig));
  }
  if (fallback) {
    for (const [id, value] of Object.entries(fallback)) {
      statements.push(DB.prepare("INSERT OR REPLACE INTO e2ee_fallback(user_id,device_id,key_id,key,sig) VALUES(?,?,?,?,?)")
        .bind(me.userId, me.deviceId, id, value.key, value.sig));
    }
  }
  if (statements.length) await DB.batch(statements);
}
async function keyCount(DB, me) {
  const row = await DB.prepare("SELECT COUNT(*) AS n FROM e2ee_otks WHERE user_id=? AND device_id=?")
    .bind(me.userId, me.deviceId).first();
  return row.n;
}

async function allowRequest(DB, me, bucket, limit, windowSeconds = 60) {
  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - (now % windowSeconds);
  const key = `${me.userId}:${me.deviceId}:${bucket}`;
  const row = await DB.prepare(`INSERT INTO e2ee_rate_limits(bucket_key,window_started_at,request_count)
    VALUES(?,?,1)
    ON CONFLICT(bucket_key) DO UPDATE SET
      window_started_at=CASE WHEN e2ee_rate_limits.window_started_at <= ? THEN excluded.window_started_at ELSE e2ee_rate_limits.window_started_at END,
      request_count=CASE WHEN e2ee_rate_limits.window_started_at <= ? THEN 1 ELSE e2ee_rate_limits.request_count+1 END
    WHERE e2ee_rate_limits.window_started_at <= ? OR e2ee_rate_limits.request_count < ?
    RETURNING request_count`)
    .bind(key, windowStart, now - windowSeconds, now - windowSeconds, now - windowSeconds, limit).first();
  return !!row;
}

function pathBucket(path, method) {
  if (method === "POST" && path === "/messages/send") return "messages-send";
  if (method === "POST" && path === "/keys/claim") return "keys-claim";
  if (method === "POST" && /^\/conversations\/[^/]+\/attachments$/.test(path)) return "attachments-upload";
  return "general";
}

export async function handleE2EE(request, env, authenticate) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(PREFIX)) return null;
  if (url.protocol !== "https:") return error(426, "HTTPS_REQUIRED");
  const me = await authenticate(request, env);
  if (!me?.userId || !me?.deviceId || !ID.test(me.userId) || !ID.test(me.deviceId)) return error(401, "UNAUTHORIZED");
  const origin = request.headers.get("Origin");
  if (origin && origin !== url.origin) return error(403, "ORIGIN_NOT_ALLOWED");
  const DB = env.DB;
  const routeBucket = pathBucket(url.pathname.slice(PREFIX.length - 1), request.method);
  if (!(await allowRequest(DB, me, "all", 120))) return error(429, "RATE_LIMITED");
  const routeLimits = { "messages-send": 30, "keys-claim": 30, "attachments-upload": 10 };
  if (routeLimits[routeBucket] && !(await allowRequest(DB, me, routeBucket, routeLimits[routeBucket]))) {
    return error(429, "RATE_LIMITED");
  }
  const path = url.pathname.slice(PREFIX.length - 1);
  try {
    if (request.method === "POST" && path === "/devices/publish") {
      const body = await readJson(request, 1024 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_REQUEST");
      if (![body.ed25519, body.curve25519, body.identitySig].every(x => typeof x === "string" && B64.test(x))) return error(400, "BAD_KEYS");
      try {
        if (decode(body.ed25519).length !== 32 || decode(body.curve25519).length !== 32 ||
            decode(body.identitySig).length !== 64 ||
            !(await verify(body.ed25519, identityMessage(me.userId, me.deviceId, body.curve25519, body.ed25519), body.identitySig))) return error(400, "BAD_IDENTITY_SIGNATURE");
      } catch { return error(400, "BAD_IDENTITY_SIGNATURE"); }
      if (!(await validKeyMap(body.otks || {}, "otk", me, body.curve25519, body.ed25519, MAX_KEYS)) ||
          !(await validKeyMap(body.fallback || {}, "fallback", me, body.curve25519, body.ed25519, 1))) return error(400, "BAD_PREKEY_SIGNATURE");
      const existing = await DB.prepare("SELECT ed25519,curve25519,revoked_at FROM e2ee_devices WHERE user_id=? AND device_id=?")
        .bind(me.userId, me.deviceId).first();
      if (existing && (existing.revoked_at || existing.ed25519 !== body.ed25519 || existing.curve25519 !== body.curve25519)) return error(409, "DEVICE_IDENTITY_IMMUTABLE");
      if (!existing) {
        // A device appearing after a conversation is active must not silently
        // become a newly trusted recipient. Until the explicit device-linking
        // and re-verification flow exists, fail closed for accounts with any
        // active E2EE conversation. Existing enrolled devices may republish
        // their unchanged identity and replenish prekeys.
        const activeConversation = await DB.prepare(`SELECT 1 AS ok
          FROM e2ee_conversations ec
          JOIN conversation_members cm ON cm.conversation_id=ec.conversation_id
          WHERE cm.user_id=? AND ec.state IN ('pending','active')
          LIMIT 1`).bind(me.userId).first();
        if (activeConversation) return error(409, "E2EE_DEVICE_LINK_REQUIRED");
        const count = await DB.prepare("SELECT COUNT(*) AS n FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL").bind(me.userId).first();
        if (count.n >= 20) return error(429, "DEVICE_LIMIT");
        await DB.prepare("INSERT INTO e2ee_devices(user_id,device_id,ed25519,curve25519,identity_sig) VALUES(?,?,?,?,?)")
          .bind(me.userId, me.deviceId, body.ed25519, body.curve25519, body.identitySig).run();
      }
      const current = await keyCount(DB, me);
      if (current + Object.keys(body.otks || {}).length > 200) return error(429, "PREKEY_LIMIT");
      await keyStatements(DB, me, body.otks || {}, body.fallback || {});
      return response(200, { ok: true, otkCount: await keyCount(DB, me) });
    }

    const self = await DB.prepare("SELECT revoked_at FROM e2ee_devices WHERE user_id=? AND device_id=?")
      .bind(me.userId, me.deviceId).first();
    if (!self) return error(403, "DEVICE_NOT_REGISTERED");
    if (self.revoked_at) return error(403, "DEVICE_REVOKED");

    const attachmentUpload = path.match(/^\/conversations\/([^/]+)\/attachments$/);
    if (attachmentUpload && request.method === "POST") {
      const conversationId = decodeURIComponent(attachmentUpload[1]);
      if (!ID.test(conversationId) || !(await activeConversation(DB, conversationId, me.userId)) ||
          !(await member(DB, conversationId, me.userId))) return error(403, "E2EE_NOT_ACTIVE");
      const body = await readJson(request, 1_500_000);
      if (!body || typeof body !== "object" || Array.isArray(body) ||
          typeof body.dataBase64 !== "string" || body.dataBase64.length > 1_400_000 ||
          !B64.test(body.dataBase64)) return error(400, "BAD_ATTACHMENT");
      let bytes;
      try { bytes = decode(body.dataBase64); } catch { return error(400, "BAD_ATTACHMENT"); }
      if (!bytes.length || bytes.length > MAX_ATTACHMENT_BYTES) return error(413, "ATTACHMENT_TOO_LARGE");
      const total = await DB.prepare("SELECT COALESCE(SUM(byte_size),0) AS n FROM e2ee_attachments WHERE conversation_id=?")
        .bind(conversationId).first();
      if (Number(total?.n || 0) + bytes.length > MAX_CONVERSATION_ATTACHMENTS) return error(413, "CONVERSATION_ATTACHMENT_LIMIT");
      const attachmentId = crypto.randomUUID();
      await DB.prepare("INSERT INTO e2ee_attachments(id,conversation_id,owner_id,data_base64,byte_size) VALUES(?,?,?,?,?)")
        .bind(attachmentId, conversationId, me.userId, body.dataBase64, bytes.length).run();
      return response(201, { attachmentId, byteSize: bytes.length });
    }

    const attachmentDownload = path.match(/^\/conversations\/([^/]+)\/attachments\/([^/]+)$/);
    if (attachmentDownload && request.method === "GET") {
      const conversationId = decodeURIComponent(attachmentDownload[1]);
      const attachmentId = decodeURIComponent(attachmentDownload[2]);
      if (!ID.test(conversationId) || !ID.test(attachmentId) ||
          !(await activeConversation(DB, conversationId, me.userId)) ||
          !(await member(DB, conversationId, me.userId))) return error(404, "ATTACHMENT_NOT_FOUND");
      const row = await DB.prepare("SELECT data_base64,byte_size FROM e2ee_attachments WHERE id=? AND conversation_id=?")
        .bind(attachmentId, conversationId).first();
      if (!row) return error(404, "ATTACHMENT_NOT_FOUND");
      let bytes;
      try { bytes = decode(row.data_base64); } catch { return error(500, "ATTACHMENT_CORRUPT"); }
      if (bytes.length !== Number(row.byte_size)) return error(500, "ATTACHMENT_CORRUPT");
      return new Response(bytes, { status: 200, headers: {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff"
      }});
    }

    // Conversation opt-in is explicit: each current member must approve after
    // publishing a device identity. The final approval activates atomically.
    const consentMatch = path.match(/^\/conversations\/([^/]+)\/consent$/);
    if (consentMatch && request.method === "GET") {
      const conversationId = decodeURIComponent(consentMatch[1]);
      if (!ID.test(conversationId) || !(await member(DB, conversationId, me.userId))) return error(404, "CONVERSATION_NOT_FOUND");
      const row = await DB.prepare(`SELECT ec.state,ec.protocol_version,ec.created_at,ec.activated_at,
        (SELECT COUNT(*) FROM conversation_members cm WHERE cm.conversation_id=ec.conversation_id) AS member_count,
        (SELECT COUNT(*) FROM conversation_members cm JOIN e2ee_consents c
          ON c.conversation_id=cm.conversation_id AND c.user_id=cm.user_id AND c.approved=1
          WHERE cm.conversation_id=ec.conversation_id) AS approved_count
        FROM e2ee_conversations ec WHERE ec.conversation_id=?`).bind(conversationId).first();
      const mine = await DB.prepare("SELECT approved,decided_at FROM e2ee_consents WHERE conversation_id=? AND user_id=?")
        .bind(conversationId, me.userId).first();
      const devices = await DB.prepare(`SELECT cm.user_id,COUNT(ed.device_id) AS device_count
        FROM conversation_members cm LEFT JOIN e2ee_devices ed
          ON ed.user_id=cm.user_id AND ed.revoked_at IS NULL
        WHERE cm.conversation_id=? GROUP BY cm.user_id ORDER BY cm.user_id`).bind(conversationId).all();
      return response(200, { state: row?.state || "legacy", protocolVersion: row?.protocol_version || null,
        memberCount: row?.member_count || 0, approvedCount: row?.approved_count || 0,
        myDecision: mine ? (mine.approved ? "approved" : "declined") : "not_decided",
        activatedAt: row?.activated_at || null,
        members: devices.results.map(d => ({ userId: d.user_id, ready: d.device_count > 0 })) });
    }
    if (consentMatch && request.method === "POST") {
      const conversationId = decodeURIComponent(consentMatch[1]);
      if (!ID.test(conversationId) || !(await member(DB, conversationId, me.userId))) return error(404, "CONVERSATION_NOT_FOUND");
      const body = await readJson(request, 8 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body) ||
          !["approve", "decline"].includes(body.decision)) return error(400, "BAD_DECISION");
      const existing = await DB.prepare("SELECT state FROM e2ee_conversations WHERE conversation_id=?")
        .bind(conversationId).first();
      if (existing?.state === "active") return error(409, "E2EE_ALREADY_ACTIVE");
      const ready = await DB.prepare("SELECT 1 AS ok FROM e2ee_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL")
        .bind(me.userId, me.deviceId).first();
      if (!ready) return error(403, "DEVICE_NOT_REGISTERED");
      const statements = [
        DB.prepare(`INSERT INTO e2ee_conversations(conversation_id,protocol_version,state)
          VALUES(?,2,'pending') ON CONFLICT(conversation_id) DO NOTHING`).bind(conversationId),
        DB.prepare(`INSERT INTO e2ee_consents(conversation_id,user_id,approved,decided_at)
          VALUES(?,?,?,CURRENT_TIMESTAMP)
          ON CONFLICT(conversation_id,user_id) DO UPDATE SET
            approved=excluded.approved,decided_at=CURRENT_TIMESTAMP`)
          .bind(conversationId, me.userId, body.decision === "approve" ? 1 : 0)
      ];
      await DB.batch(statements);
      if (body.decision === "approve") {
        await DB.prepare(`UPDATE e2ee_conversations SET state='active',activated_at=CURRENT_TIMESTAMP
          WHERE conversation_id=? AND state='pending'
          AND NOT EXISTS (
            SELECT 1 FROM conversation_members cm
            LEFT JOIN e2ee_consents c ON c.conversation_id=cm.conversation_id
              AND c.user_id=cm.user_id AND c.approved=1
            WHERE cm.conversation_id=? AND c.user_id IS NULL
          )
          AND NOT EXISTS (
            SELECT 1 FROM conversation_members cm
            WHERE cm.conversation_id=? AND NOT EXISTS (
              SELECT 1 FROM e2ee_devices ed WHERE ed.user_id=cm.user_id AND ed.revoked_at IS NULL
            )
          )`).bind(conversationId, conversationId, conversationId).run();
      }
      const state = await DB.prepare("SELECT state,activated_at FROM e2ee_conversations WHERE conversation_id=?")
        .bind(conversationId).first();
      const counts = await DB.prepare(`SELECT COUNT(*) AS total,
        SUM(CASE WHEN c.approved=1 THEN 1 ELSE 0 END) AS approved
        FROM conversation_members cm LEFT JOIN e2ee_consents c
          ON c.conversation_id=cm.conversation_id AND c.user_id=cm.user_id
        WHERE cm.conversation_id=?`).bind(conversationId).first();
      return response(200, { ok: true, state: state.state, approvedCount: counts.approved || 0,
        memberCount: counts.total, activatedAt: state.activated_at || null });
    }

    if (request.method === "POST" && path === "/devices/keys") {
      const body = await readJson(request, 1024 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_REQUEST");
      if (!(await validKeyMap(body.otks || {}, "otk", me, (await DB.prepare("SELECT curve25519 FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId, me.deviceId).first()).curve25519,
        (await DB.prepare("SELECT ed25519 FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId, me.deviceId).first()).ed25519, MAX_KEYS))) return error(400, "BAD_PREKEY_SIGNATURE");
      if (await keyCount(DB, me) + Object.keys(body.otks || {}).length > 200) return error(429, "PREKEY_LIMIT");
      const identity = await DB.prepare("SELECT ed25519,curve25519 FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId, me.deviceId).first();
      if (body.fallback && !(await validKeyMap(body.fallback, "fallback", me, identity.curve25519, identity.ed25519, 1))) return error(400, "BAD_PREKEY_SIGNATURE");
      await keyStatements(DB, me, body.otks || {}, body.fallback || {});
      return response(200, { ok: true, otkCount: await keyCount(DB, me) });
    }

    if (request.method === "GET" && /^\/conversations\/[^/]+\/users\/[^/]+\/devices$/.test(path)) {
      const match = path.match(/^\/conversations\/([^/]+)\/users\/([^/]+)\/devices$/);
      const conversationId = decodeURIComponent(match[1]), targetUser = decodeURIComponent(match[2]);
      // Device discovery is permitted to conversation members while E2EE is
      // still pending (or legacy), so participants can inspect and trust keys
      // before they consent. It never exposes devices outside this conversation.
      if (!(await member(DB, conversationId, me.userId)) ||
          !(await member(DB, conversationId, targetUser))) return error(403, "FORBIDDEN");
      const devices = await DB.prepare("SELECT device_id,ed25519,curve25519,identity_sig FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at,device_id")
        .bind(targetUser).all();
      return response(200, { devices: devices.results.map(d => ({ deviceId: d.device_id, ed25519: d.ed25519, curve25519: d.curve25519, identitySig: d.identity_sig })) });
    }

    if (request.method === "POST" && path === "/keys/claim") {
      const body = await readJson(request, 16 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_REQUEST");
      if (!ID.test(body.conversationId || "") || !ID.test(body.userId || "") || !ID.test(body.deviceId || "")) return error(400, "BAD_REQUEST");
      if (!(await activeConversation(DB, body.conversationId, me.userId)) ||
          !(await member(DB, body.conversationId, body.userId))) return error(403, "FORBIDDEN");
      const target = await DB.prepare("SELECT ed25519,curve25519 FROM e2ee_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL")
        .bind(body.userId, body.deviceId).first();
      if (!target) return error(404, "DEVICE_NOT_FOUND");
      let key = null, kind = "otk";
      // The one-time-key deletion and claim-counter increment run in one D1
      // batch. The conditional DELETE rechecks the hourly cap while serialized,
      // preventing concurrent requests from exceeding it or claiming the same key.
      const oneTime = await DB.batch([
        DB.prepare(`DELETE FROM e2ee_otks
          WHERE rowid=(SELECT rowid FROM e2ee_otks WHERE user_id=? AND device_id=? ORDER BY rowid LIMIT 1)
            AND (SELECT COUNT(*) FROM e2ee_claims WHERE claimer_user=? AND target_user=? AND target_device=?
              AND claimed_at >= datetime('now','-1 hour')) < 5
          RETURNING key_id,key,sig`).bind(body.userId, body.deviceId, me.userId, body.userId, body.deviceId),
        DB.prepare(`INSERT INTO e2ee_claims(claimer_user,target_user,target_device)
          SELECT ?,?,? WHERE changes() > 0`).bind(me.userId, body.userId, body.deviceId)
      ]);
      key = oneTime?.[0]?.results?.[0] || null;
      if (!key) {
        kind = "fallback";
        key = await DB.prepare("SELECT key_id,key,sig FROM e2ee_fallback WHERE user_id=? AND device_id=?")
          .bind(body.userId, body.deviceId).first();
        if (!key) return error(409, "NO_PREKEYS");
        // This conditional insert atomically enforces the fallback claim cap.
        const fallbackClaim = await DB.prepare(`INSERT INTO e2ee_claims(claimer_user,target_user,target_device)
          SELECT ?,?,? WHERE (SELECT COUNT(*) FROM e2ee_claims
            WHERE claimer_user=? AND target_user=? AND target_device=?
              AND claimed_at >= datetime('now','-1 hour')) < 20
          RETURNING claimed_at`).bind(me.userId, body.userId, body.deviceId,
            me.userId, body.userId, body.deviceId).first();
        if (!fallbackClaim) return error(429, "PREKEY_CLAIM_LIMIT");
      }
      return response(200, { kind, key: { id: key.key_id, key: key.key, sig: key.sig }, ed25519: target.ed25519, curve25519: target.curve25519 });
    }

    if (request.method === "POST" && path === "/messages/send") {
      const body = await readJson(request);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_REQUEST");
      if (!ID.test(body.conversationId || "") || !ID.test(body.clientMsgId || "") ||
          !Array.isArray(body.envelopes) || !body.envelopes.length || body.envelopes.length > MAX_ENVELOPES) return error(400, "BAD_REQUEST");
      if (!(await activeConversation(DB, body.conversationId, me.userId))) return error(403, "E2EE_NOT_ACTIVE");
      const unique = new Set(), recipients = new Set(), parsed = [];
      for (const envelope of body.envelopes) {
        if (!ID.test(envelope.toUserId || "") || !ID.test(envelope.toDeviceId || "") ||
            ![0, 1].includes(envelope.type) || typeof envelope.body !== "string" || !B64.test(envelope.body)) return error(400, "BAD_ENVELOPE");
        let bytes;
        try { bytes = decode(envelope.body); } catch { return error(400, "BAD_ENVELOPE"); }
        if (!bytes.length || bytes.length > MAX_CIPHER) return error(413, "CIPHERTEXT_TOO_LARGE");
        const key = envelope.toUserId + ":" + envelope.toDeviceId;
        if (unique.has(key)) return error(400, "DUPLICATE_RECIPIENT");
        unique.add(key); recipients.add(envelope.toUserId); parsed.push({ ...envelope, key });
      }
      const members = await DB.prepare("SELECT user_id FROM conversation_members WHERE conversation_id=?").bind(body.conversationId).all();
      for (const row of members.results) {
        const devices = await liveDevices(DB, row.user_id);
        if (!devices.length) return error(409, "MEMBER_HAS_NO_E2EE_DEVICE");
        for (const deviceId of devices) {
          if (row.user_id === me.userId && deviceId === me.deviceId) continue;
          if (!unique.has(row.user_id + ":" + deviceId)) return error(409, "DEVICE_SET_INCOMPLETE");
        }
      }
      for (const envelope of parsed) {
        if (!(await member(DB, body.conversationId, envelope.toUserId))) return error(403, "RECIPIENT_NOT_IN_CONVERSATION");
        const live = await DB.prepare("SELECT 1 AS ok FROM e2ee_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL")
          .bind(envelope.toUserId, envelope.toDeviceId).first();
        if (!live) return error(409, "STALE_DEVICE");
      }
      // A retry with the same client message ID is idempotent only when every
      // recipient envelope is byte-for-byte identical. Never silently accept a
      // conflicting replay under the unique idempotency key.
      for (const envelope of parsed) {
        const prior = await DB.prepare(`SELECT conversation_id,message_type,body FROM e2ee_envelopes
          WHERE from_user=? AND from_device=? AND client_msg_id=? AND to_user=? AND to_device=?`)
          .bind(me.userId, me.deviceId, body.clientMsgId, envelope.toUserId, envelope.toDeviceId).first();
        if (prior && (prior.conversation_id !== body.conversationId ||
            prior.message_type !== envelope.type || prior.body !== envelope.body)) {
          return error(409, "CLIENT_MESSAGE_ID_CONFLICT");
        }
      }
      const statements = parsed.map(envelope => DB.prepare(`INSERT OR IGNORE INTO e2ee_envelopes
        (id,conversation_id,from_user,from_device,to_user,to_device,client_msg_id,message_type,body)
        VALUES(?,?,?,?,?,?,?,?,?)`).bind(crypto.randomUUID(), body.conversationId, me.userId, me.deviceId,
          envelope.toUserId, envelope.toDeviceId, body.clientMsgId, envelope.type, envelope.body));
      const results = await DB.batch(statements);
      const accepted = results.reduce((sum, result) => sum + Number(result?.meta?.changes || 0), 0);
      return response(200, { accepted, duplicate: accepted === 0 });
    }

    if (request.method === "GET" && path === "/messages/pending") {
      const limit = Math.max(1, Math.min(Number(url.searchParams.get("limit")) || 100, 200));
      const result = await DB.prepare(`SELECT e.id,e.conversation_id,e.from_user,e.from_device,e.message_type,e.body,e.created_at
        FROM e2ee_envelopes e
        JOIN e2ee_conversations ec ON ec.conversation_id=e.conversation_id AND ec.state='active'
        JOIN conversation_members recipient ON recipient.conversation_id=e.conversation_id AND recipient.user_id=e.to_user
        JOIN conversation_members sender ON sender.conversation_id=e.conversation_id AND sender.user_id=e.from_user
        WHERE e.to_user=? AND e.to_device=? ORDER BY e.created_at,e.id LIMIT ?`)
        .bind(me.userId, me.deviceId, limit).all();
      return response(200, { messages: result.results.map(row => ({
        id: row.id, conversationId: row.conversation_id, fromUserId: row.from_user,
        fromDeviceId: row.from_device, type: row.message_type, body: row.body, ts: row.created_at
      })), otkCount: await keyCount(DB, me) });
    }

    if (request.method === "POST" && path === "/messages/ack") {
      const body = await readJson(request, 64 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_ACK");
      if (!Array.isArray(body.ids) || body.ids.length > 200 || !body.ids.every(id => typeof id === "string" && ID.test(id))) return error(400, "BAD_ACK");
      if (body.ids.length) await DB.batch(body.ids.map(id => DB.prepare("DELETE FROM e2ee_envelopes WHERE id=? AND to_user=? AND to_device=?").bind(id, me.userId, me.deviceId)));
      return response(200, { ok: true });
    }

    if (request.method === "POST" && path === "/devices/revoke") {
      const body = await readJson(request, 16 * 1024);
      if (!body || typeof body !== "object" || Array.isArray(body)) return error(400, "BAD_DEVICE");
      if (!ID.test(body.deviceId || "") || body.deviceId === me.deviceId) return error(400, "BAD_DEVICE");
      await DB.batch([
        DB.prepare("UPDATE e2ee_devices SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND device_id=? AND revoked_at IS NULL").bind(me.userId, body.deviceId),
        DB.prepare("DELETE FROM e2ee_otks WHERE user_id=? AND device_id=?").bind(me.userId, body.deviceId),
        DB.prepare("DELETE FROM e2ee_fallback WHERE user_id=? AND device_id=?").bind(me.userId, body.deviceId),
        DB.prepare("DELETE FROM e2ee_envelopes WHERE (to_user=? AND to_device=?) OR (from_user=? AND from_device=?)")
          .bind(me.userId, body.deviceId, me.userId, body.deviceId)
      ]);
      return response(200, { ok: true });
    }
    return error(404, "NOT_FOUND");
  } catch (err) {
    return error(err?.status || 500, err?.status === 413 ? "BODY_TOO_LARGE" : err?.status === 400 ? "BAD_REQUEST" : "INTERNAL_ERROR");
  }
}
