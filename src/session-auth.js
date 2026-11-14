// Shared bearer-session authentication used by the Worker and its integration tests.
export async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function getAuthenticatedSession(request, env) {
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
     JOIN devices d ON d.id = s.device_id AND d.user_id = s.user_id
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
