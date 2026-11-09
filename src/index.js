
import { DurableObject } from "cloudflare:workers";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: corsHeaders
  });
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

    // Database health check
    if (url.pathname === "/health/db") {
      try {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).all();

        return json({
          app: "V.ZON",
          database: "connected",
          tables: result.results
        });
      } catch (error) {
        return json({
          app: "V.ZON",
          database: "error"
        }, 500);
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
    // Search existing V.ZON accounts
    if (
      url.pathname === "/api/users/search" &&
      request.method === "GET"
    ) {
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
             display_name AS displayName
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

    // WebSocket connection
    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("WebSocket upgrade required", {
          status: 426
        });
      }

      const room = url.searchParams.get("room");

      if (!room) {
        return new Response("Room ID required", {
          status: 400
        });
      }

      const id = env.CHAT_ROOMS.idFromName(room);
      const chatRoom = env.CHAT_ROOMS.get(id);

      return chatRoom.fetch(request);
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
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server);

    server.send(JSON.stringify({
      type: "connected",
      message: "Connected to V.ZON chat room"
    }));

    return new Response(null, {
      status: 101,
      webSocket: client
    });
  }

  async webSocketMessage(ws, message) {
    for (const socket of this.ctx.getWebSockets()) {
      if (socket.readyState === WebSocket.OPEN) {
        socket.send(message);
      }
    }
  }

  async webSocketClose(ws, code, reason) {
    ws.close(code, reason);
  }
}
