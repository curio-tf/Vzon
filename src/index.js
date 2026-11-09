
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
          database: "error",
          message: error.message
        }, 500);
      }
    }

    // Check username availability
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
          error: "Username must be 3–24 characters using letters, numbers or underscores."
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
          error: "Database query failed"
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

    return json({
      app: "V.ZON",
      status: "running"
    });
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
