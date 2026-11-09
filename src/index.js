import { DurableObject } from "cloudflare:workers";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Database health check
    if (url.pathname === "/health/db") {
      try {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).all();

        return Response.json({
          app: "V.ZON",
          database: "connected",
          tables: result.results
        });
      } catch (error) {
        return Response.json({
          app: "V.ZON",
          database: "error",
          message: error.message
        }, { status: 500 });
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

    return Response.json({
      app: "V.ZON",
      status: "running",
      endpoints: ["/health/db", "/ws?room=ROOM_ID"]
    });
  }
};

// Real-time chat room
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
    // Broadcast messages to everyone connected to this room
    for (const socket of this.ctx.getWebSockets()) {
      if (socket.readyState === WebSocket.OPEN) {
        socket.send(message);
      }
    }
  }

  async webSocketClose(ws, code, reason, wasClean) {
    ws.close(code, reason);
  }
}
