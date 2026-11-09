export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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

    return Response.json({
      app: "V.ZON",
      status: "running"
    });
  }
};
