export default {
  async fetch(request, env) {
    return new Response(
      JSON.stringify({
        app: "V.ZON",
        status: "running",
        message: "Backend is online"
      }),
      {
        headers: {
          "Content-Type": "application/json"
        }
      }
    );
  }
};
