
export default {
  async fetch(request, env) {
    return new Response(
      JSON.stringify({
        status: "ok",
        service: "Galaxy Chat API",
        database: Boolean(env.DB)
      }),
      {
        headers: {
          "Content-Type": "application/json"
        }
      }
    );
  }
};
