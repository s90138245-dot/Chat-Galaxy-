
const ALLOWED_ORIGIN = "https://s90138245-dot.github.io";

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";

    const corsHeaders = {
      "Access-Control-Allow-Origin":
        origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Content-Type": "application/json"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== "GET") {
      return Response.json(
        { error: "Method not allowed" },
        { status: 405, headers: corsHeaders }
      );
    }

    const binId = env.JSONBIN_BIN_ID;
    const masterKey = env.JSONBIN_MASTER_KEY;

    if (!binId || !masterKey) {
      return Response.json(
        {
          status: "configuration_error",
          binIdExists: Boolean(binId),
          masterKeyExists: Boolean(masterKey)
        },
        { status: 500, headers: corsHeaders }
      );
    }

    try {
      const response = await fetch(
        `https://api.jsonbin.io/v3/b/${encodeURIComponent(binId)}/latest`,
        {
          method: "GET",
          headers: {
            "X-Master-Key": masterKey
          }
        }
      );

      return Response.json(
        {
          status: response.ok ? "connected" : "jsonbin_error",
          jsonbinStatus: response.status,
          database: Boolean(env.DB)
        },
        {
          status: response.ok ? 200 : 502,
          headers: corsHeaders
        }
      );
    } catch {
      return Response.json(
        { status: "connection_failed" },
        { status: 502, headers: corsHeaders }
      );
    }
  }
};
