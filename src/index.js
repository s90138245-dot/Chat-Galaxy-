
export default {
  async fetch(request, env) {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, PUT, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const binId = env.JSONBIN_BIN_ID;
    const masterKey = env.JSONBIN_MASTER_KEY;

    if (!binId || !masterKey) {
      return Response.json(
        { error: "Server configuration incomplete" },
        { status: 500, headers: corsHeaders }
      );
    }

    if (request.method !== "GET" && request.method !== "PUT") {
      return Response.json(
        { error: "Method not allowed" },
        { status: 405, headers: corsHeaders }
      );
    }

    try {
      const options = {
        method: request.method,
        headers: {
          "X-Master-Key": masterKey
        }
      };

      if (!binId || !masterKey) {
  return Response.json({
    binIdExists: Boolean(binId),
    masterKeyExists: Boolean(masterKey)
  }, {
    status: 500,
    headers: corsHeaders
  });
      }
        options.headers["Content-Type"] = "application/json";
        options.body = await request.text();
      }

      const response = await fetch(
        `https://api.jsonbin.io/v3/b/${binId}`,
        options
      );

      return new Response(await response.text(), {
        status: response.status,
        headers: {
          ...corsHeaders,
          "Content-Type": "application/json"
        }
      });
    } catch {
      return Response.json(
        { error: "JSONBin connection failed" },
        { status: 502, headers: corsHeaders }
      );
    }
  }
};
