export default async ({ req, res, log, error }) => {
  const headers = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Appwrite-Project, X-Appwrite-JWT, Authorization"
  };

  if (req.method === "OPTIONS") {
    return res.empty(204, headers);
  }

  try {
    if (req.method === "GET" && (req.path === "/" || req.path === "/health")) {
      return res.json({
        status: "ok",
        service: "Galaxy Chat API",
        platform: "Appwrite Functions",
        stage: "connection-test",
        database: false
      }, 200, headers);
    }

    return res.json({
      status: "not_implemented",
      message: "The Appwrite function is running. Chat API migration is not finished yet."
    }, 501, headers);
  } catch (e) {
    error(String(e));
    return res.json({ status: "error", message: "Internal server error" }, 500, headers);
  }
};
