const APPWRITE_ENDPOINT = "https://fra.cloud.appwrite.io/v1";
const APPWRITE_PROJECT_ID = "6b2222c500253d304963";
const APPWRITE_DATABASE_ID = "6b2226f00014b1458908";
const REQUIRED_TABLES = ["profiles", "chats", "messages", "memberships", "reports", "sessions", "pins"];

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
      const apiKey = process.env.APPWRITE_API_KEY;

      if (!apiKey) {
        return res.json({
          status: "ok",
          service: "Galaxy Chat API",
          platform: "Appwrite Functions",
          stage: "database-connection-test",
          database: false,
          reason: "APPWRITE_API_KEY variable is not configured"
        }, 200, headers);
      }

      const response = await fetch(
        `${APPWRITE_ENDPOINT}/tablesdb/${encodeURIComponent(APPWRITE_DATABASE_ID)}/tables`,
        {
          method: "GET",
          headers: {
            "X-Appwrite-Project": APPWRITE_PROJECT_ID,
            "X-Appwrite-Key": apiKey,
            "Accept": "application/json"
          }
        }
      );

      if (!response.ok) {
        error(`Appwrite database check failed with HTTP ${response.status}`);
        return res.json({
          status: "ok",
          service: "Galaxy Chat API",
          platform: "Appwrite Functions",
          stage: "database-connection-test",
          database: false,
          reason: "Appwrite rejected the database check",
          httpStatus: response.status
        }, 200, headers);
      }

      const data = await response.json();
      const tables = Array.isArray(data.tables) ? data.tables : [];
      const existingIds = tables.map(table => table.$id);
      const missingTables = REQUIRED_TABLES.filter(id => !existingIds.includes(id));

      return res.json({
        status: "ok",
        service: "Galaxy Chat API",
        platform: "Appwrite Functions",
        stage: "database-connection-test",
        database: missingTables.length === 0,
        databaseId: APPWRITE_DATABASE_ID,
        tables: REQUIRED_TABLES.map(id => ({
          id,
          exists: existingIds.includes(id)
        })),
        missingTables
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
