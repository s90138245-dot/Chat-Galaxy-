{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "galaxy-chat-api",
  "main": "src/index.js",
  "compatibility_date": "2026-12-14",
  "observability": {
    "enabled": true
  },
  "vars": {
    "JSONBIN_BIN_ID": "6b1e42f175de94618d56b3d3"
  },
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "galaxy-chat-db",
      "database_id": "80e18ef0-6f15-4c53-b879-7fe33ab6d8eb"
    }
  ]
}
