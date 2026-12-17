"use strict";

// Komari Plugin Entrypoint (MoeJS runtime executes top-level script and invokes global load() / unload())
const server = require("server");
const { extractPathSuffix } = require("./lib/utils");
const { StateStore } = require("./lib/store");
const { KomariBridge } = require("./lib/komari");
const { TransferManager } = require("./lib/transfer");
const { McpHandler } = require("./lib/mcp");
const { AdminApiHandler } = require("./lib/admin_api");

let runtimeState = null;

async function load() {
  let managedConfig = {};
  try {
    managedConfig = (await server.getConfig()) || {};
  } catch (err) {
    console.warn("[komari-mcp] Failed to load managed config, using defaults:", err && err.message);
  }

  const storageDir =
    typeof __storageDir__ === "string" && __storageDir__
      ? __storageDir__
      : typeof globalThis !== "undefined" && typeof globalThis.__storageDir__ === "string" && globalThis.__storageDir__
        ? globalThis.__storageDir__
        : undefined;
  const store = new StateStore(storageDir);
  store.init(managedConfig);

  const komari = new KomariBridge(server, store);
  const transfer = new TransferManager(store, komari);
  const mcp = new McpHandler(store, komari, transfer);
  const adminApi = new AdminApiHandler(store, komari, transfer);

  runtimeState = { store, komari, transfer, mcp, adminApi };

  // 1. Native Streamable HTTP MCP Endpoint (works on both public and private Komari sites)
  server.route("POST", "/mcp", (req, res) => mcp.handleHttp(req, res));
  server.route("GET", "/mcp", (req, res) => mcp.handleHttp(req, res));
  server.route("DELETE", "/mcp", (req, res) => mcp.handleHttp(req, res));
  server.route("OPTIONS", "/mcp", (req, res) => mcp.handleHttp(req, res));

  // 2. Token-Bound Streaming File Transfer Endpoints (0 bytes to 8 GiB)
  server.route("GET", "/mcp/transfer/download/:ticket", (req, res) => {
    const ticketId = extractPathSuffix(req.url, "/mcp/transfer/download/");
    return transfer.handleDownloadRoute(req, res, ticketId);
  });
  server.route("HEAD", "/mcp/transfer/download/:ticket", (req, res) => {
    const ticketId = extractPathSuffix(req.url, "/mcp/transfer/download/");
    return transfer.handleDownloadRoute(req, res, ticketId);
  });
  server.route("POST", "/mcp/transfer/upload/:ticket", (req, res) => {
    const ticketId = extractPathSuffix(req.url, "/mcp/transfer/upload/");
    return transfer.handleUploadRoute(req, res, ticketId);
  });
  server.route("GET", "/mcp/transfer/ws/:ticket", (req, res) => {
    const ticketId = extractPathSuffix(req.url, "/mcp/transfer/ws/");
    return transfer.handleUploadWebSocketRoute(req, res, ticketId);
  });

  // 3. Human-Admin-Only Control Plane API for pages/admin.html
  adminApi.registerRoutes(server);

  // 4. Periodic housekeeping for expired transfer tickets and old task ownership rows
  server.cron("@every 1m", () => {
    if (runtimeState && runtimeState.store) {
      runtimeState.store.prune();
    }
  });

  console.log(
    `[komari-mcp] v4.0.5 loaded (tokens=${store.listTokens().length}, enabled=${store.getSettings().enabled}, storage=${store.storageDir})`
  );
}

async function unload() {
  if (runtimeState && runtimeState.store) {
    const activeSessions = Array.from(runtimeState.store.uploadSessions.values());
    for (let i = 0; i < activeSessions.length; i += 1) {
      await runtimeState.transfer
        .abortUploadSession(activeSessions[i], "Plugin unloaded")
        .catch(() => {});
    }
    runtimeState.store.transfers.clear();
    runtimeState.store.uploadSessions.clear();
    runtimeState.store.twoFaUnlocks.clear();
  }
  runtimeState = null;
  console.log("[komari-mcp] unloaded");
}
