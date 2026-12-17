"use strict";

const {
  getHeader,
  parseQuery,
  extractPathSuffix,
  parseJsonBody,
  sendJson,
  inferPublicBaseUrl,
  nowIso,
} = require("./utils");
const {
  OP_CAPABILITIES,
  MONITOR_SCOPES,
  TEMPLATES,
  generatePlaintextToken,
  createTokenRecord,
  updateTokenRecord,
  sanitizeTokenForAdmin,
  sanitizeNodeForMcp,
} = require("./policy");

function requireHumanAdmin(req, res, isMutation) {
  const ctx = (req && req.context) || {};
  const principal = ctx.principal || {};
  const roles = Array.isArray(principal.roles) ? principal.roles : [];

  const authHdr = getHeader(req, "authorization").trim();
  if (/^Bearer\s+kmcp_/i.test(authHdr)) {
    sendJson(res, 403, { status: "error", error: "MCP tokens cannot access the Admin Control Plane" });
    return null;
  }

  if (principal.type !== "user" || principal.is_api_key === true || !roles.includes("admin")) {
    sendJson(res, 401, {
      status: "error",
      error: "Human Komari administrator session required (API Keys and MCP tokens are not permitted)",
    });
    return null;
  }

  if (isMutation) {
    if (getHeader(req, "x-komari-mcp-admin").trim() !== "1") {
      sendJson(res, 403, { status: "error", error: "Missing CSRF protection header (X-Komari-MCP-Admin: 1)" });
      return null;
    }
    const origin = getHeader(req, "origin").trim();
    const host = getHeader(req, "host").trim().toLowerCase();
    if (origin && host) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        if (originHost !== host) {
          sendJson(res, 403, { status: "error", error: "Cross-origin admin mutation rejected" });
          return null;
        }
      } catch (_err) {
        sendJson(res, 403, { status: "error", error: "Invalid Origin header" });
        return null;
      }
    }
  }

  return {
    user_uuid: principal.user_uuid || ctx.user_uuid || "admin",
    remote_ip: ctx.remote_ip || "",
  };
}

function sanitizeSettingsForAdmin(settings) {
  return {
    enabled: settings.enabled,
    public_base_url: settings.public_base_url || "",
    internal_base_url: settings.internal_base_url || "http://127.0.0.1:25774",
    has_internal_api_key_override: Boolean(settings.internal_api_key),
    default_transfer_ttl_seconds: settings.default_transfer_ttl_seconds,
    transfer_chunk_bytes: settings.transfer_chunk_bytes,
    rate_limit_per_minute: settings.rate_limit_per_minute,
  };
}

class AdminApiHandler {
  constructor(store, komari, transfer) {
    this.store = store;
    this.komari = komari;
    this.transfer = transfer;
  }

  registerRoutes(server) {
    server.route("GET", "/api/admin/mcp/bootstrap", (req, res) => this.handleBootstrap(req, res));
    server.route("GET", "/api/admin/mcp/nodes", (req, res) => this.handleListNodes(req, res));
    server.route("GET", "/api/admin/mcp/tokens", (req, res) => this.handleListTokens(req, res));
    server.route("POST", "/api/admin/mcp/tokens", (req, res) => this.handleCreateToken(req, res));
    server.route("PUT", "/api/admin/mcp/tokens/:id", (req, res) => this.handleUpdateToken(req, res));
    server.route("DELETE", "/api/admin/mcp/tokens/:id", (req, res) => this.handleDeleteToken(req, res));
    server.route("POST", "/api/admin/mcp/tokens/:id/rotate", (req, res) => this.handleRotateToken(req, res));
    server.route("GET", "/api/admin/mcp/audit", (req, res) => this.handleQueryAudit(req, res));
    server.route("PUT", "/api/admin/mcp/settings", (req, res) => this.handleUpdateSettings(req, res));
    server.route("POST", "/api/admin/mcp/settings/test-transfer", (req, res) => this.handleTestTransfer(req, res));
  }

  async abortActiveUploadsForToken(tokenId, reason) {
    if (!this.transfer) return;
    for (const sess of Array.from(this.store.uploadSessions.values())) {
      if (sess.token_id === tokenId) {
        await this.transfer.abortUploadSession(sess, reason).catch(() => {});
      }
    }
  }

  async handleBootstrap(req, res) {
    const admin = requireHumanAdmin(req, res, false);
    if (!admin) return;
    this.store.prune();
    const settings = this.store.getSettings();
    const baseUrl = inferPublicBaseUrl(req, settings.public_base_url);
    const tokens = this.store.listTokens().map(sanitizeTokenForAdmin);
    const version = await this.komari.getVersion().catch(() => null);
    const transferAuth = await this.komari.resolveInternalTransferAuth(false).catch(() => ({ apiKey: "", source: "none" }));

    return sendJson(res, 200, {
      status: "success",
      data: {
        version: "4.0.3",
        komari_version: version,
        mcp_endpoint: `${baseUrl}/mcp`,
        public_base_url_inferred: baseUrl,
        store_healthy: !this.store.corrupted,
        store_error: this.store.corruptionError || "",
        policy_version: this.store.state.policy_version || 1,
        transfer_key_source: transferAuth.source || "none",
        transfer_key_configured: Boolean(transferAuth.apiKey),
        stats: {
          total_tokens: tokens.length,
          active_tokens: tokens.filter((t) => t.status === "active").length,
          active_transfers: this.store.transfers.size,
          audit_entries: this.store.state.audit.length,
        },
        settings: sanitizeSettingsForAdmin(settings),
        capabilities: OP_CAPABILITIES,
        monitor_scopes: MONITOR_SCOPES,
        templates: TEMPLATES,
      },
    });
  }

  async handleListNodes(req, res) {
    const admin = requireHumanAdmin(req, res, false);
    if (!admin) return;
    try {
      const [allNodes, latest] = await Promise.all([
        this.komari.getAllNodes(),
        this.komari.getNodesLatestStatus().catch(() => ({})),
      ]);
      const items = Object.keys(allNodes)
        .map((uuid) => {
          const n = sanitizeNodeForMcp(Object.assign({ uuid }, allNodes[uuid]));
          const st = latest[uuid] || {};
          return {
            uuid: n.uuid,
            name: n.name || n.uuid,
            group: n.group || "",
            region: n.region || "",
            os: n.os || "",
            ipv4: n.ipv4 || "",
            hidden: Boolean(n.hidden),
            online: typeof st.online === "boolean" ? st.online : null,
          };
        })
        .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
      const groups = Array.from(new Set(items.map((n) => n.group).filter(Boolean))).sort();
      return sendJson(res, 200, { status: "success", data: { nodes: items, groups } });
    } catch (err) {
      return sendJson(res, 502, { status: "error", error: err.message });
    }
  }

  async handleListTokens(req, res) {
    const admin = requireHumanAdmin(req, res, false);
    if (!admin) return;
    const tokens = this.store.listTokens().map(sanitizeTokenForAdmin);
    return sendJson(res, 200, { status: "success", data: { tokens } });
  }

  async handleCreateToken(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const parsed = parseJsonBody(req);
    if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
    try {
      const { record, plaintext } = createTokenRecord(parsed.data, admin.user_uuid);
      this.store.saveToken(record);
      this.store.addAudit({
        actor_type: "admin",
        actor_id: admin.user_uuid,
        actor_name: "admin",
        remote_ip: admin.remote_ip,
        action: "token_create",
        decision: "info",
        summary: `Created token "${record.name}" (${record.token_prefix}, monitor=${record.monitor_scope}, operate=${record.node_scope.mode})`,
      });
      return sendJson(res, 201, {
        status: "success",
        data: {
          token: sanitizeTokenForAdmin(record),
          plaintext,
        },
      });
    } catch (err) {
      return sendJson(res, 400, { status: "error", error: err.message });
    }
  }

  async handleUpdateToken(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const id = extractPathSuffix(req.url, "/api/admin/mcp/tokens/");
    const existing = this.store.getTokenById(id);
    if (!existing) return sendJson(res, 404, { status: "error", error: "Token not found" });
    if (existing.revoked_at) {
      return sendJson(res, 409, { status: "error", error: "Revoked token cannot be modified; create a new token instead" });
    }
    const parsed = parseJsonBody(req);
    if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
    try {
      const updated = updateTokenRecord(existing, parsed.data || {});
      this.store.saveToken(updated);
      if (!updated.enabled) {
        this.store.revokeEphemeralForToken(updated.id);
        await this.abortActiveUploadsForToken(updated.id, "Token paused");
      }
      this.store.addAudit({
        actor_type: "admin",
        actor_id: admin.user_uuid,
        actor_name: "admin",
        remote_ip: admin.remote_ip,
        action: "token_update",
        decision: "info",
        summary: `Updated token "${updated.name}" (enabled=${updated.enabled}, monitor=${updated.monitor_scope}, operate=${updated.node_scope.mode})`,
      });
      return sendJson(res, 200, { status: "success", data: { token: sanitizeTokenForAdmin(updated) } });
    } catch (err) {
      return sendJson(res, 400, { status: "error", error: err.message });
    }
  }

  async handleRotateToken(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const id = extractPathSuffix(req.url, "/api/admin/mcp/tokens/");
    const existing = this.store.getTokenById(id);
    if (!existing) return sendJson(res, 404, { status: "error", error: "Token not found" });
    if (existing.revoked_at) {
      return sendJson(res, 409, { status: "error", error: "Cannot rotate a revoked token" });
    }
    const generated = generatePlaintextToken();
    const rotated = Object.assign({}, existing, {
      token_prefix: generated.token_prefix,
      token_hash: generated.token_hash,
      updated_at: nowIso(),
    });
    this.store.saveToken(rotated);
    this.store.revokeEphemeralForToken(rotated.id);
    await this.abortActiveUploadsForToken(rotated.id, "Token rotated");
    this.store.addAudit({
      actor_type: "admin",
      actor_id: admin.user_uuid,
      actor_name: "admin",
      remote_ip: admin.remote_ip,
      action: "token_rotate",
      decision: "info",
      summary: `Rotated token "${rotated.name}" -> ${rotated.token_prefix}`,
    });
    return sendJson(res, 200, {
      status: "success",
      data: {
        token: sanitizeTokenForAdmin(rotated),
        plaintext: generated.plaintext,
      },
    });
  }

  async handleDeleteToken(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const id = extractPathSuffix(req.url, "/api/admin/mcp/tokens/");
    const existing = this.store.getTokenById(id);
    if (!existing) return sendJson(res, 404, { status: "error", error: "Token not found" });
    this.store.deleteToken(id);
    await this.abortActiveUploadsForToken(id, "Token deleted");
    this.store.addAudit({
      actor_type: "admin",
      actor_id: admin.user_uuid,
      actor_name: "admin",
      remote_ip: admin.remote_ip,
      action: "token_delete",
      decision: "info",
      summary: `Revoked & deleted token "${existing.name}" (${existing.token_prefix})`,
    });
    return sendJson(res, 200, { status: "success", data: { deleted: true, id } });
  }

  async handleQueryAudit(req, res) {
    const admin = requireHumanAdmin(req, res, false);
    if (!admin) return;
    const q = parseQuery(req);
    const data = this.store.queryAudit({
      limit: q.limit ? Number(q.limit) : 50,
      offset: q.offset ? Number(q.offset) : 0,
      token_id: q.token_id || "",
      decision: q.decision || "",
      action: q.action || "",
      q: q.q || "",
    });
    return sendJson(res, 200, { status: "success", data });
  }

  async handleUpdateSettings(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const parsed = parseJsonBody(req);
    if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
    try {
      const updated = this.store.updateSettings(parsed.data || {});
      this.store.addAudit({
        actor_type: "admin",
        actor_id: admin.user_uuid,
        actor_name: "admin",
        remote_ip: admin.remote_ip,
        action: "settings_update",
        decision: "info",
        summary: `Updated MCP settings (enabled=${updated.enabled}, chunk=${updated.transfer_chunk_bytes})`,
      });
      return sendJson(res, 200, { status: "success", data: { settings: sanitizeSettingsForAdmin(updated) } });
    } catch (err) {
      return sendJson(res, 400, { status: "error", error: err.message });
    }
  }

  async handleTestTransfer(req, res) {
    const admin = requireHumanAdmin(req, res, true);
    if (!admin) return;
    const report = await this.komari.testTransferLoopback();
    return sendJson(res, 200, { status: "success", data: report });
  }
}

module.exports = {
  AdminApiHandler,
  requireHumanAdmin,
};
