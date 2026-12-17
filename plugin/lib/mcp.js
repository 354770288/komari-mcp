"use strict";

const {
  randomId,
  parseBearerToken,
  parseJsonBody,
  sendJson,
  normalizeRemotePath,
  inferPublicBaseUrl,
  truncateText,
} = require("./utils");
const {
  authenticateToken,
  filterMonitorVisibleNodes,
  filterOperableNodes,
  isNodeOperable,
  evaluateBatch,
  tokenHasCapability,
} = require("./policy");
const {
  getFleetStatus,
  getNodeDetail,
  getNodeHistory,
  getNodePing,
  triageNodes,
} = require("./telemetry");
const {
  PRESET_DIAGNOSTICS,
  SERVICE_ACTIONS,
  buildDiagnosticCommand,
  buildServiceCommand,
  validateCustomCommand,
  dispatchRemoteCommand,
  fetchPaginatedTaskResult,
} = require("./ops");
const {
  fileListAction,
  fileSearchAction,
  fileReadAction,
  fileWriteAction,
  fileOpsAction,
  fileDeleteAction,
} = require("./files");

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"];
const SERVER_INFO = {
  name: "komari-mcp",
  version: "4.0.3",
};

const TOOL_CATALOG = [
  {
    name: "komari_whoami",
    capabilities: [],
    description:
      "Inspect current MCP token permissions, monitor-visible nodes (with can_operate flags), operable nodes, Komari version, and file transfer readiness. Never exposes secrets.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "komari_status",
    capabilities: ["monitor_read"],
    description:
      "Fleet health overview with search, group, state filter (all|issues|healthy|alert|offline|stale|unknown), sorting, and pagination. Each row includes can_operate indicating whether commands/file tools are permitted on that node.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", default: "" },
        group: { type: "string", default: "" },
        state: { type: "string", enum: ["all", "issues", "healthy", "alert", "offline", "stale", "unknown"], default: "all" },
        sort: { type: "string", enum: ["severity", "name", "cpu", "ram", "disk"], default: "severity" },
        threshold: { type: "number", default: 90 },
        stale_seconds: { type: "integer", default: 180 },
        limit: { type: "integer", default: 50 },
        offset: { type: "integer", default: 0 },
      },
    },
  },
  {
    name: "komari_get",
    capabilities: ["monitor_read"],
    description: "Detailed real-time snapshot for one visible node (host specs, CPU/GPU/RAM/Swap/Disk, load, network rates, uptime, Ping summary, and can_operate flag).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { uuid: { type: "string" } },
      required: ["uuid"],
    },
  },
  {
    name: "komari_history",
    capabilities: ["monitor_read"],
    description: "1–168h load metrics history with peak timestamps, sampling gaps, and optional previous-window delta comparison.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        hours: { type: "integer", default: 24, minimum: 1, maximum: 168 },
        compare: { type: "boolean", default: true },
        end: { type: "string", description: "Optional RFC3339 end timestamp with timezone" },
      },
      required: ["uuid"],
    },
  },
  {
    name: "komari_ping",
    capabilities: ["monitor_read"],
    description: "Summarize 1–168h Ping task latency (avg/min/max/p50/p99) and packet loss for a visible node.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        hours: { type: "integer", default: 24, minimum: 1, maximum: 168 },
        task_id: { type: "integer", description: "Optional specific Ping task ID" },
      },
      required: ["uuid"],
    },
  },
  {
    name: "komari_triage",
    capabilities: ["monitor_read"],
    description: "Side-by-side read-only investigation of 1–6 visible nodes combining current snapshot, 2-window history delta, Ping loss, and evidence gaps.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuids: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 6 },
        hours: { type: "integer", default: 6, minimum: 1, maximum: 168 },
      },
      required: ["uuids"],
    },
  },
  {
    name: "komari_diagnose",
    capabilities: ["server_exec"],
    description:
      "Run a preset read-only Linux diagnostic on one or multiple operable nodes (uptime, disk, memory, processes, oom, failed_units, runtime, nginx_check, nginx_status).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string", description: "Single target node UUID (shorthand)" },
        uuids: { type: "array", items: { type: "string" }, description: "Target node UUIDs for batch diagnostics" },
        action: { type: "string", enum: Object.keys(PRESET_DIAGNOSTICS) },
        wait_seconds: { type: "integer", default: 6, minimum: 0, maximum: 25 },
      },
      required: ["action"],
    },
  },
  {
    name: "komari_service",
    capabilities: ["server_exec"],
    description:
      "Inspect or manage a Linux systemd service on an operable node (status, logs, start, stop, restart, reload). Verifies ActiveState after mutations.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        unit: { type: "string", description: "Systemd service name, e.g. nginx or docker" },
        action: { type: "string", enum: SERVICE_ACTIONS },
        lines: { type: "integer", default: 100, minimum: 1, maximum: 1000 },
        wait_seconds: { type: "integer", default: 10, minimum: 0, maximum: 25 },
      },
      required: ["uuid", "unit", "action"],
    },
  },
  {
    name: "komari_exec",
    capabilities: ["server_exec"],
    description:
      "Execute a custom one-shot non-interactive shell command (single or multi-line) on one or more operable nodes. Wait ending does not stop remote execution; continue polling with komari_task_result.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string", description: "Single target node UUID (shorthand)" },
        uuids: { type: "array", items: { type: "string" }, description: "Target node UUIDs" },
        command: { type: "string", description: "Shell command script to execute" },
        wait_seconds: { type: "integer", default: 8, minimum: 0, maximum: 25 },
      },
      required: ["command"],
    },
  },
  {
    name: "komari_task_result",
    capabilities: ["server_exec"],
    description:
      "Poll or read paginated output for a remote task created by this token. Enforces strict per-token task ownership.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string" },
        uuid: { type: "string" },
        wait_seconds: { type: "integer", default: 0, minimum: 0, maximum: 25 },
        offset: { type: "integer", default: 0, minimum: 0 },
        length: { type: "integer", default: 12000, minimum: 1, maximum: 65536 },
      },
      required: ["task_id", "uuid"],
    },
  },
  {
    name: "komari_tasks",
    capabilities: ["server_exec"],
    description: "List recent remote tasks created by this token (last 30 days), optionally filtered by node uuid.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        limit: { type: "integer", default: 20, minimum: 1, maximum: 100 },
      },
    },
  },
  {
    name: "komari_file_list",
    capabilities: ["file_read"],
    description: "List filesystem roots (action='roots'), list directory entries (action='list'), or stat a path (action='stat') on an operable node.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        action: { type: "string", enum: ["roots", "list", "stat"], default: "list" },
        path: { type: "string", description: "Absolute remote path (required for list/stat)" },
        offset: { type: "integer", default: 0, minimum: 0 },
        limit: { type: "integer", default: 100, minimum: 1, maximum: 500 },
      },
      required: ["uuid"],
    },
  },
  {
    name: "komari_file_search",
    capabilities: ["file_read"],
    description: "Search file names or contents under an authorized path on an operable node. Agent skips files > 10 MiB for content search (max 500 matches).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        query: { type: "string" },
        content: { type: "boolean", default: false },
        offset: { type: "integer", default: 0, minimum: 0 },
        limit: { type: "integer", default: 100, minimum: 1, maximum: 500 },
      },
      required: ["uuid", "path", "query"],
    },
  },
  {
    name: "komari_file_read",
    capabilities: ["file_read"],
    description: "Read a file slice (up to 1 MiB) or log tail from an operable node in utf-8 or base64 encoding. Continue reading via next_offset.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        offset: { type: "integer", default: 0, minimum: 0 },
        limit: { type: "integer", default: 16384, minimum: 1, maximum: 1048576 },
        tail: { type: "boolean", default: false },
        encoding: { type: "string", enum: ["utf-8", "base64"], default: "utf-8" },
      },
      required: ["uuid", "path"],
    },
  },
  {
    name: "komari_file_write",
    capabilities: ["file_write"],
    description:
      "Write or create a file directly (0 bytes to 4 MiB, utf-8 or base64). Supports optional if_match_sha256 optimistic check and optional backup=true. For files > 4 MiB (up to 8 GiB), use komari_upload_url.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        content: { type: "string", description: "File content (utf-8 text or base64 bytes; empty string creates 0-byte file)" },
        encoding: { type: "string", enum: ["utf-8", "base64"], default: "utf-8" },
        if_match_sha256: { type: "string", description: "Optional SHA-256 hex digest of existing file for optimistic concurrency check" },
        backup: { type: "boolean", default: false, description: "Create a timestamped .bak copy before replacing" },
      },
      required: ["uuid", "path", "content"],
    },
  },
  {
    name: "komari_file_ops",
    capabilities: ["file_write"],
    description: "Create directory (mkdir), copy, move, rename, chmod, or chown on an operable node.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        action: { type: "string", enum: ["mkdir", "copy", "move", "rename", "chmod", "chown"] },
        path: { type: "string", description: "Target path (mkdir, chmod, chown)" },
        source: { type: "string", description: "Source path (copy, move, rename)" },
        destination: { type: "string", description: "Destination path (copy, move, rename)" },
        mode: { type: "string", description: "Octal mode string e.g. '0644' or '0755' (mkdir, chmod)" },
        uid: { type: "integer" },
        gid: { type: "integer" },
        owner: { type: "string" },
        group: { type: "string" },
      },
      required: ["uuid", "action"],
    },
  },
  {
    name: "komari_file_delete",
    capabilities: ["file_write"],
    description: "Permanently delete a remote file or directory on an operable node (pass recursive=true for directories). Refuses filesystem roots.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        recursive: { type: "boolean", default: false },
      },
      required: ["uuid", "path"],
    },
  },
  {
    name: "komari_download_url",
    capabilities: ["file_read"],
    description:
      "Mint a time-limited, token-bound streaming HTTP download URL supporting files of any size (128 MiB, 1 GiB, 8 GiB+) with Range resume, ETag validation, and live per-chunk revocation.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        ttl_seconds: { type: "integer", default: 300, minimum: 30, maximum: 3600 },
        single_use: { type: "boolean", default: false },
      },
      required: ["uuid", "path"],
    },
  },
  {
    name: "komari_upload_url",
    capabilities: ["file_write"],
    description:
      "Mint a time-limited, token-bound upload ticket supporting chunked HTTP and binary WebSocket streaming for files from 0 bytes up to 8 GiB with SHA-256 verification and live revocation.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        path: { type: "string" },
        expected_size: { type: "integer", minimum: 0, description: "Optional exact expected byte size" },
        expected_sha256: { type: "string", description: "Optional 64-hex SHA-256 verified before merge" },
        chunk_size: { type: "integer", description: "Optional chunk size in bytes (256 KiB - 16 MiB)" },
        ttl_seconds: { type: "integer", default: 300, minimum: 30, maximum: 3600 },
      },
      required: ["uuid", "path"],
    },
  },
];

const PROMPTS = [
  {
    name: "fleet_review",
    description: "Run a structured read-only fleet health inspection across visible nodes or a specific group.",
    arguments: [{ name: "group", description: "Optional Komari group name", required: false }],
  },
  {
    name: "investigate",
    description: "Investigate alerts on a specific node using current snapshot, 2-window history, and Ping metrics.",
    arguments: [{ name: "uuid", description: "Target node UUID", required: true }],
  },
];

function jsonRpcSuccess(id, result) {
  return { jsonrpc: "2.0", id: id === undefined ? null : id, result };
}

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id: id === undefined ? null : id, error: err };
}

function toolOk(payload) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

function toolErr(message, details) {
  const text = details ? `${message}\n${JSON.stringify(details)}` : String(message);
  return {
    isError: true,
    content: [{ type: "text", text }],
  };
}

function resolveTargetUuids(args) {
  if (Array.isArray(args && args.uuids) && args.uuids.length > 0) {
    return args.uuids.map((u) => String(u || "").trim()).filter(Boolean);
  }
  if (args && typeof args.uuid === "string" && args.uuid.trim()) {
    return [args.uuid.trim()];
  }
  return [];
}

class McpHandler {
  constructor(store, komari, transferManager) {
    this.store = store;
    this.komari = komari;
    this.transfer = transferManager;
  }

  visibleToolsForToken(token) {
    return TOOL_CATALOG.filter((tool) => {
      if (tool.capabilities.length === 0) return true;
      for (let i = 0; i < tool.capabilities.length; i += 1) {
        if (tokenHasCapability(token, tool.capabilities[i])) return true;
      }
      return false;
    }).map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: t.annotations,
    }));
  }

  async handleHttp(req, res) {
    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.setHeader("Allow", "POST, OPTIONS");
      res.end("");
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST, OPTIONS");
      return sendJson(res, 405, { error: "Method Not Allowed. Use POST /mcp for MCP Streamable HTTP JSON-RPC." });
    }

    const remoteIp = (req.context && req.context.remote_ip) || "";
    const rawToken = parseBearerToken(req);
    const auth = authenticateToken(this.store, rawToken, remoteIp);
    if (!auth.ok) {
      res.setHeader("WWW-Authenticate", 'Bearer realm="komari-mcp"');
      return sendJson(res, auth.status, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32040, message: auth.error, data: { code: auth.code } },
      });
    }
    const token = auth.token;

    const parsed = parseJsonBody(req);
    if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
      return sendJson(res, 400, jsonRpcError(null, -32700, parsed.error || "Invalid JSON-RPC payload"));
    }

    const rpcReq = parsed.data;
    if (Array.isArray(rpcReq)) {
      const responses = [];
      for (let i = 0; i < rpcReq.length; i += 1) {
        const resp = await this.dispatchJsonRpc(req, token, rpcReq[i], remoteIp);
        if (resp !== null) responses.push(resp);
      }
      if (responses.length === 0) {
        res.statusCode = 202;
        res.end("");
        return;
      }
      return sendJson(res, 200, responses);
    }

    const response = await this.dispatchJsonRpc(req, token, rpcReq, remoteIp);
    if (response === null) {
      res.statusCode = 202;
      res.end("");
      return;
    }
    if (response.httpStatus) {
      const status = response.httpStatus;
      delete response.httpStatus;
      return sendJson(res, status, response);
    }
    return sendJson(res, 200, response);
  }

  async dispatchJsonRpc(req, token, msg, remoteIp) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return jsonRpcError(msg && msg.id, -32600, "Invalid JSON-RPC 2.0 request");
    }
    const id = msg.id;
    const isNotification = id === undefined;
    const method = msg.method;
    const params = msg.params && typeof msg.params === "object" ? msg.params : {};

    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return isNotification ? null : jsonRpcSuccess(id, {});
    }

    if (method === "initialize") {
      const clientVer = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(clientVer) ? clientVer : SUPPORTED_PROTOCOL_VERSIONS[0];
      return jsonRpcSuccess(id, {
        protocolVersion: negotiated,
        capabilities: {
          tools: { listChanged: false },
          prompts: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions:
          "Komari MCP 4.0.3 服务端授权入口。请先调用 komari_whoami 或 komari_status 确认当前令牌名称、已开启权限（server_exec / file_read / file_write）以及每台节点的 can_operate 标记。如果用户要求操作的节点 can_operate 为 false，或所需权限/路径未开放，请勿反复重试，直接明确告知用户：当前令牌名称、缺少哪台节点的可操作授权或哪项具体权限（远程命令与服务运维 / 文件读取与下载 / 文件写入与管理 / 路径或服务白名单），并提示用户前往「Komari 后台 → MCP 授权 → 令牌与权限」编辑该令牌开启后即可继续。",
      });
    }

    if (method === "ping") {
      return jsonRpcSuccess(id, {});
    }

    if (method === "tools/list") {
      return jsonRpcSuccess(id, { tools: this.visibleToolsForToken(token) });
    }

    if (method === "prompts/list") {
      return jsonRpcSuccess(id, { prompts: PROMPTS });
    }

    if (method === "prompts/get") {
      const name = String(params.name || "");
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      if (name === "fleet_review") {
        const groupText = args.group ? `group "${args.group}"` : "all visible nodes";
        return jsonRpcSuccess(id, {
          description: "Read-only fleet health review",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Perform a read-only fleet health review for ${groupText}. Start with komari_status(state="issues"${args.group ? `, group="${args.group}"` : ""}), inspect any alert/offline/stale nodes with komari_triage, and clearly separate observed facts from hypotheses.`,
              },
            },
          ],
        });
      }
      if (name === "investigate") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return jsonRpcError(id, -32602, "investigate prompt requires uuid argument");
        return jsonRpcSuccess(id, {
          description: "Node alert investigation",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Investigate node ${uuid}. Call komari_get(uuid="${uuid}"), komari_history(uuid="${uuid}", hours=24, compare=true), and komari_ping(uuid="${uuid}", hours=24). Summarize anomalies, peak timestamps, and missing data before suggesting any active commands.`,
              },
            },
          ],
        });
      }
      return jsonRpcError(id, -32602, `Unknown prompt "${name}"`);
    }

    if (method === "tools/call") {
      const rate = this.store.checkRateLimit(token.id);
      if (!rate.allowed) {
        return jsonRpcSuccess(
          id,
          toolErr(`Rate limit exceeded (${rate.limit} requests/min). Retry after ${rate.retry_after_seconds}s.`)
        );
      }
      const toolName = String(params.name || "").trim();
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      const result = await this.executeTool(req, token, toolName, args, remoteIp);
      return jsonRpcSuccess(id, result);
    }

    const rate = this.store.checkRateLimit(token.id);
    if (!rate.allowed) {
      const errResp = jsonRpcError(id, -32029, "Rate limit exceeded");
      errResp.httpStatus = 429;
      return errResp;
    }

    return jsonRpcError(id, -32601, `Method not found: ${method}`);
  }

  async executeTool(req, token, toolName, args, remoteIp) {
    const requestId = randomId("req", 6);
    const settings = this.store.getSettings();
    const baseUrl = inferPublicBaseUrl(req, settings.public_base_url);

    try {
      // 1. Identity & node discovery
      if (toolName === "komari_whoami") {
        const [version, allNodes, transferAuth] = await Promise.all([
          this.komari.getVersion().catch(() => null),
          this.komari.getAllNodes().catch(() => ({})),
          this.komari.resolveInternalTransferAuth(false).catch(() => ({ apiKey: "" })),
        ]);
        const visible = filterMonitorVisibleNodes(token, allNodes);
        const operable = filterOperableNodes(token, allNodes);
        const visibleList = Object.values(visible).map((n) => ({
          uuid: n.uuid,
          name: n.name || n.uuid,
          group: n.group || "",
          region: n.region || "",
          can_operate: Boolean(n.can_operate),
        }));
        const operableList = Object.values(operable).map((n) => ({
          uuid: n.uuid,
          name: n.name || n.uuid,
          group: n.group || "",
          region: n.region || "",
          can_operate: true,
        }));
        return toolOk({
          server: SERVER_INFO,
          komari_version: version,
          token: {
            id: token.id,
            name: token.name,
            prefix: token.token_prefix,
            expires_at: token.expires_at,
            monitor_scope: token.monitor_scope,
            node_scope: token.node_scope,
            permissions: token.permissions,
            allowed_paths: token.allowed_paths || [],
            denied_paths: token.denied_paths || [],
            allowed_services: token.allowed_services || [],
          },
          visible_node_count: visibleList.length,
          operable_node_count: operableList.length,
          operable_nodes: operableList,
          visible_nodes: visibleList,
          file_content_transfer_ready: Boolean(transferAuth && transferAuth.apiKey),
          available_tools: this.visibleToolsForToken(token).map((t) => t.name),
        });
      }

      // 2. Monitoring tools (monitor_read — defaults to all public nodes!)
      if (toolName === "komari_status") {
        if (!tokenHasCapability(token, "monitor_read")) {
          return this.denyWithAudit(
            requestId,
            token,
            remoteIp,
            toolName,
            "monitor_read",
            [],
            `令牌 "${token.name}" 已关闭监控查询权限（monitor_scope=none）。请在 Komari 后台 → MCP 授权 → 令牌与权限 → 编辑令牌 "${token.name}" 开启监控查看权限。`
          );
        }
        return toolOk(await getFleetStatus(this.komari, token, args));
      }

      if (toolName === "komari_get" || toolName === "komari_history" || toolName === "komari_ping") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const allNodes = await this.komari.getAllNodes();
        const evalRes = evaluateBatch(token, allNodes, [uuid], "monitor_read");
        if (!evalRes.allowed) {
          return this.denyWithAudit(requestId, token, remoteIp, toolName, "monitor_read", [uuid], evalRes.reason);
        }
        const visibleNode = evalRes.nodes[0];
        if (toolName === "komari_get") return toolOk(await getNodeDetail(this.komari, visibleNode));
        if (toolName === "komari_history") return toolOk(await getNodeHistory(this.komari, visibleNode, args));
        return toolOk(await getNodePing(this.komari, visibleNode, args));
      }

      if (toolName === "komari_triage") {
        const uuids = resolveTargetUuids(args);
        if (uuids.length === 0 || uuids.length > 6) {
          return toolErr("uuids must contain 1 to 6 node UUIDs");
        }
        const allNodes = await this.komari.getAllNodes();
        const evalRes = evaluateBatch(token, allNodes, uuids, "monitor_read");
        if (!evalRes.allowed) {
          return this.denyWithAudit(requestId, token, remoteIp, toolName, "monitor_read", uuids, evalRes.reason);
        }
        return toolOk(await triageNodes(this.komari, evalRes.nodes, args));
      }

      // 3. Remote Commands, Diagnostics & Systemd Service Management (server_exec — operable nodes only)
      if (toolName === "komari_diagnose") {
        const uuids = resolveTargetUuids(args);
        if (uuids.length === 0) return toolErr("uuid or uuids is required");
        const action = String(args.action || "").trim();
        const command = buildDiagnosticCommand(action);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids,
          capability: "server_exec",
          action: `diagnose:${action}`,
          summary: `Run diagnostic '${action}' on ${uuids.length} node(s)`,
          run: () =>
            dispatchRemoteCommand(this.komari, this.store, token, {
              uuids,
              command,
              action: `diagnose:${action}`,
              capability: "server_exec",
              wait_seconds: args.wait_seconds !== undefined ? args.wait_seconds : 6,
            }),
        });
      }

      if (toolName === "komari_service") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const svc = buildServiceCommand(args.unit, String(args.action || "").trim(), args.lines);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "server_exec",
          policyOpts: { service: svc.unit },
          action: `service:${args.action}:${svc.unit}`,
          summary: `systemd ${args.action} ${svc.unit}`,
          run: () =>
            dispatchRemoteCommand(this.komari, this.store, token, {
              uuids: [uuid],
              command: svc.command,
              action: `service:${args.action}:${svc.unit}`,
              capability: "server_exec",
              wait_seconds: args.wait_seconds !== undefined ? args.wait_seconds : 10,
            }),
        });
      }

      if (toolName === "komari_exec") {
        const uuids = resolveTargetUuids(args);
        if (uuids.length === 0) return toolErr("uuid or uuids is required");
        const command = validateCustomCommand(args.command);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids,
          capability: "server_exec",
          action: "server_exec",
          summary: `Exec on ${uuids.length} node(s): ${truncateText(command.replace(/\s+/g, " "), 160)}`,
          run: () =>
            dispatchRemoteCommand(this.komari, this.store, token, {
              uuids,
              command,
              action: "server_exec",
              capability: "server_exec",
              wait_seconds: args.wait_seconds !== undefined ? args.wait_seconds : 8,
            }),
        });
      }

      if (toolName === "komari_task_result") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const allNodes = await this.komari.getAllNodes();
        const node = allNodes[uuid] ? Object.assign({ uuid }, allNodes[uuid]) : null;
        if (!node || !isNodeOperable(token, node)) {
          const label = node && node.name ? `${node.name} (${uuid})` : uuid;
          return this.denyWithAudit(
            requestId,
            token,
            remoteIp,
            toolName,
            "server_exec",
            [uuid],
            `节点 ${label} 不在令牌 "${token.name}" 的可操作节点范围内。如需查看任务结果，请在 Komari 后台 → MCP 授权 → 令牌与权限 → 编辑令牌 "${token.name}" 勾选该节点。`
          );
        }
        return toolOk(await fetchPaginatedTaskResult(this.komari, this.store, token, args));
      }

      if (toolName === "komari_tasks") {
        if (!tokenHasCapability(token, "server_exec")) {
          return this.denyWithAudit(
            requestId,
            token,
            remoteIp,
            toolName,
            "server_exec",
            [],
            `令牌 "${token.name}" 未开启「远程命令与服务运维」(server_exec) 权限。请在 Komari 后台 → MCP 授权 → 令牌与权限 → 编辑令牌 "${token.name}" 开启该权限。`
          );
        }
        const uuid = args.uuid ? String(args.uuid).trim() : "";
        const items = this.store.listTasksForToken(token.id, uuid, args.limit);
        return toolOk({ count: items.length, tasks: items });
      }

      // 4. File Reading & Download (file_read — operable nodes only)
      if (toolName === "komari_file_list") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const action = String(args.action || "list").trim().toLowerCase();
        const policyOpts = action === "roots" ? {} : { path: args.path };
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_read",
          policyOpts,
          action: `file_${action}`,
          summary: action === "roots" ? "List filesystem roots" : `${action} ${args.path}`,
          auditOnSuccess: false,
          run: () => fileListAction(this.komari, uuid, args),
        });
      }

      if (toolName === "komari_file_search") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_read",
          policyOpts: { path: args.path },
          action: "file_search",
          summary: `Search ${args.path} for ${args.query}`,
          auditOnSuccess: false,
          run: () => fileSearchAction(this.komari, uuid, args),
        });
      }

      if (toolName === "komari_file_read") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_read",
          policyOpts: { path: args.path },
          action: "file_read",
          summary: `Read ${args.path}`,
          run: () => fileReadAction(this.komari, uuid, args),
        });
      }

      if (toolName === "komari_download_url") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const norm = normalizeRemotePath(args.path);
        if (!norm.ok) return toolErr(norm.error);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_read",
          policyOpts: { path: norm.path },
          action: "file_download_url",
          summary: `Issue download URL for ${norm.path}`,
          run: () =>
            this.transfer.mintDownloadTicket(
              token,
              uuid,
              norm.path,
              { ttl_seconds: args.ttl_seconds, single_use: Boolean(args.single_use) },
              baseUrl
            ),
        });
      }

      // 5. File Write, Manage, Upload & Delete (file_write — operable nodes only)
      if (toolName === "komari_file_write") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const norm = normalizeRemotePath(args.path);
        if (!norm.ok) return toolErr(norm.error);
        const contentLen = typeof args.content === "string" ? args.content.length : 0;
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_write",
          policyOpts: { path: norm.path },
          action: "file_write",
          summary: `Write ${norm.path} (${contentLen} chars, encoding=${args.encoding || "utf-8"})`,
          run: () =>
            fileWriteAction(this.komari, uuid, {
              path: norm.path,
              content: typeof args.content === "string" ? args.content : "",
              encoding: args.encoding || "utf-8",
              if_match_sha256: args.if_match_sha256 || "",
              backup: Boolean(args.backup),
            }),
        });
      }

      if (toolName === "komari_file_ops") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const action = String(args.action || "").trim().toLowerCase();
        const policyOpts =
          action === "copy" || action === "move" || action === "rename"
            ? { paths: [args.source, args.destination] }
            : { path: args.path };
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_write",
          policyOpts,
          action: `file_${action}`,
          summary:
            action === "copy" || action === "move" || action === "rename"
              ? `${action} ${args.source} -> ${args.destination}`
              : `${action} ${args.path}`,
          run: () => fileOpsAction(this.komari, uuid, args),
        });
      }

      if (toolName === "komari_file_delete") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const norm = normalizeRemotePath(args.path);
        if (!norm.ok) return toolErr(norm.error);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_write",
          policyOpts: { path: norm.path },
          action: "file_delete",
          summary: `Delete ${norm.path}${args.recursive ? " (recursive)" : ""}`,
          run: () => fileDeleteAction(this.komari, uuid, { path: norm.path, recursive: Boolean(args.recursive) }),
        });
      }

      if (toolName === "komari_upload_url") {
        const uuid = String(args.uuid || "").trim();
        if (!uuid) return toolErr("uuid is required");
        const norm = normalizeRemotePath(args.path);
        if (!norm.ok) return toolErr(norm.error);
        return await this.runOperableAction({
          requestId,
          token,
          remoteIp,
          uuids: [uuid],
          capability: "file_write",
          policyOpts: { path: norm.path },
          action: "file_upload_url",
          summary: `Issue upload ticket for ${norm.path}${args.expected_size !== undefined ? ` (${args.expected_size} bytes)` : ""}`,
          run: () =>
            this.transfer.mintUploadTicket(
              token,
              uuid,
              norm.path,
              {
                expected_size: args.expected_size !== undefined ? args.expected_size : null,
                expected_sha256: args.expected_sha256 || "",
                chunk_size: args.chunk_size,
                ttl_seconds: args.ttl_seconds,
              },
              baseUrl
            ),
        });
      }

      return toolErr(`Unknown tool "${toolName}"`);
    } catch (err) {
      this.store.addAudit({
        request_id: requestId,
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action: toolName,
        decision: "error",
        summary: `${toolName} failed: ${err.message}`,
      });
      return toolErr(err.message);
    }
  }

  denyWithAudit(requestId, token, remoteIp, action, capability, targets, reason) {
    this.store.addAudit({
      request_id: requestId,
      actor_type: "token",
      actor_id: token.id,
      actor_name: token.name,
      remote_ip: remoteIp,
      action,
      capability,
      decision: "deny",
      targets,
      summary: reason,
    });
    return toolErr(`Permission denied: ${reason}`);
  }

  async runOperableAction({
    requestId,
    token,
    remoteIp,
    uuids,
    capability,
    policyOpts,
    action,
    summary,
    auditOnSuccess = true,
    run,
  }) {
    const allNodes = await this.komari.getAllNodes();
    const evalRes = evaluateBatch(token, allNodes, uuids, capability, policyOpts);
    if (!evalRes.allowed) {
      return this.denyWithAudit(requestId, token, remoteIp, action, capability, uuids, evalRes.reason);
    }

    const result = await run();
    if (auditOnSuccess) {
      this.store.addAudit({
        request_id: requestId,
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action,
        capability,
        decision: "executed",
        targets: evalRes.uuids,
        summary,
        task_id: (result && result.task_id) || "",
      });
    }
    return toolOk(result);
  }
}

module.exports = {
  McpHandler,
  TOOL_CATALOG,
  PROMPTS,
  SERVER_INFO,
};
