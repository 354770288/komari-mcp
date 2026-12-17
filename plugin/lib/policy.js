"use strict";

const {
  sha256Hex,
  randomHex,
  randomId,
  timingSafeEqualStr,
  normalizeRemotePath,
  isPathWithinPrefix,
  validateSystemdUnit,
  nowIso,
} = require("./utils");

// Active operation capabilities (only apply to operable nodes!)
const OP_CAPABILITIES = ["server_exec", "file_read", "file_write"];
const ALL_CAPABILITIES = ["monitor_read", ...OP_CAPABILITIES];
const CAPABILITY_LABELS = {
  monitor_read: "监控查看",
  server_exec: "远程命令与服务运维",
  file_read: "文件读取与下载",
  file_write: "文件写入与管理",
};

// Single unified setting for read-only monitoring:
// - "public_all": can view all non-hidden nodes (default)
// - "operable_only": can only view nodes in node_scope
// - "none": monitoring tools disabled
const MONITOR_SCOPES = ["public_all", "operable_only", "none"];

const TEMPLATES = {
  inspector: {
    id: "inspector",
    name: "只读巡检",
    description: "查看全站公开节点的状态、历史与 Ping，不允许执行命令或读写文件。",
    default_expires_days: 90,
    monitor_scope: "public_all",
    permissions: {
      server_exec: false,
      file_read: false,
      file_write: false,
    },
  },
  file_ops: {
    id: "file_ops",
    name: "日志与文件管理（无 Shell）",
    description: "查看全站监控 + 对已选节点开放文件读写/上传/下载/删除，不开放远程命令。",
    default_expires_days: 30,
    monitor_scope: "public_all",
    permissions: {
      server_exec: false,
      file_read: true,
      file_write: true,
    },
  },
  full_ops: {
    id: "full_ops",
    name: "全能运维（推荐给 Codex）",
    description: "查看全站监控 + 对已选节点开放远程命令、服务运维、文件管理与 8 GiB 大文件传输。",
    default_expires_days: 30,
    monitor_scope: "public_all",
    permissions: {
      server_exec: true,
      file_read: true,
      file_write: true,
    },
  },
};

function defaultPermissions() {
  return {
    server_exec: false,
    file_read: false,
    file_write: false,
  };
}

function normalizePermissions(raw, base) {
  const out = Object.assign(defaultPermissions(), base || {});
  if (raw && typeof raw === "object") {
    for (let i = 0; i < OP_CAPABILITIES.length; i += 1) {
      const cap = OP_CAPABILITIES[i];
      if (typeof raw[cap] === "boolean") {
        out[cap] = raw[cap];
      }
    }
  }
  return out;
}

/**
 * Migrate legacy 4.0.0 (`actions`) or 4.0.1 (`permissions.monitor_read`) tokens
 * cleanly into 4.0.2 (`monitor_scope`: public_all|operable_only|none + 3 op checkboxes).
 */
function migrateTokenRecord(token) {
  if (!token || typeof token !== "object") return token;

  // Legacy 4.0.0 record with `actions`
  if (token.actions && typeof token.actions === "object") {
    const legacy = token.actions;
    const isOn = (v) => v === "allow" || v === true;
    const monitorScope =
      legacy.monitor_read === "deny"
        ? "none"
        : MONITOR_SCOPES.includes(token.monitor_scope)
          ? token.monitor_scope
          : "public_all";
    const migratedPerms = {
      server_exec: isOn(legacy.command_exec) || isOn(legacy.service_manage) || isOn(legacy.diag_run),
      file_read: isOn(legacy.file_read),
      file_write: isOn(legacy.file_write) || isOn(legacy.file_meta) || isOn(legacy.file_delete),
    };
    const next = Object.assign({}, token, {
      monitor_scope: monitorScope,
      permissions: normalizePermissions(token.permissions, migratedPerms),
    });
    delete next.actions;
    return next;
  }

  // 4.0.1 record that had separate `permissions.monitor_read`
  const rawPerms = token.permissions && typeof token.permissions === "object" ? token.permissions : {};
  let monitorScope = MONITOR_SCOPES.includes(token.monitor_scope) ? token.monitor_scope : "public_all";
  if (rawPerms.monitor_read === false) {
    monitorScope = "none";
  }
  return Object.assign({}, token, {
    monitor_scope: monitorScope,
    permissions: normalizePermissions(rawPerms),
  });
}

function normalizePathList(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = String(raw[i] || "").trim();
    if (!item) continue;
    const norm = normalizeRemotePath(item);
    if (norm.ok && !out.includes(norm.path)) {
      out.push(norm.path);
    }
  }
  return out;
}

function normalizeServiceList(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = String(raw[i] || "").trim();
    if (!item) continue;
    const valid = validateSystemdUnit(item);
    if (valid.ok && !out.includes(valid.unit)) {
      out.push(valid.unit);
    }
  }
  return out;
}

function normalizeNodeScope(raw) {
  const mode = raw && ["selected", "groups", "all"].includes(raw.mode) ? raw.mode : "selected";
  const uuids = Array.isArray(raw && raw.uuids)
    ? Array.from(new Set(raw.uuids.map((u) => String(u || "").trim()).filter(Boolean)))
    : [];
  const groups = Array.isArray(raw && raw.groups)
    ? Array.from(new Set(raw.groups.map((g) => String(g || "").trim()).filter(Boolean)))
    : [];
  const include_hidden = Boolean(raw && raw.include_hidden);
  return { mode, uuids, groups, include_hidden };
}

function normalizeNodeOverrides(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return out;
  }
  const keys = Object.keys(raw);
  for (let i = 0; i < keys.length; i += 1) {
    const uuid = String(keys[i] || "").trim();
    const ov = raw[uuid];
    if (!uuid || !ov || typeof ov !== "object") continue;
    const entry = {};
    if (ov.permissions && typeof ov.permissions === "object") {
      entry.permissions = {};
      for (let j = 0; j < OP_CAPABILITIES.length; j += 1) {
        const cap = OP_CAPABILITIES[j];
        if (typeof ov.permissions[cap] === "boolean") {
          entry.permissions[cap] = ov.permissions[cap];
        }
      }
    }
    if (Array.isArray(ov.allowed_paths)) entry.allowed_paths = normalizePathList(ov.allowed_paths);
    if (Array.isArray(ov.denied_paths)) entry.denied_paths = normalizePathList(ov.denied_paths);
    if (Array.isArray(ov.allowed_services)) entry.allowed_services = normalizeServiceList(ov.allowed_services);
    out[uuid] = entry;
  }
  return out;
}

function generatePlaintextToken() {
  const prefix = randomHex(4);
  const secret = randomHex(24);
  const plaintext = `kmcp_${prefix}_${secret}`;
  return {
    plaintext,
    token_prefix: `kmcp_${prefix}`,
    token_hash: sha256Hex(plaintext),
  };
}

function createTokenRecord(input, createdBy, encryptFn) {
  const name = String((input && input.name) || "").trim();
  if (!name || name.length > 128) {
    throw new Error("Token name is required (1-128 chars)");
  }
  const template = input && input.template && TEMPLATES[input.template] ? TEMPLATES[input.template] : null;
  const generated = generatePlaintextToken();

  let expiresAt = null;
  if (input && input.expires_at) {
    const parsed = Date.parse(input.expires_at);
    if (!Number.isFinite(parsed)) {
      throw new Error("Invalid expires_at timestamp");
    }
    expiresAt = new Date(parsed).toISOString();
  } else if (input && typeof input.expires_in_days === "number" && input.expires_in_days > 0) {
    const days = Math.min(3650, Math.max(0.01, input.expires_in_days));
    expiresAt = new Date(Date.now() + days * 86400 * 1000).toISOString();
  } else if (input && typeof input.expires_in_hours === "number" && input.expires_in_hours > 0) {
    const hours = Math.min(3650 * 24, Math.max(0.1, input.expires_in_hours));
    expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  }

  let monitorScope =
    input && MONITOR_SCOPES.includes(input.monitor_scope)
      ? input.monitor_scope
      : (template && template.monitor_scope) || "public_all";
  if (input && input.permissions && input.permissions.monitor_read === false && !input.monitor_scope) {
    monitorScope = "none";
  }

  const record = {
    id: randomId("tok", 6),
    name,
    description: String((input && input.description) || "").trim().slice(0, 500),
    token_prefix: generated.token_prefix,
    token_hash: generated.token_hash,
    token_encrypted: typeof encryptFn === "function" ? encryptFn(generated.plaintext) : null,
    enabled: input && typeof input.enabled === "boolean" ? input.enabled : true,
    revoked_at: null,
    created_at: nowIso(),
    updated_at: nowIso(),
    created_by: createdBy || "admin",
    expires_at: expiresAt,
    last_used_at: null,
    last_used_ip: "",
    use_count: 0,
    monitor_scope: monitorScope,
    node_scope: normalizeNodeScope(input && input.node_scope),
    permissions: normalizePermissions(input && input.permissions, template ? template.permissions : null),
    allowed_paths: normalizePathList(input && input.allowed_paths),
    denied_paths: normalizePathList(input && input.denied_paths),
    allowed_services: normalizeServiceList(input && input.allowed_services),
    node_overrides: normalizeNodeOverrides(input && input.node_overrides),
  };

  return { record, plaintext: generated.plaintext };
}

function updateTokenRecord(existing, patch) {
  const next = Object.assign({}, migrateTokenRecord(existing));
  if (patch.name !== undefined) {
    const name = String(patch.name || "").trim();
    if (!name || name.length > 128) {
      throw new Error("Token name must be 1-128 chars");
    }
    next.name = name;
  }
  if (patch.description !== undefined) {
    next.description = String(patch.description || "").trim().slice(0, 500);
  }
  if (typeof patch.enabled === "boolean") {
    next.enabled = patch.enabled;
  }
  if (patch.expires_at !== undefined) {
    if (patch.expires_at === null || patch.expires_at === "") {
      next.expires_at = null;
    } else {
      const ts = Date.parse(patch.expires_at);
      if (!Number.isFinite(ts)) throw new Error("Invalid expires_at timestamp");
      next.expires_at = new Date(ts).toISOString();
    }
  } else if (typeof patch.expires_in_days === "number") {
    if (patch.expires_in_days <= 0) {
      next.expires_at = null;
    } else {
      next.expires_at = new Date(Date.now() + Math.min(3650, patch.expires_in_days) * 86400 * 1000).toISOString();
    }
  }
  if (patch.monitor_scope !== undefined && MONITOR_SCOPES.includes(patch.monitor_scope)) {
    next.monitor_scope = patch.monitor_scope;
  }
  if (patch.node_scope !== undefined) {
    next.node_scope = normalizeNodeScope(patch.node_scope);
  }
  if (patch.permissions !== undefined) {
    next.permissions = normalizePermissions(patch.permissions, next.permissions);
    if (patch.permissions.monitor_read === false && patch.monitor_scope === undefined) {
      next.monitor_scope = "none";
    }
  }
  if (patch.allowed_paths !== undefined) {
    next.allowed_paths = normalizePathList(patch.allowed_paths);
  }
  if (patch.denied_paths !== undefined) {
    next.denied_paths = normalizePathList(patch.denied_paths);
  }
  if (patch.allowed_services !== undefined) {
    next.allowed_services = normalizeServiceList(patch.allowed_services);
  }
  if (patch.node_overrides !== undefined) {
    next.node_overrides = normalizeNodeOverrides(patch.node_overrides);
  }
  next.updated_at = nowIso();
  return next;
}

function sanitizeTokenForAdmin(rawToken) {
  const token = migrateTokenRecord(rawToken);
  const now = Date.now();
  const expired = Boolean(token.expires_at && Date.parse(token.expires_at) <= now);
  let status = "active";
  if (token.revoked_at) status = "revoked";
  else if (!token.enabled) status = "paused";
  else if (expired) status = "expired";

  return {
    id: token.id,
    name: token.name,
    description: token.description || "",
    token_prefix: token.token_prefix,
    can_reveal: Boolean(token.token_encrypted),
    status,
    enabled: token.enabled,
    revoked_at: token.revoked_at,
    created_at: token.created_at,
    updated_at: token.updated_at,
    created_by: token.created_by,
    expires_at: token.expires_at,
    last_used_at: token.last_used_at,
    last_used_ip: token.last_used_ip || "",
    use_count: token.use_count || 0,
    monitor_scope: token.monitor_scope || "public_all",
    node_scope: token.node_scope,
    permissions: token.permissions,
    allowed_paths: token.allowed_paths || [],
    denied_paths: token.denied_paths || [],
    allowed_services: token.allowed_services || [],
    node_overrides: token.node_overrides || {},
  };
}

function authenticateToken(store, rawToken, remoteIp) {
  const settings = store.getSettings();
  if (!settings.enabled) {
    return { ok: false, status: 503, code: "MCP_DISABLED", error: "Komari MCP is globally disabled by administrator" };
  }
  if (store.corrupted) {
    return { ok: false, status: 503, code: "STORE_CORRUPTED", error: store.corruptionError };
  }
  if (!rawToken || typeof rawToken !== "string" || !rawToken.startsWith("kmcp_")) {
    return { ok: false, status: 401, code: "UNAUTHORIZED", error: "Missing or invalid MCP bearer token" };
  }
  const candidateHash = sha256Hex(rawToken);
  const tokens = store.listTokens();
  let matched = null;
  for (let i = 0; i < tokens.length; i += 1) {
    if (timingSafeEqualStr(tokens[i].token_hash, candidateHash)) {
      matched = tokens[i];
      break;
    }
  }
  if (!matched) {
    return { ok: false, status: 401, code: "UNAUTHORIZED", error: "Invalid MCP bearer token" };
  }
  if (matched.revoked_at) {
    return { ok: false, status: 401, code: "TOKEN_REVOKED", error: "MCP token has been revoked" };
  }
  if (!matched.enabled) {
    return { ok: false, status: 403, code: "TOKEN_PAUSED", error: "MCP token is paused" };
  }
  if (matched.expires_at && Date.parse(matched.expires_at) <= Date.now()) {
    return { ok: false, status: 401, code: "TOKEN_EXPIRED", error: "MCP token has expired" };
  }
  store.touchTokenUsage(matched.id, remoteIp);
  return { ok: true, token: migrateTokenRecord(matched) };
}

function isTokenStillActive(store, tokenId) {
  const settings = store.getSettings();
  if (!settings.enabled || store.corrupted) {
    return { ok: false, reason: "Komari MCP is disabled or unavailable" };
  }
  const token = store.getTokenById(tokenId);
  if (!token) {
    return { ok: false, reason: "Token no longer exists" };
  }
  if (token.revoked_at) {
    return { ok: false, reason: "Token has been revoked" };
  }
  if (!token.enabled) {
    return { ok: false, reason: "Token is paused" };
  }
  if (token.expires_at && Date.parse(token.expires_at) <= Date.now()) {
    return { ok: false, reason: "Token has expired" };
  }
  return { ok: true, token: migrateTokenRecord(token) };
}

function isNodeOperable(token, node) {
  if (!token || !node || !node.uuid) {
    return false;
  }
  const scope = token.node_scope || { mode: "selected", uuids: [], groups: [], include_hidden: false };
  if (node.hidden && !scope.include_hidden) {
    return false;
  }
  if (scope.mode === "all") {
    return true;
  }
  if (scope.mode === "groups") {
    const groups = Array.isArray(scope.groups) ? scope.groups : [];
    const nodeGroup = String(node.group || "").trim();
    if (nodeGroup && groups.includes(nodeGroup)) {
      return true;
    }
    return Array.isArray(scope.uuids) && scope.uuids.includes(node.uuid);
  }
  return Array.isArray(scope.uuids) && scope.uuids.includes(node.uuid);
}

function isNodeMonitorVisible(token, node) {
  if (!token || !node || !node.uuid) {
    return false;
  }
  if (token.monitor_scope === "none") {
    return false;
  }
  const scope = token.node_scope || { mode: "selected", uuids: [], groups: [], include_hidden: false };
  if (node.hidden && !scope.include_hidden) {
    return false;
  }
  if (token.monitor_scope === "operable_only") {
    return isNodeOperable(token, node);
  }
  if (node.hidden) {
    return isNodeOperable(token, node);
  }
  return true;
}

function sanitizeNodeForMcp(node) {
  if (!node || typeof node !== "object") return null;
  const clone = Object.assign({}, node);
  delete clone.token;
  return clone;
}

function filterMonitorVisibleNodes(token, allNodesMap) {
  const visible = {};
  if (!allNodesMap || typeof allNodesMap !== "object") {
    return visible;
  }
  const uuids = Object.keys(allNodesMap);
  for (let i = 0; i < uuids.length; i += 1) {
    const uuid = uuids[i];
    const node = allNodesMap[uuid];
    if (!node || typeof node !== "object") continue;
    const withUuid = node.uuid ? node : Object.assign({ uuid }, node);
    if (isNodeMonitorVisible(token, withUuid)) {
      const sanitized = sanitizeNodeForMcp(withUuid);
      sanitized.can_operate = isNodeOperable(token, withUuid);
      visible[uuid] = sanitized;
    }
  }
  return visible;
}

function filterOperableNodes(token, allNodesMap) {
  const operable = {};
  if (!allNodesMap || typeof allNodesMap !== "object") {
    return operable;
  }
  const uuids = Object.keys(allNodesMap);
  for (let i = 0; i < uuids.length; i += 1) {
    const uuid = uuids[i];
    const node = allNodesMap[uuid];
    if (!node || typeof node !== "object") continue;
    const withUuid = node.uuid ? node : Object.assign({ uuid }, node);
    if (isNodeOperable(token, withUuid)) {
      const sanitized = sanitizeNodeForMcp(withUuid);
      sanitized.can_operate = true;
      operable[uuid] = sanitized;
    }
  }
  return operable;
}

function evaluateSingleNode(rawToken, node, capability, opts) {
  const token = migrateTokenRecord(rawToken);
  const tokLabel = `令牌 "${token.name}"`;
  const adminHint = `请在 Komari 后台 → MCP 授权 → 令牌与权限 → 编辑${tokLabel}调整对应权限。`;

  if (!ALL_CAPABILITIES.includes(capability)) {
    return { allowed: false, decision: "deny", reason: `未知能力类别: ${capability}` };
  }
  if (!node || !node.uuid) {
    return { allowed: false, decision: "deny", reason: "目标节点不存在或已离线删除" };
  }

  const nodeLabel = node.name && node.name !== node.uuid ? `${node.name} (${node.uuid})` : node.uuid;

  if (capability === "monitor_read") {
    if (token.monitor_scope === "none") {
      return {
        allowed: false,
        decision: "deny",
        reason: `${tokLabel}已关闭监控查询权限（monitor_scope=none）。如需查看节点状态，${adminHint}`,
      };
    }
    if (!isNodeMonitorVisible(token, node)) {
      const extra = node.hidden ? "（该节点为隐藏节点，当前令牌未勾选「包含隐藏节点」）" : `（当前监控范围仅限已勾选的可操作节点）`;
      return {
        allowed: false,
        decision: "deny",
        reason: `节点 ${nodeLabel} 不在${tokLabel}的监控可见范围内${extra}。如需查看，${adminHint}`,
      };
    }
    return { allowed: true, decision: "allow", reason: `Visible via monitor_scope=${token.monitor_scope}` };
  }

  // Active operations strictly check operable node list!
  if (!isNodeOperable(token, node)) {
    const extra = node.hidden ? "（且该节点为隐藏节点）" : "";
    return {
      allowed: false,
      decision: "deny",
      reason: `节点 ${nodeLabel} 未在${tokLabel}的「可操作节点」范围内${extra}，当前仅限只读监控或无权访问。如需对该节点执行操作，${adminHint}`,
    };
  }

  const override = (token.node_overrides && token.node_overrides[node.uuid]) || null;
  const baseAllowed = Boolean(token.permissions && token.permissions[capability]);
  const hasOverride = override && override.permissions && typeof override.permissions[capability] === "boolean";
  const allowed = hasOverride ? override.permissions[capability] : baseAllowed;

  if (!allowed) {
    const capName = CAPABILITY_LABELS[capability] || capability;
    return {
      allowed: false,
      decision: "deny",
      reason: `${tokLabel}未开启「${capName}」(${capability}) 权限${hasOverride ? "（单节点覆盖规则）" : ""}。如需执行此操作，${adminHint}`,
    };
  }

  if (capability === "server_exec" && opts && opts.service) {
    const valid = validateSystemdUnit(opts.service);
    if (!valid.ok) {
      return { allowed: false, decision: "deny", reason: valid.error };
    }
    const allowedServices =
      override && Array.isArray(override.allowed_services) && override.allowed_services.length > 0
        ? override.allowed_services
        : token.allowed_services || [];
    if (allowedServices.length > 0 && !allowedServices.includes(valid.unit)) {
      return {
        allowed: false,
        decision: "deny",
        reason: `服务 "${valid.unit}" 不在${tokLabel}允许的 Systemd 服务白名单内（当前允许: ${allowedServices.join(", ")}）。如需操作该服务，${adminHint}`,
      };
    }
  }

  const pathsToCheck = [];
  if (opts && opts.path) pathsToCheck.push(opts.path);
  if (opts && Array.isArray(opts.paths)) {
    for (let i = 0; i < opts.paths.length; i += 1) {
      if (opts.paths[i]) pathsToCheck.push(opts.paths[i]);
    }
  }
  if ((capability === "file_read" || capability === "file_write") && pathsToCheck.length > 0) {
    const deniedPaths = []
      .concat(token.denied_paths || [])
      .concat((override && override.denied_paths) || []);
    const allowedPaths =
      override && Array.isArray(override.allowed_paths) && override.allowed_paths.length > 0
        ? override.allowed_paths
        : token.allowed_paths || [];

    for (let i = 0; i < pathsToCheck.length; i += 1) {
      const norm = normalizeRemotePath(pathsToCheck[i]);
      if (!norm.ok) {
        return { allowed: false, decision: "deny", reason: norm.error };
      }
      for (let j = 0; j < deniedPaths.length; j += 1) {
        if (isPathWithinPrefix(norm.path, deniedPaths[j])) {
          return {
            allowed: false,
            decision: "deny",
            reason: `路径 "${norm.path}" 命中了${tokLabel}的禁止路径前缀（${deniedPaths[j]}）。如需放行，${adminHint}`,
          };
        }
      }
      if (allowedPaths.length > 0) {
        let matched = false;
        for (let j = 0; j < allowedPaths.length; j += 1) {
          if (isPathWithinPrefix(norm.path, allowedPaths[j])) {
            matched = true;
            break;
          }
        }
        if (!matched) {
          return {
            allowed: false,
            decision: "deny",
            reason: `路径 "${norm.path}" 不在${tokLabel}允许的路径前缀范围内（当前允许: ${allowedPaths.join(", ")}）。如需访问该目录，${adminHint}`,
          };
        }
      }
    }
  }

  return {
    allowed: true,
    decision: "allow",
    reason: `Allowed by ${hasOverride ? "node override" : "token permissions"}`,
  };
}

function evaluateBatch(rawToken, allNodesMap, uuids, capability, opts) {
  const token = migrateTokenRecord(rawToken);
  if (!Array.isArray(uuids) || uuids.length === 0) {
    return { allowed: false, decision: "deny", reason: "At least one target node UUID is required", results: [] };
  }
  const uniqueUuids = Array.from(new Set(uuids.map((u) => String(u || "").trim()).filter(Boolean)));
  if (uniqueUuids.length === 0) {
    return { allowed: false, decision: "deny", reason: "No valid target node UUIDs provided", results: [] };
  }

  let allAllowed = true;
  let primaryReason = "Allowed";
  const results = [];
  const deniedNodes = [];
  const resolvedNodes = [];

  for (let i = 0; i < uniqueUuids.length; i += 1) {
    const uuid = uniqueUuids[i];
    const node = allNodesMap && allNodesMap[uuid] ? Object.assign({ uuid }, allNodesMap[uuid]) : null;
    const res = evaluateSingleNode(token, node, capability, opts);
    results.push({
      uuid,
      name: node ? node.name || uuid : uuid,
      decision: res.decision,
      reason: res.reason,
    });
    if (res.allowed && node) {
      const sanitized = sanitizeNodeForMcp(node);
      sanitized.can_operate = isNodeOperable(token, node);
      resolvedNodes.push(sanitized);
    }
    if (!res.allowed) {
      if (allAllowed) primaryReason = res.reason;
      allAllowed = false;
      deniedNodes.push(uuid);
    }
  }

  return {
    allowed: allAllowed,
    decision: allAllowed ? "allow" : "deny",
    reason: primaryReason,
    uuids: uniqueUuids,
    nodes: resolvedNodes,
    denied_nodes: deniedNodes,
    results,
  };
}

function tokenHasCapability(rawToken, capability) {
  const token = migrateTokenRecord(rawToken);
  if (!token) return false;
  if (capability === "monitor_read") {
    return token.monitor_scope !== "none";
  }
  if (token.permissions && token.permissions[capability] === true) return true;
  if (token.node_overrides) {
    const keys = Object.keys(token.node_overrides);
    for (let i = 0; i < keys.length; i += 1) {
      const ov = token.node_overrides[keys[i]];
      if (ov && ov.permissions && ov.permissions[capability] === true) return true;
    }
  }
  return false;
}

module.exports = {
  OP_CAPABILITIES,
  ALL_CAPABILITIES,
  CAPABILITY_LABELS,
  MONITOR_SCOPES,
  TEMPLATES,
  defaultPermissions,
  migrateTokenRecord,
  generatePlaintextToken,
  createTokenRecord,
  updateTokenRecord,
  sanitizeTokenForAdmin,
  authenticateToken,
  isTokenStillActive,
  isNodeOperable,
  isNodeMonitorVisible,
  sanitizeNodeForMcp,
  filterMonitorVisibleNodes,
  filterOperableNodes,
  evaluateSingleNode,
  evaluateBatch,
  tokenHasCapability,
};
