"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { randomId, concatBytes, nowIso } = require("./utils");
const { migrateTokenRecord } = require("./policy");

const STATE_VERSION = 2;
const STATE_FILENAME = "komari-mcp-state.json";
const VAULT_KEY_FILENAME = "komari-mcp-vault.key";
const TWO_FA_UNLOCK_TTL_MS = 5 * 60 * 1000; // 5 minutes
const TWO_FA_FAIL_WINDOW_MS = 5 * 60 * 1000;
const TWO_FA_MAX_FAILS = 10;

const DEFAULT_SETTINGS = {
  enabled: true,
  public_base_url: "",
  internal_base_url: "http://127.0.0.1:25774",
  internal_api_key: "",
  default_transfer_ttl_seconds: 300,
  transfer_chunk_bytes: 4 * 1024 * 1024, // 4 MiB raw (~5.33 MiB base64, safely under 32 MiB limit)
  max_audit_entries: 2000,
  max_task_entries: 1000,
  rate_limit_per_minute: 240,
};

function createEmptyState() {
  return {
    version: STATE_VERSION,
    policy_version: 1,
    settings: Object.assign({}, DEFAULT_SETTINGS),
    tokens: [],
    tasks: [],
    audit: [],
  };
}

class StateStore {
  constructor(storageDir) {
    this.storageDir =
      storageDir ||
      (typeof globalThis.__storageDir__ === "string" && globalThis.__storageDir__) ||
      path.join(__dirname, "..", ".data");
    this.statePath = path.join(this.storageDir, STATE_FILENAME);
    this.vaultKeyPath = path.join(this.storageDir, VAULT_KEY_FILENAME);
    this.vaultKeyBuf = null;
    this.state = createEmptyState();
    this.corrupted = false;
    this.corruptionError = "";

    // Ephemeral runtime state (cleared on unload/restart, re-verified against persisted tokens on every step)
    this.transfers = new Map(); // ticketId -> transferTicket
    this.uploadSessions = new Map(); // sessionId -> uploadSessionState
    this.rateWindows = new Map(); // tokenId -> number[] timestamps (ms)
    this.twoFaUnlocks = new Map(); // sessionKey -> { user_uuid, unlocked_at_ms, expires_at_ms }
    this.twoFaFailWindows = new Map(); // userUuid -> number[] failure timestamps (ms)
  }

  ensureVaultKey() {
    if (this.vaultKeyBuf && this.vaultKeyBuf.length === 32) {
      return this.vaultKeyBuf;
    }
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
    if (fs.existsSync(this.vaultKeyPath)) {
      const hex = String(fs.readFileSync(this.vaultKeyPath, "utf8") || "").trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) {
        this.vaultKeyBuf = Buffer.from(hex, "hex");
        return this.vaultKeyBuf;
      }
    }
    const generated = crypto.randomBytes(32);
    const hex = generated.toString("hex");
    const tmpPath = path.join(this.storageDir, `${VAULT_KEY_FILENAME}.tmp.${randomId("", 4)}`);
    fs.writeFileSync(tmpPath, `${hex}\n`, "utf8");
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch (_chmodErr) {
      // Best-effort permission hardening
    }
    try {
      fs.renameSync(tmpPath, this.vaultKeyPath);
    } catch (_renameErr) {
      fs.writeFileSync(this.vaultKeyPath, `${hex}\n`, "utf8");
      try {
        fs.unlinkSync(tmpPath);
      } catch (_unlinkErr) {
        // ignore
      }
    }
    try {
      fs.chmodSync(this.vaultKeyPath, 0o600);
    } catch (_chmodErr) {
      // ignore
    }
    this.vaultKeyBuf = generated;
    return this.vaultKeyBuf;
  }

  encryptSecret(plaintext) {
    if (typeof plaintext !== "string" || !plaintext) {
      return null;
    }
    const key = this.ensureVaultKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const enc = concatBytes([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
    const tag = cipher.getAuthTag();
    const envelope = `v1:${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
    // Self-verify roundtrip immediately so runtime crypto quirks can never silently persist corrupt ciphertext
    if (this.decryptSecret(envelope) !== plaintext) {
      throw new Error("Vault encryption self-check failed");
    }
    return envelope;
  }

  decryptSecret(envelope) {
    if (typeof envelope !== "string" || !envelope.startsWith("v1:")) {
      return null;
    }
    const parts = envelope.split(":");
    if (parts.length !== 4) {
      return null;
    }
    try {
      const iv = Buffer.from(parts[1], "hex");
      const tag = Buffer.from(parts[2], "hex");
      const ciphertext = Buffer.from(parts[3], "hex");
      if (iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
        return null;
      }
      const key = this.ensureVaultKey();
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAuthTag(tag);
      const plain = concatBytes([decipher.update(ciphertext), decipher.final()]);
      return plain.toString("utf8");
    } catch (_err) {
      return null;
    }
  }

  getTwoFactorUnlock(sessionKey) {
    if (!sessionKey) {
      return { unlocked: false, expires_at: null, remaining_seconds: 0, unlock_ttl_seconds: Math.floor(TWO_FA_UNLOCK_TTL_MS / 1000) };
    }
    const entry = this.twoFaUnlocks.get(sessionKey);
    const now = Date.now();
    if (!entry || entry.expires_at_ms <= now) {
      if (entry) this.twoFaUnlocks.delete(sessionKey);
      return { unlocked: false, expires_at: null, remaining_seconds: 0, unlock_ttl_seconds: Math.floor(TWO_FA_UNLOCK_TTL_MS / 1000) };
    }
    return {
      unlocked: true,
      expires_at: new Date(entry.expires_at_ms).toISOString(),
      remaining_seconds: Math.max(1, Math.ceil((entry.expires_at_ms - now) / 1000)),
      unlock_ttl_seconds: Math.floor(TWO_FA_UNLOCK_TTL_MS / 1000),
    };
  }

  grantTwoFactorUnlock(sessionKey, userUuid, ttlMs) {
    const duration = typeof ttlMs === "number" && ttlMs > 0 ? ttlMs : TWO_FA_UNLOCK_TTL_MS;
    const now = Date.now();
    const expiresAtMs = now + duration;
    this.twoFaUnlocks.set(sessionKey, {
      user_uuid: userUuid || "admin",
      unlocked_at_ms: now,
      expires_at_ms: expiresAtMs,
    });
    this.clearTwoFactorFailures(userUuid);
    return this.getTwoFactorUnlock(sessionKey);
  }

  revokeTwoFactorUnlock(sessionKey) {
    if (sessionKey) {
      this.twoFaUnlocks.delete(sessionKey);
    }
    return { unlocked: false, expires_at: null, remaining_seconds: 0, unlock_ttl_seconds: Math.floor(TWO_FA_UNLOCK_TTL_MS / 1000) };
  }

  checkTwoFactorRateLimit(userUuid) {
    const key = String(userUuid || "admin");
    const now = Date.now();
    const cutoff = now - TWO_FA_FAIL_WINDOW_MS;
    let bucket = this.twoFaFailWindows.get(key) || [];
    bucket = bucket.filter((ts) => ts >= cutoff);
    this.twoFaFailWindows.set(key, bucket);
    if (bucket.length >= TWO_FA_MAX_FAILS) {
      const retryAfter = Math.max(1, Math.ceil((bucket[0] + TWO_FA_FAIL_WINDOW_MS - now) / 1000));
      return { allowed: false, retry_after_seconds: retryAfter };
    }
    return { allowed: true, remaining: TWO_FA_MAX_FAILS - bucket.length };
  }

  recordTwoFactorFailure(userUuid) {
    const key = String(userUuid || "admin");
    const now = Date.now();
    const cutoff = now - TWO_FA_FAIL_WINDOW_MS;
    const bucket = (this.twoFaFailWindows.get(key) || []).filter((ts) => ts >= cutoff);
    bucket.push(now);
    this.twoFaFailWindows.set(key, bucket);
  }

  clearTwoFactorFailures(userUuid) {
    if (userUuid) {
      this.twoFaFailWindows.delete(String(userUuid));
    }
  }

  init(managedConfig) {
    try {
      if (!fs.existsSync(this.storageDir)) {
        fs.mkdirSync(this.storageDir, { recursive: true });
      }
    } catch (err) {
      this.corrupted = true;
      this.corruptionError = `Failed to prepare storage directory: ${err.message}`;
      return;
    }

    if (fs.existsSync(this.statePath)) {
      try {
        const raw = fs.readFileSync(this.statePath, "utf8");
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || (parsed.version !== 1 && parsed.version !== STATE_VERSION)) {
          throw new Error(`Unsupported or invalid state version: ${parsed && parsed.version}`);
        }
        if (!Array.isArray(parsed.tokens)) {
          throw new Error("State file missing required tokens collection");
        }
        const wasLegacy = parsed.version !== STATE_VERSION;
        const migratedTokens = parsed.tokens.map(migrateTokenRecord);
        const rawSettings = parsed.settings && typeof parsed.settings === "object" ? parsed.settings : {};
        this.state = {
          version: STATE_VERSION,
          policy_version: typeof parsed.policy_version === "number" ? parsed.policy_version : 1,
          settings: Object.assign({}, DEFAULT_SETTINGS, {
            enabled: typeof rawSettings.enabled === "boolean" ? rawSettings.enabled : DEFAULT_SETTINGS.enabled,
            public_base_url: typeof rawSettings.public_base_url === "string" ? rawSettings.public_base_url : "",
            internal_base_url:
              typeof rawSettings.internal_base_url === "string" && rawSettings.internal_base_url
                ? rawSettings.internal_base_url
                : DEFAULT_SETTINGS.internal_base_url,
            internal_api_key: typeof rawSettings.internal_api_key === "string" ? rawSettings.internal_api_key : "",
            default_transfer_ttl_seconds:
              typeof rawSettings.default_transfer_ttl_seconds === "number"
                ? rawSettings.default_transfer_ttl_seconds
                : DEFAULT_SETTINGS.default_transfer_ttl_seconds,
            transfer_chunk_bytes:
              typeof rawSettings.transfer_chunk_bytes === "number"
                ? rawSettings.transfer_chunk_bytes
                : DEFAULT_SETTINGS.transfer_chunk_bytes,
            max_audit_entries:
              typeof rawSettings.max_audit_entries === "number"
                ? rawSettings.max_audit_entries
                : DEFAULT_SETTINGS.max_audit_entries,
            max_task_entries:
              typeof rawSettings.max_task_entries === "number"
                ? rawSettings.max_task_entries
                : DEFAULT_SETTINGS.max_task_entries,
            rate_limit_per_minute:
              typeof rawSettings.rate_limit_per_minute === "number"
                ? rawSettings.rate_limit_per_minute
                : DEFAULT_SETTINGS.rate_limit_per_minute,
          }),
          tokens: migratedTokens,
          tasks: Array.isArray(parsed.tasks) ? parsed.tasks : [],
          audit: Array.isArray(parsed.audit) ? parsed.audit : [],
        };
        this.corrupted = false;
        this.corruptionError = "";
        if (wasLegacy) {
          this.save();
        }
      } catch (err) {
        this.corrupted = true;
        this.corruptionError = `State store corrupted (${err.message}); MCP operations paused until repaired`;
        try {
          const backupPath = `${this.statePath}.corrupt.${Date.now()}`;
          fs.writeFileSync(backupPath, fs.readFileSync(this.statePath));
        } catch (_backupErr) {
          // Best-effort backup
        }
        return;
      }
    } else {
      this.state = createEmptyState();
      if (managedConfig && typeof managedConfig === "object") {
        this.applyBootstrapManagedConfig(managedConfig, true);
      }
      this.ensureVaultKey();
      this.save();
      return;
    }

    this.ensureVaultKey();
    if (managedConfig && typeof managedConfig === "object") {
      this.applyBootstrapManagedConfig(managedConfig, false);
    }
    this.prune();
  }

  applyBootstrapManagedConfig(managedConfig, isInitial) {
    const pub = typeof managedConfig.public_base_url === "string" ? managedConfig.public_base_url.trim() : "";
    const internal = typeof managedConfig.internal_base_url === "string" ? managedConfig.internal_base_url.trim() : "";
    let changed = false;
    if (pub && (isInitial || !this.state.settings.public_base_url)) {
      this.state.settings.public_base_url = pub.replace(/\/+$/, "");
      changed = true;
    }
    if (internal && (isInitial || this.state.settings.internal_base_url === DEFAULT_SETTINGS.internal_base_url)) {
      this.state.settings.internal_base_url = internal.replace(/\/+$/, "");
      changed = true;
    }
    if (changed && !isInitial) {
      this.save();
    }
  }

  assertHealthy() {
    if (this.corrupted) {
      const err = new Error(this.corruptionError || "Plugin state store is corrupted");
      err.code = "STORE_CORRUPTED";
      throw err;
    }
  }

  save() {
    this.assertHealthy();
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
    const serialized = JSON.stringify(this.state, null, 2);
    const tmpPath = path.join(this.storageDir, `${STATE_FILENAME}.tmp.${randomId("", 4)}`);
    fs.writeFileSync(tmpPath, serialized, "utf8");
    try {
      fs.renameSync(tmpPath, this.statePath);
    } catch (_renameErr) {
      fs.writeFileSync(this.statePath, serialized, "utf8");
      try {
        fs.unlinkSync(tmpPath);
      } catch (_unlinkErr) {
        // ignore
      }
    }
  }

  getSettings() {
    return Object.assign({}, DEFAULT_SETTINGS, this.state.settings);
  }

  updateSettings(patch) {
    this.assertHealthy();
    const cur = this.getSettings();
    const next = Object.assign({}, cur);

    if (typeof patch.enabled === "boolean") next.enabled = patch.enabled;
    if (typeof patch.public_base_url === "string") {
      next.public_base_url = patch.public_base_url.trim().replace(/\/+$/, "");
    }
    if (typeof patch.internal_base_url === "string") {
      next.internal_base_url = patch.internal_base_url.trim().replace(/\/+$/, "") || DEFAULT_SETTINGS.internal_base_url;
    }
    if (typeof patch.internal_api_key === "string" && patch.internal_api_key !== "__KEEP__") {
      next.internal_api_key = patch.internal_api_key.trim();
    }
    if (typeof patch.default_transfer_ttl_seconds === "number" && Number.isFinite(patch.default_transfer_ttl_seconds)) {
      next.default_transfer_ttl_seconds = Math.max(30, Math.min(3600, Math.floor(patch.default_transfer_ttl_seconds)));
    }
    if (typeof patch.transfer_chunk_bytes === "number" && Number.isFinite(patch.transfer_chunk_bytes)) {
      next.transfer_chunk_bytes = Math.max(256 * 1024, Math.min(16 * 1024 * 1024, Math.floor(patch.transfer_chunk_bytes)));
    }
    if (typeof patch.rate_limit_per_minute === "number" && Number.isFinite(patch.rate_limit_per_minute)) {
      next.rate_limit_per_minute = Math.max(10, Math.min(10000, Math.floor(patch.rate_limit_per_minute)));
    }

    this.state.settings = next;
    this.state.policy_version += 1;
    if (!next.enabled) {
      this.transfers.clear();
    }
    this.save();
    return next;
  }

  bumpPolicyVersion() {
    this.state.policy_version = (this.state.policy_version || 1) + 1;
  }

  getTokenById(id) {
    return this.state.tokens.find((t) => t.id === id) || null;
  }

  listTokens() {
    return this.state.tokens.slice();
  }

  saveToken(tokenObj) {
    this.assertHealthy();
    const idx = this.state.tokens.findIndex((t) => t.id === tokenObj.id);
    if (idx >= 0) {
      this.state.tokens[idx] = tokenObj;
    } else {
      this.state.tokens.unshift(tokenObj);
    }
    this.bumpPolicyVersion();
    this.save();
    return tokenObj;
  }

  deleteToken(id) {
    this.assertHealthy();
    const idx = this.state.tokens.findIndex((t) => t.id === id);
    if (idx < 0) return false;
    this.state.tokens.splice(idx, 1);
    this.revokeEphemeralForToken(id);
    this.bumpPolicyVersion();
    this.save();
    return true;
  }

  revokeEphemeralForToken(tokenId) {
    for (const [ticketId, ticket] of this.transfers.entries()) {
      if (ticket.token_id === tokenId) {
        this.transfers.delete(ticketId);
      }
    }
    for (const [, sess] of this.uploadSessions.entries()) {
      if (sess.token_id === tokenId) {
        sess.revoked = true;
      }
    }
  }

  touchTokenUsage(tokenId, ip) {
    const token = this.getTokenById(tokenId);
    if (!token) return;
    const now = Date.now();
    const lastTs = token.last_used_at ? Date.parse(token.last_used_at) : 0;
    token.last_used_at = new Date(now).toISOString();
    if (ip) token.last_used_ip = ip;
    token.use_count = (token.use_count || 0) + 1;
    if (!lastTs || now - lastTs >= 15000) {
      try {
        this.save();
      } catch (_err) {
        // Non-fatal
      }
    }
  }

  checkRateLimit(tokenId) {
    const limit = this.getSettings().rate_limit_per_minute || 240;
    const now = Date.now();
    const cutoff = now - 60000;
    let bucket = this.rateWindows.get(tokenId);
    if (!bucket) {
      bucket = [];
      this.rateWindows.set(tokenId, bucket);
    }
    while (bucket.length > 0 && bucket[0] < cutoff) {
      bucket.shift();
    }
    if (bucket.length >= limit) {
      return { allowed: false, limit, retry_after_seconds: Math.max(1, Math.ceil((bucket[0] + 60000 - now) / 1000)) };
    }
    bucket.push(now);
    return { allowed: true, limit, remaining: limit - bucket.length };
  }

  recordTaskOwnership(entry) {
    this.assertHealthy();
    const record = {
      task_id: entry.task_id,
      token_id: entry.token_id,
      token_name: entry.token_name || "",
      action: entry.action,
      capability: entry.capability || "server_exec",
      uuids: Array.isArray(entry.uuids) ? entry.uuids.slice() : [],
      command_preview: String(entry.command_preview || "").slice(0, 240),
      created_at: nowIso(),
    };
    this.state.tasks.unshift(record);
    const maxTasks = this.getSettings().max_task_entries || 1000;
    if (this.state.tasks.length > maxTasks) {
      this.state.tasks.length = maxTasks;
    }
    this.save();
    return record;
  }

  getTaskOwnership(taskId) {
    return this.state.tasks.find((t) => t.task_id === taskId) || null;
  }

  listTasksForToken(tokenId, uuid, limit) {
    const max = Math.max(1, Math.min(100, limit || 20));
    const cutoff = Date.now() - 30 * 24 * 3600 * 1000;
    const out = [];
    for (let i = 0; i < this.state.tasks.length; i += 1) {
      const t = this.state.tasks[i];
      if (t.token_id !== tokenId) continue;
      if (Date.parse(t.created_at) < cutoff) continue;
      if (uuid && !t.uuids.includes(uuid)) continue;
      out.push(t);
      if (out.length >= max) break;
    }
    return out;
  }

  addAudit(entry) {
    const record = {
      id: randomId("aud", 6),
      time: nowIso(),
      request_id: entry.request_id || "",
      actor_type: entry.actor_type || "token", // token | admin | system
      actor_id: entry.actor_id || "",
      actor_name: entry.actor_name || "",
      remote_ip: entry.remote_ip || "",
      action: entry.action || "",
      capability: entry.capability || "",
      decision: entry.decision || "info", // executed | deny | error | info
      targets: Array.isArray(entry.targets) ? entry.targets.slice(0, 50) : [],
      summary: String(entry.summary || "").slice(0, 500),
      policy_version: this.state.policy_version || 1,
      task_id: entry.task_id || "",
    };
    this.state.audit.unshift(record);
    const maxAudit = this.getSettings().max_audit_entries || 2000;
    if (this.state.audit.length > maxAudit) {
      this.state.audit.length = maxAudit;
    }
    if (!this.corrupted) {
      try {
        this.save();
      } catch (_err) {
        // Non-fatal
      }
    }
    return record;
  }

  queryAudit({ limit, offset, token_id, decision, action, q }) {
    const lim = Math.max(1, Math.min(200, limit || 50));
    const off = Math.max(0, offset || 0);
    const queryLower = String(q || "").trim().toLowerCase();
    const filtered = this.state.audit.filter((item) => {
      if (token_id && item.actor_id !== token_id) return false;
      if (decision && item.decision !== decision) return false;
      if (action && item.action !== action) return false;
      if (queryLower) {
        const hay = `${item.id} ${item.request_id} ${item.actor_name} ${item.action} ${item.summary} ${item.task_id} ${(item.targets || []).join(" ")}`.toLowerCase();
        if (!hay.includes(queryLower)) return false;
      }
      return true;
    });
    return {
      total: filtered.length,
      offset: off,
      limit: lim,
      items: filtered.slice(off, off + lim),
    };
  }

  prune() {
    const now = Date.now();
    let changed = false;

    const taskCutoff = now - 30 * 24 * 3600 * 1000;
    const beforeTasks = this.state.tasks.length;
    this.state.tasks = this.state.tasks.filter((t) => Date.parse(t.created_at) >= taskCutoff);
    if (this.state.tasks.length !== beforeTasks) {
      changed = true;
    }

    for (const [ticketId, ticket] of this.transfers.entries()) {
      if (ticket.expires_at_ms <= now) {
        this.transfers.delete(ticketId);
      }
    }
    for (const [sessId, sess] of this.uploadSessions.entries()) {
      if (sess.expires_at_ms <= now) {
        this.uploadSessions.delete(sessId);
      }
    }
    for (const [sk, entry] of this.twoFaUnlocks.entries()) {
      if (entry.expires_at_ms <= now) {
        this.twoFaUnlocks.delete(sk);
      }
    }
    const failCutoff = now - TWO_FA_FAIL_WINDOW_MS;
    for (const [uid, list] of this.twoFaFailWindows.entries()) {
      const kept = list.filter((ts) => ts >= failCutoff);
      if (kept.length === 0) this.twoFaFailWindows.delete(uid);
      else this.twoFaFailWindows.set(uid, kept);
    }

    if (changed && !this.corrupted) {
      try {
        this.save();
      } catch (_err) {
        // Best-effort
      }
    }
  }
}

module.exports = {
  StateStore,
  DEFAULT_SETTINGS,
  STATE_VERSION,
  TWO_FA_UNLOCK_TTL_MS,
};
