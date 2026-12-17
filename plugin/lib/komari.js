"use strict";

function makeError(message, code, status, data) {
  const err = new Error(message);
  if (code !== undefined) err.code = code;
  if (status !== undefined) err.status = status;
  if (data !== undefined) err.data = data;
  return err;
}

class KomariBridge {
  constructor(serverModule, store) {
    this.server = serverModule;
    this.store = store;
    this.cachedSettingsKey = "";
    this.cachedSettingsKeyAt = 0;
  }

  async callRpc(method, params) {
    if (params === undefined) {
      return await this.server.call(method);
    }
    return await this.server.call(method, params);
  }

  async getVersion() {
    return await this.callRpc("common:getVersion");
  }

  async getAllNodes() {
    const raw = await this.callRpc("common:getNodes");
    if (!raw || typeof raw !== "object") {
      return {};
    }
    if (Array.isArray(raw)) {
      const map = {};
      for (let i = 0; i < raw.length; i += 1) {
        const item = raw[i];
        if (item && item.uuid) map[item.uuid] = item;
      }
      return map;
    }
    return raw;
  }

  async getNodesLatestStatus(uuids) {
    const params = Array.isArray(uuids) && uuids.length > 0 ? { uuids } : undefined;
    const raw = await this.callRpc("common:getNodesLatestStatus", params);
    return raw && typeof raw === "object" ? raw : {};
  }

  async getNodeRecentStatus(uuid) {
    return await this.callRpc("common:getNodeRecentStatus", { uuid });
  }

  async getRecords(params) {
    return await this.callRpc("common:getRecords", params);
  }

  async execCommand(uuids, command) {
    return await this.callRpc("admin:exec", { clients: uuids, command });
  }

  async getTaskById(taskId) {
    return await this.callRpc("admin:getTaskById", { task_id: taskId });
  }

  async getTaskResultsByTaskId(taskId) {
    const res = await this.callRpc("admin:getTaskResultsByTaskId", { task_id: taskId });
    return Array.isArray(res) ? res : [];
  }

  async getSpecificTaskResult(taskId, uuid) {
    return await this.callRpc("admin:getSpecificTaskResult", { task_id: taskId, uuid });
  }

  async fileListRoots(uuid) {
    return await this.callRpc("admin:fileListRoots", { uuid });
  }

  async fileList(uuid, remotePath) {
    return await this.callRpc("admin:fileList", { uuid, path: remotePath });
  }

  async fileStat(uuid, remotePath) {
    return await this.callRpc("admin:fileStat", { uuid, path: remotePath });
  }

  async fileMkdir(uuid, remotePath, mode) {
    const params = { uuid, path: remotePath };
    if (mode) params.mode = mode;
    return await this.callRpc("admin:fileMkdir", params);
  }

  async fileDelete(uuid, remotePath) {
    return await this.callRpc("admin:fileDelete", { uuid, path: remotePath });
  }

  async fileMove(uuid, source, destination) {
    return await this.callRpc("admin:fileMove", { uuid, source, destination });
  }

  async fileCopy(uuid, source, destination) {
    return await this.callRpc("admin:fileCopy", { uuid, source, destination });
  }

  async fileChmod(uuid, remotePath, mode) {
    return await this.callRpc("admin:fileChmod", { uuid, path: remotePath, mode });
  }

  async fileChown(uuid, remotePath, opts) {
    const params = { uuid, path: remotePath };
    if (opts.uid !== undefined && opts.uid !== null) params.uid = opts.uid;
    if (opts.gid !== undefined && opts.gid !== null) params.gid = opts.gid;
    if (opts.owner) params.owner = opts.owner;
    if (opts.group) params.group = opts.group;
    return await this.callRpc("admin:fileChown", params);
  }

  async fileSearch(uuid, remotePath, query, content) {
    return await this.callRpc("admin:fileSearch", {
      uuid,
      path: remotePath,
      query,
      content: Boolean(content),
    });
  }

  async sendNotification(eventTitle, message, uuids) {
    try {
      await this.callRpc("admin:sendNotification", {
        event: {
          event: eventTitle || "Komari MCP Approval",
          message: String(message || ""),
          emoji: "",
          time: new Date().toISOString(),
          clients: Array.isArray(uuids) ? uuids.map((uuid) => ({ uuid })) : [],
        },
      });
      return true;
    } catch (_err) {
      return false;
    }
  }

  // --- Internal Server-Side Loopback for Native File Transfer ---
  // Strictly server-side: never returns or logs Komari's admin API key.

  async resolveInternalTransferAuth(forceRefresh) {
    const settings = this.store.getSettings();
    const baseUrl = String(settings.internal_base_url || "http://127.0.0.1:25774").replace(/\/+$/, "");

    if (settings.internal_api_key && settings.internal_api_key.length >= 12) {
      return { baseUrl, apiKey: settings.internal_api_key, source: "plugin_settings" };
    }

    const now = Date.now();
    if (!forceRefresh && this.cachedSettingsKey && now - this.cachedSettingsKeyAt < 30000) {
      return { baseUrl, apiKey: this.cachedSettingsKey, source: "komari_settings" };
    }

    try {
      const komariSettings = await this.callRpc("admin:getSettings");
      const key =
        komariSettings && typeof komariSettings.api_key === "string" ? komariSettings.api_key.trim() : "";
      if (key.length >= 12) {
        this.cachedSettingsKey = key;
        this.cachedSettingsKeyAt = now;
        return { baseUrl, apiKey: key, source: "komari_settings" };
      }
    } catch (_err) {
      // Fall through to missing key error below
    }

    return { baseUrl, apiKey: "", source: "none" };
  }

  async requireInternalTransferAuth() {
    const auth = await this.resolveInternalTransferAuth(false);
    if (!auth.apiKey) {
      throw makeError(
        "File content transfer requires Komari API Key to be enabled in Komari Settings (or set in MCP Auth -> Settings -> Internal API Key). The key stays strictly inside the server.",
        "TRANSFER_AUTH_UNCONFIGURED",
        503
      );
    }
    return auth;
  }

  async testTransferLoopback() {
    const auth = await this.resolveInternalTransferAuth(true);
    const result = {
      internal_base_url: auth.baseUrl,
      key_source: auth.source,
      key_configured: Boolean(auth.apiKey),
      ping_ok: false,
      auth_ok: false,
      error: "",
    };
    try {
      const pingResp = await fetch(`${auth.baseUrl}/ping`, { method: "GET" });
      const pingText = await pingResp.text();
      result.ping_ok = pingResp.ok && pingText.trim() === "pong";
      if (!result.ping_ok) {
        result.error = `Loopback /ping returned HTTP ${pingResp.status}`;
        return result;
      }
    } catch (err) {
      result.error = `Cannot reach internal_base_url (${auth.baseUrl}): ${err.message}`;
      return result;
    }

    if (!auth.apiKey) {
      result.error = "No Komari API Key configured (enable API Key in Komari General Settings or set internal_api_key)";
      return result;
    }

    try {
      const checkResp = await fetch(`${auth.baseUrl}/api/admin/settings/`, {
        method: "GET",
        headers: { Authorization: `Bearer ${auth.apiKey}` },
      });
      result.auth_ok = checkResp.ok;
      if (!checkResp.ok) {
        result.error = `Loopback admin auth returned HTTP ${checkResp.status}`;
      }
    } catch (err) {
      result.error = `Loopback auth probe failed: ${err.message}`;
    }
    return result;
  }

  async internalFetch(pathAndQuery, options) {
    const auth = await this.requireInternalTransferAuth();
    const url = `${auth.baseUrl}${pathAndQuery}`;
    const headers = Object.assign({}, (options && options.headers) || {}, {
      Authorization: `Bearer ${auth.apiKey}`,
    });
    const fetchOpts = {
      method: (options && options.method) || "GET",
      headers,
    };
    if (options && options.body !== undefined) {
      fetchOpts.body = options.body;
    }
    let resp = await fetch(url, fetchOpts);
    if (resp.status === 401 && auth.source === "komari_settings") {
      // Komari API key might have been rotated; refresh once and retry
      const refreshed = await this.resolveInternalTransferAuth(true);
      if (refreshed.apiKey && refreshed.apiKey !== auth.apiKey) {
        headers.Authorization = `Bearer ${refreshed.apiKey}`;
        resp = await fetch(url, fetchOpts);
      }
    }
    return resp;
  }

  async parseEnvelopeError(resp, fallbackMsg) {
    let text = "";
    try {
      text = await resp.text();
    } catch (_err) {
      // ignore
    }
    let message = fallbackMsg || `Upstream file transfer failed (HTTP ${resp.status})`;
    if (text) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed.message === "string" && parsed.message) {
          message = parsed.message;
        } else if (parsed && typeof parsed.error === "string" && parsed.error) {
          message = parsed.error;
        }
      } catch (_parseErr) {
        message = text.slice(0, 300);
      }
    }
    throw makeError(message, "UPSTREAM_TRANSFER_ERROR", resp.status);
  }

  async downloadHead(uuid, remotePath) {
    const qs = `path=${encodeURIComponent(remotePath)}`;
    const resp = await this.internalFetch(`/api/admin/client/${encodeURIComponent(uuid)}/file/download?${qs}`, {
      method: "HEAD",
    });
    if (!resp.ok) {
      await this.parseEnvelopeError(resp, `Failed to HEAD remote file (HTTP ${resp.status})`);
    }
    return {
      status: resp.status,
      etag: resp.headers.get("etag") || "",
      contentLength: Number(resp.headers.get("content-length") || "0"),
      contentType: resp.headers.get("content-type") || "application/octet-stream",
      lastModified: resp.headers.get("last-modified") || "",
      transferChunkSize: Number(resp.headers.get("x-komari-transfer-chunk-size") || "0"),
    };
  }

  async downloadRange(uuid, remotePath, start, end, ifRangeEtag) {
    const qs = `path=${encodeURIComponent(remotePath)}`;
    const headers = {};
    if (typeof start === "number" && typeof end === "number" && end >= start) {
      headers.Range = `bytes=${start}-${end}`;
    }
    if (ifRangeEtag) {
      headers["If-Range"] = ifRangeEtag;
    }
    const resp = await this.internalFetch(`/api/admin/client/${encodeURIComponent(uuid)}/file/download?${qs}`, {
      method: "GET",
      headers,
    });
    if (!resp.ok && resp.status !== 206) {
      await this.parseEnvelopeError(resp, `Failed to download range (HTTP ${resp.status})`);
    }
    const ab = await resp.arrayBuffer();
    return {
      status: resp.status,
      etag: resp.headers.get("etag") || "",
      contentRange: resp.headers.get("content-range") || "",
      contentType: resp.headers.get("content-type") || "application/octet-stream",
      bytes: new Uint8Array(ab),
    };
  }

  async uploadInit(uuid, remotePath, size, chunkSize) {
    const resp = await this.internalFetch(
      `/api/admin/client/${encodeURIComponent(uuid)}/file/upload?operation=init`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          path: remotePath,
          size,
          chunk_size: chunkSize,
        }),
      }
    );
    if (!resp.ok) {
      await this.parseEnvelopeError(resp, `Failed to init remote upload (HTTP ${resp.status})`);
    }
    const envelope = await resp.json();
    return (envelope && envelope.data) || envelope;
  }

  async uploadChunk(uuid, uploadId, chunkIndex, chunkBytes) {
    const bytes = chunkBytes instanceof Uint8Array ? chunkBytes : new Uint8Array(chunkBytes);
    const qs = `operation=chunk&upload_id=${encodeURIComponent(uploadId)}&chunk_index=${encodeURIComponent(String(chunkIndex))}`;
    const resp = await this.internalFetch(
      `/api/admin/client/${encodeURIComponent(uuid)}/file/upload?${qs}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Komari-Upload-ID": uploadId,
          "X-Komari-Chunk-Index": String(chunkIndex),
        },
        body: bytes,
      }
    );
    if (!resp.ok) {
      await this.parseEnvelopeError(resp, `Failed to upload chunk ${chunkIndex} (HTTP ${resp.status})`);
    }
    const envelope = await resp.json();
    return (envelope && envelope.data) || envelope;
  }

  async uploadMerge(uuid, uploadId) {
    const resp = await this.internalFetch(
      `/api/admin/client/${encodeURIComponent(uuid)}/file/upload?operation=merge`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ upload_id: uploadId }),
      }
    );
    if (!resp.ok) {
      await this.parseEnvelopeError(resp, `Failed to merge remote upload (HTTP ${resp.status})`);
    }
    const envelope = await resp.json();
    return (envelope && envelope.data) || envelope;
  }

  async uploadCancel(uuid, uploadId) {
    const resp = await this.internalFetch(
      `/api/admin/client/${encodeURIComponent(uuid)}/file/upload?operation=cancel&upload_id=${encodeURIComponent(uploadId)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ upload_id: uploadId }),
      }
    );
    if (!resp.ok) {
      // Cancel is best-effort on already-closed sessions
      return { cancelled: false, status: resp.status };
    }
    const envelope = await resp.json();
    return (envelope && envelope.data) || { cancelled: true };
  }
}

module.exports = {
  KomariBridge,
  makeError,
};
