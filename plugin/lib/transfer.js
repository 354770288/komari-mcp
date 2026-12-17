"use strict";

const crypto = require("crypto");
const {
  randomId,
  sha256Hex,
  getHeader,
  parseQuery,
  parseJsonBody,
  sendJson,
  normalizeRemotePath,
  isRootRemotePath,
  remoteBasename,
  inferPublicBaseUrl,
  clampInt,
  nowIso,
} = require("./utils");
const { isTokenStillActive, evaluateSingleNode } = require("./policy");

const MAX_UPLOAD_SIZE = 8 * 1024 * 1024 * 1024; // 8 GiB (Komari 1.6.2 transfer.go MaxUploadSize)
const MIN_CHUNK_BYTES = 256 * 1024; // 256 KiB
const MAX_CHUNK_BYTES = 16 * 1024 * 1024; // 16 MiB raw (~21.3 MiB base64, safely under 32 MiB body cap)
const MAX_SINGLE_SHOT_BYTES = 16 * 1024 * 1024; // 16 MiB single-shot limit

function parseSingleByteRange(header, totalSize) {
  if (!header || totalSize <= 0) return null;
  const trimmed = header.trim();
  if (!trimmed.toLowerCase().startsWith("bytes=")) return null;
  const spec = trimmed.slice(6).trim();
  if (!spec || spec.includes(",")) return null;
  const parts = spec.split("-");
  if (parts.length !== 2) return null;
  const a = parts[0].trim();
  const b = parts[1].trim();
  if (!a) {
    const suffix = Number(b);
    if (!Number.isInteger(suffix) || suffix <= 0) return null;
    const len = Math.min(suffix, totalSize);
    return { start: totalSize - len, end: totalSize - 1 };
  }
  const start = Number(a);
  if (!Number.isInteger(start) || start < 0 || start >= totalSize) return null;
  let end = totalSize - 1;
  if (b !== "") {
    end = Number(b);
    if (!Number.isInteger(end) || end < start) return null;
    if (end >= totalSize) end = totalSize - 1;
  }
  return { start, end };
}

class TransferManager {
  constructor(store, komari) {
    this.store = store;
    this.komari = komari;
  }

  mintDownloadTicket(token, uuid, remotePath, opts, baseUrl) {
    const norm = normalizeRemotePath(remotePath);
    if (!norm.ok) throw new Error(norm.error);
    const settings = this.store.getSettings();
    const ttlSeconds = clampInt(
      opts && opts.ttl_seconds,
      30,
      3600,
      settings.default_transfer_ttl_seconds || 300
    );
    const singleUse = opts && typeof opts.single_use === "boolean" ? opts.single_use : false;
    const id = randomId("dl", 16);
    const now = Date.now();
    const expiresAtMs = now + ttlSeconds * 1000;
    const ticket = {
      id,
      direction: "download",
      token_id: token.id,
      token_name: token.name,
      uuid,
      path: norm.path,
      single_use: singleUse,
      consumed: false,
      created_at: new Date(now).toISOString(),
      expires_at: new Date(expiresAtMs).toISOString(),
      expires_at_ms: expiresAtMs,
    };
    this.store.transfers.set(id, ticket);

    const url = `${baseUrl}/mcp/transfer/download/${id}`;
    return {
      ticket_id: id,
      direction: "download",
      method: "GET",
      url,
      uuid,
      path: norm.path,
      expires_at: ticket.expires_at,
      ttl_seconds: ttlSeconds,
      supports_range: true,
      curl_example: `curl -fL -o "${remoteBasename(norm.path) || "download.bin"}" "${url}"`,
    };
  }

  mintUploadTicket(token, uuid, remotePath, opts, baseUrl) {
    const norm = normalizeRemotePath(remotePath);
    if (!norm.ok) throw new Error(norm.error);
    if (isRootRemotePath(norm.path)) {
      throw new Error("Refusing to upload to filesystem root");
    }
    const settings = this.store.getSettings();
    const ttlSeconds = clampInt(
      opts && opts.ttl_seconds,
      30,
      3600,
      settings.default_transfer_ttl_seconds || 300
    );
    const expectedSize =
      opts && opts.expected_size !== undefined && opts.expected_size !== null
        ? Number(opts.expected_size)
        : null;
    if (expectedSize !== null && (!Number.isInteger(expectedSize) || expectedSize < 0 || expectedSize > MAX_UPLOAD_SIZE)) {
      throw new Error(`expected_size must be an integer between 0 and ${MAX_UPLOAD_SIZE} bytes`);
    }
    const expectedSha256 =
      opts && typeof opts.expected_sha256 === "string" && opts.expected_sha256.trim()
        ? opts.expected_sha256.trim().toLowerCase()
        : "";
    if (expectedSha256 && !/^[0-9a-f]{64}$/.test(expectedSha256)) {
      throw new Error("expected_sha256 must be a 64-character hex SHA-256 digest");
    }

    const chunkSize = clampInt(
      opts && opts.chunk_size,
      MIN_CHUNK_BYTES,
      MAX_CHUNK_BYTES,
      settings.transfer_chunk_bytes || 4 * 1024 * 1024
    );

    const id = randomId("ul", 16);
    const now = Date.now();
    const expiresAtMs = now + ttlSeconds * 1000;
    const ticket = {
      id,
      direction: "upload",
      token_id: token.id,
      token_name: token.name,
      uuid,
      path: norm.path,
      expected_size: expectedSize,
      expected_sha256: expectedSha256,
      chunk_size: chunkSize,
      consumed: false,
      created_at: new Date(now).toISOString(),
      expires_at: new Date(expiresAtMs).toISOString(),
      expires_at_ms: expiresAtMs,
    };
    this.store.transfers.set(id, ticket);

    const httpUrl = `${baseUrl}/mcp/transfer/upload/${id}`;
    const wsUrl = httpUrl.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:").replace("/mcp/transfer/upload/", "/mcp/transfer/ws/");
    let wsOrigin = baseUrl;
    try {
      wsOrigin = new URL(baseUrl).origin;
    } catch (_err) {
      // keep baseUrl
    }
    return {
      ticket_id: id,
      direction: "upload",
      method: "POST",
      url: httpUrl,
      ws_url: wsUrl,
      ws_origin: wsOrigin,
      uuid,
      path: norm.path,
      chunk_size: chunkSize,
      max_upload_bytes: MAX_UPLOAD_SIZE,
      expected_size: expectedSize,
      expected_sha256: expectedSha256 || null,
      expires_at: ticket.expires_at,
      ttl_seconds: ttlSeconds,
      protocol: {
        chunked_http: "POST <url>?operation=init | chunk (JSON {upload_id, chunk_index, data_base64} or header X-Transfer-Encoding: base64) | merge | cancel",
        binary_ws: `Connect WebSocket to <ws_url> with header 'Origin: ${wsOrigin}'; send JSON {op:'init', size}, then sequential binary chunk frames, then JSON {op:'merge'}`,
        single_shot_text: "POST <url> with UTF-8 body (<= 16 MiB) or base64 body with header X-Transfer-Encoding: base64",
      },
    };
  }

  async verifyTicketAccess(ticketId, expectedDirection, capability) {
    const ticket = this.store.transfers.get(ticketId);
    if (!ticket) {
      return { ok: false, status: 404, error: "Invalid, expired, or consumed transfer ticket" };
    }
    if (ticket.direction !== expectedDirection) {
      return { ok: false, status: 400, error: "Transfer ticket direction mismatch" };
    }
    if (ticket.expires_at_ms <= Date.now()) {
      this.store.transfers.delete(ticketId);
      return { ok: false, status: 410, error: "Transfer ticket has expired" };
    }
    if (ticket.consumed) {
      return { ok: false, status: 410, error: "Transfer ticket has already been consumed" };
    }
    const active = isTokenStillActive(this.store, ticket.token_id);
    if (!active.ok) {
      this.store.transfers.delete(ticketId);
      return { ok: false, status: 401, error: active.reason };
    }
    // Re-evaluate node & path scope in case policy was narrowed after ticket issuance
    const allNodes = await this.komari.getAllNodes();
    const node = allNodes[ticket.uuid] ? Object.assign({ uuid: ticket.uuid }, allNodes[ticket.uuid]) : null;
    const decision = evaluateSingleNode(active.token, node, capability, { path: ticket.path });
    if (decision.decision === "deny") {
      return { ok: false, status: 403, error: decision.reason };
    }
    return { ok: true, ticket, token: active.token };
  }

  async handleDownloadRoute(req, res, ticketId) {
    const remoteIp = (req.context && req.context.remote_ip) || "";
    const check = await this.verifyTicketAccess(ticketId, "download", "file_read");
    if (!check.ok) {
      return sendJson(res, check.status, { status: "error", error: check.error });
    }
    const { ticket, token } = check;
    const settings = this.store.getSettings();

    let stat;
    try {
      stat = await this.komari.fileStat(ticket.uuid, ticket.path);
    } catch (err) {
      return sendJson(res, 502, { status: "error", error: `Failed to stat remote file: ${err.message}` });
    }
    if (!stat || stat.is_dir) {
      return sendJson(res, 400, { status: "error", error: "Cannot download a directory" });
    }

    const totalSize = typeof stat.size === "number" ? stat.size : 0;
    const headInfo = await this.komari.downloadHead(ticket.uuid, ticket.path).catch(() => null);
    const etag = (headInfo && headInfo.etag) || `"${totalSize.toString(16)}-${Date.parse(stat.modified_at || "") || 0}"`;
    const contentType = (headInfo && headInfo.contentType) || "application/octet-stream";

    let start = 0;
    let end = totalSize > 0 ? totalSize - 1 : -1;
    let partial = false;
    const rangeHeader = getHeader(req, "range");
    if (rangeHeader && totalSize > 0) {
      const parsedRange = parseSingleByteRange(rangeHeader, totalSize);
      if (!parsedRange) {
        res.setHeader("Content-Range", `bytes */${totalSize}`);
        return sendJson(res, 416, { status: "error", error: "Requested range not satisfiable" });
      }
      start = parsedRange.start;
      end = parsedRange.end;
      partial = true;
    }

    const contentLength = totalSize > 0 ? end - start + 1 : 0;
    const filename = remoteBasename(ticket.path) || "download.bin";
    const asciiName = filename.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_") || "download.bin";

    res.setHeader("Content-Type", contentType);
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(filename)}`
    );
    res.setHeader("Accept-Ranges", "bytes");
    res.setHeader("Content-Length", String(contentLength));
    res.setHeader("ETag", etag);
    res.setHeader("Cache-Control", "no-store, no-transform");
    if (partial) {
      res.setHeader("Content-Range", `bytes ${start}-${end}/${totalSize}`);
      res.statusCode = 206;
    } else {
      res.statusCode = 200;
    }

    if (req.method === "HEAD" || contentLength === 0) {
      if (ticket.single_use && req.method !== "HEAD") {
        ticket.consumed = true;
        this.store.transfers.delete(ticket.id);
      }
      this.store.addAudit({
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action: "transfer_download",
        capability: "file_read",
        decision: "executed",
        targets: [ticket.uuid],
        summary: `${req.method} ${ticket.path} (${contentLength} bytes)`,
      });
      res.end("");
      return;
    }

    if (ticket.single_use) {
      ticket.consumed = true;
      this.store.transfers.delete(ticket.id);
    }

    const chunkSize = clampInt(settings.transfer_chunk_bytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES, 4 * 1024 * 1024);
    res.streaming = true;
    let cursor = start;
    let sent = 0;

    try {
      while (cursor <= end) {
        if (res.isAborted()) {
          break;
        }
        // Per-chunk live revocation check!
        const stillActive = isTokenStillActive(this.store, ticket.token_id);
        if (!stillActive.ok) {
          this.store.addAudit({
            actor_type: "token",
            actor_id: token.id,
            actor_name: token.name,
            remote_ip: remoteIp,
            action: "transfer_download",
            capability: "file_read",
            decision: "deny",
            targets: [ticket.uuid],
            summary: `Download aborted mid-stream (${sent}/${contentLength} bytes): ${stillActive.reason}`,
          });
          res.end();
          return;
        }

        const chunkEnd = Math.min(end, cursor + chunkSize - 1);
        const dl = await this.komari.downloadRange(ticket.uuid, ticket.path, cursor, chunkEnd, etag);
        const expectedLen = chunkEnd - cursor + 1;
        // If remote file changed while streaming, If-Range yields HTTP 200 or mismatched ETag/length
        if ((dl.etag && etag && dl.etag !== etag) || dl.bytes.length !== expectedLen) {
          this.store.addAudit({
            actor_type: "token",
            actor_id: token.id,
            actor_name: token.name,
            remote_ip: remoteIp,
            action: "transfer_download",
            capability: "file_read",
            decision: "error",
            targets: [ticket.uuid],
            summary: `Download aborted: remote file changed or short read at offset ${cursor}`,
          });
          res.end();
          return;
        }

        const ok = res.write(dl.bytes);
        sent += dl.bytes.length;
        cursor += dl.bytes.length;
        if (!ok) {
          break;
        }
      }
      res.end();
      this.store.addAudit({
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action: "transfer_download",
        capability: "file_read",
        decision: "executed",
        targets: [ticket.uuid],
        summary: `Streamed ${sent}/${contentLength} bytes from ${ticket.path}`,
      });
    } catch (err) {
      this.store.addAudit({
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action: "transfer_download",
        capability: "file_read",
        decision: "error",
        targets: [ticket.uuid],
        summary: `Download stream failed after ${sent} bytes: ${err.message}`,
      });
      res.end();
    }
  }

  async initUploadSession(ticket, token, size, requestedChunkSize, expectedSha256, remoteIp) {
    if (!Number.isInteger(size) || size < 0 || size > MAX_UPLOAD_SIZE) {
      throw new Error(`size must be an integer between 0 and ${MAX_UPLOAD_SIZE} bytes`);
    }
    if (ticket.expected_size !== null && ticket.expected_size !== size) {
      throw new Error(`Upload size ${size} does not match ticket expected_size ${ticket.expected_size}`);
    }
    const shaExpected = (expectedSha256 || ticket.expected_sha256 || "").trim().toLowerCase();
    if (shaExpected && !/^[0-9a-f]{64}$/.test(shaExpected)) {
      throw new Error("expected_sha256 must be a 64-character hex SHA-256 digest");
    }
    if (ticket.expected_sha256 && shaExpected && shaExpected !== ticket.expected_sha256) {
      throw new Error("expected_sha256 does not match ticket expected_sha256");
    }

    const chunkSize = clampInt(requestedChunkSize, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES, ticket.chunk_size);

    if (size === 0) {
      await this.komari.uploadInit(ticket.uuid, ticket.path, 0, chunkSize);
      const emptySha = sha256Hex("");
      if (shaExpected && shaExpected !== emptySha) {
        throw new Error(`SHA-256 mismatch for empty file: expected ${shaExpected}, actual ${emptySha}`);
      }
      ticket.consumed = true;
      this.store.transfers.delete(ticket.id);
      this.store.addAudit({
        actor_type: "token",
        actor_id: token.id,
        actor_name: token.name,
        remote_ip: remoteIp,
        action: "transfer_upload",
        capability: "file_write",
        decision: "executed",
        targets: [ticket.uuid],
        summary: `Created empty file ${ticket.path} (0 bytes)`,
      });
      return {
        complete: true,
        path: ticket.path,
        size: 0,
        chunk_size: chunkSize,
        sha256: emptySha,
      };
    }

    const upstream = await this.komari.uploadInit(ticket.uuid, ticket.path, size, chunkSize);
    const upstreamUploadId = upstream && upstream.upload_id;
    if (!upstreamUploadId) {
      throw new Error("Upstream Komari upload init did not return upload_id");
    }
    const chunkCount = Math.ceil(size / chunkSize);
    const sessionId = randomId("ups", 10);
    const session = {
      id: sessionId,
      ticket_id: ticket.id,
      token_id: token.id,
      token_name: token.name,
      uuid: ticket.uuid,
      path: ticket.path,
      upstream_upload_id: upstreamUploadId,
      size,
      chunk_size: chunkSize,
      chunk_count: chunkCount,
      expected_sha256: shaExpected,
      received_chunks: new Set(),
      sequential_next: 0,
      hash: crypto.createHash("sha256"),
      hash_valid: true,
      bytes_received: 0,
      revoked: false,
      expires_at_ms: Math.max(ticket.expires_at_ms, Date.now() + 30 * 60 * 1000),
    };
    this.store.uploadSessions.set(sessionId, session);
    // Keep ticket alive while upload session is active
    ticket.expires_at_ms = session.expires_at_ms;
    return {
      complete: false,
      upload_id: sessionId,
      path: ticket.path,
      size,
      chunk_size: chunkSize,
      chunk_count: chunkCount,
      next_chunk_index: 0,
    };
  }

  async processUploadChunk(ticket, session, chunkIndex, chunkBytes, chunkSha256) {
    if (!session || session.ticket_id !== ticket.id) {
      throw Object.assign(new Error("Unknown upload session for this ticket"), { status: 404 });
    }
    if (session.revoked) {
      await this.abortUploadSession(session, "Token revoked during upload");
      throw Object.assign(new Error("Upload aborted because token was revoked"), { status: 401 });
    }
    const active = isTokenStillActive(this.store, session.token_id);
    if (!active.ok) {
      await this.abortUploadSession(session, active.reason);
      throw Object.assign(new Error(`Upload aborted: ${active.reason}`), { status: 401 });
    }
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= session.chunk_count) {
      throw Object.assign(new Error(`Invalid chunk_index ${chunkIndex} (expected 0..${session.chunk_count - 1})`), {
        status: 400,
      });
    }
    const offset = chunkIndex * session.chunk_size;
    const expectedLen = Math.min(session.chunk_size, session.size - offset);
    if (chunkBytes.length !== expectedLen) {
      throw Object.assign(
        new Error(`Chunk ${chunkIndex} size mismatch: got ${chunkBytes.length} bytes, expected ${expectedLen}`),
        { status: 400 }
      );
    }
    if (chunkSha256) {
      const actualChunkSha = sha256Hex(chunkBytes);
      if (actualChunkSha !== chunkSha256.trim().toLowerCase()) {
        throw Object.assign(
          new Error(`Chunk ${chunkIndex} SHA-256 mismatch: expected ${chunkSha256}, actual ${actualChunkSha}`),
          { status: 409 }
        );
      }
    }

    await this.komari.uploadChunk(session.uuid, session.upstream_upload_id, chunkIndex, chunkBytes);

    if (!session.received_chunks.has(chunkIndex)) {
      session.received_chunks.add(chunkIndex);
      session.bytes_received += chunkBytes.length;
      if (session.hash_valid && chunkIndex === session.sequential_next) {
        session.hash.update(chunkBytes);
        session.sequential_next += 1;
      } else {
        session.hash_valid = false;
      }
    } else if (session.hash_valid) {
      // Re-uploading a chunk invalidates incremental hash tracking
      session.hash_valid = false;
    }

    session.expires_at_ms = Date.now() + 30 * 60 * 1000;
    ticket.expires_at_ms = session.expires_at_ms;
    return {
      received: true,
      chunk_index: chunkIndex,
      bytes: chunkBytes.length,
      received_chunks: session.received_chunks.size,
      chunk_count: session.chunk_count,
      next_offset: Math.min(session.size, offset + chunkBytes.length),
    };
  }

  async mergeUploadSession(ticket, session, remoteIp) {
    if (!session || session.ticket_id !== ticket.id) {
      throw Object.assign(new Error("Unknown upload session for this ticket"), { status: 404 });
    }
    // Re-verify active token & policy right before committing merge!
    const active = isTokenStillActive(this.store, session.token_id);
    if (!active.ok || session.revoked) {
      await this.abortUploadSession(session, active.reason || "Token revoked");
      throw Object.assign(new Error(`Upload merge rejected: ${active.reason || "Token revoked"}`), { status: 401 });
    }
    const allNodes = await this.komari.getAllNodes();
    const node = allNodes[session.uuid] ? Object.assign({ uuid: session.uuid }, allNodes[session.uuid]) : null;
    const policyDecision = evaluateSingleNode(active.token, node, "file_write", { path: session.path });
    if (policyDecision.decision === "deny") {
      await this.abortUploadSession(session, policyDecision.reason);
      throw Object.assign(new Error(`Upload merge rejected: ${policyDecision.reason}`), { status: 403 });
    }

    if (session.received_chunks.size !== session.chunk_count) {
      throw Object.assign(
        new Error(`Upload incomplete: received ${session.received_chunks.size} of ${session.chunk_count} chunks`),
        { status: 400 }
      );
    }

    let finalSha256 = null;
    if (session.hash_valid && session.sequential_next === session.chunk_count) {
      finalSha256 = session.hash.digest("hex");
    }
    if (session.expected_sha256 && finalSha256 && finalSha256 !== session.expected_sha256) {
      await this.abortUploadSession(session, "SHA-256 mismatch before merge");
      throw Object.assign(
        new Error(`SHA-256 mismatch before merge: expected ${session.expected_sha256}, actual ${finalSha256}`),
        { status: 409 }
      );
    }

    await this.komari.uploadMerge(session.uuid, session.upstream_upload_id);
    this.store.uploadSessions.delete(session.id);
    ticket.consumed = true;
    this.store.transfers.delete(ticket.id);

    const stat = await this.komari.fileStat(session.uuid, session.path).catch(() => null);
    this.store.addAudit({
      actor_type: "token",
      actor_id: session.token_id,
      actor_name: session.token_name,
      remote_ip: remoteIp,
      action: "transfer_upload",
      capability: "file_write",
      decision: "executed",
      targets: [session.uuid],
      summary: `Uploaded ${session.size} bytes to ${session.path}${finalSha256 ? ` (sha256=${finalSha256.slice(0, 12)})` : ""}`,
    });

    return {
      complete: true,
      path: session.path,
      size: session.size,
      sha256: finalSha256,
      stat,
    };
  }

  async abortUploadSession(session, reason) {
    if (!session) return;
    this.store.uploadSessions.delete(session.id);
    try {
      await this.komari.uploadCancel(session.uuid, session.upstream_upload_id);
    } catch (_err) {
      // best-effort cancel
    }
    this.store.addAudit({
      actor_type: "token",
      actor_id: session.token_id,
      actor_name: session.token_name,
      action: "transfer_upload_cancel",
      capability: "file_write",
      decision: "info",
      targets: [session.uuid],
      summary: `Cancelled upload for ${session.path}: ${reason || "cancelled"}`,
    });
  }

  async handleUploadRoute(req, res, ticketId) {
    const remoteIp = (req.context && req.context.remote_ip) || "";
    const query = parseQuery(req);
    const operation = String(query.operation || "").trim().toLowerCase();

    const check = await this.verifyTicketAccess(ticketId, "upload", "file_write");
    if (!check.ok) {
      // If any upload session existed for this ticket and token got revoked, trigger upstream cancel cleanup!
      for (const sess of Array.from(this.store.uploadSessions.values())) {
        if (sess.ticket_id === ticketId) {
          await this.abortUploadSession(sess, check.error);
        }
      }
      return sendJson(res, check.status, { status: "error", error: check.error });
    }
    const { ticket, token } = check;

    try {
      if (operation === "init") {
        const parsed = parseJsonBody(req);
        if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
        const body = parsed.data || {};
        const data = await this.initUploadSession(
          ticket,
          token,
          Number(body.size),
          body.chunk_size !== undefined ? Number(body.chunk_size) : undefined,
          body.expected_sha256,
          remoteIp
        );
        return sendJson(res, 200, { status: "success", data });
      }

      if (operation === "chunk") {
        const encodingHdr = getHeader(req, "x-transfer-encoding").trim().toLowerCase();
        const contentType = getHeader(req, "content-type").toLowerCase();
        let uploadId = String(query.upload_id || getHeader(req, "x-komari-upload-id") || "").trim();
        let chunkIndex = query.chunk_index !== undefined && query.chunk_index !== "" ? Number(query.chunk_index) : NaN;
        let chunkSha256 = String(query.sha256 || getHeader(req, "x-chunk-sha256") || "").trim();
        let chunkBytes = null;

        if (encodingHdr === "base64") {
          chunkBytes = Buffer.from(String(req.body || "").trim(), "base64");
        } else if (contentType.includes("application/json")) {
          const parsed = parseJsonBody(req);
          if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
          const body = parsed.data || {};
          if (!uploadId && body.upload_id) uploadId = String(body.upload_id).trim();
          if (Number.isNaN(chunkIndex) && body.chunk_index !== undefined) chunkIndex = Number(body.chunk_index);
          if (!chunkSha256 && body.sha256) chunkSha256 = String(body.sha256).trim();
          if (typeof body.data_base64 !== "string") {
            return sendJson(res, 400, { status: "error", error: "JSON chunk upload requires data_base64 string" });
          }
          chunkBytes = Buffer.from(body.data_base64, "base64");
        } else {
          return sendJson(res, 415, {
            status: "error",
            error:
              "Chunk HTTP upload requires Content-Type: application/json ({upload_id, chunk_index, data_base64}) or header X-Transfer-Encoding: base64 to preserve lossless binary bytes through Komari's route runtime, or use the binary WebSocket URL (ws_url).",
          });
        }

        const session = this.store.uploadSessions.get(uploadId);
        const data = await this.processUploadChunk(
          ticket,
          session,
          chunkIndex,
          new Uint8Array(chunkBytes.buffer, chunkBytes.byteOffset, chunkBytes.byteLength),
          chunkSha256
        );
        return sendJson(res, 200, { status: "success", data });
      }

      if (operation === "merge") {
        const parsed = parseJsonBody(req);
        if (!parsed.ok) return sendJson(res, 400, { status: "error", error: parsed.error });
        const uploadId = String(query.upload_id || (parsed.data && parsed.data.upload_id) || "").trim();
        const session = this.store.uploadSessions.get(uploadId);
        const data = await this.mergeUploadSession(ticket, session, remoteIp);
        return sendJson(res, 200, { status: "success", data });
      }

      if (operation === "cancel") {
        const parsed = parseJsonBody(req);
        const uploadId = String(query.upload_id || (parsed.ok && parsed.data && parsed.data.upload_id) || "").trim();
        const session = this.store.uploadSessions.get(uploadId);
        if (session && session.ticket_id === ticket.id) {
          await this.abortUploadSession(session, "Client requested cancel");
        }
        return sendJson(res, 200, { status: "success", data: { cancelled: true } });
      }

      // Single-shot upload (no operation parameter) for convenient curl uploads <= 16 MiB
      const encodingHdr = getHeader(req, "x-transfer-encoding").trim().toLowerCase();
      const contentType = getHeader(req, "content-type").toLowerCase();
      let buf;
      if (encodingHdr === "base64") {
        buf = Buffer.from(String(req.body || "").trim(), "base64");
      } else if (contentType.includes("application/octet-stream")) {
        return sendJson(res, 415, {
          status: "error",
          error:
            "Raw binary HTTP POST body is not binary-safe in Komari plugin routes (req.body is decoded as UTF-8 text). Send base64 with header 'X-Transfer-Encoding: base64', use chunked JSON upload, or use the binary WebSocket upload endpoint (ws_url).",
        });
      } else {
        buf = Buffer.from(String(req.body || ""), "utf8");
      }

      if (buf.length > MAX_SINGLE_SHOT_BYTES) {
        return sendJson(res, 413, {
          status: "error",
          error: `Single-shot upload exceeds ${MAX_SINGLE_SHOT_BYTES} bytes; use chunked HTTP (?operation=init/chunk/merge) or WebSocket (ws_url) for files up to 8 GiB`,
        });
      }

      const expectedSha = String(query.sha256 || ticket.expected_sha256 || "").trim().toLowerCase();
      const initRes = await this.initUploadSession(ticket, token, buf.length, ticket.chunk_size, expectedSha, remoteIp);
      if (initRes.complete) {
        return sendJson(res, 200, { status: "success", data: initRes });
      }
      const session = this.store.uploadSessions.get(initRes.upload_id);
      try {
        const chunkBytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        for (let idx = 0; idx < session.chunk_count; idx += 1) {
          const start = idx * session.chunk_size;
          const end = Math.min(buf.length, start + session.chunk_size);
          await this.processUploadChunk(ticket, session, idx, chunkBytes.subarray(start, end), "");
        }
        const merged = await this.mergeUploadSession(ticket, session, remoteIp);
        return sendJson(res, 200, { status: "success", data: merged });
      } catch (err) {
        await this.abortUploadSession(session, err.message);
        throw err;
      }
    } catch (err) {
      const status = typeof err.status === "number" ? err.status : 400;
      return sendJson(res, status, { status: "error", error: err.message });
    }
  }

  async handleUploadWebSocketRoute(req, res, ticketId) {
    const remoteIp = (req.context && req.context.remote_ip) || "";
    const check = await this.verifyTicketAccess(ticketId, "upload", "file_write");
    if (!check.ok) {
      return sendJson(res, check.status, { status: "error", error: check.error });
    }
    if (typeof req.upgradeWebSocket !== "function") {
      return sendJson(res, 501, { status: "error", error: "Host runtime does not support WebSocket upgrade" });
    }

    const { ticket, token } = check;
    let ws;
    try {
      ws = await req.upgradeWebSocket();
    } catch (err) {
      return sendJson(res, 400, { status: "error", error: `WebSocket upgrade failed: ${err.message}` });
    }

    let session = null;
    let nextChunkIndex = 0;
    let merged = false;
    let queue = Promise.resolve();

    const safeSend = (obj) => {
      if (ws.readyState === 1) {
        try {
          ws.send(JSON.stringify(obj));
        } catch (_err) {
          // ignore send errors on closing socket
        }
      }
    };

    const handleFrame = async (data) => {
      if (typeof data === "string") {
        let msg;
        try {
          msg = JSON.parse(data);
        } catch (_err) {
          safeSend({ ok: false, error: "Invalid JSON control message" });
          return;
        }
        const op = String((msg && msg.op) || "").toLowerCase();
        if (op === "init") {
          if (session) {
            safeSend({ ok: false, op: "init", error: "Upload session already initialized" });
            return;
          }
          // Max WS frame in Komari 1.6.2 is 8 MiB; default to 4 MiB chunks
          const wsChunk = clampInt(msg.chunk_size, MIN_CHUNK_BYTES, 4 * 1024 * 1024, 4 * 1024 * 1024);
          const initRes = await this.initUploadSession(
            ticket,
            token,
            Number(msg.size),
            wsChunk,
            msg.expected_sha256,
            remoteIp
          );
          if (initRes.complete) {
            merged = true;
            safeSend(Object.assign({ ok: true, op: "init" }, initRes));
            ws.close(1000, "complete");
            return;
          }
          session = this.store.uploadSessions.get(initRes.upload_id);
          nextChunkIndex = 0;
          safeSend(Object.assign({ ok: true, op: "init" }, initRes));
          return;
        }
        if (op === "merge") {
          if (!session) {
            safeSend({ ok: false, op: "merge", error: "No active upload session" });
            return;
          }
          const resMerge = await this.mergeUploadSession(ticket, session, remoteIp);
          merged = true;
          session = null;
          safeSend(Object.assign({ ok: true, op: "merge" }, resMerge));
          ws.close(1000, "complete");
          return;
        }
        if (op === "cancel") {
          if (session) {
            await this.abortUploadSession(session, "Client cancelled over WebSocket");
            session = null;
          }
          safeSend({ ok: true, op: "cancel", cancelled: true });
          ws.close(1000, "cancelled");
          return;
        }
        safeSend({ ok: false, error: `Unknown op "${op}"` });
        return;
      }

      // Binary frame: raw chunk bytes (ArrayBuffer / Uint8Array)
      if (!session) {
        safeSend({ ok: false, error: "Send JSON {op:'init', size:...} before binary chunks" });
        return;
      }
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      const idx = nextChunkIndex;
      const chunkRes = await this.processUploadChunk(ticket, session, idx, bytes, "");
      nextChunkIndex += 1;
      safeSend(Object.assign({ ok: true, op: "chunk" }, chunkRes));
    };

    ws.onmessage = ({ data }) => {
      queue = queue
        .then(() => handleFrame(data))
        .catch(async (err) => {
          safeSend({ ok: false, error: err.message });
          if (session && !merged) {
            await this.abortUploadSession(session, err.message);
            session = null;
          }
          try {
            ws.close(1011, String(err.message || "error").slice(0, 100));
          } catch (_closeErr) {
            // ignore
          }
        });
    };

    ws.onclose = () => {
      if (session && !merged) {
        this.abortUploadSession(session, "WebSocket disconnected before merge").catch(() => {});
        session = null;
      }
    };

    ws.onerror = () => {
      if (session && !merged) {
        this.abortUploadSession(session, "WebSocket error before merge").catch(() => {});
        session = null;
      }
    };

    safeSend({
      ok: true,
      op: "ready",
      ticket_id: ticket.id,
      path: ticket.path,
      max_ws_chunk_bytes: 4 * 1024 * 1024,
      max_upload_bytes: MAX_UPLOAD_SIZE,
    });
  }
}

module.exports = {
  TransferManager,
  MAX_UPLOAD_SIZE,
  MIN_CHUNK_BYTES,
  MAX_CHUNK_BYTES,
  MAX_SINGLE_SHOT_BYTES,
  parseSingleByteRange,
};
