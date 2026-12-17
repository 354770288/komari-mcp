"use strict";

const {
  sha256Hex,
  normalizeRemotePath,
  isRootRemotePath,
  clampInt,
} = require("./utils");

const MAX_INLINE_READ_BYTES = 1024 * 1024; // 1 MiB
const MAX_INLINE_WRITE_BYTES = 4 * 1024 * 1024; // 4 MiB

async function fileListAction(komari, uuid, args) {
  const action = String((args && args.action) || "list").trim().toLowerCase();
  if (action === "roots") {
    const roots = await komari.fileListRoots(uuid);
    return { uuid, action: "roots", roots };
  }

  const norm = normalizeRemotePath(args && args.path);
  if (!norm.ok) throw new Error(norm.error);

  if (action === "stat") {
    const info = await komari.fileStat(uuid, norm.path);
    return { uuid, action: "stat", path: norm.path, stat: info };
  }

  if (action === "list") {
    const entries = await komari.fileList(uuid, norm.path);
    const list = Array.isArray(entries) ? entries : [];
    const offset = clampInt(args && args.offset, 0, 1000000, 0);
    const limit = clampInt(args && args.limit, 1, 500, 100);
    const page = list.slice(offset, offset + limit);
    return {
      uuid,
      action: "list",
      path: norm.path,
      total: list.length,
      offset,
      limit,
      next_offset: offset + page.length < list.length ? offset + page.length : null,
      entries: page,
    };
  }

  throw new Error(`Unsupported file_list action "${action}". Allowed: roots, list, stat`);
}

async function fileSearchAction(komari, uuid, args) {
  const norm = normalizeRemotePath(args && args.path);
  if (!norm.ok) throw new Error(norm.error);
  const query = String((args && args.query) || "").trim();
  if (!query) throw new Error("query is required");
  const content = Boolean(args && args.content);

  const raw = await komari.fileSearch(uuid, norm.path, query, content);
  const matches = Array.isArray(raw && raw.matches) ? raw.matches : [];
  const offset = clampInt(args && args.offset, 0, 1000000, 0);
  const limit = clampInt(args && args.limit, 1, 500, 100);
  const page = matches.slice(offset, offset + limit);

  return {
    uuid,
    path: norm.path,
    query,
    content,
    agent_limited: Boolean(raw && raw.limited),
    total: matches.length,
    offset,
    limit,
    next_offset: offset + page.length < matches.length ? offset + page.length : null,
    matches: page,
  };
}

async function fileReadAction(komari, uuid, args) {
  const norm = normalizeRemotePath(args && args.path);
  if (!norm.ok) throw new Error(norm.error);

  const encoding = String((args && args.encoding) || "utf-8").trim().toLowerCase();
  if (encoding !== "utf-8" && encoding !== "utf8" && encoding !== "base64") {
    throw new Error('encoding must be "utf-8" or "base64"');
  }
  const isBase64 = encoding === "base64";
  const tail = Boolean(args && args.tail);
  const limit = clampInt(args && args.limit, 1, MAX_INLINE_READ_BYTES, 16384);
  const requestedOffset = clampInt(args && args.offset, 0, Number.MAX_SAFE_INTEGER, 0);

  const info = await komari.fileStat(uuid, norm.path);
  if (!info || typeof info !== "object") {
    throw new Error("Failed to stat remote file");
  }
  if (info.is_dir) {
    throw new Error("Cannot read content of a directory; use komari_file_list");
  }
  const totalSize = typeof info.size === "number" ? info.size : 0;

  if (totalSize === 0) {
    return {
      uuid,
      path: norm.path,
      size: 0,
      offset: 0,
      bytes_read: 0,
      encoding: isBase64 ? "base64" : "utf-8",
      content: "",
      sha256: sha256Hex(""),
      eof: true,
      next_offset: null,
      modified_at: info.modified_at || null,
    };
  }

  let start = requestedOffset;
  if (tail) {
    start = Math.max(0, totalSize - limit);
  }
  if (start >= totalSize) {
    return {
      uuid,
      path: norm.path,
      size: totalSize,
      offset: start,
      bytes_read: 0,
      encoding: isBase64 ? "base64" : "utf-8",
      content: "",
      sha256: sha256Hex(""),
      eof: true,
      next_offset: null,
      modified_at: info.modified_at || null,
    };
  }

  const end = Math.min(totalSize - 1, start + limit - 1);
  const dl = await komari.downloadRange(uuid, norm.path, start, end);
  const buf = Buffer.from(dl.bytes);
  const nextOffset = start + buf.length < totalSize ? start + buf.length : null;

  return {
    uuid,
    path: norm.path,
    size: totalSize,
    offset: start,
    bytes_read: buf.length,
    encoding: isBase64 ? "base64" : "utf-8",
    content: isBase64 ? buf.toString("base64") : buf.toString("utf8"),
    sha256: sha256Hex(buf),
    etag: dl.etag || "",
    eof: nextOffset === null,
    next_offset: nextOffset,
    modified_at: info.modified_at || null,
  };
}

async function computeRemoteFileSha256(komari, uuid, remotePath, size, chunkSize) {
  const crypto = require("crypto");
  const hash = crypto.createHash("sha256");
  if (size === 0) {
    return hash.digest("hex");
  }
  const step = chunkSize || 4 * 1024 * 1024;
  let offset = 0;
  let etag = "";
  while (offset < size) {
    const end = Math.min(size - 1, offset + step - 1);
    const dl = await komari.downloadRange(uuid, remotePath, offset, end, etag || undefined);
    if (!etag && dl.etag) etag = dl.etag;
    hash.update(dl.bytes);
    offset += dl.bytes.length;
    if (dl.bytes.length === 0) break;
  }
  return hash.digest("hex");
}

async function fileWriteAction(komari, uuid, args) {
  const norm = normalizeRemotePath(args && args.path);
  if (!norm.ok) throw new Error(norm.error);
  if (isRootRemotePath(norm.path)) {
    throw new Error("Refusing to write to filesystem root");
  }

  const encoding = String((args && args.encoding) || "utf-8").trim().toLowerCase();
  if (encoding !== "utf-8" && encoding !== "utf8" && encoding !== "base64") {
    throw new Error('encoding must be "utf-8" or "base64"');
  }
  const rawContent = args && typeof args.content === "string" ? args.content : "";
  const bytes = encoding === "base64" ? Buffer.from(rawContent, "base64") : Buffer.from(rawContent, "utf8");
  if (bytes.length > MAX_INLINE_WRITE_BYTES) {
    throw new Error(
      `Inline write payload (${bytes.length} bytes) exceeds 4 MiB limit; use komari_upload_url for large files up to 8 GiB`
    );
  }

  // Optional optimistic concurrency check (if_match_sha256) and optional backup
  const ifMatch = args && typeof args.if_match_sha256 === "string" ? args.if_match_sha256.trim().toLowerCase() : "";
  const wantBackup = Boolean(args && args.backup);

  let existingStat = null;
  try {
    existingStat = await komari.fileStat(uuid, norm.path);
  } catch (_notFound) {
    existingStat = null;
  }

  if (existingStat && existingStat.is_dir) {
    throw new Error("Target path is an existing directory");
  }

  if (ifMatch) {
    if (!existingStat) {
      throw new Error(`if_match_sha256 check failed: target file "${norm.path}" does not exist`);
    }
    if (existingStat.size > 64 * 1024 * 1024) {
      throw new Error("if_match_sha256 inline check is limited to files <= 64 MiB");
    }
    const currentHash = await computeRemoteFileSha256(komari, uuid, norm.path, existingStat.size);
    if (currentHash !== ifMatch) {
      throw new Error(`if_match_sha256 mismatch: expected ${ifMatch}, actual ${currentHash}`);
    }
  }

  let backupPath = null;
  if (wantBackup && existingStat) {
    backupPath = `${norm.path}.bak.${Date.now()}`;
    await komari.fileCopy(uuid, norm.path, backupPath);
  }

  const contentSha256 = sha256Hex(bytes);

  if (bytes.length === 0) {
    await komari.uploadInit(uuid, norm.path, 0, 1024 * 1024);
  } else {
    const chunkSize = Math.max(1024 * 1024, bytes.length);
    const initResp = await komari.uploadInit(uuid, norm.path, bytes.length, chunkSize);
    const uploadId = initResp && initResp.upload_id;
    if (!uploadId) {
      throw new Error("Upstream upload init did not return upload_id");
    }
    try {
      await komari.uploadChunk(uuid, uploadId, 0, new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
      await komari.uploadMerge(uuid, uploadId);
    } catch (err) {
      await komari.uploadCancel(uuid, uploadId).catch(() => {});
      throw err;
    }
  }

  let finalStat = null;
  try {
    finalStat = await komari.fileStat(uuid, norm.path);
  } catch (_err) {
    finalStat = null;
  }

  return {
    uuid,
    path: norm.path,
    bytes_written: bytes.length,
    sha256: contentSha256,
    backup_path: backupPath,
    stat: finalStat,
  };
}

async function fileOpsAction(komari, uuid, args) {
  const action = String((args && args.action) || "").trim().toLowerCase();

  if (action === "mkdir") {
    const norm = normalizeRemotePath(args && args.path);
    if (!norm.ok) throw new Error(norm.error);
    const mode = args && typeof args.mode === "string" ? args.mode.trim() : "";
    const res = await komari.fileMkdir(uuid, norm.path, mode);
    const stat = await komari.fileStat(uuid, norm.path).catch(() => null);
    return { uuid, action, path: norm.path, result: res, stat };
  }

  if (action === "copy" || action === "move" || action === "rename") {
    const src = normalizeRemotePath(args && args.source);
    const dst = normalizeRemotePath(args && args.destination);
    if (!src.ok) throw new Error(`source: ${src.error}`);
    if (!dst.ok) throw new Error(`destination: ${dst.error}`);
    const res =
      action === "copy"
        ? await komari.fileCopy(uuid, src.path, dst.path)
        : await komari.fileMove(uuid, src.path, dst.path);
    return { uuid, action, source: src.path, destination: dst.path, result: res };
  }

  if (action === "chmod") {
    const norm = normalizeRemotePath(args && args.path);
    if (!norm.ok) throw new Error(norm.error);
    const mode = String((args && args.mode) || "").trim();
    if (!/^[0-7]{3,4}$/.test(mode)) {
      throw new Error('mode must be an octal string such as "0644" or "755"');
    }
    const res = await komari.fileChmod(uuid, norm.path, mode);
    return { uuid, action, path: norm.path, mode, result: res };
  }

  if (action === "chown") {
    const norm = normalizeRemotePath(args && args.path);
    if (!norm.ok) throw new Error(norm.error);
    const opts = {
      uid: args && args.uid !== undefined && args.uid !== null ? Number(args.uid) : undefined,
      gid: args && args.gid !== undefined && args.gid !== null ? Number(args.gid) : undefined,
      owner: args && typeof args.owner === "string" ? args.owner.trim() : "",
      group: args && typeof args.group === "string" ? args.group.trim() : "",
    };
    if (opts.uid === undefined && opts.gid === undefined && !opts.owner && !opts.group) {
      throw new Error("chown requires at least one of uid, gid, owner, or group");
    }
    const res = await komari.fileChown(uuid, norm.path, opts);
    return { uuid, action, path: norm.path, result: res };
  }

  throw new Error(`Unsupported file_ops action "${action}". Allowed: mkdir, copy, move, rename, chmod, chown`);
}

async function fileDeleteAction(komari, uuid, args) {
  const norm = normalizeRemotePath(args && args.path);
  if (!norm.ok) throw new Error(norm.error);
  if (isRootRemotePath(norm.path)) {
    throw new Error("Refusing to delete a filesystem root");
  }
  const recursive = Boolean(args && args.recursive);
  const info = await komari.fileStat(uuid, norm.path);
  if (info && info.is_dir && !recursive) {
    throw new Error(`"${norm.path}" is a directory; pass recursive: true to delete it`);
  }
  const res = await komari.fileDelete(uuid, norm.path);
  return { uuid, path: norm.path, was_dir: Boolean(info && info.is_dir), result: res };
}

module.exports = {
  MAX_INLINE_READ_BYTES,
  MAX_INLINE_WRITE_BYTES,
  fileListAction,
  fileSearchAction,
  fileReadAction,
  fileWriteAction,
  fileOpsAction,
  fileDeleteAction,
  computeRemoteFileSha256,
};
