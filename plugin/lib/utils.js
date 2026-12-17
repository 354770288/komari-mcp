"use strict";

const crypto = require("crypto");

function sha256Hex(input) {
  const hash = crypto.createHash("sha256");
  if (typeof input === "string") {
    hash.update(input, "utf8");
  } else if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    hash.update(input);
  } else {
    hash.update(String(input || ""), "utf8");
  }
  return hash.digest("hex");
}

function randomHex(byteLength) {
  return crypto.randomBytes(byteLength).toString("hex");
}

function randomId(prefix, byteLength) {
  const hex = randomHex(byteLength || 8);
  return prefix ? `${prefix}_${hex}` : hex;
}

// Safe byte concatenation that skips 0-length chunks.
// Note: Komari 1.6.2's MoeJS Buffer.concat breaks out of its loop on a 0-byte
// leading chunk (which aes-256-gcm cipher.update() returns), yielding all zeros.
function concatBytes(parts) {
  if (!Array.isArray(parts) || parts.length === 0) {
    return Buffer.alloc(0);
  }
  let total = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const p = parts[i];
    if (p && p.length) {
      total += p.length;
    }
  }
  const out = Buffer.alloc(total);
  let offset = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const p = parts[i];
    if (!p || p.length === 0) {
      continue;
    }
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  if (typeof crypto.timingSafeEqual === "function") {
    try {
      return crypto.timingSafeEqual(bufA, bufB);
    } catch (_err) {
      // Fall through to constant-time JS comparison if runtime lacks native support
    }
  }
  let diff = 0;
  for (let i = 0; i < bufA.length; i += 1) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

function canonicalValue(val) {
  if (val === null || typeof val !== "object") {
    return val;
  }
  if (Array.isArray(val)) {
    return val.map(canonicalValue);
  }
  const out = {};
  const keys = Object.keys(val).sort();
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i];
    if (val[k] !== undefined) {
      out[k] = canonicalValue(val[k]);
    }
  }
  return out;
}

function canonicalJson(value) {
  return JSON.stringify(canonicalValue(value));
}

function getHeader(req, name) {
  if (!req || !req.headers || !name) {
    return "";
  }
  const key = String(name).toLowerCase();
  const val = req.headers[key];
  if (Array.isArray(val)) {
    if (key === "cookie") {
      return val.map((v) => String(v || "").trim()).filter(Boolean).join("; ");
    }
    return val.length > 0 ? String(val[0] || "") : "";
  }
  if (val === undefined || val === null) {
    return "";
  }
  return String(val);
}

function getCookieValue(req, cookieName) {
  const raw = getHeader(req, "cookie");
  if (!raw || !cookieName) {
    return "";
  }
  const parts = raw.split(";");
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i].trim();
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    if (name === cookieName) {
      const val = part.slice(eq + 1).trim();
      try {
        return decodeURIComponent(val);
      } catch (_err) {
        return val;
      }
    }
  }
  return "";
}

function parseBearerToken(req) {
  const raw = getHeader(req, "authorization").trim();
  if (!raw) {
    return "";
  }
  const match = /^Bearer\s+(.+)$/i.exec(raw);
  return match ? match[1].trim() : "";
}

function parsePathname(urlStr) {
  const raw = String(urlStr || "/");
  const qIdx = raw.indexOf("?");
  const pathOnly = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
  const hIdx = pathOnly.indexOf("#");
  return hIdx >= 0 ? pathOnly.slice(0, hIdx) : pathOnly;
}

function parseQuery(req) {
  const out = {};
  if (req && req.query && typeof req.query === "object") {
    const keys = Object.keys(req.query);
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      out[k] = req.query[k] === undefined || req.query[k] === null ? "" : String(req.query[k]);
    }
  }
  const raw = String((req && req.url) || "");
  const qIdx = raw.indexOf("?");
  if (qIdx >= 0) {
    const qs = raw.slice(qIdx + 1);
    const parts = qs.split("&");
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (!part) continue;
      const eq = part.indexOf("=");
      const k = decodeURIComponent((eq >= 0 ? part.slice(0, eq) : part).replace(/\+/g, " "));
      const v = eq >= 0 ? decodeURIComponent(part.slice(eq + 1).replace(/\+/g, " ")) : "";
      if (!(k in out)) {
        out[k] = v;
      }
    }
  }
  return out;
}

function extractPathSuffix(urlStr, prefix) {
  const pathname = parsePathname(urlStr);
  if (!pathname.startsWith(prefix)) {
    return "";
  }
  const rest = pathname.slice(prefix.length);
  const slashIdx = rest.indexOf("/");
  const segment = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  try {
    return decodeURIComponent(segment);
  } catch (_err) {
    return segment;
  }
}

function parseJsonBody(req) {
  const raw = req && typeof req.body === "string" ? req.body.trim() : "";
  if (!raw) {
    return { ok: true, data: {} };
  }
  try {
    const parsed = JSON.parse(raw);
    return { ok: true, data: parsed };
  } catch (err) {
    return { ok: false, error: `Invalid JSON body: ${err.message}` };
  }
}

function sendJson(res, statusCode, payload) {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(payload));
  return res;
}

function normalizeRemotePath(input) {
  if (typeof input !== "string") {
    return { ok: false, error: "path must be a string" };
  }
  const trimmed = input.trim();
  if (!trimmed) {
    return { ok: false, error: "path is required" };
  }
  if (trimmed.indexOf("\0") >= 0 || /[\r\n]/.test(trimmed)) {
    return { ok: false, error: "path contains illegal control characters" };
  }
  // Support Windows paths like C:\foo or /C:/foo alongside standard POSIX paths
  let normalized = trimmed.replace(/\\/g, "/");
  let drivePrefix = "";
  const winMatch = /^([A-Za-z]:)(\/.*)?$/.exec(normalized);
  if (winMatch) {
    drivePrefix = winMatch[1].toUpperCase();
    normalized = winMatch[2] || "/";
  } else if (!normalized.startsWith("/")) {
    return { ok: false, error: "path must be an absolute path starting with /" };
  }

  const rawParts = normalized.split("/");
  const stack = [];
  for (let i = 0; i < rawParts.length; i += 1) {
    const seg = rawParts[i];
    if (!seg || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (stack.length > 0) {
        stack.pop();
      }
      continue;
    }
    stack.push(seg);
  }
  const canonical = drivePrefix + "/" + stack.join("/");
  return { ok: true, path: canonical };
}

function isRootRemotePath(canonicalPath) {
  if (!canonicalPath) return true;
  if (canonicalPath === "/") return true;
  return /^[A-Za-z]:\/$/.test(canonicalPath);
}

function remoteBasename(remotePath) {
  const s = String(remotePath || "").replace(/\\/g, "/").replace(/\/+$/, "");
  const idx = s.lastIndexOf("/");
  return idx >= 0 ? s.slice(idx + 1) : s;
}

function isPathWithinPrefix(targetPath, prefix) {
  const normTarget = normalizeRemotePath(targetPath);
  const normPrefix = normalizeRemotePath(prefix);
  if (!normTarget.ok || !normPrefix.ok) {
    return false;
  }
  const t = normTarget.path;
  const p = normPrefix.path;
  if (p === "/") {
    return t.startsWith("/");
  }
  if (/^[A-Za-z]:\/$/.test(p)) {
    return t.toUpperCase().startsWith(p.toUpperCase());
  }
  if (t === p) {
    return true;
  }
  return t.startsWith(p + "/");
}

const SYSTEMD_UNIT_RE = /^[A-Za-z0-9_][A-Za-z0-9_.:-]*(?:@[A-Za-z0-9_][A-Za-z0-9_.:-]*)?$/;

function validateSystemdUnit(unit) {
  if (typeof unit !== "string") {
    return { ok: false, error: "unit must be a string" };
  }
  const trimmed = unit.trim();
  if (!trimmed) {
    return { ok: false, error: "unit is required" };
  }
  const stem = trimmed.endsWith(".service") ? trimmed.slice(0, -".service".length) : trimmed;
  if (
    !stem ||
    stem.length > 247 ||
    stem.includes("..") ||
    stem.endsWith(".") ||
    stem.endsWith(".service") ||
    !SYSTEMD_UNIT_RE.test(stem)
  ) {
    return { ok: false, error: "Invalid systemd service unit name" };
  }
  return { ok: true, stem, unit: `${stem}.service` };
}

function inferPublicBaseUrl(req, configuredBaseUrl) {
  const explicit = String(configuredBaseUrl || "").trim().replace(/\/+$/, "");
  if (explicit) {
    return explicit;
  }
  const fwdProto = getHeader(req, "x-forwarded-proto").split(",")[0].trim().toLowerCase();
  const proto = fwdProto === "https" || fwdProto === "http" ? fwdProto : "http";
  const fwdHost = getHeader(req, "x-forwarded-host").split(",")[0].trim();
  const host = fwdHost || getHeader(req, "host").trim() || "127.0.0.1:25774";
  return `${proto}://${host}`.replace(/\/+$/, "");
}

function clampInt(value, minVal, maxVal, fallback) {
  if (value === undefined || value === null || value === "") {
    return fallback;
  }
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    return fallback;
  }
  if (n < minVal) return minVal;
  if (n > maxVal) return maxVal;
  return n;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function truncateText(text, maxLen) {
  const s = String(text || "");
  if (s.length <= maxLen) return s;
  return s.slice(0, maxLen) + `... [truncated ${s.length - maxLen} chars]`;
}

function nowIso() {
  return new Date().toISOString();
}

module.exports = {
  sha256Hex,
  randomHex,
  randomId,
  concatBytes,
  timingSafeEqualStr,
  canonicalJson,
  getHeader,
  getCookieValue,
  parseBearerToken,
  parsePathname,
  parseQuery,
  extractPathSuffix,
  parseJsonBody,
  sendJson,
  normalizeRemotePath,
  isRootRemotePath,
  remoteBasename,
  isPathWithinPrefix,
  validateSystemdUnit,
  inferPublicBaseUrl,
  clampInt,
  sleep,
  truncateText,
  nowIso,
};
