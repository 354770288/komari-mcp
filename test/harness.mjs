import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PLUGIN_DIR = path.resolve(__dirname, "..", "plugin");

function compileRoutePattern(pattern) {
  const parts = pattern.split("/").filter(Boolean);
  return {
    pattern,
    match(pathname) {
      const segs = pathname.split("/").filter(Boolean);
      if (segs.length !== parts.length) return false;
      for (let i = 0; i < parts.length; i += 1) {
        if (parts[i].startsWith(":")) continue;
        if (parts[i] !== segs[i]) return false;
      }
      return true;
    },
  };
}

function parseSingleRange(header, size) {
  if (!header || !header.toLowerCase().startsWith("bytes=")) return null;
  const spec = header.slice(6).trim();
  const [a, b] = spec.split("-");
  const start = a === "" ? Math.max(0, size - Number(b)) : Number(a);
  const end = b === "" ? size - 1 : Math.min(size - 1, Number(b));
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start > end || start >= size) return null;
  return { start, end };
}

export async function createKomariTestEnv(options = {}) {
  const tmpRoot = await fsp.mkdtemp(path.join(os.tmpdir(), "komari-mcp-test-"));
  const storageDir = path.join(tmpRoot, "plugin-data");
  const fakeFsDir = path.join(tmpRoot, "agent-fs");
  await fsp.mkdir(storageDir, { recursive: true });
  await fsp.mkdir(fakeFsDir, { recursive: true });

  const state = {
    privateSite: Boolean(options.privateSite),
    komariApiKey: options.komariApiKey !== undefined ? options.komariApiKey : "komari-super-secret-admin-key-9999",
    adminSession: "admin-session-cookie-xyz",
    adminSession2: "admin-session-cookie-second",
    guestSession: "guest-session-cookie-123",
    twoFactorCode: options.twoFactorCode !== undefined ? String(options.twoFactorCode) : "",
    disableStartupConfigRpc: Boolean(options.disableStartupConfigRpc),
    nodes: {
      "node-web-1": {
        uuid: "node-web-1",
        name: "Tokyo-Web-01",
        group: "Production",
        region: "JP",
        os: "Ubuntu 24.04",
        ipv4: "203.0.113.10",
        mem_total: 8 * 1024 ** 3,
        swap_total: 2 * 1024 ** 3,
        disk_total: 100 * 1024 ** 3,
        hidden: false,
        token: "AGENT_SECRET_TOKEN_WEB_1",
      },
      "node-db-2": {
        uuid: "node-db-2",
        name: "Frankfurt-DB-02",
        group: "Database",
        region: "DE",
        os: "Debian 12",
        ipv4: "198.51.100.22",
        mem_total: 16 * 1024 ** 3,
        swap_total: 0,
        disk_total: 500 * 1024 ** 3,
        hidden: false,
        token: "AGENT_SECRET_TOKEN_DB_2",
      },
      "node-hidden-3": {
        uuid: "node-hidden-3",
        name: "Secret-Bastion-03",
        group: "Internal",
        region: "US",
        os: "Ubuntu 24.04",
        ipv4: "192.0.2.99",
        mem_total: 4 * 1024 ** 3,
        swap_total: 0,
        disk_total: 50 * 1024 ** 3,
        hidden: true,
        token: "AGENT_SECRET_TOKEN_HIDDEN_3",
      },
    },
    latestStatus: {
      "node-web-1": {
        client: "node-web-1",
        time: new Date().toISOString(),
        cpu: 22.5,
        ram: 3 * 1024 ** 3,
        ram_total: 8 * 1024 ** 3,
        swap: 0,
        swap_total: 2 * 1024 ** 3,
        disk: 40 * 1024 ** 3,
        disk_total: 100 * 1024 ** 3,
        load: 0.45,
        load5: 0.38,
        load15: 0.31,
        net_in: 120000,
        net_out: 340000,
        net_total_up: 1e10,
        net_total_down: 2e10,
        process: 120,
        connections: 45,
        connections_udp: 5,
        online: true,
        uptime: 864000,
        ping: { "1": { name: "CF", latest: 12, avg: 14, tail: 0.2, loss: 0, min: 10, max: 20 } },
      },
      "node-db-2": {
        client: "node-db-2",
        time: new Date().toISOString(),
        cpu: 95.2,
        ram: 15 * 1024 ** 3,
        ram_total: 16 * 1024 ** 3,
        disk: 300 * 1024 ** 3,
        disk_total: 500 * 1024 ** 3,
        load: 8.2,
        online: true,
        uptime: 432000,
        ping: {},
      },
      "node-hidden-3": {
        client: "node-hidden-3",
        time: new Date().toISOString(),
        cpu: 5.0,
        ram: 1 * 1024 ** 3,
        ram_total: 4 * 1024 ** 3,
        disk: 10 * 1024 ** 3,
        disk_total: 50 * 1024 ** 3,
        load: 0.1,
        online: false,
        uptime: 0,
        ping: {},
      },
    },
    tasks: new Map(), // task_id -> { task_id, clients, command, results: Map(uuid -> row) }
    uploadSessions: new Map(), // upload_id -> { id, uuid, path, size, chunk_size, partPath, received: Set }
    cancelledUploads: [],
    notifications: [],
    execLog: [],
    routes: [], // { method, compiled, handler }
    crons: [],
    unloadFn: null,
  };

  function agentDiskPath(uuid, remotePath) {
    const clean = path.posix.normalize("/" + String(remotePath || "/").replace(/^\/+/, ""));
    return path.join(fakeFsDir, uuid, clean);
  }

  async function seedAgentFile(uuid, remotePath, content) {
    const full = agentDiskPath(uuid, remotePath);
    await fsp.mkdir(path.dirname(full), { recursive: true });
    await fsp.writeFile(full, content);
    return full;
  }

  async function readAgentFile(uuid, remotePath) {
    return await fsp.readFile(agentDiskPath(uuid, remotePath));
  }

  function fileStatSync(uuid, remotePath) {
    const full = agentDiskPath(uuid, remotePath);
    const st = fs.lstatSync(full);
    return {
      name: path.posix.basename(remotePath) || "/",
      path: remotePath,
      is_dir: st.isDirectory(),
      is_symlink: st.isSymbolicLink(),
      size: st.size,
      mode: st.isDirectory() ? "drwxr-xr-x" : "-rw-r--r--",
      mode_octal: (st.mode & 0o777).toString(8).padStart(4, "0"),
      uid: 0,
      gid: 0,
      owner: "root",
      group: "root",
      modified_at: st.mtime.toISOString(),
    };
  }

  // Native Komari RPC implementation
  async function handleSystemRpc(method, params) {
    const p = params || {};
    switch (method) {
      case "common:getVersion":
        return { version: "1.6.2", hash: "ae1ae2a" };
      case "common:getNodes":
        return JSON.parse(JSON.stringify(state.nodes));
      case "common:getNodesLatestStatus": {
        if (p.uuid) return JSON.parse(JSON.stringify(state.latestStatus[p.uuid] || {}));
        if (Array.isArray(p.uuids)) {
          const out = {};
          for (const u of p.uuids) {
            if (state.latestStatus[u]) out[u] = JSON.parse(JSON.stringify(state.latestStatus[u]));
          }
          return out;
        }
        return JSON.parse(JSON.stringify(state.latestStatus));
      }
      case "common:getRecords": {
        const uuid = p.uuid;
        if (p.type === "ping") {
          return {
            count: 2,
            from: p.start,
            to: p.end,
            records: [
              { task_id: 1, time: p.start, value: 12, client: uuid },
              { task_id: 1, time: p.end, value: 18, client: uuid },
            ],
            tasks: [{ id: 1, name: "Cloudflare", type: "icmp", interval: 60, loss: 0, min: 10, max: 20, avg: 15, latest: 18, total: 2, p50: 14, p99: 19 }],
          };
        }
        // Return load history where ram_total is 0 (tests zero-capacity estimation!)
        const t1 = new Date(Date.parse(p.start) + 60000).toISOString();
        const t2 = new Date(Date.parse(p.end) - 60000).toISOString();
        return {
          count: 2,
          from: p.start,
          to: p.end,
          records: {
            [uuid]: [
              { client: uuid, time: t1, cpu: 20, ram: 2 * 1024 ** 3, ram_total: 0, disk: 40 * 1024 ** 3, disk_total: 100 * 1024 ** 3, load: 0.4, net_in: 1000, net_out: 2000 },
              { client: uuid, time: t2, cpu: 40, ram: 4 * 1024 ** 3, ram_total: 0, disk: 42 * 1024 ** 3, disk_total: 100 * 1024 ** 3, load: 0.8, net_in: 3000, net_out: 4000 },
            ],
          },
        };
      }
      case "admin:getSettings":
        return { sitename: "Komari Test", api_key: state.komariApiKey, private_site: state.privateSite };
      case "admin:sendNotification":
        state.notifications.push(p.event);
        return null;
      case "admin:exec": {
        const taskId = `task_${crypto.randomBytes(6).toString("hex")}`;
        const clients = Array.isArray(p.clients) ? p.clients : [];
        const online = [];
        const offline = [];
        const results = new Map();
        for (const u of clients) {
          const st = state.latestStatus[u];
          if (st && st.online) {
            online.push(u);
            const output = `Executed on ${u}: ${p.command}\nActiveState=active\n`;
            results.set(u, {
              task_id: taskId,
              client: u,
              result: output,
              exit_code: 0,
              finished_at: new Date().toISOString(),
              created_at: new Date().toISOString(),
            });
          } else {
            offline.push(u);
            results.set(u, {
              task_id: taskId,
              client: u,
              result: "Client offline!",
              exit_code: -1,
              finished_at: new Date().toISOString(),
              created_at: new Date().toISOString(),
            });
          }
        }
        if (online.length === 0) {
          throw Object.assign(new Error("No clients connected"), { code: -32602 });
        }
        state.tasks.set(taskId, { task_id: taskId, clients, command: p.command, results });
        state.execLog.push({ task_id: taskId, clients, command: p.command });
        return { task_id: taskId, clients: online, queued_clients: [] };
      }
      case "admin:getTaskResultsByTaskId": {
        const t = state.tasks.get(p.task_id);
        return t ? Array.from(t.results.values()) : [];
      }
      case "admin:getSpecificTaskResult": {
        const t = state.tasks.get(p.task_id);
        if (!t || !t.results.has(p.uuid)) throw Object.assign(new Error("Task result not found"), { code: -32044 });
        return t.results.get(p.uuid);
      }
      case "admin:fileListRoots":
        return [{ name: "/", path: "/", is_dir: true }];
      case "admin:fileList": {
        const full = agentDiskPath(p.uuid, p.path);
        const entries = fs.readdirSync(full);
        return entries.map((name) => fileStatSync(p.uuid, path.posix.join(p.path, name)));
      }
      case "admin:fileStat":
        return fileStatSync(p.uuid, p.path);
      case "admin:fileMkdir": {
        const full = agentDiskPath(p.uuid, p.path);
        fs.mkdirSync(full, { recursive: true });
        return { created: true };
      }
      case "admin:fileDelete": {
        const full = agentDiskPath(p.uuid, p.path);
        fs.rmSync(full, { recursive: true, force: false });
        return { deleted: true };
      }
      case "admin:fileMove": {
        const src = agentDiskPath(p.uuid, p.source);
        const dst = agentDiskPath(p.uuid, p.destination);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.renameSync(src, dst);
        return { moved: true };
      }
      case "admin:fileCopy": {
        const src = agentDiskPath(p.uuid, p.source);
        const dst = agentDiskPath(p.uuid, p.destination);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.cpSync(src, dst, { recursive: true });
        return { copied: true };
      }
      case "admin:fileChmod": {
        const full = agentDiskPath(p.uuid, p.path);
        fs.chmodSync(full, parseInt(p.mode, 8));
        return { mode: p.mode };
      }
      case "admin:fileChown":
        return { uid: p.uid ?? 0, gid: p.gid ?? 0 };
      case "admin:fileSearch": {
        const root = agentDiskPath(p.uuid, p.path);
        const q = String(p.query || "").toLowerCase();
        const matches = [];
        const walk = (dir, relBase) => {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const rel = path.posix.join(relBase, entry.name);
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) {
              if (!p.content && entry.name.toLowerCase().includes(q)) {
                matches.push({ path: rel, line: 0, is_dir: true });
              }
              walk(full, rel);
            } else if (!p.content) {
              if (entry.name.toLowerCase().includes(q)) matches.push({ path: rel, line: 0, is_dir: false });
            } else {
              const lines = fs.readFileSync(full, "utf8").split("\n");
              for (let i = 0; i < lines.length; i += 1) {
                if (lines[i].toLowerCase().includes(q)) {
                  matches.push({ path: rel, line: i + 1, text: lines[i].slice(0, 300), is_dir: false });
                  break;
                }
              }
            }
          }
        };
        walk(root, p.path);
        return { matches, limited: false };
      }
      default:
        throw Object.assign(new Error(`RPC method not found: ${method}`), { code: -32601 });
    }
  }

  function identifyPrincipal(req) {
    const auth = String(req.headers.authorization || "");
    if (state.komariApiKey && state.komariApiKey.length >= 12 && auth === `Bearer ${state.komariApiKey}`) {
      return { type: "api_key", roles: ["admin"], user_uuid: "", client_uuid: "", is_api_key: true };
    }
    const cookie = String(req.headers.cookie || "");
    const m = /(?:^|;\s*)session_token=([^;]+)/.exec(cookie);
    if (m) {
      if (m[1] === state.adminSession || m[1] === state.adminSession2) {
        return { type: "user", roles: ["admin"], user_uuid: "admin-user-1", client_uuid: "", is_api_key: false };
      }
      if (m[1] === state.guestSession) {
        return { type: "user", roles: ["guest"], user_uuid: "guest-1", client_uuid: "", is_api_key: false };
      }
    }
    return { type: "anonymous", roles: ["guest"], user_uuid: "", client_uuid: "", is_api_key: false };
  }

  async function readRawBody(req) {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  // Native Komari file transfer routes (/api/admin/client/:uuid/file/...)
  async function handleNativeAdminRoutes(req, res, urlObj, principal) {
    if (urlObj.pathname === "/ping") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("pong");
      return true;
    }

    // Faithfully replicate Komari public:getMe (/api/me)
    if (urlObj.pathname === "/api/me" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      if (principal.type === "user" && principal.roles.includes("admin")) {
        res.end(
          JSON.stringify({
            username: "admin",
            logged_in: true,
            uuid: principal.user_uuid,
            sso_type: "",
            sso_id: "",
            "2fa_enabled": Boolean(state.twoFactorCode),
          })
        );
      } else {
        res.end(JSON.stringify({ username: "Guest", logged_in: false }));
      }
      return true;
    }

    // Faithfully replicate Komari /api/rpc2 sensitive 2FA gate (transport.go + AuthSensitive.go)
    if (urlObj.pathname === "/api/rpc2" && req.method === "POST") {
      const raw = await readRawBody(req);
      let rpcReq = {};
      try {
        rpcReq = JSON.parse(raw.toString("utf8") || "{}");
      } catch (_err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
        return true;
      }
      const id = rpcReq.id ?? null;
      const method = String(rpcReq.method || "");
      const params = rpcReq.params && typeof rpcReq.params === "object" ? rpcReq.params : {};
      res.writeHead(200, { "Content-Type": "application/json" });
      if (!principal.roles.includes("admin")) {
        res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32040, message: "Unauthenticated" } }));
        return true;
      }
      if (method === "admin:getAgentStartupConfig" && state.disableStartupConfigRpc) {
        res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } }));
        return true;
      }
      const isSensitive = method === "admin:getAgentStartupConfig" || method === "admin:exec";
      if (isSensitive && !principal.is_api_key && state.twoFactorCode) {
        const code = String(
          params["2fa_code"] ||
            params.two_factor_code ||
            params.otp ||
            req.headers["x-2fa-code"] ||
            req.headers["x-two-factor-code"] ||
            ""
        ).trim();
        if (!code) {
          res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32041, message: "2FA code is required" } }));
          return true;
        }
        if (code !== state.twoFactorCode) {
          res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32041, message: "Invalid 2FA code" } }));
          return true;
        }
      }
      if (method === "admin:getAgentStartupConfig") {
        if (!String(params.uuid || "").trim()) {
          res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32602, message: "uuid is required" } }));
          return true;
        }
        res.end(JSON.stringify({ jsonrpc: "2.0", id, result: {} }));
        return true;
      }
      if (method === "admin:exec") {
        if (!String(params.command || "").trim()) {
          res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32602, message: "Command cannot be empty" } }));
          return true;
        }
        res.end(JSON.stringify({ jsonrpc: "2.0", id, result: { task_id: "unexpected" } }));
        return true;
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } }));
      return true;
    }

    if (urlObj.pathname === "/api/admin/settings/" && req.method === "GET") {
      if (!principal.roles.includes("admin")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "error", message: "Unauthorized." }));
        return true;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "success", data: { sitename: "Komari Test", api_key: state.komariApiKey } }));
      return true;
    }

    const dlMatch = /^\/api\/admin\/client\/([^/]+)\/file\/download$/.exec(urlObj.pathname);
    if (dlMatch && (req.method === "GET" || req.method === "HEAD")) {
      if (!principal.roles.includes("admin")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "error", message: "Unauthorized." }));
        return true;
      }
      const uuid = decodeURIComponent(dlMatch[1]);
      const remotePath = urlObj.searchParams.get("path") || "";
      const full = agentDiskPath(uuid, remotePath);
      if (!fs.existsSync(full)) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "error", message: "no such file or directory" }));
        return true;
      }
      const st = fs.statSync(full);
      const etag = `"${st.size.toString(16)}-${Math.floor(st.mtimeMs).toString(16)}"`;
      const rangeHeader = req.headers.range;
      const ifRange = req.headers["if-range"];
      const rangeAllowed = !ifRange || ifRange === etag;

      if (req.method === "HEAD" || st.size === 0) {
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(st.size),
          "Accept-Ranges": "bytes",
          ETag: etag,
        });
        res.end();
        return true;
      }

      if (rangeHeader && rangeAllowed) {
        const range = parseSingleRange(rangeHeader, st.size);
        if (!range) {
          res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
          res.end();
          return true;
        }
        const len = range.end - range.start + 1;
        res.writeHead(206, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(len),
          "Content-Range": `bytes ${range.start}-${range.end}/${st.size}`,
          "Accept-Ranges": "bytes",
          ETag: etag,
        });
        fs.createReadStream(full, { start: range.start, end: range.end }).pipe(res);
        return true;
      }

      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(st.size),
        "Accept-Ranges": "bytes",
        ETag: etag,
      });
      fs.createReadStream(full).pipe(res);
      return true;
    }

    const ulMatch = /^\/api\/admin\/client\/([^/]+)\/file\/upload$/.exec(urlObj.pathname);
    if (ulMatch && req.method === "POST") {
      if (!principal.roles.includes("admin")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "error", message: "Unauthorized." }));
        return true;
      }
      const uuid = decodeURIComponent(ulMatch[1]);
      const op = urlObj.searchParams.get("operation") || "init";
      const raw = await readRawBody(req);

      if (op === "init") {
        const body = JSON.parse(raw.toString("utf8"));
        if (body.size < 0 || body.size > 8 * 1024 ** 3) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "error", message: "size exceeds 8 GiB limit" }));
          return true;
        }
        if (body.size === 0) {
          await seedAgentFile(uuid, body.path, Buffer.alloc(0));
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "success", data: { complete: true, chunk_size: body.chunk_size } }));
          return true;
        }
        const uploadId = crypto.randomUUID();
        const partPath = path.join(tmpRoot, `upstream-${uploadId}.part`);
        const fh = await fsp.open(partPath, "w");
        await fh.close();
        state.uploadSessions.set(uploadId, {
          id: uploadId,
          uuid,
          path: body.path,
          size: body.size,
          chunk_size: body.chunk_size || 25 * 1024 * 1024,
          partPath,
          received: new Set(),
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: "success",
            data: {
              upload_id: uploadId,
              chunk_size: body.chunk_size,
              chunk_count: Math.ceil(body.size / body.chunk_size),
              complete: false,
            },
          })
        );
        return true;
      }

      if (op === "chunk") {
        const uploadId = urlObj.searchParams.get("upload_id") || req.headers["x-komari-upload-id"];
        const chunkIndex = Number(urlObj.searchParams.get("chunk_index") || req.headers["x-komari-chunk-index"]);
        const sess = state.uploadSessions.get(uploadId);
        if (!sess || sess.uuid !== uuid) {
          res.writeHead(410, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "error", message: "unknown upload session" }));
          return true;
        }
        const offset = chunkIndex * sess.chunk_size;
        const fh = await fsp.open(sess.partPath, "r+");
        try {
          await fh.write(raw, 0, raw.length, offset);
        } finally {
          await fh.close();
        }
        sess.received.add(chunkIndex);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "success", data: { received: true, chunk_index: chunkIndex, next_offset: offset + raw.length } }));
        return true;
      }

      if (op === "merge") {
        const body = JSON.parse(raw.toString("utf8"));
        const sess = state.uploadSessions.get(body.upload_id);
        if (!sess || sess.uuid !== uuid) {
          res.writeHead(410, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "error", message: "unknown upload session" }));
          return true;
        }
        const target = agentDiskPath(uuid, sess.path);
        await fsp.mkdir(path.dirname(target), { recursive: true });
        await fsp.rename(sess.partPath, target);
        state.uploadSessions.delete(sess.id);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "success", data: { complete: true } }));
        return true;
      }

      if (op === "cancel") {
        let uploadId = urlObj.searchParams.get("upload_id") || "";
        if (!uploadId && raw.length > 0) {
          try {
            uploadId = JSON.parse(raw.toString("utf8")).upload_id || "";
          } catch (_e) {}
        }
        const sess = state.uploadSessions.get(uploadId);
        if (sess) {
          await fsp.unlink(sess.partPath).catch(() => {});
          state.uploadSessions.delete(uploadId);
          state.cancelledUploads.push({ uploadId, path: sess.path, uuid });
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "success", data: { cancelled: true } }));
        return true;
      }
    }

    return false;
  }

  const httpServer = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, "http://127.0.0.1");
    const principal = identifyPrincipal(req);

    // Faithfully replicate Komari Auth.go PrivateSiteMiddleware!
    if (state.privateSite && principal.roles[0] === "guest") {
      const p = urlObj.pathname;
      const publicAllowed =
        p.startsWith("/ping") ||
        p.startsWith("/api/public") ||
        p.startsWith("/api/login") ||
        p.startsWith("/api/me") ||
        p.startsWith("/api/admin") ||
        p.startsWith("/api/clients/") ||
        p.startsWith("/api/preview/") ||
        !p.startsWith("/api");
      if (!publicAllowed) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "error", message: "Private site is enabled, please login first." }));
        return;
      }
    }

    if (await handleNativeAdminRoutes(req, res, urlObj, principal)) {
      return;
    }

    // Match plugin-registered routes (faithfully reproducing internal/plugin/server.go)
    const matched = state.routes.find((r) => r.method === req.method && r.compiled.match(urlObj.pathname));
    if (!matched) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("404 Not Found");
      return;
    }

    const rawBody = await readRawBody(req);
    const queryMap = {};
    for (const [k, v] of urlObj.searchParams.entries()) {
      queryMap[k] = k in queryMap ? `${queryMap[k]},${v}` : v;
    }

    // Faithfully mirror hook.go: req.body is string(body), NO req.params!
    const pluginReq = {
      method: req.method,
      url: req.url,
      headers: Object.assign({}, req.headers),
      query: queryMap,
      body: rawBody.toString("utf8"),
      context: {
        principal,
        role: principal.roles[0],
        user_uuid: principal.user_uuid || undefined,
        client_uuid: principal.client_uuid || undefined,
        remote_ip: "127.0.0.1",
        user_agent: String(req.headers["user-agent"] || ""),
      },
    };

    let aborted = false;
    req.on("close", () => {
      if (!res.writableEnded) aborted = true;
    });

    const headersOut = new Map();
    const bufferedChunks = [];
    let committed = false;
    let ended = false;

    const pluginRes = {
      statusCode: 200,
      statusMessage: "",
      streaming: false,
      isAborted: () => aborted,
      setHeader(name, value) {
        headersOut.set(String(name).toLowerCase(), value);
        return pluginRes;
      },
      getHeader(name) {
        return headersOut.get(String(name).toLowerCase());
      },
      removeHeader(name) {
        headersOut.delete(String(name).toLowerCase());
      },
      write(data) {
        if (ended || aborted) return false;
        const buf = data instanceof Uint8Array ? Buffer.from(data.buffer, data.byteOffset, data.byteLength) : Buffer.from(String(data), "utf8");
        if (pluginRes.streaming) {
          if (!committed) {
            for (const [k, v] of headersOut.entries()) res.setHeader(k, v);
            res.writeHead(pluginRes.statusCode);
            committed = true;
          }
          res.write(buf);
          return !aborted;
        }
        bufferedChunks.push(buf);
        return true;
      },
      end(tail) {
        if (ended) return pluginRes;
        ended = true;
        if (tail !== undefined && tail !== null && tail !== "") {
          const buf = Buffer.from(String(tail), "utf8");
          if (pluginRes.streaming && committed) {
            res.write(buf);
          } else {
            bufferedChunks.push(buf);
          }
        }
        if (!committed) {
          for (const [k, v] of headersOut.entries()) res.setHeader(k, v);
          res.writeHead(pluginRes.statusCode);
          committed = true;
          if (bufferedChunks.length > 0) {
            res.write(Buffer.concat(bufferedChunks));
          }
        }
        res.end();
        return pluginRes;
      },
    };

    try {
      await matched.handler(pluginReq, pluginRes);
    } catch (err) {
      if (!ended) {
        pluginRes.statusCode = 500;
        pluginRes.end(err.message);
      }
    }
  });

  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const { port } = httpServer.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  async function loadPlugin() {
    state.routes = [];
    state.crons = [];

    const mockServerModule = {
      route(method, routePath, handler) {
        const compiled = compileRoutePattern(routePath);
        const existingIdx = state.routes.findIndex((r) => r.method === method.toUpperCase() && r.compiled.pattern === routePath);
        const entry = { method: method.toUpperCase(), compiled, handler };
        if (existingIdx >= 0) state.routes[existingIdx] = entry;
        else state.routes.push(entry);
      },
      call: handleSystemRpc,
      cron(expr, fn) {
        state.crons.push({ expr, fn });
      },
      async getConfig() {
        return {
          public_base_url: baseUrl,
          internal_base_url: baseUrl,
        };
      },
    };

    // Execute plugin/script.js in a clean VM context mirroring MoeJS global load()/unload()
    const nodeRequire = createRequire(path.join(PLUGIN_DIR, "script.js"));
    // Clear cached lib modules so reload() genuinely reloads fresh module state
    for (const k of Object.keys(nodeRequire.cache)) {
      if (k.startsWith(PLUGIN_DIR)) delete nodeRequire.cache[k];
    }

    const pluginRequire = (id) => {
      if (id === "server") return mockServerModule;
      return nodeRequire(id);
    };

    const prevStorageDir = globalThis.__storageDir__;
    globalThis.__storageDir__ = storageDir;

    const sandbox = {
      require: pluginRequire,
      console,
      Buffer,
      URL,
      URLSearchParams,
      fetch,
      setTimeout,
      clearTimeout,
      setInterval,
      clearInterval,
      __storageDir__: storageDir,
      __dirname: PLUGIN_DIR,
      __filename: path.join(PLUGIN_DIR, "script.js"),
      globalThis: null,
    };
    sandbox.globalThis = sandbox;
    sandbox.global = sandbox;

    const scriptSrc = fs.readFileSync(path.join(PLUGIN_DIR, "script.js"), "utf8");
    vm.runInNewContext(scriptSrc, sandbox, { filename: path.join(PLUGIN_DIR, "script.js") });

    if (typeof sandbox.load !== "function") {
      throw new Error("script.js did not define global load()");
    }
    state.unloadFn = typeof sandbox.unload === "function" ? sandbox.unload : null;
    await sandbox.load();
    globalThis.__storageDir__ = prevStorageDir;
  }

  await loadPlugin();

  async function reload() {
    if (state.unloadFn) await state.unloadFn();
    await loadPlugin();
  }

  async function adminApi(method, apiPath, body, extraHeaders = {}) {
    const headers = Object.assign(
      {
        Cookie: `session_token=${state.adminSession}`,
        "X-Komari-MCP-Admin": "1",
      },
      extraHeaders
    );
    const opts = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(`${baseUrl}${apiPath}`, opts);
    const json = await resp.json().catch(() => ({}));
    return { status: resp.status, body: json };
  }

  async function mcpCall(token, method, params, id = 1) {
    const resp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    const text = await resp.text();
    return { status: resp.status, body: text ? JSON.parse(text) : null };
  }

  async function mcpTool(token, name, args = {}) {
    const res = await mcpCall(token, "tools/call", { name, arguments: args });
    return res;
  }

  // Simulate direct WebSocket upload route invocation on plugin handler (tests req.upgradeWebSocket binary ArrayBuffer!)
  async function openMockUploadWebSocket(ticketId) {
    const route = state.routes.find((r) => r.method === "GET" && r.compiled.pattern === "/mcp/transfer/ws/:ticket");
    if (!route) throw new Error("WS upload route not registered");

    const receivedFromServer = [];
    let closed = false;
    let wsObj = null;

    const req = {
      method: "GET",
      url: `/mcp/transfer/ws/${ticketId}`,
      headers: { upgrade: "websocket", connection: "Upgrade" },
      query: {},
      body: "",
      context: { principal: { type: "anonymous", roles: ["guest"] }, remote_ip: "127.0.0.1" },
      async upgradeWebSocket() {
        wsObj = {
          readyState: 1,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data) {
            receivedFromServer.push(typeof data === "string" ? JSON.parse(data) : data);
          },
          close() {
            wsObj.readyState = 3;
            closed = true;
          },
        };
        return wsObj;
      },
    };
    const res = {
      statusCode: 200,
      setHeader() {},
      end(body) {
        receivedFromServer.push({ httpError: res.statusCode, body });
      },
    };

    await route.handler(req, res);

    return {
      messages: receivedFromServer,
      isClosed: () => closed,
      async sendFromClient(data) {
        if (!wsObj || !wsObj.onmessage) throw new Error("WebSocket not upgraded");
        const prevLen = receivedFromServer.length;
        wsObj.onmessage({ data });
        // Wait for async queue handler to produce a reply
        for (let i = 0; i < 200; i += 1) {
          if (receivedFromServer.length > prevLen) return receivedFromServer[receivedFromServer.length - 1];
          await new Promise((r) => setTimeout(r, 5));
        }
        throw new Error("Timed out waiting for WS server message");
      },
      disconnect() {
        if (wsObj && wsObj.onclose) wsObj.onclose({ code: 1006, reason: "", wasClean: false });
      },
    };
  }

  async function close() {
    if (state.unloadFn) await state.unloadFn();
    await new Promise((resolve) => httpServer.close(resolve));
    await fsp.rm(tmpRoot, { recursive: true, force: true });
  }

  return {
    baseUrl,
    storageDir,
    tmpRoot,
    state,
    seedAgentFile,
    readAgentFile,
    adminApi,
    mcpCall,
    mcpTool,
    openMockUploadWebSocket,
    reload,
    close,
  };
}
