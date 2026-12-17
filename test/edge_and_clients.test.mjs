import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createKomariTestEnv, PLUGIN_DIR } from "./harness.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

test("Stdio bridge E2E (initialize, tools/list, komari_local_upload & komari_local_download)", async () => {
  const env = await createKomariTestEnv();
  try {
    const created = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "stdio-bridge-tok",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
      permissions: { monitor_read: true, file_read: true, file_write: true },
    });
    const token = created.body.data.plaintext;

    const srcFile = path.join(env.tmpRoot, "stdio-src.bin");
    const dstFile = path.join(env.tmpRoot, "stdio-dst.bin");
    const payload = crypto.randomBytes(1500 * 1024 + 19);
    const expectedSha = crypto.createHash("sha256").update(payload).digest("hex");
    await fsp.writeFile(srcFile, payload);

    const child = spawn(process.execPath, [path.join(ROOT_DIR, "client/komari-mcp-stdio.mjs"), "--enable-local-transfer"], {
      env: {
        ...process.env,
        KOMARI_MCP_URL: `${env.baseUrl}/mcp`,
        KOMARI_MCP_TOKEN: token,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stdoutBuf = "";
    const pendingResolvers = new Map();
    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
      let nl;
      while ((nl = stdoutBuf.indexOf("\n")) >= 0) {
        const line = stdoutBuf.slice(0, nl).trim();
        stdoutBuf = stdoutBuf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        const resolve = pendingResolvers.get(msg.id);
        if (resolve) {
          pendingResolvers.delete(msg.id);
          resolve(msg);
        }
      }
    });

    const rpc = (id, method, params) =>
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`stdio timeout for ${method}`)), 10000);
        pendingResolvers.set(id, (msg) => {
          clearTimeout(t);
          resolve(msg);
        });
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });

    try {
      const init = await rpc(1, "initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "stdio-test" } });
      assert.equal(init.result.serverInfo.version, "4.0.4");

      const listed = await rpc(2, "tools/list", {});
      const names = listed.result.tools.map((t) => t.name);
      assert.ok(names.includes("komari_local_upload"));
      assert.ok(names.includes("komari_local_download"));

      const up = await rpc(3, "tools/call", {
        name: "komari_local_upload",
        arguments: { uuid: "node-web-1", local_path: srcFile, remote_path: "/tmp/stdio-test.bin" },
      });
      assert.ok(!up.result.isError);
      assert.equal(up.result.structuredContent.sha256, expectedSha);

      const dl = await rpc(4, "tools/call", {
        name: "komari_local_download",
        arguments: { uuid: "node-web-1", remote_path: "/tmp/stdio-test.bin", local_path: dstFile },
      });
      assert.ok(!dl.result.isError);
      assert.equal(dl.result.structuredContent.sha256, expectedSha);

      // Non-operable node through stdio bridge is still rejected by server
      const denied = await rpc(5, "tools/call", {
        name: "komari_local_upload",
        arguments: { uuid: "node-db-2", local_path: srcFile, remote_path: "/tmp/nope.bin" },
      });
      assert.equal(denied.result.isError, true);
    } finally {
      child.kill();
    }
  } finally {
    await env.close();
  }
});

test("Seamless 4.0.0 -> 4.0.1 state migration, file_write includes chmod/delete, and corrupted state fail-closed", async () => {
  const env = await createKomariTestEnv();
  try {
    // Seed a legacy 4.0.0 version:1 state file directly on disk and reload plugin!
    const legacySecret = "kmcp_abcd1234_legacysecretvalue0123456789abcdef";
    const legacyHash = crypto.createHash("sha256").update(legacySecret).digest("hex");
    const stateFile = path.join(env.storageDir, "komari-mcp-state.json");
    await fsp.writeFile(
      stateFile,
      JSON.stringify({
        version: 1,
        policy_version: 3,
        settings: { enabled: true, internal_base_url: env.baseUrl, public_base_url: env.baseUrl },
        tokens: [
          {
            id: "tok_legacy1",
            name: "upgraded-from-4.0.0",
            token_prefix: "kmcp_abcd1234",
            token_hash: legacyHash,
            enabled: true,
            revoked_at: null,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
            node_scope: { mode: "selected", uuids: ["node-web-1"], groups: [], include_hidden: false },
            actions: {
              monitor_read: "allow",
              command_exec: "allow",
              file_read: "allow",
              file_write: "allow",
              file_meta: "approve",
              file_delete: "approve",
            },
          },
        ],
        approvals: [],
        tasks: [],
        audit: [],
      }),
      "utf8"
    );

    await env.reload();

    // Legacy token must keep working smoothly after migration, with file_write covering chmod & delete!
    const who = await env.mcpTool(legacySecret, "komari_whoami");
    assert.equal(who.status, 200);
    const whoData = who.body.result.structuredContent;
    assert.equal(whoData.token.permissions.server_exec, true);
    assert.equal(whoData.token.permissions.file_write, true);
    assert.equal(whoData.token.monitor_scope, "public_all");
    assert.equal(whoData.visible_node_count, 2);
    assert.equal(whoData.operable_node_count, 1);

    await env.seedAgentFile("node-web-1", "/tmp/mig.txt", "ok");
    const chm = await env.mcpTool(legacySecret, "komari_file_ops", { uuid: "node-web-1", action: "chmod", path: "/tmp/mig.txt", mode: "0600" });
    assert.ok(!chm.body.result.isError);
    const del = await env.mcpTool(legacySecret, "komari_file_delete", { uuid: "node-web-1", path: "/tmp/mig.txt" });
    assert.ok(!del.body.result.isError);

    // Corrupted state store fail-closed test
    await fsp.writeFile(stateFile, "{corrupted-not-valid-json", "utf8");
    await env.reload();

    const files = fs.readdirSync(env.storageDir);
    assert.ok(files.some((f) => f.includes(".corrupt.")), "Corrupted state must be backed up instead of overwritten");

    const blocked = await env.mcpTool(legacySecret, "komari_whoami");
    assert.equal(blocked.status, 503);
    assert.equal(blocked.body.error.data.code, "STORE_CORRUPTED");
  } finally {
    await env.close();
  }
});

test("Manifest 4.0.4 conforms to Komari plugin constraints", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(PLUGIN_DIR, "komari-plugin.json"), "utf8"));
  assert.equal(manifest.version, "4.0.4");
  assert.match(manifest.short, /^[A-Za-z0-9_-]+$/);
  assert.equal(manifest.permissions.node, true);
  assert.equal(manifest.permissions.allowRoutes, true);
  assert.equal(manifest.permissions.allowSystemRPC, true);
  assert.ok(!manifest.permissions.allowExec);
  assert.ok(!manifest.permissions.allowListen);
  assert.ok(!manifest.permissions.allowAllFileAccess);
  assert.ok(!manifest.permissions.allowHooks);
  assert.ok(!manifest.permissions.allowHTMLInject);
});
