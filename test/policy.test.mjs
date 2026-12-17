import test from "node:test";
import assert from "node:assert/strict";
import { createKomariTestEnv } from "./harness.mjs";

test("Token lifecycle, public monitor vs operable node split, hidden isolation, path rules, and revocation", async () => {
  const env = await createKomariTestEnv();
  try {
    // 1. Token with ONLY node-web-1 operable, default monitor_scope="public_all"
    const created = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "scoped-web1",
      node_scope: { mode: "selected", uuids: ["node-web-1"], include_hidden: false },
      permissions: {
        monitor_read: true,
        server_exec: true,
        file_read: true,
        file_write: false,
      },
      allowed_paths: ["/var/log"],
      denied_paths: ["/var/log/secret"],
    });
    assert.equal(created.status, 201);
    const tokId = created.body.data.token.id;
    const plaintext = created.body.data.plaintext;
    assert.ok(plaintext.startsWith("kmcp_"));

    // Plaintext must NEVER appear in token listing
    const listRes = await env.adminApi("GET", "/api/admin/mcp/tokens");
    assert.equal(listRes.status, 200);
    assert.ok(!JSON.stringify(listRes.body).includes(plaintext));

    // 2. komari_whoami shows BOTH public nodes (can_operate=true ONLY on node-web-1), still hides node-hidden-3!
    const who = await env.mcpTool(plaintext, "komari_whoami");
    assert.equal(who.status, 200);
    const whoData = who.body.result.structuredContent;
    assert.equal(whoData.visible_node_count, 2);
    assert.equal(whoData.operable_node_count, 1);
    assert.equal(whoData.operable_nodes[0].uuid, "node-web-1");
    assert.ok(!JSON.stringify(who.body).includes("node-hidden-3"));
    assert.ok(!JSON.stringify(who.body).includes("AGENT_SECRET_TOKEN"));
    assert.ok(!JSON.stringify(who.body).includes(env.state.komariApiKey));

    // 3. Fleet status sees all 2 public nodes with exact can_operate flags; reading node-db-2 status works!
    const st = await env.mcpTool(plaintext, "komari_status");
    const stData = st.body.result.structuredContent;
    assert.equal(stData.total_visible, 2);
    assert.equal(stData.total_operable, 1);
    const webRow = stData.rows.find((r) => r.uuid === "node-web-1");
    const dbRow = stData.rows.find((r) => r.uuid === "node-db-2");
    assert.equal(webRow.can_operate, true);
    assert.equal(dbRow.can_operate, false);

    const okGetDb = await env.mcpTool(plaintext, "komari_get", { uuid: "node-db-2" });
    assert.ok(!okGetDb.body.result.isError);
    assert.equal(okGetDb.body.result.structuredContent.can_operate, false);

    // Hidden node-hidden-3 MUST still be denied even for monitor_read
    const denyHidden = await env.mcpTool(plaintext, "komari_get", { uuid: "node-hidden-3" });
    assert.equal(denyHidden.body.result.isError, true);

    // 4. Active operations on non-operable node-db-2 MUST be denied with actionable Chinese guidance!
    const denyExecDb = await env.mcpTool(plaintext, "komari_exec", { uuid: "node-db-2", command: "uptime" });
    assert.equal(denyExecDb.body.result.isError, true);
    const denyExecText = denyExecDb.body.result.content[0].text;
    assert.match(denyExecText, /scoped-web1/);
    assert.match(denyExecText, /可操作节点/);
    assert.match(denyExecText, /Komari 后台 → MCP 授权 → 令牌与权限/);

    const denyFileDb = await env.mcpTool(plaintext, "komari_file_list", { uuid: "node-db-2", path: "/var/log" });
    assert.equal(denyFileDb.body.result.isError, true);

    // 5. Batch command with 1 operable + 1 non-operable node MUST fail-closed (0 executions dispatched!)
    const prevExecs = env.state.execLog.length;
    const denyBatch = await env.mcpTool(plaintext, "komari_exec", {
      uuids: ["node-web-1", "node-db-2"],
      command: "uname -a",
    });
    assert.equal(denyBatch.body.result.isError, true);
    assert.equal(env.state.execLog.length, prevExecs, "Fail-closed batch must not touch any node");

    // 6. Strict monitor_scope="operable_only" hides node-db-2 from monitoring too
    const strictTokRes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "strict-only-web1",
      monitor_scope: "operable_only",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
      permissions: { monitor_read: true },
    });
    const strictTok = strictTokRes.body.data.plaintext;
    const strictStatus = await env.mcpTool(strictTok, "komari_status");
    assert.equal(strictStatus.body.result.structuredContent.total_visible, 1);
    const strictDenyDb = await env.mcpTool(strictTok, "komari_get", { uuid: "node-db-2" });
    assert.equal(strictDenyDb.body.result.isError, true);

    // 7. Zero operable nodes + public_all still allows full public monitoring!
    const zeroOpRes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "monitor-only-0-nodes",
      template: "inspector",
      node_scope: { mode: "selected", uuids: [] },
    });
    const zeroOpTok = zeroOpRes.body.data.plaintext;
    const zeroStatus = await env.mcpTool(zeroOpTok, "komari_status");
    assert.equal(zeroStatus.body.result.structuredContent.total_visible, 2);
    assert.equal(zeroStatus.body.result.structuredContent.total_operable, 0);

    // 8. Path prefix rules + traversal protection + denied_paths precedence
    await env.seedAgentFile("node-web-1", "/var/log/app.log", "line1\nline2\n");
    await env.seedAgentFile("node-web-1", "/var/log/secret/key.txt", "TOP_SECRET");
    await env.seedAgentFile("node-web-1", "/var/log-evil/pwn.txt", "EVIL");
    await env.seedAgentFile("node-web-1", "/etc/passwd", "root:x:0:0");

    const okRead = await env.mcpTool(plaintext, "komari_file_read", { uuid: "node-web-1", path: "/var/log/app.log" });
    assert.ok(!okRead.body.result.isError);
    assert.equal(okRead.body.result.structuredContent.content, "line1\nline2\n");

    assert.equal((await env.mcpTool(plaintext, "komari_file_read", { uuid: "node-web-1", path: "/var/log/secret/key.txt" })).body.result.isError, true);
    assert.equal((await env.mcpTool(plaintext, "komari_file_read", { uuid: "node-web-1", path: "/var/log-evil/pwn.txt" })).body.result.isError, true);
    assert.equal((await env.mcpTool(plaintext, "komari_file_read", { uuid: "node-web-1", path: "/var/log/../../etc/passwd" })).body.result.isError, true);

    // 9. monitor_scope="none" disables monitoring tools while still exposing operable_nodes in komari_whoami
    const noMonRes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "no-monitor-tok",
      monitor_scope: "none",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
      permissions: { server_exec: true },
    });
    const noMonTok = noMonRes.body.data.plaintext;
    const noMonWho = await env.mcpTool(noMonTok, "komari_whoami");
    assert.equal(noMonWho.body.result.structuredContent.visible_node_count, 0);
    assert.equal(noMonWho.body.result.structuredContent.operable_node_count, 1);
    const noMonStatus = await env.mcpTool(noMonTok, "komari_status");
    assert.equal(noMonStatus.body.result.isError, true);
    const noMonExec = await env.mcpTool(noMonTok, "komari_exec", { uuid: "node-web-1", command: "id", wait_seconds: 1 });
    assert.ok(!noMonExec.body.result.isError);

    // 10. Pause/resume, rotation, and deletion (merged permanent revocation)
    await env.adminApi("PUT", `/api/admin/mcp/tokens/${tokId}`, { enabled: false });
    const whilePaused = await env.mcpTool(plaintext, "komari_whoami");
    assert.equal(whilePaused.status, 403);
    assert.equal(whilePaused.body.error.data.code, "TOKEN_PAUSED");
    await env.adminApi("PUT", `/api/admin/mcp/tokens/${tokId}`, { enabled: true });
    assert.equal((await env.mcpTool(plaintext, "komari_whoami")).status, 200);

    const rot = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/rotate`, {});
    const newPlaintext = rot.body.data.plaintext;
    assert.equal((await env.mcpTool(plaintext, "komari_whoami")).status, 401);
    assert.equal((await env.mcpTool(newPlaintext, "komari_whoami")).status, 200);

    // Legacy /revoke route is removed in 4.0.3 (merged into DELETE)
    const oldRevoke = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/revoke`, {});
    assert.equal(oldRevoke.status, 404);

    const delRes = await env.adminApi("DELETE", `/api/admin/mcp/tokens/${tokId}`);
    assert.equal(delRes.status, 200);
    const afterDel = await env.mcpTool(newPlaintext, "komari_whoami");
    assert.equal(afterDel.status, 401);
    assert.equal(afterDel.body.error.data.code, "UNAUTHORIZED");
    // Audit log retains deletion record even after token removal
    const auditAfterDel = await env.adminApi("GET", "/api/admin/mcp/audit?action=token_delete");
    assert.equal(auditAfterDel.status, 200);
    assert.ok(auditAfterDel.body.data.total >= 1);
  } finally {
    await env.close();
  }
});
