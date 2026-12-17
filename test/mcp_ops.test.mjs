import test from "node:test";
import assert from "node:assert/strict";
import { createKomariTestEnv } from "./harness.mjs";

test("MCP protocol, telemetry zero-capacity handling, direct ops execution, and strict task ownership isolation", async () => {
  const env = await createKomariTestEnv();
  try {
    // Token A: full_ops on node-web-1 & node-db-2 with allowed_services=["nginx"]
    const tokARes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "codex-ops-A",
      template: "full_ops",
      node_scope: { mode: "selected", uuids: ["node-web-1", "node-db-2"] },
      allowed_services: ["nginx"],
    });
    const tokA = tokARes.body.data.plaintext;

    // Token B: file_ops (NO server_exec!) on node-web-1
    const tokBRes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "file-only-B",
      template: "file_ops",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
    });
    const tokB = tokBRes.body.data.plaintext;

    // Token C: full_ops on node-web-1 (to test cross-token task isolation!)
    const tokCRes = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "codex-ops-C",
      template: "full_ops",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
    });
    const tokC = tokCRes.body.data.plaintext;

    // 1. Standard MCP initialize & tools/list
    const init = await env.mcpCall(tokA, "initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "test" } });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.serverInfo.version, "4.0.3");
    assert.match(init.body.result.instructions, /can_operate/);
    assert.match(init.body.result.instructions, /Komari 后台 → MCP 授权 → 令牌与权限/);

    const toolsA = (await env.mcpCall(tokA, "tools/list", {})).body.result.tools.map((t) => t.name);
    assert.ok(toolsA.includes("komari_exec"));
    assert.ok(toolsA.includes("komari_file_delete"));
    assert.ok(!toolsA.includes("komari_approval_status"), "Approval tool should be removed in 4.0.1");

    const toolsB = (await env.mcpCall(tokB, "tools/list", {})).body.result.tools.map((t) => t.name);
    assert.ok(!toolsB.includes("komari_exec"), "file_ops template must not expose server_exec tools");
    assert.ok(toolsB.includes("komari_file_write"));
    assert.ok(toolsB.includes("komari_file_delete"));

    // 2. History handles zero historical ram_total properly
    const hist = await env.mcpTool(tokA, "komari_history", { uuid: "node-web-1", hours: 6, compare: true });
    assert.ok(!hist.body.result.isError);
    const histData = hist.body.result.structuredContent;
    assert.equal(histData.current.ram_percent, null);
    assert.ok(histData.current.ram_estimated_percent.avg > 0);

    // 3. Triage compares both visible nodes cleanly
    const triage = await env.mcpTool(tokA, "komari_triage", { uuids: ["node-web-1", "node-db-2"], hours: 6 });
    assert.equal(triage.body.result.structuredContent.count, 2);

    // 4. Custom command executes DIRECTLY (zero approval friction!) on batch nodes
    const batchExec = await env.mcpTool(tokA, "komari_exec", {
      uuids: ["node-web-1", "node-db-2"],
      command: "echo direct-exec-ok",
      wait_seconds: 1,
    });
    assert.ok(!batchExec.body.result.isError);
    const taskId = batchExec.body.result.structuredContent.task_id;
    assert.ok(taskId);
    assert.equal(batchExec.body.result.structuredContent.completed, true);

    // 5. Diagnostic & systemd service respect allowed_services
    const diag = await env.mcpTool(tokA, "komari_diagnose", { uuid: "node-web-1", action: "uptime", wait_seconds: 1 });
    assert.ok(!diag.body.result.isError);

    const okSvc = await env.mcpTool(tokA, "komari_service", { uuid: "node-web-1", unit: "nginx", action: "reload", wait_seconds: 1 });
    assert.ok(!okSvc.body.result.isError);

    const denySvc = await env.mcpTool(tokA, "komari_service", { uuid: "node-web-1", unit: "sshd", action: "status" });
    assert.equal(denySvc.body.result.isError, true);
    assert.match(denySvc.body.result.content[0].text, /Systemd 服务白名单/);
    assert.match(denySvc.body.result.content[0].text, /Komari 后台 → MCP 授权 → 令牌与权限/);

    // 6. Task ownership isolation: Token C MUST NOT read Token A's task result!
    const stealTask = await env.mcpTool(tokC, "komari_task_result", { task_id: taskId, uuid: "node-web-1" });
    assert.equal(stealTask.body.result.isError, true);
    assert.match(stealTask.body.result.content[0].text, /not owned by this token/i);

    // Token A CAN read its own task result with pagination
    const ownTask = await env.mcpTool(tokA, "komari_task_result", { task_id: taskId, uuid: "node-web-1", offset: 0, length: 12 });
    assert.ok(!ownTask.body.result.isError);
    assert.equal(ownTask.body.result.structuredContent.truncated, true);
    assert.equal(ownTask.body.result.structuredContent.next_offset, 12);
  } finally {
    await env.close();
  }
});
