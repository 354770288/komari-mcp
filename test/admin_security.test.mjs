import test from "node:test";
import assert from "node:assert/strict";
import { createKomariTestEnv } from "./harness.mjs";

test("Admin/MCP auth separation, CSRF check, private site compatibility, kill switch, and plugin reload persistence", async () => {
  const env = await createKomariTestEnv({ privateSite: true });
  try {
    // 1. Anonymous, Guest session, and Komari API Key MUST ALL be rejected from /api/admin/mcp/*
    const anonBoot = await fetch(`${env.baseUrl}/api/admin/mcp/bootstrap`);
    assert.equal(anonBoot.status, 401);

    const guestBoot = await fetch(`${env.baseUrl}/api/admin/mcp/bootstrap`, {
      headers: { Cookie: `session_token=${env.state.guestSession}` },
    });
    assert.equal(guestBoot.status, 401);

    const apiKeyBoot = await fetch(`${env.baseUrl}/api/admin/mcp/bootstrap`, {
      headers: { Authorization: `Bearer ${env.state.komariApiKey}` },
    });
    assert.equal(apiKeyBoot.status, 401, "Komari API Key must NOT access human-admin MCP control plane");

    // 2. Human admin session WITHOUT CSRF header cannot mutate tokens or approve requests
    const missingCsrf = await fetch(`${env.baseUrl}/api/admin/mcp/tokens`, {
      method: "POST",
      headers: {
        Cookie: `session_token=${env.state.adminSession}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "csrf-test" }),
    });
    assert.equal(missingCsrf.status, 403);

    // Cross-origin Origin header must be rejected
    const crossOrigin = await fetch(`${env.baseUrl}/api/admin/mcp/tokens`, {
      method: "POST",
      headers: {
        Cookie: `session_token=${env.state.adminSession}`,
        "X-Komari-MCP-Admin": "1",
        Origin: "https://evil.example.com",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "evil-origin" }),
    });
    assert.equal(crossOrigin.status, 403);

    // 3. Human admin creates token + tests loopback transfer health check
    const created = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "private-site-token",
      template: "inspector",
      node_scope: { mode: "all", include_hidden: false },
    });
    assert.equal(created.status, 201);
    const mcpToken = created.body.data.plaintext;

    const loopbackTest = await env.adminApi("POST", "/api/admin/mcp/settings/test-transfer", {});
    assert.equal(loopbackTest.status, 200);
    assert.equal(loopbackTest.body.data.ping_ok, true);
    assert.equal(loopbackTest.body.data.auth_ok, true);
    assert.equal(loopbackTest.body.data.key_source, "komari_settings");

    // 4. MCP Token MUST NOT access Admin Control Plane even with valid header
    const mcpToAdmin = await fetch(`${env.baseUrl}/api/admin/mcp/tokens`, {
      headers: { Authorization: `Bearer ${mcpToken}`, "X-Komari-MCP-Admin": "1" },
    });
    assert.equal(mcpToAdmin.status, 403);

    // 5. Private site mode: /mcp works cleanly with valid kmcp_ token AND rejects unauthenticated requests!
    const unauthMcp = await fetch(`${env.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(unauthMcp.status, 401);

    const authMcp = await env.mcpTool(mcpToken, "komari_status");
    assert.equal(authMcp.status, 200);
    assert.equal(authMcp.body.result.structuredContent.total_visible, 2, "Hidden node still filtered out by default");

    // 6. Plugin reload preserves all tokens, audit logs, and settings from __storageDir__!
    await env.reload();
    const afterReload = await env.mcpTool(mcpToken, "komari_whoami");
    assert.equal(afterReload.status, 200);
    assert.equal(afterReload.body.result.structuredContent.token.name, "private-site-token");

    // 7. Global kill switch immediately shuts down /mcp
    const disable = await env.adminApi("PUT", "/api/admin/mcp/settings", { enabled: false });
    assert.equal(disable.status, 200);
    const blockedMcp = await env.mcpTool(mcpToken, "komari_whoami");
    assert.equal(blockedMcp.status, 503);
    assert.equal(blockedMcp.body.error.data.code, "MCP_DISABLED");

    // Audit log captured admin & token events without leaking secrets
    const audit = await env.adminApi("GET", "/api/admin/mcp/audit?limit=50");
    assert.equal(audit.status, 200);
    assert.ok(audit.body.data.total >= 2);
    assert.ok(!JSON.stringify(audit.body).includes(mcpToken));
    assert.ok(!JSON.stringify(audit.body).includes(env.state.komariApiKey));
  } finally {
    await env.close();
  }
});
