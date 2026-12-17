import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { createKomariTestEnv } from "./harness.mjs";

test("Komari native 2FA enforcement (5-min session unlock, lock, session isolation, AES-256-GCM key reveal, reload, fallback, rate-limit)", async () => {
  const env = await createKomariTestEnv({ twoFactorCode: "654321" });
  try {
    // 1. Bootstrap reports Komari 2FA enabled & currently locked
    const boot1 = await env.adminApi("GET", "/api/admin/mcp/bootstrap");
    assert.equal(boot1.status, 200);
    assert.equal(boot1.body.data.version, "4.0.5");
    assert.equal(boot1.body.data.two_fa.komari_2fa_enabled, true);
    assert.equal(boot1.body.data.two_fa.check_ok, true);
    assert.equal(boot1.body.data.two_fa.unlocked, false);

    // 2. Before 2FA unlock, creating a token MUST be rejected with 401 TWO_FA_REQUIRED
    const blockedCreate = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "blocked-before-2fa",
      template: "inspector",
    });
    assert.equal(blockedCreate.status, 401);
    assert.equal(blockedCreate.body.code, "TWO_FA_REQUIRED");
    assert.equal(blockedCreate.body.two_fa_required, true);

    // 3. Invalid 2FA code MUST fail and NOT unlock
    const badVerify = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "000000" });
    assert.equal(badVerify.status, 401);
    assert.equal(badVerify.body.code, "INVALID_2FA_CODE");

    const badFormat = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "abc" });
    assert.equal(badFormat.status, 401);
    assert.equal(badFormat.body.code, "INVALID_2FA_CODE");

    // 4. Valid 2FA code unlocks session 1 for 5 minutes (300s) with ZERO remote execs triggered!
    const execCountBefore = env.state.execLog.length;
    const okVerify = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "654321" });
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.body.data.unlocked, true);
    assert.equal(okVerify.body.data.unlock_ttl_seconds, 300);
    assert.ok(okVerify.body.data.remaining_seconds >= 295 && okVerify.body.data.remaining_seconds <= 300);
    assert.equal(env.state.execLog.length, execCountBefore, "2FA verification must have zero side effects");

    // 5. Within 5-minute window: create token, verify plaintext is NOT stored on disk, reveal exact Key!
    const created = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "vault-2fa-tok",
      template: "full_ops",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
    });
    assert.equal(created.status, 201);
    const tokId = created.body.data.token.id;
    const createdPlaintext = created.body.data.plaintext;
    assert.equal(created.body.data.token.can_reveal, true);

    // Plaintext MUST NEVER appear in state JSON file or token listing!
    const rawStateOnDisk = fs.readFileSync(path.join(env.storageDir, "komari-mcp-state.json"), "utf8");
    assert.ok(!rawStateOnDisk.includes(createdPlaintext), "Plaintext token must NEVER be saved unencrypted on disk");
    assert.ok(rawStateOnDisk.includes("v1:"), "Encrypted AES-256-GCM envelope must be persisted");
    assert.ok(fs.existsSync(path.join(env.storageDir, "komari-mcp-vault.key")), "Separate vault key file must exist");

    const listRes = await env.adminApi("GET", "/api/admin/mcp/tokens");
    assert.ok(!JSON.stringify(listRes.body).includes(createdPlaintext));
    assert.ok(!JSON.stringify(listRes.body).includes("token_encrypted"));

    // Reveal returns exact plaintext + writes token_reveal audit
    const rev1 = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/reveal`, {});
    assert.equal(rev1.status, 200);
    assert.equal(rev1.body.data.plaintext, createdPlaintext);

    // 6. Session isolation: second admin browser session is STILL locked!
    const session2Reveal = await env.adminApi(
      "POST",
      `/api/admin/mcp/tokens/${tokId}/reveal`,
      {},
      { Cookie: `session_token=${env.state.adminSession2}` }
    );
    assert.equal(session2Reveal.status, 401);
    assert.equal(session2Reveal.body.code, "TWO_FA_REQUIRED");

    const session2Edit = await env.adminApi(
      "PUT",
      `/api/admin/mcp/tokens/${tokId}`,
      { enabled: false },
      { Cookie: `session_token=${env.state.adminSession2}` }
    );
    assert.equal(session2Edit.status, 401);
    assert.equal(session2Edit.body.code, "TWO_FA_REQUIRED");

    const session2Rotate = await env.adminApi(
      "POST",
      `/api/admin/mcp/tokens/${tokId}/rotate`,
      {},
      { Cookie: `session_token=${env.state.adminSession2}` }
    );
    assert.equal(session2Rotate.status, 401);
    assert.equal(session2Rotate.body.code, "TWO_FA_REQUIRED");

    const session2Delete = await env.adminApi(
      "DELETE",
      `/api/admin/mcp/tokens/${tokId}`,
      undefined,
      { Cookie: `session_token=${env.state.adminSession2}` }
    );
    assert.equal(session2Delete.status, 401);
    assert.equal(session2Delete.body.code, "TWO_FA_REQUIRED");

    // 7. Session 1 can edit, pause/resume, and rotate seamlessly; reveal returns rotated key!
    const editRes = await env.adminApi("PUT", `/api/admin/mcp/tokens/${tokId}`, { description: "updated-after-2fa" });
    assert.equal(editRes.status, 200);

    const rotRes = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/rotate`, {});
    assert.equal(rotRes.status, 200);
    const rotatedPlaintext = rotRes.body.data.plaintext;
    assert.notEqual(rotatedPlaintext, createdPlaintext);

    const rev2 = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/reveal`, {});
    assert.equal(rev2.status, 200);
    assert.equal(rev2.body.data.plaintext, rotatedPlaintext);

    // 8. Manual lock immediately revokes session 1 unlock
    const lockRes = await env.adminApi("POST", "/api/admin/mcp/2fa/lock", {});
    assert.equal(lockRes.status, 200);
    assert.equal(lockRes.body.data.unlocked, false);

    const afterLock = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/reveal`, {});
    assert.equal(afterLock.status, 401);
    assert.equal(afterLock.body.code, "TWO_FA_REQUIRED");

    // 9. Inline X-2FA-Code header unlocks & executes in a single step
    const inlineReveal = await env.adminApi(
      "POST",
      `/api/admin/mcp/tokens/${tokId}/reveal`,
      {},
      { "X-2FA-Code": "654321" }
    );
    assert.equal(inlineReveal.status, 200);
    assert.equal(inlineReveal.body.data.plaintext, rotatedPlaintext);

    // 10. Plugin reload clears in-memory 2FA unlock BUT preserves vault key so reveal still works after re-verifying!
    await env.reload();
    const afterReloadLocked = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/reveal`, {});
    assert.equal(afterReloadLocked.status, 401);
    assert.equal(afterReloadLocked.body.code, "TWO_FA_REQUIRED");

    // Also verify fallback to admin:exec when admin:getAgentStartupConfig returns -32601!
    env.state.disableStartupConfigRpc = true;
    const fallbackVerify = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "654321" });
    assert.equal(fallbackVerify.status, 200);
    assert.equal(fallbackVerify.body.data.unlocked, true);

    const revAfterReload = await env.adminApi("POST", `/api/admin/mcp/tokens/${tokId}/reveal`, {});
    assert.equal(revAfterReload.status, 200);
    assert.equal(revAfterReload.body.data.plaintext, rotatedPlaintext);

    // 11. Legacy token without token_encrypted reports can_reveal=false, returns 409, and becomes revealable after rotate
    const statePath = path.join(env.storageDir, "komari-mcp-state.json");
    const stateJson = JSON.parse(await fsp.readFile(statePath, "utf8"));
    const legacySecret = "kmcp_legacy00_oldplaintextwithoutvault0123456789ab";
    stateJson.tokens.push({
      id: "tok_legacy_noreveal",
      name: "legacy-hash-only",
      description: "",
      token_prefix: "kmcp_legacy00",
      token_hash: crypto.createHash("sha256").update(legacySecret).digest("hex"),
      enabled: true,
      revoked_at: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      created_by: "admin",
      expires_at: null,
      monitor_scope: "public_all",
      node_scope: { mode: "selected", uuids: ["node-web-1"], groups: [], include_hidden: false },
      permissions: { server_exec: false, file_read: true, file_write: false },
    });
    await fsp.writeFile(statePath, JSON.stringify(stateJson, null, 2), "utf8");
    await env.reload();
    await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "654321" });

    const listWithLegacy = await env.adminApi("GET", "/api/admin/mcp/tokens");
    const legacyMeta = listWithLegacy.body.data.tokens.find((t) => t.id === "tok_legacy_noreveal");
    assert.equal(legacyMeta.can_reveal, false);

    const legacyReveal = await env.adminApi("POST", "/api/admin/mcp/tokens/tok_legacy_noreveal/reveal", {});
    assert.equal(legacyReveal.status, 409);
    assert.equal(legacyReveal.body.code, "TOKEN_NOT_REVEALABLE");

    const legacyRotated = await env.adminApi("POST", "/api/admin/mcp/tokens/tok_legacy_noreveal/rotate", {});
    assert.equal(legacyRotated.status, 200);
    assert.equal(legacyRotated.body.data.token.can_reveal, true);
    const legacyRevealAfterRot = await env.adminApi("POST", "/api/admin/mcp/tokens/tok_legacy_noreveal/reveal", {});
    assert.equal(legacyRevealAfterRot.status, 200);
    assert.equal(legacyRevealAfterRot.body.data.plaintext, legacyRotated.body.data.plaintext);

    // 12. Delete works while unlocked
    const delRes = await env.adminApi("DELETE", `/api/admin/mcp/tokens/${tokId}`);
    assert.equal(delRes.status, 200);

    // 13. Komari 2FA disabled => follows native Komari rule (allows operations + reveal without blocking)
    await env.adminApi("POST", "/api/admin/mcp/2fa/lock", {});
    env.state.twoFactorCode = "";
    const bootOff = await env.adminApi("GET", "/api/admin/mcp/bootstrap");
    assert.equal(bootOff.body.data.two_fa.komari_2fa_enabled, false);
    assert.equal(bootOff.body.data.two_fa.unlocked, true);
    const createOff = await env.adminApi("POST", "/api/admin/mcp/tokens", { name: "no-2fa-ok", template: "inspector" });
    assert.equal(createOff.status, 201);
    const revOff = await env.adminApi("POST", `/api/admin/mcp/tokens/${createOff.body.data.token.id}/reveal`, {});
    assert.equal(revOff.status, 200);
    assert.equal(revOff.body.data.plaintext, createOff.body.data.plaintext);

    // 14. Re-enable Komari 2FA & test brute-force rate limit (10 failed tries -> 429)
    env.state.twoFactorCode = "987654";
    for (let i = 0; i < 10; i += 1) {
      const r = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "111111" });
      assert.equal(r.status, 401);
    }
    const rateLimited = await env.adminApi("POST", "/api/admin/mcp/2fa/verify", { code: "987654" });
    assert.equal(rateLimited.status, 429);
    assert.equal(rateLimited.body.code, "TWO_FA_RATE_LIMITED");

    // Audit captured reveal & 2FA events without leaking plaintext!
    const audit = await env.adminApi("GET", "/api/admin/mcp/audit?limit=100");
    const actions = audit.body.data.items.map((x) => x.action);
    assert.ok(actions.includes("admin_2fa_unlock"));
    assert.ok(actions.includes("admin_2fa_lock"));
    assert.ok(actions.includes("admin_2fa_failed"));
    assert.ok(actions.includes("token_reveal"));
    assert.ok(!JSON.stringify(audit.body).includes(createdPlaintext));
    assert.ok(!JSON.stringify(audit.body).includes(rotatedPlaintext));
  } finally {
    await env.close();
  }
});

test("Regression: concatBytes & AES-256-GCM survive Komari 1.6.2 MoeJS 0-byte update() + broken Buffer.concat", async () => {
  const { createRequire } = await import("node:module");
  const req = createRequire(import.meta.url);
  const { concatBytes } = req("../plugin/lib/utils.js");
  const { StateStore } = req("../plugin/lib/store.js");
  const os = await import("node:os");

  // 1. Direct leading 0-byte chunk test (exact Komari 1.6.2 MoeJS cipher.update() behavior)
  const joined = concatBytes([Buffer.alloc(0), Buffer.from("kmcp_"), Buffer.alloc(0), Buffer.from("secret")]);
  assert.equal(joined.toString("utf8"), "kmcp_secret");

  // 2. Even if Buffer.concat breaks on empty chunks like Komari 1.6.2 buffer.js:16,
  //    StateStore encryptSecret/decryptSecret MUST still succeed bit-for-bit!
  const origConcat = Buffer.concat;
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "komari-mcp-moejs-gcm-"));
  try {
    Buffer.concat = function brokenMoeJsConcat(list, total) {
      if (total === undefined) total = list.reduce((n, b) => n + b.length, 0);
      const b = Buffer.alloc(total);
      let o = 0;
      for (const p of list) {
        const n = Math.min(p.length, total - o);
        if (n <= 0) break; // Exact Komari 1.6.2 buffer.js bug!
        b.set(p.subarray(0, n), o);
        o += n;
      }
      return b;
    };
    const store = new StateStore(tmpDir);
    store.init();
    const secret = "kmcp_1234abcd_0123456789abcdef0123456789abcdef0123456789abcdef";
    const envStr = store.encryptSecret(secret);
    assert.ok(envStr && envStr.startsWith("v1:"));
    assert.equal(store.decryptSecret(envStr), secret);
  } finally {
    Buffer.concat = origConcat;
    await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});
