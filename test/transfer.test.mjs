import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { createKomariTestEnv } from "./harness.mjs";
import { uploadFileToTicket, downloadFileFromTicket } from "../client/komari-mcp-transfer.mjs";

test("Inline file ops, empty file, optimistic SHA-256, backup, delete protection, and binary transfer", async () => {
  const env = await createKomariTestEnv();
  try {
    const created = await env.adminApi("POST", "/api/admin/mcp/tokens", {
      name: "file-full",
      node_scope: { mode: "selected", uuids: ["node-web-1"] },
      permissions: {
        monitor_read: true,
        file_read: true,
        file_write: true,
      },
    });
    const tok = created.body.data.plaintext;
    const tokId = created.body.data.token.id;

    // 1. Create directory + write empty 0-byte file + write UTF-8 file with backup + if_match_sha256
    const mk = await env.mcpTool(tok, "komari_file_ops", { uuid: "node-web-1", action: "mkdir", path: "/srv/app" });
    assert.ok(!mk.body.result.isError);

    const emptyWrite = await env.mcpTool(tok, "komari_file_write", { uuid: "node-web-1", path: "/srv/app/empty.txt", content: "" });
    assert.ok(!emptyWrite.body.result.isError);
    assert.equal(emptyWrite.body.result.structuredContent.bytes_written, 0);

    const w1 = await env.mcpTool(tok, "komari_file_write", {
      uuid: "node-web-1",
      path: "/srv/app/config.toml",
      content: "port = 8080\n",
    });
    const sha1 = w1.body.result.structuredContent.sha256;

    // Wrong if_match_sha256 must fail
    const badMatch = await env.mcpTool(tok, "komari_file_write", {
      uuid: "node-web-1",
      path: "/srv/app/config.toml",
      content: "port = 9090\n",
      if_match_sha256: "0".repeat(64),
    });
    assert.equal(badMatch.body.result.isError, true);

    // Correct if_match_sha256 + backup=true succeeds and creates backup copy
    const w2 = await env.mcpTool(tok, "komari_file_write", {
      uuid: "node-web-1",
      path: "/srv/app/config.toml",
      content: "port = 9090\n",
      if_match_sha256: sha1,
      backup: true,
    });
    assert.ok(!w2.body.result.isError);
    assert.ok(w2.body.result.structuredContent.backup_path);

    // Search + tail read
    const srch = await env.mcpTool(tok, "komari_file_search", { uuid: "node-web-1", path: "/srv/app", query: "9090", content: true });
    assert.equal(srch.body.result.structuredContent.matches.length, 1);

    // Directory delete without recursive=true MUST fail; deleting root / MUST fail
    const denyDirDel = await env.mcpTool(tok, "komari_file_delete", { uuid: "node-web-1", path: "/srv/app", recursive: false });
    assert.equal(denyDirDel.body.result.isError, true);
    const denyRootDel = await env.mcpTool(tok, "komari_file_delete", { uuid: "node-web-1", path: "/", recursive: true });
    assert.equal(denyRootDel.body.result.isError, true);

    // 2. REAL LARGE BINARY STREAMING UPLOAD + DOWNLOAD TEST (130 MiB + 17 bytes non-UTF-8 binary!)
    // Proves lossless bit-exact binary integrity (zero UTF-8 corruption!) across 33 x 4 MiB chunks + streaming download!
    const largeSize = 130 * 1024 * 1024 + 17;
    const localSrc = path.join(env.tmpRoot, "large-src.bin");
    const localDst = path.join(env.tmpRoot, "large-dst.bin");
    const expectedHash = crypto.createHash("sha256");
    {
      // Write 130 MiB + 17 bytes of deterministic high-entropy non-UTF-8 bytes (includes 0x00, 0x80, 0xFE, 0xFF)
      const pattern = crypto.randomBytes(1024 * 1024);
      const ws = fs.createWriteStream(localSrc);
      let remaining = largeSize;
      while (remaining > 0) {
        const piece = remaining >= pattern.length ? pattern : pattern.subarray(0, remaining);
        expectedHash.update(piece);
        if (!ws.write(piece)) await new Promise((r) => ws.once("drain", r));
        remaining -= piece.length;
      }
      await new Promise((r) => ws.end(r));
    }
    const srcSha256 = expectedHash.digest("hex");

    // Issue upload ticket and upload via client/komari-mcp-transfer.mjs
    const ulTicketRes = await env.mcpTool(tok, "komari_upload_url", {
      uuid: "node-web-1",
      path: "/srv/app/release-130m.bin",
      expected_size: largeSize,
      expected_sha256: srcSha256,
    });
    assert.ok(!ulTicketRes.body.result.isError);
    const ulTicket = ulTicketRes.body.result.structuredContent;

    const uploaded = await uploadFileToTicket({
      ticketUrl: ulTicket.url,
      filePath: localSrc,
      chunkSize: 4 * 1024 * 1024,
    });
    assert.equal(uploaded.complete, true);
    assert.equal(uploaded.size, largeSize);
    assert.equal(uploaded.sha256, srcSha256);

    // Issue download ticket and stream-download back via client/komari-mcp-transfer.mjs
    const dlTicketRes = await env.mcpTool(tok, "komari_download_url", {
      uuid: "node-web-1",
      path: "/srv/app/release-130m.bin",
    });
    const dlTicket = dlTicketRes.body.result.structuredContent;
    const downloaded = await downloadFileFromTicket({
      ticketUrl: dlTicket.url,
      outPath: localDst,
    });
    assert.equal(downloaded.bytes_written, largeSize);
    assert.equal(downloaded.sha256, srcSha256, "130 MiB + 17 B binary roundtrip SHA-256 must match bit-for-bit!");

    // 3. WebSocket binary frame upload (lossless ArrayBuffer, zero base64 overhead!)
    const wsPayload = crypto.randomBytes(600 * 1024 + 33);
    const wsExpectedSha = crypto.createHash("sha256").update(wsPayload).digest("hex");
    const wsTicketRes = await env.mcpTool(tok, "komari_upload_url", {
      uuid: "node-web-1",
      path: "/srv/app/ws-binary.bin",
      expected_size: wsPayload.length,
      expected_sha256: wsExpectedSha,
    });
    const wsTicketId = wsTicketRes.body.result.structuredContent.ticket_id;
    const wsClient = await env.openMockUploadWebSocket(wsTicketId);
    assert.equal(wsClient.messages[0].op, "ready");
    const wsInit = await wsClient.sendFromClient(JSON.stringify({ op: "init", size: wsPayload.length, chunk_size: 256 * 1024 }));
    assert.equal(wsInit.ok, true);
    for (let off = 0; off < wsPayload.length; off += 256 * 1024) {
      const slice = wsPayload.subarray(off, Math.min(wsPayload.length, off + 256 * 1024));
      const ack = await wsClient.sendFromClient(slice);
      assert.equal(ack.ok, true);
    }
    const wsMerge = await wsClient.sendFromClient(JSON.stringify({ op: "merge" }));
    assert.equal(wsMerge.complete, true);
    assert.equal(wsMerge.sha256, wsExpectedSha);
    const storedWs = await env.readAgentFile("node-web-1", "/srv/app/ws-binary.bin");
    assert.equal(crypto.createHash("sha256").update(storedWs).digest("hex"), wsExpectedSha);

    // 4. Size > 8 GiB MUST be rejected at ticket/init time
    const over8g = await env.mcpTool(tok, "komari_upload_url", {
      uuid: "node-web-1",
      path: "/srv/app/too-big.bin",
      expected_size: 8 * 1024 ** 3 + 1,
    });
    assert.equal(over8g.body.result.isError, true);

    // 5. Mid-upload token revocation MUST abort chunk upload and clean up upstream .part file!
    const revTicketRes = await env.mcpTool(tok, "komari_upload_url", {
      uuid: "node-web-1",
      path: "/srv/app/interrupted.bin",
    });
    const revUrl = revTicketRes.body.result.structuredContent.url;
    const initResp = await fetch(`${revUrl}?operation=init`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ size: 2 * 1024 * 1024, chunk_size: 1024 * 1024 }),
    });
    const initJson = await initResp.json();
    const uploadId = initJson.data.upload_id;
    // Upload chunk 0 successfully
    const c0Resp = await fetch(`${revUrl}?operation=chunk&upload_id=${uploadId}&chunk_index=0`, {
      method: "POST",
      headers: { "X-Transfer-Encoding": "base64" },
      body: Buffer.alloc(1024 * 1024, 0xaa).toString("base64"),
    });
    assert.equal(c0Resp.status, 200);

    // Now admin deletes (permanently revokes) token mid-upload!
    const delTokRes = await env.adminApi("DELETE", `/api/admin/mcp/tokens/${tokId}`);
    assert.equal(delTokRes.status, 200);
    // Upstream .part session MUST be cancelled immediately upon deletion!
    assert.ok(env.state.cancelledUploads.some((c) => c.path === "/srv/app/interrupted.bin"), "Deletion must immediately cancel upstream upload session");

    // Chunk 1 MUST be rejected with 401/404!
    const c1Resp = await fetch(`${revUrl}?operation=chunk&upload_id=${uploadId}&chunk_index=1`, {
      method: "POST",
      headers: { "X-Transfer-Encoding": "base64" },
      body: Buffer.alloc(1024 * 1024, 0xbb).toString("base64"),
    });
    assert.ok(c1Resp.status === 401 || c1Resp.status === 404);

    await fsp.unlink(localSrc).catch(() => {});
    await fsp.unlink(localDst).catch(() => {});
  } finally {
    await env.close();
  }
});
