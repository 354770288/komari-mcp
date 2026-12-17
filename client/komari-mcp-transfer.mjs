#!/usr/bin/env node
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

export async function callMcpTool(mcpUrl, token, toolName, args) {
  const resp = await fetch(mcpUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: Date.now(),
      method: "tools/call",
      params: { name: toolName, arguments: args },
    }),
  });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error((body.error && body.error.message) || `MCP HTTP ${resp.status}`);
  }
  if (body.error) {
    throw new Error(body.error.message || JSON.stringify(body.error));
  }
  const result = body.result || {};
  if (result.isError) {
    const text = result.content && result.content[0] ? result.content[0].text : "MCP tool error";
    throw new Error(text);
  }
  if (result.structuredContent) return result.structuredContent;
  if (result.content && result.content[0] && result.content[0].text) {
    return JSON.parse(result.content[0].text);
  }
  return result;
}

export async function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const stream = fs.createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk);
  }
  return hash.digest("hex");
}

export async function uploadFileToTicket({ ticketUrl, filePath, chunkSize = 4 * 1024 * 1024, verifySha256 = true, onProgress }) {
  const stat = await fsp.stat(filePath);
  if (!stat.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }
  const totalSize = stat.size;
  const expectedSha256 = verifySha256 ? await sha256File(filePath) : "";

  const initUrl = `${ticketUrl}${ticketUrl.includes("?") ? "&" : "?"}operation=init`;
  const initResp = await fetch(initUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      size: totalSize,
      chunk_size: chunkSize,
      expected_sha256: expectedSha256 || undefined,
    }),
  });
  const initEnvelope = await initResp.json().catch(() => ({}));
  if (!initResp.ok || initEnvelope.status === "error") {
    throw new Error(initEnvelope.error || `Upload init failed (HTTP ${initResp.status})`);
  }
  const initData = initEnvelope.data || initEnvelope;
  if (initData.complete) {
    return {
      complete: true,
      size: 0,
      sha256: initData.sha256 || expectedSha256,
      path: initData.path,
    };
  }

  const uploadId = initData.upload_id;
  const negotiatedChunk = initData.chunk_size || chunkSize;
  const chunkCount = initData.chunk_count;
  const fh = await fsp.open(filePath, "r");
  let sentBytes = 0;

  try {
    const buf = Buffer.allocUnsafe(negotiatedChunk);
    for (let idx = 0; idx < chunkCount; idx += 1) {
      const offset = idx * negotiatedChunk;
      const toRead = Math.min(negotiatedChunk, totalSize - offset);
      let readTotal = 0;
      while (readTotal < toRead) {
        const { bytesRead } = await fh.read(buf, readTotal, toRead - readTotal, offset + readTotal);
        if (bytesRead === 0) {
          throw new Error(`Unexpected EOF while reading ${filePath} at offset ${offset + readTotal}`);
        }
        readTotal += bytesRead;
      }
      const slice = buf.subarray(0, toRead);
      const chunkHash = crypto.createHash("sha256").update(slice).digest("hex");
      const chunkUrl =
        `${ticketUrl}${ticketUrl.includes("?") ? "&" : "?"}` +
        `operation=chunk&upload_id=${encodeURIComponent(uploadId)}&chunk_index=${idx}&sha256=${chunkHash}`;

      const chunkResp = await fetch(chunkUrl, {
        method: "POST",
        headers: {
          "Content-Type": "text/plain; charset=ascii",
          "X-Transfer-Encoding": "base64",
        },
        body: slice.toString("base64"),
      });
      const chunkEnvelope = await chunkResp.json().catch(() => ({}));
      if (!chunkResp.ok || chunkEnvelope.status === "error") {
        throw new Error(chunkEnvelope.error || `Chunk ${idx} failed (HTTP ${chunkResp.status})`);
      }
      sentBytes += toRead;
      if (typeof onProgress === "function") {
        onProgress({ chunk_index: idx, chunk_count: chunkCount, bytes_sent: sentBytes, total_bytes: totalSize });
      }
    }

    const mergeUrl = `${ticketUrl}${ticketUrl.includes("?") ? "&" : "?"}operation=merge`;
    const mergeResp = await fetch(mergeUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ upload_id: uploadId }),
    });
    const mergeEnvelope = await mergeResp.json().catch(() => ({}));
    if (!mergeResp.ok || mergeEnvelope.status === "error") {
      throw new Error(mergeEnvelope.error || `Merge failed (HTTP ${mergeResp.status})`);
    }
    return mergeEnvelope.data || mergeEnvelope;
  } catch (err) {
    const cancelUrl = `${ticketUrl}${ticketUrl.includes("?") ? "&" : "?"}operation=cancel&upload_id=${encodeURIComponent(uploadId)}`;
    await fetch(cancelUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ upload_id: uploadId }) }).catch(() => {});
    throw err;
  } finally {
    await fh.close();
  }
}

export async function downloadFileFromTicket({ ticketUrl, outPath, overwrite = false }) {
  if (!overwrite && fs.existsSync(outPath)) {
    throw new Error(`Destination already exists: ${outPath} (pass --overwrite to replace)`);
  }
  await fsp.mkdir(path.dirname(path.resolve(outPath)), { recursive: true });

  const resp = await fetch(ticketUrl, { method: "GET" });
  if (!resp.ok) {
    const txt = await resp.text().catch(() => "");
    throw new Error(`Download failed (HTTP ${resp.status}): ${txt.slice(0, 300)}`);
  }

  const tmpPath = `${outPath}.part.${Date.now()}`;
  const hash = crypto.createHash("sha256");
  let bytesWritten = 0;

  try {
    const ws = fs.createWriteStream(tmpPath);
    if (resp.body) {
      const nodeStream = Readable.fromWeb(resp.body);
      nodeStream.on("data", (chunk) => {
        hash.update(chunk);
        bytesWritten += chunk.length;
      });
      await pipeline(nodeStream, ws);
    } else {
      const ab = await resp.arrayBuffer();
      const buf = Buffer.from(ab);
      hash.update(buf);
      bytesWritten = buf.length;
      await fsp.writeFile(tmpPath, buf);
    }
    await fsp.rename(tmpPath, outPath);
    return {
      out_path: path.resolve(outPath),
      bytes_written: bytesWritten,
      sha256: hash.digest("hex"),
      etag: resp.headers.get("etag") || "",
    };
  } catch (err) {
    await fsp.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

function parseCliArgs(argv) {
  const cmd = argv[0];
  const opts = {};
  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        opts[key] = true;
      } else {
        opts[key] = next;
        i += 1;
      }
    }
  }
  return { cmd, opts };
}

async function main() {
  const { cmd, opts } = parseCliArgs(process.argv.slice(2));
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "Komari MCP 4.0 Large File Transfer CLI (0 B - 8 GiB, streaming + SHA-256)",
        "",
        "Usage:",
        "  komari-mcp-transfer upload --url <upload_ticket_url> --file <local_file> [--chunk-mb 4]",
        "  komari-mcp-transfer upload --mcp <mcp_url> --token <kmcp_...> --uuid <node_uuid> --remote <remote_path> --file <local_file>",
        "  komari-mcp-transfer download --url <download_ticket_url> --out <local_file> [--overwrite]",
        "  komari-mcp-transfer download --mcp <mcp_url> --token <kmcp_...> --uuid <node_uuid> --remote <remote_path> --out <local_file> [--overwrite]",
      ].join("\n")
    );
    process.exit(0);
  }

  const token = opts.token || process.env.KOMARI_MCP_TOKEN || "";
  const mcpUrl = opts.mcp || process.env.KOMARI_MCP_URL || "";

  if (cmd === "upload") {
    if (!opts.file) throw new Error("--file is required");
    let ticketUrl = opts.url;
    if (!ticketUrl) {
      if (!mcpUrl || !token || !opts.uuid || !opts.remote) {
        throw new Error("Provide either --url or (--mcp, --token, --uuid, --remote)");
      }
      const stat = await fsp.stat(opts.file);
      const ticket = await callMcpTool(mcpUrl, token, "komari_upload_url", {
        uuid: opts.uuid,
        path: opts.remote,
        expected_size: stat.size,
      });
      ticketUrl = ticket.url;
    }
    const chunkMb = opts["chunk-mb"] ? Number(opts["chunk-mb"]) : 4;
    const result = await uploadFileToTicket({
      ticketUrl,
      filePath: opts.file,
      chunkSize: Math.max(1, Math.min(16, chunkMb)) * 1024 * 1024,
      onProgress: (p) => {
        process.stderr.write(`\rUploaded chunk ${p.chunk_index + 1}/${p.chunk_count} (${p.bytes_sent}/${p.total_bytes} bytes)`);
      },
    });
    process.stderr.write("\n");
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === "download") {
    if (!opts.out) throw new Error("--out is required");
    let ticketUrl = opts.url;
    if (!ticketUrl) {
      if (!mcpUrl || !token || !opts.uuid || !opts.remote) {
        throw new Error("Provide either --url or (--mcp, --token, --uuid, --remote)");
      }
      const ticket = await callMcpTool(mcpUrl, token, "komari_download_url", {
        uuid: opts.uuid,
        path: opts.remote,
      });
      ticketUrl = ticket.url;
    }
    const result = await downloadFileFromTicket({
      ticketUrl,
      outPath: opts.out,
      overwrite: Boolean(opts.overwrite),
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  throw new Error(`Unknown command "${cmd}". Use "upload" or "download".`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error("Error:", err.message);
    process.exit(1);
  });
}
