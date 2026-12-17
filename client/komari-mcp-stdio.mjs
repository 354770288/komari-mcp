#!/usr/bin/env node
/**
 * Optional cross-platform stdio MCP bridge for Komari MCP 4.0.
 *
 * Most modern clients (Codex, Claude Code, Cursor) connect directly to
 * POST https://<panel>/mcp with `Authorization: Bearer kmcp_...` and do NOT
 * need this bridge. Use this bridge only if your MCP client requires stdio
 * transport or if you want local-disk streaming upload/download tools.
 *
 * Security boundary: this bridge holds ONLY a scoped `kmcp_` token, never a
 * Komari admin API key, and makes zero authorization decisions locally.
 */
import readline from "node:readline";
import { uploadFileToTicket, downloadFileFromTicket, callMcpTool } from "./komari-mcp-transfer.mjs";

const MCP_URL = (process.env.KOMARI_MCP_URL || "").trim();
const MCP_TOKEN = (process.env.KOMARI_MCP_TOKEN || "").trim();
const ENABLE_LOCAL_TRANSFER = process.argv.includes("--enable-local-transfer");

if (!MCP_URL || !MCP_TOKEN) {
  process.stderr.write(
    "komari-mcp-stdio requires KOMARI_MCP_URL (e.g. https://panel.example.com/mcp) and KOMARI_MCP_TOKEN (kmcp_...)\n"
  );
  process.exit(1);
}

const LOCAL_TOOLS = [
  {
    name: "komari_local_upload",
    description:
      "Stream a local file from this machine to an authorized Komari node (0 B to 8 GiB, SHA-256 verified). Authorization and approval are enforced entirely by Komari server.",
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        local_path: { type: "string" },
        remote_path: { type: "string" },
      },
      required: ["uuid", "local_path", "remote_path"],
    },
  },
  {
    name: "komari_local_download",
    description:
      "Stream a remote file from an authorized Komari node to a local path on this machine (any size, SHA-256 verified). Authorization is enforced entirely by Komari server.",
    inputSchema: {
      type: "object",
      properties: {
        uuid: { type: "string" },
        remote_path: { type: "string" },
        local_path: { type: "string" },
        overwrite: { type: "boolean", default: false },
      },
      required: ["uuid", "remote_path", "local_path"],
    },
  },
];

function writeLine(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

async function forwardToServer(msg) {
  const resp = await fetch(MCP_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${MCP_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(msg),
  });
  if (resp.status === 202) return null;
  const text = await resp.text();
  if (!text.trim()) return null;
  return JSON.parse(text);
}

async function handleMessage(msg) {
  const id = msg.id;
  try {
    if (ENABLE_LOCAL_TRANSFER && msg.method === "tools/call" && msg.params) {
      const name = msg.params.name;
      const args = msg.params.arguments || {};
      if (name === "komari_local_upload") {
        const ticket = await callMcpTool(MCP_URL, MCP_TOKEN, "komari_upload_url", {
          uuid: args.uuid,
          path: args.remote_path,
        });
        const uploaded = await uploadFileToTicket({ ticketUrl: ticket.url, filePath: args.local_path });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(uploaded, null, 2) }], structuredContent: uploaded },
        };
      }
      if (name === "komari_local_download") {
        const ticket = await callMcpTool(MCP_URL, MCP_TOKEN, "komari_download_url", {
          uuid: args.uuid,
          path: args.remote_path,
        });
        const downloaded = await downloadFileFromTicket({
          ticketUrl: ticket.url,
          outPath: args.local_path,
          overwrite: Boolean(args.overwrite),
        });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(downloaded, null, 2) }], structuredContent: downloaded },
        };
      }
    }

    const response = await forwardToServer(msg);
    if (ENABLE_LOCAL_TRANSFER && msg.method === "tools/list" && response && response.result && Array.isArray(response.result.tools)) {
      const hasUpload = response.result.tools.some((t) => t.name === "komari_upload_url");
      const hasDownload = response.result.tools.some((t) => t.name === "komari_download_url");
      if (hasUpload) response.result.tools.push(LOCAL_TOOLS[0]);
      if (hasDownload) response.result.tools.push(LOCAL_TOOLS[1]);
    }
    return response;
  } catch (err) {
    if (id === undefined) return null;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: err.message }],
      },
    };
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch (_err) {
    writeLine({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    return;
  }
  handleMessage(msg).then((resp) => {
    if (resp !== null && resp !== undefined) {
      writeLine(resp);
    }
  });
});
