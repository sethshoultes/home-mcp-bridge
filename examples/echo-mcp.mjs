// A tiny MCP server to try the bridge with: Streamable HTTP, one tool called `echo`, no
// dependencies. `npm run example` listens on http://127.0.0.1:3000/mcp (set ECHO_MCP_PORT to
// change the port), the address the README uses as BRIDGE_MCP_UPSTREAM.
//
// It answers POST /mcp with JSON: initialize, notifications/*, ping, tools/list and
// tools/call. Anything else is a JSON-RPC error. It sends no messages of its own, which is
// what the bridge's forwarder supports.
import { createServer } from "node:http";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const DEFAULT_PORT = 3000;
const FALLBACK_PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 1_000_000;

const ECHO_TOOL = {
  name: "echo",
  description: "Returns the text you send it.",
  inputSchema: {
    type: "object",
    properties: { text: { type: "string", description: "The text to send back." } },
    required: ["text"],
  },
};

/** @param {import("node:http").ServerResponse} res @param {number} status @param {unknown} body */
function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/** @param {unknown} id @param {number} code @param {string} message */
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

/**
 * The answer to one JSON-RPC request, or null for a notification (nothing to answer).
 * @param {any} msg
 */
function answer(msg) {
  if (typeof msg !== "object" || msg === null || typeof msg.method !== "string") {
    return rpcError(null, -32600, "not a JSON-RPC request");
  }
  const { id, method, params } = msg;
  if (method.startsWith("notifications/")) return null;
  switch (method) {
    case "initialize":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: typeof params?.protocolVersion === "string" ? params.protocolVersion : FALLBACK_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: "echo-mcp", version: "1.0.0" },
        },
      };
    case "ping":
      return { jsonrpc: "2.0", id, result: {} };
    case "tools/list":
      return { jsonrpc: "2.0", id, result: { tools: [ECHO_TOOL] } };
    case "tools/call": {
      if (params?.name !== "echo") return rpcError(id, -32602, `unknown tool: ${String(params?.name)}`);
      if (typeof params.arguments?.text !== "string") return rpcError(id, -32602, "echo needs a text argument");
      return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: params.arguments.text }] } };
    }
    default:
      return rpcError(id, -32601, `method not found: ${method}`);
  }
}

/** @returns {import("node:http").Server} */
export function createEchoServer() {
  return createServer((req, res) => {
    if (new URL(req.url ?? "/", "http://127.0.0.1").pathname !== "/mcp") return sendJson(res, 404, { error: "not found" });
    if (req.method !== "POST") {
      res.writeHead(405, { allow: "POST" });
      return res.end();
    }
    /** @type {Buffer[]} */
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        sendJson(res, 413, rpcError(null, -32600, "body too large"));
        req.destroy();
      } else chunks.push(chunk);
    });
    req.on("end", () => {
      if (res.writableEnded) return;
      let msg;
      try {
        msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        return sendJson(res, 400, rpcError(null, -32700, "parse error"));
      }
      const reply = answer(msg);
      if (reply === null) {
        res.writeHead(202);
        return res.end();
      }
      sendJson(res, 200, reply);
    });
  });
}

// Both sides resolved, so a symlinked path still counts as running this file.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const port = Number(process.env.ECHO_MCP_PORT ?? DEFAULT_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    process.stderr.write("ECHO_MCP_PORT must be a port number from 1 to 65535\n");
    process.exit(1);
  }
  createEchoServer().listen(port, "127.0.0.1", () => {
    process.stdout.write(`echo-mcp listening on http://127.0.0.1:${port}/mcp\n`);
  });
}
