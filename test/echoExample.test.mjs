// The sample MCP server in examples/echo-mcp.mjs: initialize, tools/list and a tools/call
// round trip over a real HTTP socket.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createEchoServer } from "../examples/echo-mcp.mjs";

/** @param {string} base @param {unknown} body */
const post = (base, body) =>
  fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

test("echo-mcp answers initialize, tools/list and a tools/call round trip", async (t) => {
  const server = createEchoServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(undefined)));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const base = `http://127.0.0.1:${/** @type {import("node:net").AddressInfo} */ (server.address()).port}`;

  const init = await (await post(base, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })).json();
  assert.equal(init.id, 1);
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.deepEqual(init.result.capabilities, { tools: {} });

  const note = await post(base, { jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(note.status, 202);

  const list = await (await post(base, { jsonrpc: "2.0", id: 2, method: "tools/list" })).json();
  assert.deepEqual(list.result.tools.map((x) => x.name), ["echo"]);

  const call = await (await post(base, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo", arguments: { text: "hello" } } })).json();
  assert.deepEqual(call.result.content, [{ type: "text", text: "hello" }]);

  const other = await (await post(base, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "nope", arguments: {} } })).json();
  assert.equal(other.error.code, -32602);

  assert.equal((await fetch(`${base}/mcp`)).status, 405);
  assert.equal((await fetch(`${base}/other`, { method: "POST" })).status, 404);
});
