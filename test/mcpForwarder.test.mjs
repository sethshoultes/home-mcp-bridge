// The /mcp forwarder, over real HTTP on 127.0.0.1: a test front calls the forwarder with an
// identity the way the sign-in server does after its token check, and a real upstream
// records exactly what reached it. The last suite runs the real sign-in server in front.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { createMcpForwarder } from "../src/forwarder.mjs";
import { createAuthServer } from "../src/oauth/authServer.mjs";
import { signAccessToken } from "../src/oauth/jwt.mjs";
import { OAuthStore } from "../src/store.mjs";
import { localHttp } from "./helpers/localHttp.mjs";

const EMAIL = "operator@example.com";
const rpc = (method, extra = {}) => JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...extra });
const call = (name, id = 1) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });

/**
 * One request over node:http. `chunks` sends the body chunked (no Content-Length).
 * @returns {Promise<{status: number, headers: http.IncomingHttpHeaders, rawHeaders: string[], text: string, json: () => any}>}
 */
function send(base, { method = "POST", headers = {}, body, chunks } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(`${base}/mcp`, { method, headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers } }, (res) => {
      const parts = [];
      res.on("data", (c) => parts.push(c));
      res.on("end", () => {
        const text = Buffer.concat(parts).toString("utf8");
        resolve({ status: res.statusCode ?? 0, headers: res.headers, rawHeaders: res.rawHeaders, text, json: () => JSON.parse(text) });
      });
    });
    req.setTimeout(5000, () => req.destroy(new Error("no answer")));
    req.on("error", reject);
    if (chunks) for (const c of chunks) req.write(c);
    else if (body !== undefined) req.write(body);
    req.end();
  });
}

/**
 * A recording upstream plus a test front that hands each request to the forwarder.
 * The front picks the identity from x-test-client (default client-a); tools per client.
 */
async function rig(t, { upstream: upstreamHandler, tools = { "client-a": ["search", "allowed"] }, forwarder = {}, holdDeletes = false } = {}) {
  /** @type {{method: string, url: string, headers: http.IncomingHttpHeaders, rawHeaders: string[], body: string}[]} */
  const seen = [];
  const clock = { t: 1_000_000 };
  const upstream = await localHttp(t, (req, res) => {
    const parts = [];
    req.on("data", (c) => parts.push(c));
    req.on("end", () => {
      const body = Buffer.concat(parts).toString("utf8");
      seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, rawHeaders: req.rawHeaders, body });
      if (req.method === "DELETE") return holdDeletes ? undefined : res.writeHead(204).end();
      if (upstreamHandler) return upstreamHandler(req, res, body);
      const msg = JSON.parse(body);
      if (!("id" in msg)) return res.writeHead(202).end();
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: msg.method === "tools/list" ? { tools: [] } : { echoed: msg.method } }));
    });
  });
  /** @type {string[]} */
  const logs = [];
  const forward = createMcpForwarder({ upstream: `${upstream}/mcp`, now: () => clock.t, log: (line) => logs.push(line), ...forwarder });
  /** @type {Error[]} errors the forwarder raised on a response (a write after end shows here) */
  const resErrors = [];
  const front = await localHttp(t, (req, res) => {
    res.on("error", (e) => resErrors.push(e));
    const who = typeof req.headers["x-test-client"] === "string" ? req.headers["x-test-client"] : "client-a";
    const email = typeof req.headers["x-test-email"] === "string" ? req.headers["x-test-email"] : EMAIL;
    Promise.resolve(forward(req, res, { clientId: who, email, allowedTools: tools[who] ?? [] })).catch(() => {
      if (!res.headersSent) res.writeHead(500).end("forwarder threw");
    });
  });
  return { seen, logs, resErrors, clock, upstream, front, req: (opts) => send(front, opts) };
}

/** The DELETEs the upstream has received, waiting up to 2 s for `n` of them. */
async function deletes(r, n) {
  const list = () => r.seen.filter((x) => x.method === "DELETE");
  for (let i = 0; i < 200 && list().length < n; i++) await new Promise((res) => setTimeout(res, 10));
  return list();
}

describe("forwarding a request that passed the checks", () => {
  it("POSTs to the upstream address and passes the answer back", async (t) => {
    const r = await rig(t);
    const res = await r.req({ body: call("search", 7) });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { jsonrpc: "2.0", id: 7, result: { echoed: "tools/call" } });
    assert.equal(r.seen.length, 1);
    assert.equal(r.seen[0].method, "POST");
    assert.equal(r.seen[0].url, "/mcp");
    assert.deepEqual(JSON.parse(r.seen[0].body), JSON.parse(call("search", 7)));
  });

  it("forwards the re-serialised body with Content-Length as its byte length, never the original bytes", async (t) => {
    const r = await rig(t);
    // Spaces and a \u escape: the re-serialised text differs from the original in length and bytes.
    const original = `{ "jsonrpc" : "2.0" , "id" : 1 , "method" : "tools/call" , "params" : { "name" : "search" , "arguments" : { "q" : "caf\\u00e9 \\u2603" } } }`;
    const res = await r.req({ body: original });
    assert.equal(res.status, 200);
    const got = r.seen[0];
    const expected = JSON.stringify(JSON.parse(original));
    assert.equal(got.body, expected);
    assert.notEqual(got.body, original);
    assert.equal(got.headers["content-length"], String(Buffer.byteLength(expected)));
    assert.notEqual(Buffer.byteLength(expected), expected.length, "the body holds multi-byte characters, so bytes and characters differ");
  });

  it("never forwards Transfer-Encoding: a chunked request reaches the upstream with a Content-Length", async (t) => {
    const r = await rig(t);
    const body = call("search");
    const res = await r.req({ chunks: [body.slice(0, 10), body.slice(10)], headers: { "transfer-encoding": "chunked" } });
    assert.equal(res.status, 200);
    const got = r.seen[0];
    assert.equal(got.headers["transfer-encoding"], undefined);
    assert.equal(got.headers["content-length"], String(Buffer.byteLength(got.body)));
  });

  it("strips Authorization, cookies and every header off its short list; sets Content-Type itself", async (t) => {
    const r = await rig(t);
    const res = await r.req({
      body: call("search"),
      headers: {
        authorization: "Bearer secret-token-value",
        cookie: "a=b",
        "x-forwarded-for": "192.0.2.7",
        "mcp-protocol-version": "2025-06-18",
        "content-type": "application/json; charset=utf-8",
        "x-test-client": "client-a",
        "proxy-authorization": "Basic abc",
      },
    });
    assert.equal(res.status, 200);
    const h = r.seen[0].headers;
    assert.deepEqual(Object.keys(h).sort(), ["accept", "connection", "content-length", "content-type", "host", "mcp-protocol-version"]);
    assert.equal(h["content-type"], "application/json");
    assert.equal(h["mcp-protocol-version"], "2025-06-18");
    assert.equal(h.accept, "application/json, text/event-stream");
    assert.ok(!r.seen[0].rawHeaders.join("\n").includes("secret-token-value"));
  });

  it("passes only its short list of response headers: a Connection-named header from the upstream never reaches the client", async (t) => {
    const r = await rig(t, {
      upstream: (_req, res) => {
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": "sess-1",
          connection: "keep-alive, mcp-session-id, x-hop",
          "x-hop": "1",
          "keep-alive": "timeout=99",
          "x-other": "1",
          "set-cookie": "a=b",
          "www-authenticate": "Bearer",
          "cache-control": "no-store",
        }).end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }));
      },
    });
    const res = await r.req({ body: rpc("initialize", { params: {} }) });
    assert.equal(res.status, 200);
    assert.equal(res.headers["mcp-session-id"], "sess-1");
    assert.equal(res.headers["cache-control"], "no-store");
    for (const name of ["x-hop", "x-other", "set-cookie", "www-authenticate"]) assert.equal(res.headers[name], undefined, name);
    assert.notEqual(res.headers["keep-alive"], "timeout=99", "the upstream's Keep-Alive is not passed on");
    assert.ok(!/mcp-session-id|x-hop/i.test(String(res.headers.connection ?? "")), "the upstream's Connection list is not passed on");
  });

  it("streams an SSE answer: the first event reaches the client before the upstream has finished", async (t) => {
    let release = () => {};
    const released = new Promise((r) => { release = r; });
    const r = await rig(t, {
      upstream: async (_req, res) => {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
        res.write("event: message\ndata: {\"n\":1}\n\n");
        await released;
        res.end("event: message\ndata: {\"n\":2}\n\n");
      },
    });
    const text = await new Promise((resolve, reject) => {
      const req = http.request(`${r.front}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" } }, (res) => {
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers["content-type"], "text/event-stream");
        let all = "";
        res.on("data", (c) => {
          all += c;
          if (all.includes("\"n\":1") && !all.includes("\"n\":2")) release(); // only reachable if event 1 arrived alone
        });
        res.on("end", () => resolve(all));
      });
      req.setTimeout(5000, () => req.destroy(new Error("the first event never arrived on its own")));
      req.on("error", reject);
      req.end(call("search"));
    });
    assert.match(text, /"n":1[\s\S]*"n":2/);
  });

  it("a client that hangs up mid-stream closes the upstream request too", async (t) => {
    let upstreamClosed = () => {};
    const closed = new Promise((r) => { upstreamClosed = r; });
    const r = await rig(t, {
      upstream: (_req, res) => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write("data: {}\n\n");
        res.on("close", () => upstreamClosed());
      },
    });
    await new Promise((resolve, reject) => {
      const req = http.request(`${r.front}/mcp`, { method: "POST", headers: { "content-type": "application/json" } }, (res) => {
        res.once("data", () => { req.destroy(); resolve(undefined); });
      });
      req.on("error", () => {});
      req.setTimeout(5000, () => reject(new Error("no first event")));
      req.end(call("search"));
    });
    await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error("upstream left open")), 3000))]);
  });

  it("an upstream that is down answers 502 with a JSON-RPC error carrying the request id", async (t) => {
    // A port that was free a moment ago: listen, note it, close.
    const port = await new Promise((resolve) => {
      const s = net.createServer().listen(0, "127.0.0.1", () => { const p = /** @type {net.AddressInfo} */ (s.address()).port; s.close(() => resolve(p)); });
    });
    const forward = createMcpForwarder({ upstream: `http://127.0.0.1:${port}/mcp` });
    const front = await localHttp(t, (req, res) => forward(req, res, { clientId: "client-a", email: EMAIL, allowedTools: ["search"] }));
    const res = await send(front, { body: call("search", 42) });
    assert.equal(res.status, 502);
    const body = res.json();
    assert.equal(body.jsonrpc, "2.0");
    assert.equal(body.id, 42);
    assert.equal(body.error.code, -32603);
  });

  it("an upstream status outside 200-599 answers 502 instead of crashing", async (t) => {
    const statuses = ["000", "700"];
    let n = 0;
    const bad = net.createServer((sock) => {
      sock.once("data", () => sock.end(`HTTP/1.1 ${statuses[n++ % 2]} Nope\r\ncontent-length: 0\r\n\r\n`));
    });
    await new Promise((r) => bad.listen(0, "127.0.0.1", () => r(undefined)));
    t.after(() => bad.close());
    const forward = createMcpForwarder({ upstream: `http://127.0.0.1:${/** @type {net.AddressInfo} */ (bad.address()).port}/mcp` });
    const front = await localHttp(t, (req, res) => forward(req, res, { clientId: "client-a", email: EMAIL, allowedTools: ["search"] }));
    assert.equal((await send(front, { body: call("search") })).status, 502, "000");
    assert.equal((await send(front, { body: call("search") })).status, 502, "700, and the process is still up");
  });

  it("any 1xx from the upstream answers 502: a 101 with Upgrade is never upgraded, and a 103 before a 200 is not waited past; the upstream socket is closed", async (t) => {
    const answers = [
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nraw bytes after the upgrade",
      "HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}",
    ];
    let n = 0;
    /** @type {Promise<void>[]} */
    const closed = [];
    const bad = net.createServer((sock) => {
      closed.push(new Promise((res) => sock.on("close", () => res())));
      sock.once("data", () => sock.write(answers[n++ % 2])); // write, never end: only the front can close it
    });
    await new Promise((r) => bad.listen(0, "127.0.0.1", () => r(undefined)));
    t.after(() => bad.close());
    const forward = createMcpForwarder({ upstream: `http://127.0.0.1:${/** @type {net.AddressInfo} */ (bad.address()).port}/mcp`, log: () => {} });
    const front = await localHttp(t, (req, res) => forward(req, res, { clientId: "client-a", email: EMAIL, allowedTools: ["search"] }));
    for (const label of ["101", "103"]) {
      const res = await send(front, { body: call("search", 9) });
      assert.equal(res.status, 502, label);
      assert.equal(res.json().id, 9, label);
      assert.equal(res.headers.upgrade, undefined, label);
      assert.ok(!res.text.includes("raw bytes"), label);
    }
    await Promise.race([Promise.all(closed), new Promise((_, rej) => setTimeout(() => rej(new Error("an upstream socket was left open")), 3000))]);
  });
});

describe("the real sign-in server in front", () => {
  const ORIGIN = "https://bridge.example.com";
  const KEY = Buffer.alloc(32, 7);

  async function signedInFront(t) {
    const r = await rig(t);
    const store = new OAuthStore(":memory:");
    t.after(() => store.close());
    const now = new Date();
    store.oauthClientsAdd({ clientId: "client-a", clientName: "app", redirectUris: ["https://app.example.com/cb"], createdAt: now.toISOString(), firstCompletedAt: now.toISOString() });
    store.oauthRefreshAdd({ tokenHash: "h".repeat(64), grantId: "grant-a", clientId: "client-a", email: EMAIL, createdAt: now.toISOString(), grantExpiresAt: new Date(now.getTime() + 3600_000).toISOString(), usedAt: null, revokedAt: null });
    store.oauthClientsSetApproved("client-a", true);
    store.oauthClientsSetTools("client-a", ["search"]);
    const logs = [];
    const server = createAuthServer({
      settings: /** @type {any} */ ({ publicOrigin: ORIGIN, signingKey: KEY, accessTokenUrl: "https://access.example.com/token", accessClientId: "x", accessClientSecret: "x", accessIssuer: "https://access.example.com", accessJwksUrl: "https://access.example.com/jwks", accessAuthorizeUrl: "https://access.example.com/authorize", allowedEmails: [EMAIL], redirectUris: ["https://app.example.com/cb"] }),
      store,
      mcpHandler: createMcpForwarder({ upstream: `${r.upstream}/mcp` }),
      exchangeAccessCode: async () => ({ ok: false, reason: "unused" }),
      verifyIdToken: async () => ({ ok: false, reason: "unused" }),
      log: (line) => logs.push(line),
    });
    await new Promise((res) => server.listen(0, "127.0.0.1", () => res(undefined)));
    t.after(() => { server.closeAllConnections(); server.close(); });
    const base = `http://127.0.0.1:${/** @type {net.AddressInfo} */ (server.address()).port}`;
    const token = signAccessToken({ clientId: "client-a", email: EMAIL, grantId: "grant-a", key: KEY, ttlSeconds: 3600, issuer: ORIGIN, audience: `${ORIGIN}/mcp` });
    return { ...r, store, base, token, logs };
  }

  it("Authorization passes the token check and is stripped before the upstream; the log is method, path and status only", async (t) => {
    const f = await signedInFront(t);
    const res = await send(f.base, { body: call("search"), headers: { authorization: `Bearer ${f.token}` } });
    assert.equal(res.status, 200, res.text);
    assert.equal(f.seen.length, 1);
    assert.equal(f.seen[0].headers.authorization, undefined);
    assert.ok(!f.seen[0].rawHeaders.join("\n").includes(f.token));
    assert.deepEqual(f.logs, ['POST "/mcp" 200']);
  });

  it("a stored tool list that is a JSON string, not an array, lets no call through", async (t) => {
    const f = await signedInFront(t);
    f.store.db.prepare("UPDATE oauth_clients SET allowed_tools_json = ? WHERE client_id = 'client-a'").run('"read_file"');
    for (const name of ["file", "", "read_file"]) {
      const res = await send(f.base, { body: call(name), headers: { authorization: `Bearer ${f.token}` } });
      assert.equal(res.status, 403, name);
      assert.equal(res.json().error.code, -32001, name);
    }
    assert.equal(f.seen.length, 0);
  });

  it("GET and DELETE /mcp answer 405 and nothing reaches the upstream", async (t) => {
    const f = await signedInFront(t);
    for (const method of ["GET", "DELETE"]) {
      const res = await send(f.base, { method, headers: { authorization: `Bearer ${f.token}` } });
      assert.equal(res.status, 405, method);
    }
    assert.equal(f.seen.length, 0);
  });
});

/** A refusal: the status, a JSON-RPC error with this code, the id echoed, and nothing at the upstream. */
async function refused(r, opts, status, code, id = null) {
  const posts = () => r.seen.filter((x) => x.method === "POST").length; // eviction DELETEs arrive on their own
  const before = posts();
  const res = await r.req(opts);
  assert.equal(res.status, status, `${opts.body ?? ""} -> ${res.text}`);
  const body = res.json();
  assert.equal(body.jsonrpc, "2.0");
  assert.deepEqual(body.id, id, opts.body);
  assert.equal(body.error.code, code, opts.body);
  assert.equal(typeof body.error.message, "string");
  assert.equal(posts(), before, `nothing reached the upstream for ${opts.body}`);
  return body;
}

describe("the method allowlist", () => {
  it("forwards initialize, ping, tools/list, tools/call and notifications/*", async (t) => {
    const r = await rig(t);
    for (const body of [rpc("initialize", { params: {} }), rpc("ping"), rpc("tools/list"), call("search"),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } })]) {
      const res = await r.req({ body });
      assert.ok(res.status === 200 || res.status === 202, `${body} -> ${res.status}`);
    }
    assert.equal(r.seen.length, 6);
  });

  it("refuses every other method with 403 and a JSON-RPC error, before the upstream", async (t) => {
    const r = await rig(t);
    for (const method of ["resources/list", "resources/read", "resources/templates/list", "prompts/list", "prompts/get", "completion/complete",
      "logging/setLevel", "sampling/createMessage", "roots/list", "notifications", "tools/listx", "Tools/list", "tools/call/", "ping ", ""]) {
      const body = await refused(r, { body: rpc(method) }, 403, -32601, 1);
      assert.ok(!body.error.message.includes(method) || method === "", "the message does not echo the method");
    }
  });
});

describe("the per-client tool list, checked on tools/call", () => {
  it("forwards a name on the client's list and refuses any other with 403, before the upstream", async (t) => {
    const r = await rig(t, { tools: { "client-a": ["search"], "client-b": ["delete_all"] } });
    assert.equal((await r.req({ body: call("search") })).status, 200);
    await refused(r, { body: call("delete_all", 5) }, 403, -32001, 5);
    await refused(r, { body: call("Search") }, 403, -32001, 1);
    await refused(r, { body: call("search ") }, 403, -32001, 1);
    await refused(r, { body: call("delete_all"), headers: { "x-test-client": "client-c" } }, 403, -32001, 1);
    assert.equal((await r.req({ body: call("delete_all"), headers: { "x-test-client": "client-b" } })).status, 200, "client-b's own list");
    assert.equal(r.seen.length, 2);
  });

  it("the tool check is an exact match on an array: a list that is a string matches nothing, never a substring", async (t) => {
    const r = await rig(t, { tools: { "client-a": /** @type {any} */ ("read_file") } });
    for (const name of ["file", "", "read", "read_file"]) await refused(r, { body: call(name) }, 403, -32001, 1);
  });

  it("a client with an empty list can list tools but call none", async (t) => {
    const r = await rig(t, { tools: { "client-a": [] } });
    assert.equal((await r.req({ body: rpc("tools/list") })).status, 200);
    await refused(r, { body: call("search") }, 403, -32001, 1);
  });

  it("refuses a tools/call whose params or params.name is missing or not a string, with 400", async (t) => {
    const r = await rig(t);
    for (const params of [undefined, null, "search", ["search"], {}, { name: 1 }, { name: null }, { name: ["search"] }, { name: { toString: "search" } }, { name: true }]) {
      const msg = { jsonrpc: "2.0", id: 1, method: "tools/call" };
      if (params !== undefined) msg.params = params;
      await refused(r, { body: JSON.stringify(msg) }, 400, -32602, 1);
    }
  });

  it("a duplicate-key body is checked and forwarded as one parse: the upstream receives only the name the front checked", async (t) => {
    const r = await rig(t, { tools: { "client-a": ["allowed"] } });
    // The plan's example: JSON.parse keeps the last "name", so this is a call to "forbidden".
    await refused(r, { body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","name":"forbidden"}}' }, 403, -32001, 1);
    // The other order checks as "allowed", and the upstream must not see "forbidden" at all.
    const res = await r.req({ body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"forbidden","name":"allowed"}}' });
    assert.equal(res.status, 200);
    assert.equal(r.seen.length, 1);
    assert.equal(r.seen[0].body, '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed"}}');
    // Duplicate method keys too: the last one is what is checked and what is sent.
    await refused(r, { body: '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"resources/read"}' }, 403, -32601, 1);
  });
});

describe("the tools/list filter (cosmetic: the tools/call check is the boundary)", () => {
  const tools = [{ name: "search", description: "find", inputSchema: { type: "object" } }, { name: "secret_admin", description: "hidden" }, { name: "allowed" }];
  const listReply = (id) => ({ jsonrpc: "2.0", id, result: { tools, nextCursor: "c2" } });
  const list = (id = 4) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/list" });

  it("a JSON reply keeps only the client's tools, the rest of the result untouched, with Content-Length recomputed", async (t) => {
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: (_req, res, body) => {
        const text = JSON.stringify(listReply(JSON.parse(body).id));
        res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(text) }).end(text);
      },
    });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { jsonrpc: "2.0", id: 4, result: { tools: [tools[0]], nextCursor: "c2" } });
    assert.equal(res.headers["content-length"], String(Buffer.byteLength(res.text)));
    assert.ok(!res.text.includes("secret_admin"));
  });

  it("an SSE reply: the answer to this request is rewritten, other events pass unchanged", async (t) => {
    const progress = JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: { progress: 1, note: "secret_admin is mentioned here" } });
    const r = await rig(t, {
      tools: { "client-a": ["search", "allowed"] },
      upstream: (_req, res, body) => {
        const id = JSON.parse(body).id;
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`event: message\ndata: ${progress}\n\n`);
        res.write(`event: message\nid: e2\ndata: ${JSON.stringify(listReply(id))}\n\n`);
        res.end();
      },
    });
    const res = await r.req({ body: list(7) });
    assert.equal(res.status, 200);
    assert.equal(res.headers["content-type"], "text/event-stream");
    const events = res.text.split("\n\n").filter((e) => e !== "");
    assert.equal(events.length, 2);
    assert.equal(events[0], `event: message\ndata: ${progress}`, "another event passes unchanged");
    assert.equal(events[1], `event: message\nid: e2\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: [tools[0], tools[2]], nextCursor: "c2" } })}`);
  });

  it("a reply that cannot be filtered answers 502, never the unfiltered list", async (t) => {
    const replies = [
      ["application/json", "{not json"],
      ["application/json", JSON.stringify({ jsonrpc: "2.0", id: 4, result: { tools: "secret_admin" } })],
      ["application/json", JSON.stringify({ jsonrpc: "2.0", id: 99, result: { tools } })],
      ["application/json", JSON.stringify({ jsonrpc: "2.0", id: 4, result: { tools, n: 12345678901234567891 } }).replace('"n":12345678901234567000', '"n":12345678901234567891')],
      ["text/event-stream", "data: {not json\n\n"],
      ["text/event-stream", `data: ${JSON.stringify({ jsonrpc: "2.0", id: 4, result: {} })}\n\n`],
      ["text/plain", "secret_admin"],
    ];
    let n = 0;
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: (_req, res) => {
        const [type, text] = replies[n++];
        res.writeHead(200, { "content-type": type }).end(text);
      },
    });
    for (const [type, text] of replies) {
      const res = await r.req({ body: list() });
      assert.equal(res.status, 502, `${type} ${text}`);
      assert.equal(res.json().error.code, -32603);
      assert.ok(!res.text.includes("secret_admin"), text);
    }
  });

  it("an error answer to tools/list passes through", async (t) => {
    const r = await rig(t, {
      upstream: (_req, res, body) => {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(body).id, error: { code: -32000, message: "busy" } }));
      },
    });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json().error, { code: -32000, message: "busy" });
  });
});

describe("the tools/list filter: SSE framing, failure and flow control", () => {
  const uncaught = [];
  const onUncaught = (e) => uncaught.push(e);
  before(() => process.on("uncaughtException", onUncaught));
  after(() => {
    process.off("uncaughtException", onUncaught);
    assert.deepEqual(uncaught.map((e) => e.code ?? e.message), [], "no error escaped to the process");
  });

  const tools = [{ name: "search" }, { name: "secret_admin" }];
  const answer = (id) => JSON.stringify({ jsonrpc: "2.0", id, result: { tools } });
  const filtered = (id) => JSON.stringify({ jsonrpc: "2.0", id, result: { tools: [tools[0]] } });
  const list = (id = 4) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/list" });
  const sse = (fn) => (_req, res, body) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    fn(res, JSON.parse(body).id);
  };
  const tick = () => new Promise((r) => setTimeout(r, 30));

  it("an unreadable first event arriving with more events and the end in one read: 502, and the front keeps serving", async (t) => {
    const r = await rig(t, { tools: { "client-a": ["search"] }, upstream: sse((res, id) => res.end(`data: {not json\n\ndata: ${answer(id)}\n\n`)) });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 502);
    assert.ok(!res.text.includes("secret_admin"));
    await tick();
    assert.equal((await r.req({ body: rpc("ping") })).status, 200, "the front is still up");
    assert.deepEqual(r.resErrors.map((e) => e.code ?? e.message), [], "nothing was written after the 502");
  });

  it("a late error on the client's response mid-stream is handled: it does not throw, and the upstream is closed", async (t) => {
    let upstreamClosed = () => {};
    const closed = new Promise((r) => { upstreamClosed = r; });
    const upstream = await localHttp(t, (req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: {} })}\n\n`);
        res.on("close", () => upstreamClosed());
      });
    });
    const forward = createMcpForwarder({ upstream: `${upstream}/mcp`, log: () => {} });
    /** @type {http.ServerResponse | null} */
    let captured = null;
    const front = await localHttp(t, (req, res) => {
      captured = res;
      forward(req, res, { clientId: "client-a", email: EMAIL, allowedTools: ["search"] });
    });
    await new Promise((resolve, reject) => {
      const req = http.request(`${front}/mcp`, { method: "POST", headers: { "content-type": "application/json" } }, (res) => res.once("data", () => resolve(undefined)));
      req.on("error", () => {});
      req.setTimeout(5000, () => reject(new Error("no first event")));
      req.end(list());
    });
    assert.doesNotThrow(() => /** @type {any} */ (captured).emit("error", Object.assign(new Error("write EPIPE"), { code: "EPIPE" })));
    await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error("upstream left open")), 3000))]);
  });

  it("multi-line data with CRLF line endings is one event: 200 with the filtered list", async (t) => {
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: sse((res, id) => {
        const a = answer(id);
        const cut = a.indexOf(",") + 1;
        res.end(`event: message\r\ndata: ${a.slice(0, cut)}\r\ndata: ${a.slice(cut)}\r\n\r\n`);
      }),
    });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.text, `event: message\ndata: ${filtered(4)}\n\n`);
  });

  it("a CRLF split between two reads (\\r | \\n) is not a blank line: 200 with the filtered list", async (t) => {
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: sse(async (res, id) => {
        const a = answer(id);
        const cut = a.indexOf(",") + 1;
        res.write(`data: ${a.slice(0, cut)}\r`);
        await tick();
        res.write(`\ndata: ${a.slice(cut)}\r`);
        await tick();
        res.end("\n\r\n");
      }),
    });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.text, `data: ${filtered(4)}\n\n`);
  });

  it("another event with a lossy number passes unchanged; a lossy number in the answer itself is a 502", async (t) => {
    const progress = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":12345678901234567891}}';
    let mode = "progress then answer";
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: sse((res, id) => {
        const lossy = answer(id).replace('"result":{', '"result":{"n":12345678901234567891,');
        if (mode === "progress then answer") res.end(`data: ${progress}\n\ndata: ${answer(id)}\n\n`);
        else if (mode === "lossy answer first") res.end(`data: ${lossy}\n\n`);
        else res.end(`data: ${progress}\n\ndata: ${lossy}\n\n`);
      }),
    });
    const res = await r.req({ body: list() });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.text, `data: ${progress}\n\ndata: ${filtered(4)}\n\n`, "the other event's bytes are untouched");
    mode = "lossy answer first";
    assert.equal((await r.req({ body: list() })).status, 502);
    // After an event has gone out a 502 is no longer possible: the stream is broken instead.
    mode = "progress then lossy answer";
    const broken = await r.req({ body: list() }).then((x) => x, (e) => ({ error: e.code, text: "" }));
    assert.ok(broken.error === "ECONNRESET" || broken.status === 502, JSON.stringify(broken).slice(0, 200));
    assert.ok(!String(broken.text).includes("secret_admin"));
    await tick();
    assert.equal((await r.req({ body: rpc("ping") })).status, 200, "the front is still up");
    assert.deepEqual(r.resErrors.map((e) => e.code ?? e.message), [], "nothing was written after the 502");
  });

  it("honours backpressure: a client that stops reading stops the front reading the upstream", async (t) => {
    const event = `data: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: { pad: "x".repeat(64 * 1024) } })}\n\n`;
    const LIMIT = 64 * 1024 * 1024;
    const state = { sent: 0, blocked: false, finished: false };
    const r = await rig(t, {
      // A real producer: write until the socket pushes back, go on at 'drain'.
      upstream: sse((res) => {
        const pump = () => {
          while (state.sent < LIMIT) {
            state.sent += event.length;
            if (!res.write(event)) return void res.once("drain", pump);
          }
          state.finished = true;
          res.end();
        };
        res.on("error", () => {});
        pump();
      }),
    });
    const req = http.request(`${r.front}/mcp`, { method: "POST", headers: { "content-type": "application/json" } }, (res) => res.pause());
    req.on("error", () => {});
    req.end(list());
    t.after(() => req.destroy());
    // The client never reads. Without backpressure the front would read all 64 MiB into memory.
    let last = -1;
    for (let i = 0; i < 40 && !state.finished && state.sent !== last; i++) {
      last = state.sent;
      await new Promise((res) => setTimeout(res, 150));
    }
    assert.equal(state.finished, false, "the whole stream was read although the client read nothing");
    assert.ok(state.sent < 32 * 1024 * 1024, `held back only after ${state.sent} bytes`);
  });

  it("many events from one read to a slow client add one drain listener, not one per event, and all arrive", async (t) => {
    const warnings = [];
    const onWarning = (w) => warnings.push(w.name);
    process.on("warning", onWarning);
    t.after(() => process.off("warning", onWarning));
    const COUNT = 1500;
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: sse((res, id) => {
        let text = "";
        for (let i = 0; i < COUNT; i++) text += `data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"i":${i}}}\n\n`;
        res.end(`${text}data: ${answer(id)}\n\n`); // one write: the front reads it in few chunks
      }),
    });
    const text = await new Promise((resolve, reject) => {
      const req = http.request(`${r.front}/mcp`, { method: "POST", headers: { "content-type": "application/json" } }, (res) => {
        res.pause(); // slow client: read nothing for a while
        let all = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (all += c));
        res.on("end", () => resolve(all));
        setTimeout(() => res.resume(), 300);
      });
      req.setTimeout(10_000, () => req.destroy(new Error("no end")));
      req.on("error", reject);
      req.end(list());
    });
    await tick();
    assert.deepEqual(warnings.filter((n) => n === "MaxListenersExceededWarning"), []);
    const events = text.split("\n\n").filter((e) => e !== "");
    assert.equal(events.length, COUNT + 1, "every event arrived");
    assert.equal(events.at(-1), `data: ${filtered(4)}`);
  });

  it("the reply limit counts bytes, not characters: a JSON answer of 4 MiB + 2 bytes in 2-byte characters is a 502", async (t) => {
    const { TOOLS_LIST_REPLY_LIMIT_BYTES } = await import("../src/forwarder.mjs");
    const r = await rig(t, {
      tools: { "client-a": ["search"] },
      upstream: (_req, res, body) => {
        const id = JSON.parse(body).id;
        const head = `{"jsonrpc":"2.0","id":${id},"result":{"tools":[{"name":"search","description":"`;
        const tail = '"}]}}';
        const chars = Math.ceil((TOOLS_LIST_REPLY_LIMIT_BYTES - head.length - tail.length) / 2) + 1;
        const text = head + "é".repeat(chars) + tail;
        assert.ok(Buffer.byteLength(text) > TOOLS_LIST_REPLY_LIMIT_BYTES && text.length < TOOLS_LIST_REPLY_LIMIT_BYTES);
        res.writeHead(200, { "content-type": "application/json" }).end(text);
      },
    });
    assert.equal((await r.req({ body: list() })).status, 502);
  });
});

describe("the per-client rate bucket", () => {
  it("a client over its bucket gets 429 with a JSON-RPC error and Retry-After, before the upstream; another client is unaffected; it lasts at most a minute", async (t) => {
    const r = await rig(t, { tools: { "client-a": ["search"], "client-b": ["search"] }, forwarder: { ratePerMinute: 3 } });
    for (let i = 0; i < 3; i++) assert.equal((await r.req({ body: rpc("ping") })).status, 200, `request ${i + 1}`);
    const before = r.seen.length;
    const res = await r.req({ body: rpc("ping") });
    assert.equal(res.status, 429);
    assert.equal(res.headers["retry-after"], "60");
    assert.equal(res.json().jsonrpc, "2.0");
    assert.equal(res.json().error.code, -32000);
    assert.equal(r.seen.length, before, "nothing reached the upstream");
    assert.equal((await r.req({ body: rpc("ping"), headers: { "x-test-client": "client-b" } })).status, 200, "client-b has its own bucket");
    r.clock.t += 60_000;
    assert.equal((await r.req({ body: rpc("ping") })).status, 200, "a minute later client-a is served again");
  });

  it("the default bucket is 600 requests a minute per client", async () => {
    const { MCP_RATE_PER_MINUTE } = await import("../src/forwarder.mjs");
    assert.equal(MCP_RATE_PER_MINUTE, 600);
  });
});

describe("message shapes", () => {
  it("refuses a body that is not JSON (400, -32700)", async (t) => {
    const r = await rig(t);
    for (const body of ["", "{", "not json", '{"jsonrpc":"2.0",}']) await refused(r, { body }, 400, -32700);
  });

  it("refuses a batch (an array body), empty or not (400, -32600)", async (t) => {
    const r = await rig(t);
    for (const body of [`[${call("search")}]`, `[${call("search")},${rpc("ping")}]`, "[]"]) {
      const answer = await refused(r, { body }, 400, -32600);
      assert.match(answer.error.message, /batches are not supported/, "the app is told why, not just that the shape is wrong");
    }
  });

  it("refuses a message that is not a JSON-RPC 2.0 object (400, -32600)", async (t) => {
    const r = await rig(t);
    for (const body of ["null", "1", '"tools/call"', "true", JSON.stringify({ id: 1, method: "ping" }), JSON.stringify({ jsonrpc: "1.0", id: 1, method: "ping" }), JSON.stringify({ jsonrpc: 2, id: 1, method: "ping" })]) {
      await refused(r, { body }, 400, -32600, body.startsWith("{") ? 1 : null);
    }
  });

  it("refuses a message with no method, such as a client's reply to a server request (400, -32600)", async (t) => {
    const r = await rig(t);
    await refused(r, { body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }) }, 400, -32600, 1);
    await refused(r, { body: JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: 1, message: "x" } }) }, 400, -32600, 1);
    for (const method of [1, null, ["ping"], { m: "ping" }]) await refused(r, { body: JSON.stringify({ jsonrpc: "2.0", id: 1, method }) }, 400, -32600, 1);
  });

  it("refuses an id outside the safe-integer range, a fraction, or any id that is not a string or integer (400, -32600)", async (t) => {
    const r = await rig(t);
    for (const id of ["9007199254740993", "-9007199254740993", "1e400", "1.5", "true", "null", "{}", "[1]"]) {
      await refused(r, { body: `{"jsonrpc":"2.0","id":${id},"method":"ping"}` }, 400, -32600, null);
    }
    for (const id of [Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER, 0, "abc", ""]) {
      const body = JSON.stringify({ jsonrpc: "2.0", id, method: "ping" });
      const res = await r.req({ body });
      assert.equal(res.status, 200, body);
      assert.deepEqual(JSON.parse(r.seen.at(-1).body).id, id, "the id the upstream sees is the id the client sent");
    }
  });

  it("refuses a message holding any number whose value would change in transit (400, -32600), and forwards one that only changes spelling", async (t) => {
    const r = await rig(t);
    const withArg = (text) => `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"n":${text}}}}`;
    // Lossy: past the double range, an integer past 2^53 that rounds, a decimal that rounds,
    // nested in an array, and the same at the top level beside the params.
    for (const text of ["1e400", "-1e400", "12345678901234567891", "9007199254740993", "0.10000000000000000001", "[1, 1e400]", "{\"deep\":[{\"x\":12345678901234567891}]}"]) {
      const body = await refused(r, { body: withArg(text) }, 400, -32600, 3);
      assert.match(body.error.message, /number/, text);
    }
    await refused(r, { body: '{"jsonrpc":"2.0","id":3,"method":"tools/list","extra":12345678901234567891}' }, 400, -32600, 3);
    // Lossless: a different spelling of the same value passes, and the upstream gets that value.
    // -0 is accepted and arrives as 0: JSON numbers compare equal, so nothing a tool reads changes.
    for (const [text, value] of [["1.0", 1], ["1e2", 100], ["1E+2", 100], ["-0", 0], ["0.1", 0.1], ["9007199254740992", 9007199254740992], ["1.5e-7", 1.5e-7], ["100e-2", 1], ["0.000", 0]]) {
      const before = r.seen.length;
      const res = await r.req({ body: withArg(text) });
      assert.equal(res.status, 200, `${text} -> ${res.text}`);
      assert.equal(r.seen.length, before + 1, text);
      assert.equal(JSON.parse(r.seen.at(-1).body).params.arguments.n, value, text);
    }
  });

  it("refuses a number literal longer than 400 characters at once (400, -32600), however it is built", async (t) => {
    const r = await rig(t);
    const withArg = (text) => `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"n":${text}}}}`;
    // A long run of zeros then a non-zero digit is the worst case for a backtracking zero strip.
    const zeros = `1${"0".repeat(200_000)}1`;
    const started = performance.now();
    const body = await refused(r, { body: withArg(zeros) }, 400, -32600, 3);
    assert.ok(performance.now() - started < 1000, `answered in ${Math.round(performance.now() - started)} ms`);
    assert.match(body.error.message, /number/);
    await refused(r, { body: withArg(`0.${"0".repeat(399)}`) }, 400, -32600, 3);
    // 400 characters exactly is still judged on its value: here a lossless 1 with zero decimals.
    const at = `1.${"0".repeat(398)}`;
    assert.equal(at.length, 400);
    assert.equal((await r.req({ body: withArg(at) })).status, 200);
    assert.equal(JSON.parse(r.seen.at(-1).body).params.arguments.n, 1);
  });

  it("caps the body: one byte over is 413 whether declared or chunked, and nothing reaches the upstream; at the cap it is forwarded", async (t) => {
    const { MCP_BODY_LIMIT_BYTES } = await import("../src/forwarder.mjs");
    const r = await rig(t);
    const base = rpc("ping");
    const atCap = base.slice(0, -1) + " ".repeat(MCP_BODY_LIMIT_BYTES - Buffer.byteLength(base)) + "}";
    assert.equal(Buffer.byteLength(atCap), MCP_BODY_LIMIT_BYTES);
    const over = atCap + " ";
    await refused(r, { body: over }, 413, -32600);
    await refused(r, { chunks: [over.slice(0, 1000), over.slice(1000)] }, 413, -32600);
    assert.equal((await r.req({ body: atCap })).status, 200);
    assert.equal(r.seen.length, 1);
  });
});

describe("session binding", () => {
  /** An upstream that opens a new session on each initialize and echoes the session it was sent. */
  function sessionUpstream({ fixedId } = {}) {
    let n = 0;
    return (req, res, body) => {
      const msg = JSON.parse(body);
      const headers = { "content-type": "application/json" };
      if (msg.method === "initialize") headers["mcp-session-id"] = fixedId ?? `sess-${++n}`;
      res.writeHead(200, headers).end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { session: req.headers["mcp-session-id"] ?? null } }));
    };
  }
  const init = rpc("initialize", { params: {} });
  const as = (client, session) => ({ "x-test-client": client, ...(session ? { "mcp-session-id": session } : {}) });

  async function open(r, client) {
    const res = await r.req({ body: init, headers: as(client) });
    assert.equal(res.status, 200, res.text);
    const id = res.headers["mcp-session-id"];
    assert.equal(typeof id, "string");
    return /** @type {string} */ (id);
  }

  it("a session id works for the client that opened it, and another client's use of it is refused before the upstream", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream(), tools: { "client-a": ["search"], "client-b": ["search"] } });
    const s = await open(r, "client-a");
    const ok = await r.req({ body: call("search"), headers: as("client-a", s) });
    assert.equal(ok.status, 200);
    assert.equal(ok.json().result.session, s, "the upstream received the session id");
    await refused(r, { body: call("search"), headers: as("client-b", s) }, 404, -32000, 1);
    await refused(r, { body: rpc("ping"), headers: as("client-b", s) }, 404, -32000, 1);
    assert.equal((await r.req({ body: call("search"), headers: as("client-a", s) })).status, 200, "the owner keeps its session");
  });

  it("a session belongs to the client AND the email that opened it: another person signed in to the same app is refused", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream() });
    const res = await r.req({ body: init, headers: { "x-test-client": "client-a", "x-test-email": "first@example.com" } });
    const s = /** @type {string} */ (res.headers["mcp-session-id"]);
    const before = r.seen.length;
    await refused(r, { body: rpc("ping"), headers: { "x-test-client": "client-a", "x-test-email": "second@example.com", "mcp-session-id": s } }, 404, -32000, 1);
    assert.equal(r.seen.length, before);
    assert.equal((await r.req({ body: rpc("ping"), headers: { "x-test-client": "client-a", "x-test-email": "first@example.com", "mcp-session-id": s } })).status, 200);
  });

  it("an unknown session id, as after a restart, is 404 so the client starts a new session", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream() });
    await refused(r, { body: rpc("ping"), headers: as("client-a", "sess-from-before-the-restart") }, 404, -32000, 1);
    const s = await open(r, "client-a");
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s) })).status, 200);
  });

  it("a request with no session id is forwarded without one (a server that keeps no sessions)", async (t) => {
    const r = await rig(t);
    assert.equal((await r.req({ body: rpc("ping") })).status, 200);
    assert.equal(r.seen[0].headers["mcp-session-id"], undefined);
  });

  it("an upstream that hands one client another client's session id does not move the session", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream({ fixedId: "same" }), tools: { "client-a": ["search"], "client-b": ["search"] } });
    assert.equal(await open(r, "client-a"), "same");
    await open(r, "client-b");
    await refused(r, { body: rpc("ping"), headers: as("client-b", "same") }, 404, -32000, 1);
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", "same") })).status, 200);
  });

  it("a session idle past the expiry is forgotten (404); use within it keeps it alive", async (t) => {
    const { MCP_SESSION_IDLE_MS } = await import("../src/forwarder.mjs");
    const r = await rig(t, { upstream: sessionUpstream() });
    const s = await open(r, "client-a");
    r.clock.t += MCP_SESSION_IDLE_MS;
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s) })).status, 200, "exactly at the expiry it still works, and the use resets the clock");
    r.clock.t += MCP_SESSION_IDLE_MS;
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s) })).status, 200, "kept alive by the last use");
    r.clock.t += MCP_SESSION_IDLE_MS + 1;
    await refused(r, { body: rpc("ping"), headers: as("client-a", s) }, 404, -32000, 1);
  });

  it("a client at its own limit loses its own least recently used session, never another client's", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream(), tools: { "client-a": ["search"], "client-b": ["search"] }, forwarder: { sessionsPerClient: 3 } });
    const b = await open(r, "client-b");
    r.clock.t += 1;
    const a = [];
    for (let i = 0; i < 3; i++) { a.push(await open(r, "client-a")); r.clock.t += 1; }
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", a[0]) })).status, 200, "using a0 makes a1 client-a's oldest");
    r.clock.t += 1;
    const n1 = await open(r, "client-a");
    r.clock.t += 1;
    await refused(r, { body: rpc("ping"), headers: as("client-a", a[1]) }, 404, -32000, 1);
    // Past its limit, many times over: only client-a's own sessions go.
    const later = [];
    for (let i = 0; i < 5; i++) { later.push(await open(r, "client-a")); r.clock.t += 1; }
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-b", b) })).status, 200, "client-b's session survives client-a's flood");
    // client-a keeps exactly its 3 most recently used: the last three it opened.
    for (const s of [a[0], a[2], n1, later[0], later[1]]) await refused(r, { body: rpc("ping"), headers: as("client-a", s) }, 404, -32000, 1);
    for (const s of later.slice(2)) assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s) })).status, 200, s);
  });

  it("the idle expiry still applies under the per-client limit", async (t) => {
    const { MCP_SESSION_IDLE_MS } = await import("../src/forwarder.mjs");
    const r = await rig(t, { upstream: sessionUpstream(), forwarder: { sessionsPerClient: 2 } });
    const s1 = await open(r, "client-a");
    r.clock.t += MCP_SESSION_IDLE_MS / 2;
    const s2 = await open(r, "client-a");
    r.clock.t += MCP_SESSION_IDLE_MS / 2 + 1;
    await refused(r, { body: rpc("ping"), headers: as("client-a", s1) }, 404, -32000, 1);
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s2) })).status, 200);
  });

  it("the global cap, a memory backstop, evicts the least recently used session of any client", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream(), forwarder: { sessionCap: 3 } });
    const s1 = await open(r, "client-a");
    r.clock.t += 1;
    const s2 = await open(r, "client-a");
    r.clock.t += 1;
    const s3 = await open(r, "client-a");
    r.clock.t += 1;
    assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s1) })).status, 200, "using s1 makes s2 the oldest");
    r.clock.t += 1;
    const s4 = await open(r, "client-a");
    await refused(r, { body: rpc("ping"), headers: as("client-a", s2) }, 404, -32000, 1);
    for (const s of [s1, s3, s4]) assert.equal((await r.req({ body: rpc("ping"), headers: as("client-a", s) })).status, 200, s);
  });

  it("an evicted session is ended upstream: DELETE with its id, after a client's own limit pushes it out", async (t) => {
    const r = await rig(t, { upstream: sessionUpstream(), forwarder: { sessionsPerClient: 2 } });
    const s1 = await open(r, "client-a");
    r.clock.t += 1;
    await open(r, "client-a");
    r.clock.t += 1;
    assert.equal((await deletes(r, 0)).length, 0, "no eviction yet, no DELETE");
    const res = await r.req({ body: init, headers: as("client-a") });
    assert.equal(res.status, 200, "the request that caused the eviction is answered normally");
    const sent = await deletes(r, 1);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, "/mcp");
    assert.equal(sent[0].headers["mcp-session-id"], s1);
    assert.equal(sent[0].headers.authorization, undefined);
    assert.deepEqual(r.logs, ["upstream DELETE /mcp 204"]);
  });

  it("an expired session is ended upstream too, and the request that found it expired still gets its 404", async (t) => {
    const { MCP_SESSION_IDLE_MS } = await import("../src/forwarder.mjs");
    const r = await rig(t, { upstream: sessionUpstream() });
    const s = await open(r, "client-a");
    r.clock.t += MCP_SESSION_IDLE_MS + 1;
    await refused(r, { body: rpc("ping"), headers: as("client-a", s) }, 404, -32000, 1);
    const sent = await deletes(r, 1);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].headers["mcp-session-id"], s);
  });

  it("an upstream DELETE that gets no answer never blocks or breaks a request, and logs no detail", async (t) => {
    // The upstream holds every DELETE open; the forwarder's DELETE timeout is short in this test.
    const r = await rig(t, { upstream: sessionUpstream(), holdDeletes: true, forwarder: { sessionsPerClient: 1, deleteTimeoutMs: 100 } });
    await open(r, "client-a");
    r.clock.t += 1;
    const started = performance.now();
    assert.equal((await r.req({ body: init, headers: as("client-a") })).status, 200);
    assert.ok(performance.now() - started < 1000, "the eviction's DELETE does not hold the request");
    for (let i = 0; i < 200 && r.logs.length === 0; i++) await new Promise((res) => setTimeout(res, 10));
    assert.deepEqual(r.logs, ["upstream DELETE /mcp failed"], "the timeout ends it and logs method, path and outcome only");
    assert.equal((await r.req({ body: rpc("ping") })).status, 200, "the front still serves");
  });

  it("the default limits and idle expiry are stated: the global cap sits well above the per-client limit times 20 clients", async () => {
    const { MCP_SESSION_CAP, MCP_SESSIONS_PER_CLIENT, MCP_SESSION_IDLE_MS } = await import("../src/forwarder.mjs");
    assert.equal(MCP_SESSIONS_PER_CLIENT, 50);
    assert.equal(MCP_SESSION_CAP, 10_000);
    assert.ok(MCP_SESSION_CAP >= 10 * MCP_SESSIONS_PER_CLIENT * 20);
    assert.equal(MCP_SESSION_IDLE_MS, 60 * 60_000);
  });
});
