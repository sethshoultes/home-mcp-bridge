import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { symlinkSync } from "node:fs";
import { join } from "node:path";
import { tmpDir } from "./helpers/tmpDir.mjs";
import { createGate, BODY_CAP, DEFAULT_GATE_PORT, DEFAULT_UPSTREAM } from "../src/gate.mjs";

// The gate is the only thing the public front door reaches. It must forward the seven
// OAuth/MCP paths to the next hop and never let any other path through.
const ALLOWED = [
  "/mcp",
  "/.well-known/oauth-protected-resource",
  "/.well-known/oauth-authorization-server",
  "/authorize",
  "/register",
  "/token",
  "/oauth/callback",
];

const seen = [];
const seenHeaders = [];
let held = null;
let upstream;
let upstreamPort = 0;
let gatePort = 0;
const servers = [];
const silent = () => {};

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

async function freePort() {
  const s = http.createServer();
  const port = await listen(s);
  await new Promise((r) => s.close(r));
  return port;
}

async function startGate(port) {
  const gate = createGate({ upstream: `http://127.0.0.1:${port}`, log: silent });
  servers.push(gate);
  return listen(gate);
}

function request(port, method, path, body, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      let b = "";
      res.on("data", (d) => (b += d.toString()));
      res.on("end", () => resolve({ status: res.statusCode, body: b, headers: res.headers }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

// A hand-written request line, for targets the http client refuses to send.
function raw(port, bytes) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1");
    let out = "";
    sock.on("data", (d) => (out += d.toString("latin1")));
    sock.on("close", () => resolve(out));
    sock.on("error", reject);
    sock.write(bytes);
  });
}

before(async () => {
  upstream = http.createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d.toString()));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, host: req.headers.host, body });
      seenHeaders.push(req.headers);
      if (req.url === "/mcp?stream=1") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write("data: first\n\n");
        held = res;
        return;
      }
      res.writeHead(req.method === "POST" ? 201 : 200, { "x-upstream": "yes" });
      res.end(`echo ${req.method} ${req.url} ${body}`);
    });
  });
  servers.push(upstream);
  upstreamPort = await listen(upstream);
  gatePort = await startGate(upstreamPort);
});

after(async () => {
  for (const s of servers) {
    s.closeAllConnections?.();
    await new Promise((r) => s.close(r));
  }
});

beforeEach(() => {
  seen.length = 0;
  seenHeaders.length = 0;
});

describe("gate allowlist", () => {
  for (const path of ALLOWED) {
    it(`forwards ${path} with method, query and body, and returns the upstream status`, async () => {
      const r = await request(gatePort, "POST", `${path}?code=abc`, "payload-1");
      assert.equal(r.status, 201);
      assert.equal(r.headers["x-upstream"], "yes");
      assert.equal(r.body, `echo POST ${path}?code=abc payload-1`);
      assert.deepEqual(seen, [
        { method: "POST", url: `${path}?code=abc`, host: `127.0.0.1:${upstreamPort}`, body: "payload-1" },
      ]);
    });
  }

  // Request headers pass an allowlist, so no client-address header can reach the next hop to
  // dodge per-address limits there, including ones no denylist named.
  const FORWARDED = {
    "content-type": "application/x-www-form-urlencoded",
    "content-length": "12",
    accept: "application/json, text/event-stream",
    "accept-encoding": "gzip",
    "user-agent": "test-client/1.0",
    authorization: "Bearer abc",
    cookie: "__Host-bridge_consent_1=v",
    origin: "https://example.test",
    "mcp-session-id": "session-1",
    "mcp-protocol-version": "2025-06-18",
    "last-event-id": "event-7",
  };

  it("drops every header not on the allowlist, client-address headers included", async () => {
    const spoofed = {
      "cf-connecting-ip": "192.0.2.1",
      "cf-connecting-ipv6": "2001:db8::1",
      "x-forwarded-for": "198.51.100.7",
      "x-real-ip": "203.0.113.9",
      "x-cluster-client-ip": "198.51.100.7",
      forwarded: "for=192.0.2.1",
      "true-client-ip": "198.51.100.7",
      "x-client-ip": "203.0.113.9",
      "fastly-client-ip": "192.0.2.1",
      "x-forwarded-host": "example.test",
      via: "1.1 relay.example.test",
      "x-anything": "yes",
    };
    const r = await request(gatePort, "POST", "/token", "grant_type=x", spoofed);
    assert.equal(r.status, 201);
    assert.equal(seenHeaders.length, 1);
    for (const h of Object.keys(spoofed)) assert.equal(seenHeaders[0][h], undefined, h);
    // Beyond the allowlist, only what Node's client adds itself (host is the next hop's).
    const extra = Object.keys(seenHeaders[0]).filter((h) => !(h in FORWARDED) && h !== "host" && h !== "connection");
    assert.deepEqual(extra, []);
  });

  it("forwards every allowlisted header unchanged, and sets Host to the next hop", async () => {
    const r = await request(gatePort, "POST", "/token", "grant_type=x", { ...FORWARDED, host: "public.example.test" });
    assert.equal(r.status, 201);
    assert.equal(seenHeaders.length, 1);
    for (const [h, v] of Object.entries(FORWARDED)) assert.equal(seenHeaders[0][h], v, h);
    assert.equal(seenHeaders[0].host, `127.0.0.1:${upstreamPort}`);
  });

  it("forwards a GET and passes its status through", async () => {
    const r = await request(gatePort, "GET", "/.well-known/oauth-authorization-server");
    assert.equal(r.status, 200);
    assert.deepEqual(
      seen.map((s) => s.method),
      ["GET"],
    );
  });

  it("does not touch Authorization", async () => {
    await request(gatePort, "POST", "/mcp", "x", { authorization: "Bearer abc" });
    assert.equal(seenHeaders[0].authorization, "Bearer abc");
  });

  const BLOCKED = [
    "/api/state",
    "/",
    "/mcp/",
    "/MCP",
    "//mcp",
    "/%2Fmcp",
    "/%2fmcp",
    "/mcp%2F",
    "/mcp/../api/state",
    "/./mcp",
    "/mcp\\",
    "/.well-known/other",
    "/tokens",
    "http://127.0.0.1:8766/mcp",
  ];
  for (const path of BLOCKED) {
    it(`answers 404 to ${path} and never forwards it`, async () => {
      const r = await request(gatePort, "POST", path, "secret");
      assert.equal(r.status, 404);
      assert.deepEqual(seen, []);
    });
  }

  // New cases: characters that a loose matcher might treat as the end of the path.
  for (const path of ["/mcp;a=b", "/mcp#x", "/mcp%00", "/token;x?y=1", "/authorize#frag?q=1"]) {
    it(`answers 404 to ${path} and never forwards it (suffix tricks)`, async () => {
      const r = await request(gatePort, "POST", path, "secret");
      assert.equal(r.status, 404);
      assert.deepEqual(seen, []);
    });
  }

  // Node's own parser answers 400 to a NUL in the request line before the gate runs, so this
  // cannot tell a broken allowlist from a working one; it only pins "never forwarded".
  it("a NUL in the request line is never forwarded", async () => {
    const out = await raw(
      gatePort,
      "POST /mcp\u0000 HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret",
    );
    assert.deepEqual(seen, []);
    assert.doesNotMatch(out, /^HTTP\/1\.1 2/);
  });

  it("streams a response: the first chunk arrives before upstream ends", async () => {
    const chunks = [];
    await new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: gatePort, method: "GET", path: "/mcp?stream=1" }, (res) => {
        assert.equal(res.headers["content-type"], "text/event-stream");
        res.on("data", (d) => {
          chunks.push(d.toString());
          // Upstream is still holding the response open; only now does it finish.
          if (chunks.length === 1) {
            assert.notEqual(held, null);
            assert.equal(held.writableEnded, false);
            held.end("data: second\n\n");
          }
        });
        res.on("end", resolve);
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(chunks[0], "data: first\n\n");
    assert.equal(chunks.join(""), "data: first\n\ndata: second\n\n");
  });

  it("answers 502 when the upstream is down", async () => {
    const downPort = await startGate(await freePort());
    const r = await request(downPort, "GET", "/mcp");
    assert.equal(r.status, 502);
    const blocked = await request(downPort, "GET", "/api/state");
    assert.equal(blocked.status, 404);
  });
});

// Request smuggling: a GET, HEAD, DELETE or OPTIONS with a body would go to the next hop
// unframed, and the next hop would read the body as a second request that never met the
// allowlist. Only POST may carry a body.
describe("gate request framing", () => {
  const SMUGGLED =
    "POST /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Length: 0\r\n\r\n";
  const chunked = (method) =>
    `${method} /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n` +
    `${Buffer.byteLength(SMUGGLED).toString(16)}\r\n${SMUGGLED}\r\n0\r\n\r\n`;
  const settle = () => new Promise((r) => setTimeout(r, 100));

  for (const method of ["GET", "HEAD", "DELETE", "OPTIONS"]) {
    it(`refuses a ${method} with a chunked body, so nothing is smuggled past the allowlist`, async () => {
      const out = await raw(gatePort, chunked(method));
      assert.match(out, /^HTTP\/1\.1 400 /);
      await settle();
      assert.deepEqual(seen, []);
    });
  }

  it("refuses a GET whose Connection header names content-length", async () => {
    const out = await raw(
      gatePort,
      "GET /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: content-length\r\n\r\nhello",
    );
    assert.match(out, /^HTTP\/1\.1 400 /);
    await settle();
    assert.deepEqual(seen, []);
  });

  it("forwards a GET with Content-Length: 0", async () => {
    const out = await raw(gatePort, "GET /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert.match(out, /^HTTP\/1\.1 200 /);
    assert.deepEqual(
      seen.map((s) => s.method),
      ["GET"],
    );
  });

  it("forwards a chunked POST as exactly one request, its body intact", async () => {
    const out = await raw(gatePort, chunked("POST"));
    assert.match(out, /^HTTP\/1\.1 201 /);
    await settle();
    assert.equal(seen.length, 1);
    assert.equal(seen[0].body, SMUGGLED);
  });

  // Hop-by-hop removal is a fixed list: a Connection token never drops the framing or any other
  // header the caller sent.
  it("does not let a Connection token drop Content-Length or Authorization", async () => {
    const r = await request(gatePort, "POST", "/mcp", "hello", {
      "content-length": "5",
      authorization: "Bearer abc",
      connection: "content-length, authorization",
    });
    assert.equal(r.status, 201);
    assert.equal(seenHeaders.length, 1);
    assert.equal(seenHeaders[0]["content-length"], "5");
    assert.equal(seenHeaders[0]["transfer-encoding"], undefined);
    assert.equal(seenHeaders[0].authorization, "Bearer abc");
    assert.equal(seen[0].body, "hello");
  });

  it("still strips the fixed hop-by-hop headers", async () => {
    await request(gatePort, "POST", "/mcp", "x", { "keep-alive": "timeout=5", "proxy-authorization": "Basic eA==", te: "trailers" });
    assert.equal(seenHeaders.length, 1);
    for (const h of ["keep-alive", "proxy-authorization", "te"]) assert.equal(seenHeaders[0][h], undefined, h);
  });

  it("still forwards a POST body intact", async () => {
    const r = await request(gatePort, "POST", "/mcp", "x".repeat(2000));
    assert.equal(r.status, 201);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].body, "x".repeat(2000));
  });
});

describe("gate body cap", () => {
  it("allows a body exactly at the cap", async () => {
    const r = await request(gatePort, "POST", "/register", "a".repeat(BODY_CAP));
    assert.equal(r.status, 201);
    assert.equal(seen[0].body.length, BODY_CAP);
  });

  it("answers 413 before forwarding when Content-Length is over the cap", async () => {
    const out = await raw(
      gatePort,
      `POST /register HTTP/1.1\r\nHost: x\r\nContent-Length: ${BODY_CAP + 1}\r\nConnection: close\r\n\r\nx`,
    );
    assert.match(out, /^HTTP\/1\.1 413 /);
    assert.deepEqual(seen, []);
  });

  it("cuts a streamed body that passes the cap with 413", async () => {
    const status = await new Promise((resolve, reject) => {
      let answered = false;
      const req = http.request(
        { host: "127.0.0.1", port: gatePort, method: "POST", path: "/register", headers: { "transfer-encoding": "chunked" } },
        (res) => {
          answered = true;
          res.resume();
          resolve(res.statusCode);
          req.destroy();
        },
      );
      // A reset before any response is a failure; after the answer the socket may close freely.
      req.on("error", (e) => {
        if (!answered) reject(e);
      });
      const chunk = Buffer.alloc(64 * 1024, "a");
      let sent = 0;
      const pump = () => {
        while (!answered && sent < 64) {
          sent++;
          if (!req.write(chunk)) return void req.once("drain", pump);
        }
        // Everything sent (4 MiB, four times the cap): finish the request and wait for the answer.
        if (!answered) req.end();
      };
      pump();
    });
    assert.equal(status, 413);
    // Whatever reached the upstream was cut short, never completed as a request.
    assert.deepEqual(seen, []);
  });

  it("does not apply the cap to a blocked path (404 stays 404)", async () => {
    const out = await raw(
      gatePort,
      `POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: ${BODY_CAP + 1}\r\nConnection: close\r\n\r\nx`,
    );
    assert.match(out, /^HTTP\/1\.1 404 /);
  });
});

// A next hop that answers 401 at once, before it reads any of the body. The gate has then already
// sent its response headers when a streamed body passes the cap.
describe("gate body cap when the next hop answers early", () => {
  const uncaught = [];
  const onUncaught = (e) => uncaught.push(e);
  let early;
  let earlyGate = 0;

  before(async () => {
    process.on("uncaughtException", onUncaught);
    early = http.createServer((req, res) => {
      res.writeHead(401, { "content-type": "text/plain" });
      res.end("no\n");
    });
    servers.push(early);
    earlyGate = await startGate(await listen(early));
  });

  after(() => {
    process.off("uncaughtException", onUncaught);
    assert.deepEqual(uncaught, []);
  });

  // Streams up to `total` bytes; resolves with what the client saw. `waitForAnswer` holds the
  // over-cap part back until the gate's response headers have arrived.
  function stream({ total, waitForAnswer, end }) {
    return new Promise((resolve) => {
      let status = null;
      let answered = false;
      let waiter = null;
      const req = http.request(
        { host: "127.0.0.1", port: earlyGate, method: "POST", path: "/register", headers: { "transfer-encoding": "chunked" } },
        (res) => {
          status = res.statusCode;
          answered = true;
          res.resume();
          if (waiter) waiter();
        },
      );
      req.on("error", () => {});
      req.on("close", () => resolve(status));
      const chunk = Buffer.alloc(64 * 1024, "a");
      let sent = 0;
      const pump = async () => {
        while (sent * chunk.length < total && !req.destroyed) {
          if (waitForAnswer && !answered && sent * chunk.length >= BODY_CAP / 2) {
            await new Promise((r) => (waiter = r));
          }
          sent++;
          if (!req.write(chunk)) await new Promise((r) => req.once("drain", r).once("close", r));
        }
        if (end && !req.destroyed) req.end();
      };
      pump();
    });
  }

  async function gateStillServes() {
    const r = await request(earlyGate, "GET", "/mcp");
    assert.equal(r.status, 401);
  }

  it("survives a body that passes the cap after the early answer, then ends", async () => {
    const status = await stream({ total: BODY_CAP * 3, waitForAnswer: true, end: true });
    assert.ok(status === 401 || status === null, `status ${status}`);
    await gateStillServes();
    assert.deepEqual(uncaught, []);
  });

  it("survives a client that keeps streaming past the cap after the early answer", async () => {
    const status = await stream({ total: BODY_CAP * 8, waitForAnswer: false, end: false });
    // Which answer wins depends on timing (the early 401, the gate's own 413, or a closed
    // connection), so this status check cannot fail in practice. What the test proves is the
    // served-again check and the uncaught-exception guard below.
    assert.ok(status === 401 || status === 413 || status === null, `status ${status}`);
    await gateStillServes();
    assert.deepEqual(uncaught, []);
  });
});

// Node's client parser accepts a status line like "HTTP/1.1 099 X"; writeHead refuses it. The gate
// must answer 502 and stay up.
describe("gate with a next hop that sends an invalid status code", () => {
  const uncaught = [];
  const onUncaught = (e) => uncaught.push(e);
  before(() => process.on("uncaughtException", onUncaught));
  after(() => {
    process.off("uncaughtException", onUncaught);
    assert.deepEqual(uncaught, []);
  });

  for (const code of ["099", "000", "600"]) {
    it(`answers 502 to a ${code} status and keeps serving`, async () => {
      const bad = net.createServer((sock) => {
        sock.on("error", () => {});
        sock.on("data", () => sock.end(`HTTP/1.1 ${code} X\r\ncontent-length: 0\r\n\r\n`));
      });
      await new Promise((r) => bad.listen(0, "127.0.0.1", r));
      const gate = createGate({ upstream: `http://127.0.0.1:${bad.address().port}`, log: silent });
      servers.push(gate, bad);
      const port = await listen(gate);
      const first = await request(port, "GET", "/mcp");
      assert.equal(first.status, 502);
      const second = await request(port, "GET", "/mcp");
      assert.equal(second.status, 502);
      assert.deepEqual(uncaught, []);
    });
  }
});

// A next hop that cannot keep up must slow the client down, so the gate never buffers a body
// in memory. The next hop's "buffer full" signal is simulated: on macOS a loopback send buffer
// auto-tunes up to 4 MiB and swallows a whole capped 1 MiB body, so a real slow next hop never
// makes the upstream write return false here.
describe("gate backpressure", () => {
  it("stops reading the client while the upstream request is full, then forwards the whole body", async (t) => {
    const realRequest = http.request;
    let upstreamReq = null;
    let full = true;
    let written = 0;
    http.request = (opts, cb) => {
      const r = realRequest(opts, cb);
      if (opts.port === upstreamPort) {
        upstreamReq = r;
        const write = r.write.bind(r);
        r.write = (chunk) => {
          written += chunk.length;
          write(chunk);
          return !full;
        };
      }
      return r;
    };
    t.after(() => (http.request = realRequest));
    const gate = createGate({ upstream: `http://127.0.0.1:${upstreamPort}`, log: silent });
    servers.push(gate);
    const port = await listen(gate);

    const chunk = Buffer.alloc(64 * 1024, "a");
    const total = 4 * chunk.length;
    const client = http.request({ host: "127.0.0.1", port, method: "POST", path: "/mcp", headers: { "transfer-encoding": "chunked" } });
    const answered = new Promise((resolve, reject) => {
      client.on("response", (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      });
      client.on("error", reject);
    });
    for (let i = 0; i < 4; i++) client.write(chunk);
    client.end();
    await new Promise((r) => setTimeout(r, 300));
    assert.notEqual(upstreamReq, null);
    assert.ok(written > 0 && written < total, `the gate wrote ${written} of ${total} bytes into a full upstream request`);

    full = false;
    upstreamReq.emit("drain");
    assert.equal(await answered, 201);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].body.length, total);
  });
});

// A long SSE answer needs no socket timeout, but the request itself (headers and body) must
// arrive in a short time, or a client trickling a body holds two sockets open forever.
describe("gate timeouts", () => {
  it("bounds how long a request may take to arrive, and leaves the response untimed", () => {
    const gate = createGate({ upstream: "http://127.0.0.1:9", log: silent });
    assert.equal(gate.timeout, 0);
    assert.equal(gate.requestTimeout, 30_000);
    assert.ok(gate.headersTimeout > 0 && gate.headersTimeout <= gate.requestTimeout, `headersTimeout ${gate.headersTimeout}`);
  });
});

// The log carries method, path and status only. A query string can hold an OAuth code, a
// state or a token, so it never reaches the log, on an allowed path or a blocked one.
const TOKEN_QUERY = "?code=abc123&access_token=not-a-real-token-123";

describe("gate logging", () => {
  const logs = [];
  let port = 0;

  before(async () => {
    const gate = createGate({ upstream: `http://127.0.0.1:${upstreamPort}`, log: (...entry) => logs.push(entry) });
    servers.push(gate);
    port = await listen(gate);
  });

  beforeEach(() => {
    logs.length = 0;
  });

  it("logs an allowed request without its query string", async () => {
    const r = await request(port, "GET", `/mcp${TOKEN_QUERY}`);
    assert.equal(r.status, 200);
    assert.deepEqual(logs, [["GET", "/mcp", 200]]);
  });

  it("logs a blocked request without its query string", async () => {
    const r = await request(port, "POST", `/api/state${TOKEN_QUERY}`, "x");
    assert.equal(r.status, 404);
    assert.deepEqual(logs, [["POST", "/api/state", 404]]);
  });

  it("logs a refused request without its query string", async () => {
    const out = await raw(
      port,
      `GET /token${TOKEN_QUERY} HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello`,
    );
    assert.match(out, /^HTTP\/1\.1 400 /);
    assert.deepEqual(logs, [["GET", "/token", 400]]);
  });
});

// A client that hangs up mid-body gets no answer (there is no one to send it to). The log says
// 499, client closed request, not 502, which would blame the next hop.
describe("gate client abort", () => {
  const logs = [];
  let port = 0;
  let arrived = null;
  let upstreamDone = null;

  before(async () => {
    const hop = http.createServer((req, res) => {
      upstreamDone = new Promise((r) => req.on("close", () => r(req.complete)));
      req.resume();
      req.on("end", () => res.end("ok"));
      arrived();
    });
    servers.push(hop);
    const gate = createGate({ upstream: `http://127.0.0.1:${await listen(hop)}`, log: (...entry) => logs.push(entry) });
    servers.push(gate);
    port = await listen(gate);
  });

  it("logs 499, not 502, when the client aborts mid-body, and cuts the upstream request", async () => {
    const reached = new Promise((r) => (arrived = r));
    const client = http.request({ host: "127.0.0.1", port, method: "POST", path: "/mcp", headers: { "transfer-encoding": "chunked" } });
    client.on("error", () => {});
    client.on("response", () => assert.fail("no response may reach an aborted client"));
    client.write("x".repeat(1024));
    await reached;
    client.destroy();
    for (let i = 0; i < 40 && logs.length === 0; i++) await new Promise((r) => setTimeout(r, 50));
    await new Promise((r) => setTimeout(r, 200));
    assert.deepEqual(logs, [["POST", "/mcp", 499]]);
    assert.equal(await upstreamDone, false, "the upstream request was completed");
  });
});

describe("gate command line", () => {
  const GATE = fileURLToPath(new URL("../src/gate.mjs", import.meta.url));
  const run = (env, script = GATE) =>
    spawn(process.execPath, [script], { env: { PATH: process.env.PATH, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  /** The first line the gate prints; rejects if it exits first. */
  const firstLine = (child) => new Promise((resolve, reject) => {
    let out = "";
    child.stdout.on("data", (d) => {
      out += d.toString();
      if (out.includes("\n")) resolve(out);
    });
    child.on("exit", (code) => reject(new Error(`gate exited ${code} before printing a line`)));
  });

  it("writes one log line per request: time, method, quoted path, status, and no query", async (t) => {
    const child = run({ BRIDGE_GATE_PORT: String(await freePort()), BRIDGE_UPSTREAM: `http://127.0.0.1:${upstreamPort}` });
    t.after(() => child.kill("SIGTERM"));
    const lines = [];
    let buffered = "";
    let wake = null;
    child.stdout.on("data", (d) => {
      buffered += d.toString();
      const parts = buffered.split("\n");
      buffered = parts.pop();
      lines.push(...parts);
      if (wake) wake();
    });
    const nextLine = async (n) => {
      while (lines.length < n) await new Promise((r) => (wake = r));
      return lines[n - 1];
    };
    const port = Number((await nextLine(1)).match(/127\.0\.0\.1:(\d+) /)[1]);
    const r = await request(port, "GET", `/mcp${TOKEN_QUERY}`);
    assert.equal(r.status, 200);
    const line = await nextLine(2);
    assert.match(line, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z GET "\/mcp" 200$/);
    assert.doesNotMatch(line, /code|token|\?/);
  });

  it("starts on BRIDGE_GATE_PORT and prints its listening line", async (t) => {
    const port = await freePort();
    const child = run({ BRIDGE_GATE_PORT: String(port), BRIDGE_UPSTREAM: "http://127.0.0.1:9" });
    t.after(() => child.kill("SIGTERM"));
    assert.equal(await firstLine(child), `gate listening on 127.0.0.1:${port} -> http://127.0.0.1:9\n`);
  });

  // Run through a symlink (a clone under a symlinked directory, or /tmp on macOS), argv[1] is
  // the link while import.meta.url is the real file: the gate must still start, not exit 0.
  it("starts when run through a symlinked path", async (t) => {
    const dir = tmpDir(t);
    const link = join(dir, "gate-link.mjs");
    symlinkSync(GATE, link);
    const port = await freePort();
    const child = run({ BRIDGE_GATE_PORT: String(port), BRIDGE_UPSTREAM: "http://127.0.0.1:9" }, link);
    t.after(() => child.kill("SIGTERM"));
    assert.equal(await firstLine(child), `gate listening on 127.0.0.1:${port} -> http://127.0.0.1:9\n`);
  });

  // A gate that wrongly starts never exits: it is killed after 3 s and the test fails.
  const refused = async (env, name) => {
    const child = run(env);
    const timer = setTimeout(() => child.kill("SIGTERM"), 3000);
    let err = "";
    child.stderr.on("data", (d) => (err += d.toString()));
    const [code, signal] = await new Promise((resolve) => child.on("exit", (c, s) => resolve([c, s])));
    clearTimeout(timer);
    assert.equal(signal, null, "the gate started instead of refusing");
    assert.notEqual(code, 0);
    assert.match(err, new RegExp(`^${name} `));
    assert.doesNotMatch(err, /\n\s+at /, "no stack trace");
  };

  // "" and "  " are both Number() 0, and 0 itself would listen on a random port.
  for (const value of ["abc", "", "  ", "0", "00", "1.5", "65536"]) {
    it(`exits non-zero with an error on BRIDGE_GATE_PORT=${JSON.stringify(value)}`, () =>
      refused({ BRIDGE_GATE_PORT: value }, "BRIDGE_GATE_PORT"));
  }

  it("exits non-zero with an error on a refused BRIDGE_UPSTREAM", async () =>
    refused({ BRIDGE_GATE_PORT: String(await freePort()), BRIDGE_UPSTREAM: "http://192.0.2.10:9" }, "BRIDGE_UPSTREAM"));

  it("forwards to http://127.0.0.1:8766 when BRIDGE_UPSTREAM is unset", async (t) => {
    const child = run({ BRIDGE_GATE_PORT: String(await freePort()) });
    t.after(() => child.kill("SIGTERM"));
    assert.match(await firstLine(child), / -> http:\/\/127\.0\.0\.1:8766\n$/);
  });

  it("listens on 8765 by default", () => {
    assert.equal(DEFAULT_GATE_PORT, 8765);
    assert.equal(DEFAULT_UPSTREAM, "http://127.0.0.1:8766");
  });
});

// A bad next-hop address fails at start rather than being half-honoured: a path, query or
// fragment would be silently dropped, credentials would be ignored, and a non-loopback http://
// next hop would carry bearer tokens across the network in clear.
describe("gate next-hop address", () => {
  for (const upstream of [
    "http://127.0.0.1:9/base",
    "http://127.0.0.1:9/?a=1",
    "http://127.0.0.1:9/#x",
    "http://user:pw@127.0.0.1:9",
    "http://user@127.0.0.1:9",
    "http://192.0.2.10:9",
    "http://198.51.100.7",
    "http://example.test:9",
    "https://127.0.0.1:9",
    "not a url",
  ]) {
    it(`refuses ${upstream}`, () => {
      assert.throws(() => createGate({ upstream, log: silent }), /^Error: BRIDGE_UPSTREAM /);
    });
  }

  for (const upstream of ["http://127.0.0.1:9", "http://127.0.0.1:9/", "http://localhost:9", "http://[::1]:9"]) {
    it(`accepts ${upstream}`, () => {
      assert.doesNotThrow(() => createGate({ upstream, log: silent }));
    });
  }
});
