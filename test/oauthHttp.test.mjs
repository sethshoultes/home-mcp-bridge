// The hand-written request helpers the sign-in routes use: the 16 KB body limit, the
// form parser and the cookie reader.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readBody, parseForm, parseCookies, BODY_LIMIT_BYTES, BodyTooLarge } from "../src/oauth/http.mjs";

describe("parseForm", () => {
  it("decodes + as a space and percent escapes", () => {
    assert.deepEqual({ ...parseForm("a=hello+world&b=x%2By%3Dz&c=%E2%9C%93") }, { a: "hello world", b: "x+y=z", c: "✓" });
  });

  it("keeps an empty value, a key with no =, and skips empty pairs", () => {
    assert.deepEqual({ ...parseForm("a=&b&&c=1&") }, { a: "", b: "", c: "1" });
    assert.deepEqual({ ...parseForm("") }, {});
  });

  it("splits on the first = only", () => {
    assert.equal(parseForm("code_verifier=abc=def").code_verifier, "abc=def");
  });

  it("refuses a duplicate field, so two readers can never disagree on its value", () => {
    assert.throws(() => parseForm("client_id=a&client_id=b"), /duplicate/);
    assert.throws(() => parseForm("client_id=a&client%5Fid=b"), /duplicate/);
  });

  it("refuses a malformed percent escape", () => {
    assert.throws(() => parseForm("a=%E2%9C"), /malformed/);
    assert.throws(() => parseForm("a=%zz"), /malformed/);
  });

  it("returns an object with no prototype, so __proto__ is only a field name", () => {
    const f = parseForm("__proto__=x&constructor=y");
    assert.equal(Object.getPrototypeOf(f), null);
    assert.equal(f.__proto__, "x");
    assert.equal(f.constructor, "y");
  });
});

describe("parseCookies", () => {
  it("reads name=value pairs, trimming spaces, first one wins", () => {
    const c = parseCookies("a=1; b = 2 ;c=x=y; a=3");
    assert.equal(c.get("a"), "1");
    assert.equal(c.get("b"), "2");
    assert.equal(c.get("c"), "x=y");
  });

  it("is empty for a missing header", () => {
    assert.equal(parseCookies(undefined).size, 0);
  });
});

describe("readBody: the 16 KB limit", () => {
  let server;
  let base;
  before(async () => {
    server = http.createServer(async (req, res) => {
      try {
        const body = await readBody(req);
        res.writeHead(200, { "content-type": "text/plain" }).end(String(Buffer.byteLength(body)));
      } catch (e) {
        res.writeHead(e instanceof BodyTooLarge ? 413 : 400, { connection: "close" }).end();
      }
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  after(async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  });

  it("is 16 KB", () => {
    assert.equal(BODY_LIMIT_BYTES, 16 * 1024);
  });

  it("accepts a body of exactly 16 KB", async () => {
    const res = await fetch(base, { method: "POST", body: "x".repeat(BODY_LIMIT_BYTES) });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), String(BODY_LIMIT_BYTES));
  });

  it("refuses one byte more with 413, counted in bytes (not characters)", async () => {
    assert.equal((await fetch(base, { method: "POST", body: "x".repeat(BODY_LIMIT_BYTES + 1) })).status, 413);
    // 8193 two-byte characters: under the limit in characters, over it in bytes.
    assert.equal((await fetch(base, { method: "POST", body: "é".repeat(8193) })).status, 413);
  });

  it("refuses a chunked body (no Content-Length) that grows past the limit", async () => {
    const chunk = Buffer.alloc(4096, 0x61);
    const stream = new ReadableStream({
      start(c) {
        for (let i = 0; i < 5; i++) c.enqueue(chunk);
        c.close();
      },
    });
    const res = await fetch(base, { method: "POST", body: stream, duplex: "half" });
    assert.equal(res.status, 413);
  });

  it("counts a chunked body in bytes: 10000 two-byte characters (20000 bytes) are refused", async () => {
    const chunk = Buffer.from("é".repeat(2000)); // 4000 bytes, 2000 characters
    const stream = new ReadableStream({
      start(c) {
        for (let i = 0; i < 5; i++) c.enqueue(chunk);
        c.close();
      },
    });
    const res = await fetch(base, { method: "POST", body: stream, duplex: "half" });
    assert.equal(res.status, 413);
  });

  it("refuses a declared Content-Length over the limit before reading it", async () => {
    const status = await new Promise((resolve, reject) => {
      const req = http.request(`${base}/`, { method: "POST", headers: { "content-length": String(BODY_LIMIT_BYTES * 4) } }, (res) => {
        res.resume();
        resolve(res.statusCode);
        req.destroy();
      });
      req.on("error", (e) => (e.code === "ECONNRESET" ? undefined : reject(e)));
      req.write("x"); // never sends the rest: only the declared length can trigger the 413
    });
    assert.equal(status, 413);
  });
});
