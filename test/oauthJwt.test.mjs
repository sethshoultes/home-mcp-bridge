import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createIdTokenVerifier, signAccessToken, verifyAccessToken } from "../src/oauth/jwt.mjs";
import { s256Challenge, verifyPkce } from "../src/oauth/pkce.mjs";
import { sha256Hex, refreshTokenHash } from "../src/oauth/hash.mjs";
import { createStubOidcIssuer } from "./helpers/stubOidcIssuer.mjs";
import { localHttp } from "./helpers/localHttp.mjs";

describe("id_token verification against a stub OIDC issuer", () => {
  const issuer = createStubOidcIssuer();
  const verify = createIdTokenVerifier({ issuer: issuer.issuer, audience: issuer.audience, jwksUrl: issuer.jwksUrl }, issuer.fetch);
  const now = () => Math.floor(Date.now() / 1000);

  it("accepts a validly-signed id_token with the right nonce", async () => {
    const result = await verify(issuer.mintIdToken({ nonce: "n1" }), "n1");
    assert.equal(result.ok, true);
    assert.equal(result.ok && result.email, "operator@example.com");
  });

  const refusals = [
    ["a wrong nonce", { nonce: "n1" }, "n2", "wrong nonce"],
    ["a wrong audience", { nonce: "n1", aud: "someone-elses-client-id" }, "n1", "wrong audience"],
    ["a wrong issuer", { nonce: "n1", iss: "https://not-the-real-issuer.example.com" }, "n1", "wrong issuer"],
    ["an expired id_token", { nonce: "n1", exp: now() - 10 }, "n1", "expired"],
    ["a future nbf", { nonce: "n1", nbf: now() + 300 }, "n1", "not yet valid"],
    ["a multi-audience token with no azp", { nonce: "n1", aud: [issuer.audience, "other-party"] }, "n1", "multi-audience id_token missing a matching azp"],
    ["a multi-audience token whose azp names another client", { nonce: "n1", aud: [issuer.audience, "other-party"], azp: "other-party" }, "n1", "multi-audience id_token missing a matching azp"],
  ];
  for (const [name, claims, nonce, reason] of refusals) {
    it(`refuses ${name}`, async () => {
      assert.deepEqual(await verify(issuer.mintIdToken(claims), nonce), { ok: false, reason });
    });
  }

  it("accepts a past nbf, a multi-audience token with the matching azp, and a single audience with no azp", async () => {
    for (const claims of [
      { nonce: "n1", nbf: now() - 300 },
      { nonce: "n1", aud: [issuer.audience, "other-party"], azp: issuer.audience },
      { nonce: "n1" },
    ]) {
      assert.equal((await verify(issuer.mintIdToken(claims), "n1")).ok, true);
    }
  });

  it("refuses a missing nonce when the expected nonce is undefined or empty", async () => {
    assert.deepEqual(await verify(issuer.mintIdToken({ nonce: undefined }), undefined), { ok: false, reason: "wrong nonce" });
    assert.deepEqual(await verify(issuer.mintIdToken({ nonce: "" }), ""), { ok: false, reason: "wrong nonce" });
    assert.deepEqual(await verify(issuer.mintIdToken({ nonce: "n1" }), undefined), { ok: false, reason: "wrong nonce" });
  });

  it("refuses an email that is not a non-empty string", async () => {
    for (const email of [["operator@example.com"], true, "", undefined, 5]) {
      assert.deepEqual(await verify(issuer.mintIdToken({ nonce: "n1", email }), "n1"), { ok: false, reason: "id_token has no email" }, `email ${JSON.stringify(email)}`);
    }
  });

  it("refuses a token signed by a different key even reusing the real kid", async () => {
    const forger = createStubOidcIssuer(issuer.issuer, issuer.audience);
    assert.deepEqual(await verify(forger.mintIdToken({ nonce: "n1" }), "n1"), { ok: false, reason: "bad signature" });
  });

  it("refuses a tampered payload", async () => {
    const [h, , s] = issuer.mintIdToken({ nonce: "n1" }).split(".");
    const tampered = Buffer.from(JSON.stringify({ iss: issuer.issuer, aud: issuer.audience, exp: 9_999_999_999, nonce: "n1", email: "attacker@example.com" })).toString("base64url");
    assert.deepEqual(await verify(`${h}.${tampered}.${s}`, "n1"), { ok: false, reason: "bad signature" });
  });

  it("returns a reason, never throws, for a non-string id_token", async () => {
    for (const bad of [5, undefined, null, {}, ["a.b.c"]]) {
      assert.deepEqual(await verify(bad, "n1"), { ok: false, reason: "malformed id_token" });
    }
  });

  it("the JWKS fetch refuses a redirect (the target is never asked)", async (t) => {
    const jwks = await (await issuer.fetch(issuer.jwksUrl)).json();
    let targetHits = 0;
    const base = await localHttp(t, (req, res) => {
      if (req.url === "/jwks") { res.writeHead(307, { location: "/moved" }); res.end(); return; }
      targetHits++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(jwks));
    });
    const v = createIdTokenVerifier({ issuer: issuer.issuer, audience: issuer.audience, jwksUrl: `${base}/jwks` });
    const r = await v(issuer.mintIdToken({ nonce: "n1" }), "n1");
    assert.equal(r.ok, false);
    assert.match(r.reason, /^jwks fetch failed/);
    assert.equal(targetHits, 0);
  });

  it("a JWKS 404 says the prefix once, with the status", async (t) => {
    const base = await localHttp(t, (req, res) => { res.writeHead(404); res.end("nope"); });
    const v = createIdTokenVerifier({ issuer: issuer.issuer, audience: issuer.audience, jwksUrl: `${base}/jwks` });
    const r = await v(issuer.mintIdToken({ nonce: "n1" }), "n1");
    assert.deepEqual(r, { ok: false, reason: "jwks fetch failed: 404" });
  });

  it("a JWKS answer that is not JSON gives a fixed reason with none of its body", async (t) => {
    const MARKER = "BODY-MARKER-7f3a";
    const base = await localHttp(t, (req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<html>${MARKER}</html>`); });
    const v = createIdTokenVerifier({ issuer: issuer.issuer, audience: issuer.audience, jwksUrl: `${base}/jwks` });
    const r = await v(issuer.mintIdToken({ nonce: "n1" }), "n1");
    assert.deepEqual(r, { ok: false, reason: "jwks fetch failed: response was not JSON" });
    assert.ok(!JSON.stringify(r).includes(MARKER));
  });

  it("the JWKS fetch times out on a server that never answers",{ timeout: 5000 }, async (t) => {
    const base = await localHttp(t, () => {});
    const v = createIdTokenVerifier({ issuer: issuer.issuer, audience: issuer.audience, jwksUrl: `${base}/jwks`, timeoutMs: 200 });
    const r = await v(issuer.mintIdToken({ nonce: "n1" }), "n1");
    assert.equal(r.ok, false);
    assert.match(r.reason, /^jwks fetch failed/);
  });

  it("refuses alg: none and a malformed token", async () => {
    const [, payload] = issuer.mintIdToken({ nonce: "n1" }).split(".");
    const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    assert.deepEqual(await verify(`${header}.${payload}.`, "n1"), { ok: false, reason: "unsupported alg: none" });
    assert.deepEqual(await verify("not-a-jwt", "n1"), { ok: false, reason: "malformed id_token" });
  });
});

describe("self-issued access tokens (HS256) carry and verify iss and aud", () => {
  const key = Buffer.alloc(32, 7);
  const ISS = "https://front.example.com";
  const AUD = "https://front.example.com/mcp";
  const sign = (over = {}) => signAccessToken({ clientId: "client-1", email: "operator@example.com", grantId: "grant-1", key, ttlSeconds: 3600, issuer: ISS, audience: AUD, ...over });
  const verifyIt = (token, over = {}) => verifyAccessToken(token, { key, issuer: ISS, audience: AUD, ...over });

  it("round-trips a freshly signed token, claims carrying iss and aud", () => {
    const r = verifyIt(sign());
    assert.equal(r.ok, true);
    assert.equal(r.ok && r.claims.clientId, "client-1");
    assert.equal(r.ok && r.claims.email, "operator@example.com");
    assert.equal(r.ok && r.claims.iss, ISS);
    assert.equal(r.ok && r.claims.aud, AUD);
  });

  it("refuses a token with a wrong aud", () => {
    assert.deepEqual(verifyIt(sign({ audience: "https://elsewhere.example.com/mcp" })), { ok: false, reason: "wrong audience" });
    assert.deepEqual(verifyIt(sign(), { audience: "https://elsewhere.example.com/mcp" }), { ok: false, reason: "wrong audience" });
  });

  it("refuses a token with a wrong iss", () => {
    assert.deepEqual(verifyIt(sign({ issuer: "https://elsewhere.example.com" })), { ok: false, reason: "wrong issuer" });
  });

  it("refuses a token verified against a different key (a rotation revokes every issued token)", () => {
    assert.deepEqual(verifyIt(sign(), { key: Buffer.alloc(32, 8) }), { ok: false, reason: "bad signature" });
  });

  it("refuses a signature with an extra or non-canonical character", () => {
    const token = sign();
    assert.equal(verifyIt(token).ok, true);
    assert.deepEqual(verifyIt(`${token}A`), { ok: false, reason: "bad signature" });
    assert.deepEqual(verifyIt(`${token}=`), { ok: false, reason: "bad signature" });
    assert.deepEqual(verifyIt(`${token}!`), { ok: false, reason: "bad signature" });
  });

  it("carries the grant id as the gid claim", () => {
    const r = verifyIt(sign());
    assert.equal(r.ok && r.claims.gid, "grant-1");
  });

  it("refuses claims whose clientId, email or gid is not a string, or whose gid is empty", () => {
    // signed for real (sign does not type-check the claims it is handed)
    for (const bad of [{ clientId: 5 }, { email: ["a"] }, { clientId: null }, { email: undefined }, { grantId: undefined }, { grantId: 7 }, { grantId: "" }]) {
      assert.deepEqual(verifyIt(sign(bad)), { ok: false, reason: "malformed claims" });
    }
  });

  it("returns a reason, never throws, for a non-string token", () => {
    for (const bad of [undefined, null, 5, {}, ["a.b.c"]]) {
      assert.deepEqual(verifyIt(bad), { ok: false, reason: "malformed token" });
    }
  });

  it("the access-token signature and the refresh-token hash use separate keys", () => {
    const [h, p] = sign().split(".");
    // a value from the refresh-hash use, offered as an access-token signature, does not verify
    const crossSig = Buffer.from(refreshTokenHash(key, `${h}.${p}`), "hex").toString("base64url");
    assert.deepEqual(verifyIt(`${h}.${p}.${crossSig}`), { ok: false, reason: "bad signature" });
    // and neither use is a plain HMAC under the raw key
    assert.deepEqual(verifyIt(`${h}.${p}.${createHmac("sha256", key).update(`${h}.${p}`).digest("base64url")}`), { ok: false, reason: "bad signature" });
    assert.notEqual(refreshTokenHash(key, "token"), createHmac("sha256", key).update("token").digest("hex"));
  });

  it("sign and verify throw on an unset or empty issuer or audience and on a short key", () => {
    const token = sign();
    const bad = [
      ["undefined issuer", { issuer: undefined }, /issuer/],
      ["empty issuer", { issuer: "" }, /issuer/],
      ["undefined audience", { audience: undefined }, /audience/],
      ["empty audience", { audience: "" }, /audience/],
      ["a zero-length key", { key: Buffer.alloc(0) }, /key/],
      ["a 31-byte key", { key: Buffer.alloc(31, 7) }, /key/],
      ["a string key", { key: "x".repeat(64) }, /key/],
    ];
    for (const [name, over, re] of bad) {
      assert.throws(() => sign(over), re, `sign with ${name}`);
      assert.throws(() => verifyIt(token, over), re, `verify with ${name}`);
    }
  });

  it("refuses an expired token and honours the clock", () => {
    assert.deepEqual(verifyIt(sign({ ttlSeconds: -1 })), { ok: false, reason: "expired" });
    assert.equal(verifyIt(sign({ ttlSeconds: 60 }), { now: new Date(Date.now() + 30_000) }).ok, true);
    assert.deepEqual(verifyIt(sign({ ttlSeconds: 60 }), { now: new Date(Date.now() + 61_000) }), { ok: false, reason: "expired" });
  });

  it("refuses a tampered claim, a short signature and a malformed token", () => {
    const [h, , s] = sign().split(".");
    const tampered = Buffer.from(JSON.stringify({ iss: ISS, aud: AUD, clientId: "client-1", email: "attacker@example.com", iat: 0, exp: 9_999_999_999 })).toString("base64url");
    assert.deepEqual(verifyIt(`${h}.${tampered}.${s}`), { ok: false, reason: "bad signature" });
    const [h2, p2] = sign().split(".");
    assert.deepEqual(verifyIt(`${h2}.${p2}.AAAA`), { ok: false, reason: "bad signature" });
    assert.deepEqual(verifyIt("nope"), { ok: false, reason: "malformed token" });
  });
});

describe("PKCE S256", () => {
  it("verifies a matching pair and refuses a mismatch or an empty value", () => {
    const verifier = "a-random-high-entropy-verifier-value-1234567890";
    assert.equal(verifyPkce(verifier, s256Challenge(verifier)), true);
    assert.equal(verifyPkce("a-wrong-guess", s256Challenge("the-real-verifier")), false);
    assert.equal(verifyPkce("", "anything"), false);
    assert.equal(verifyPkce("anything", ""), false);
  });

  it("checks the verifier against RFC 7636: 43 to 128 unreserved characters", () => {
    const ok = (v) => verifyPkce(v, s256Challenge(v));
    assert.equal(ok("a".repeat(43)), true);
    assert.equal(ok("A-z._~0".repeat(18).slice(0, 128)), true);
    assert.equal(ok("a".repeat(42)), false);
    assert.equal(ok("a".repeat(129)), false);
    assert.equal(ok(`${"a".repeat(42)} `), false);
    assert.equal(ok(`${"a".repeat(42)}é`), false);
    assert.equal(ok(`${"a".repeat(42)}+`), false);
  });
});

describe("hashes", () => {
  it("sha256Hex is stable; the keyed hash changes with the key", () => {
    assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const a = refreshTokenHash(Buffer.alloc(32, 1), "token");
    assert.equal(a, refreshTokenHash(Buffer.alloc(32, 1), "token"));
    assert.notEqual(a, refreshTokenHash(Buffer.alloc(32, 2), "token"));
    assert.notEqual(a, sha256Hex("token"));
  });
});
