import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createAccessCodeExchange, redactSecret } from "../src/oauth/accessExchange.mjs";
import { localHttp } from "./helpers/localHttp.mjs";

// The server is a confidential upstream client of the Access OIDC app (client_secret_post)
// and keeps PKCE.
function fakeFetch(reply) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, body: new URLSearchParams(String(init.body)), headers: init.headers, redirect: init.redirect, signal: init.signal });
    return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "content-type": "application/json" } });
  };
  return { impl, calls };
}

const args = { code: "c1", codeVerifier: "v1", redirectUri: "https://front.example.com/oauth/callback" };
const make = (over) => createAccessCodeExchange({ tokenUrl: "https://t.example/token", clientId: "cid", clientSecret: "s3cret", secretEnvName: "SE", ...over });

describe("createAccessCodeExchange", () => {
  it("sends client_secret together with the PKCE code_verifier when a secret is set", async () => {
    const f = fakeFetch({ status: 200, body: { id_token: "idt" } });
    assert.deepEqual(await make({ fetchImpl: f.impl })(args), { ok: true, idToken: "idt" });
    assert.equal(f.calls.length, 1);
    const b = f.calls[0].body;
    assert.equal(f.calls[0].url, "https://t.example/token");
    assert.equal(b.get("grant_type"), "authorization_code");
    assert.equal(b.get("client_id"), "cid");
    assert.equal(b.get("client_secret"), "s3cret");
    assert.equal(b.get("code_verifier"), "v1");
    assert.equal(b.get("code"), "c1");
    assert.equal(b.get("redirect_uri"), args.redirectUri);
    assert.equal(f.calls[0].headers["content-type"], "application/x-www-form-urlencoded");
    assert.equal(f.calls[0].redirect, "error");
    assert.ok(f.calls[0].signal instanceof AbortSignal);
  });

  it("fails visibly, naming the variable, and sends nothing when no secret is set (no public fallback)", async () => {
    for (const clientSecret of [null, ""]) {
      const f = fakeFetch({ status: 200, body: { id_token: "idt" } });
      const r = await make({ clientSecret, secretEnvName: "BRIDGE_ACCESS_CLIENT_SECRET", fetchImpl: f.impl })(args);
      assert.deepEqual(r, { ok: false, reason: "upstream client secret not set: BRIDGE_ACCESS_CLIENT_SECRET is empty or unset in the environment" });
      assert.equal(f.calls.length, 0);
    }
  });

  it("reports a non-2xx and a missing id_token without the secret", async () => {
    assert.deepEqual(await make({ fetchImpl: fakeFetch({ status: 401, body: {} }).impl })(args), { ok: false, reason: "access token exchange failed: 401" });
    assert.deepEqual(await make({ fetchImpl: fakeFetch({ status: 200, body: {} }).impl })(args), { ok: false, reason: "access token response carried no id_token" });
  });

  it("a body that is not JSON gives fixed text, never the start of the body (it could be a token)", async () => {
    const echo = async (_url, init) => new Response(`not json: ${init.body}`, { status: 200 });
    const r = await make({ fetchImpl: echo })(args);
    assert.deepEqual(r, { ok: false, reason: "access token response was not JSON" });
  });

  it("returns a reason for an id_token that is not a non-empty string", async () => {
    for (const id_token of [5, true, ["idt"], { a: 1 }, ""]) {
      assert.deepEqual(await make({ fetchImpl: fakeFetch({ status: 200, body: { id_token } }).impl })(args), { ok: false, reason: "access token response carried no id_token" });
    }
  });

  it("refuses a redirect from the token address, so the secret never reaches another URL", async (t) => {
    let targetHits = 0;
    const base = await localHttp(t, (req, res) => {
      if (req.url === "/token") { res.writeHead(307, { location: "/elsewhere" }); res.end(); return; }
      targetHits++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id_token: "idt" }));
    });
    const r = await make({ tokenUrl: `${base}/token`, fetchImpl: undefined })(args);
    assert.equal(r.ok, false);
    assert.equal(JSON.stringify(r).includes("s3cret"), false);
    assert.equal(targetHits, 0);
  });

  it("times out on a token address that never answers", { timeout: 5000 }, async (t) => {
    const base = await localHttp(t, () => {});
    const r = await make({ tokenUrl: `${base}/token`, fetchImpl: undefined, timeoutMs: 200 })(args);
    assert.equal(r.ok, false);
    assert.equal(JSON.stringify(r).includes("s3cret"), false);
  });

  it("redacts the secret, in every spelling, from a thrown error's message", async () => {
    const secret = "ab+c/d=e~f";
    const formForm = new URLSearchParams({ s: secret }).toString().slice(2);
    assert.notEqual(formForm, secret);
    const thrower = async () => { throw new Error(`echo client_secret=${formForm} and ${encodeURIComponent(secret)} and ${secret}`); };
    const r = await make({ clientSecret: secret, fetchImpl: thrower })(args);
    assert.equal(r.ok, false);
    const text = JSON.stringify(r);
    for (const spelling of [secret, formForm, encodeURIComponent(secret)]) assert.equal(text.includes(spelling), false);
    assert.equal(text.includes("[redacted]"), true);
    assert.equal(redactSecret("x", null), "x");
  });
});
