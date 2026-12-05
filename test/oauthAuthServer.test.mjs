// The sign-in server, end to end over real HTTP on 127.0.0.1, on the real node:sqlite store.
// Only the Access login itself is a stand-in: exchangeAccessCode maps a fake Access code to an
// id_token minted by the stub issuer, and the verifier is the real one pointed at the stub's JWKS.
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomBytes } from "node:crypto";
import { createAuthServer, PENDING_AUTHORIZATION_TTL_MS, REFRESH_GRANT_TTL_MS, UNCLAIMED_CLIENT_CAP, UNCLAIMED_CLIENT_TTL_MS, RATE_LIMITS, RATE_LIMIT_WINDOW_MS } from "../src/oauth/authServer.mjs";
import { createIdTokenVerifier, signAccessToken, verifyAccessToken } from "../src/oauth/jwt.mjs";
import { s256Challenge } from "../src/oauth/pkce.mjs";
import { join } from "node:path";
import { OAuthStore, REFRESH_GRACE_MS, LAST_USED_WRITE_INTERVAL_MS } from "../src/store.mjs";
import { createStubOidcIssuer } from "./helpers/stubOidcIssuer.mjs";
import { tmpDir } from "./helpers/tmpDir.mjs";
import { localHttp } from "./helpers/localHttp.mjs";

const ORIGIN = "https://bridge.example.com";
const REDIRECT_URI = "https://app.example.com/oauth/callback";
const KEY_A = Buffer.alloc(32, 1);
const KEY_B = Buffer.alloc(32, 2);
const LOG_LINE = /^[A-Z]+ "\/[^\s?"]*" \d{3}$/;

const randomId = () => randomBytes(32).toString("base64url");

/** One request over node:http (fetch would hide Set-Cookie arrays and refuse an Origin header). */
function request(base, method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(`${base}${path}`, { method, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, headers: res.headers, text, json: () => JSON.parse(text) });
      });
    });
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const formHeaders = { "content-type": "application/x-www-form-urlencoded" };
const form = (o) => Object.entries(o).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");

/** Starts a server; every test closes it in afterEach. */
async function startServer({ settings = {}, store, deps = {}, host = "127.0.0.1" } = {}) {
  const stub = createStubOidcIssuer();
  const verify = createIdTokenVerifier({ issuer: stub.issuer, audience: stub.audience, jwksUrl: stub.jwksUrl }, stub.fetch);
  const codeToIdToken = new Map();
  const clock = { t: Date.now() };
  const logs = [];
  const mcpCalls = [];
  const hooks = { /** @type {null | (() => Promise<void>)} */ duringExchange: null };
  const db = store ?? new OAuthStore(":memory:");
  const server = createAuthServer({
    settings: {
      publicOrigin: ORIGIN,
      accessIssuer: stub.issuer,
      accessClientId: stub.audience,
      accessAuthorizeUrl: `${stub.issuer}/authorize`,
      accessTokenUrl: `${stub.issuer}/token`,
      accessJwksUrl: stub.jwksUrl,
      accessClientSecret: "unused-in-tests",
      signingKey: KEY_A,
      allowedEmails: ["operator@example.com"],
      redirectUris: [REDIRECT_URI],
      ...settings,
    },
    store: db,
    verifyIdToken: (idToken, nonce) => verify(idToken, nonce),
    exchangeAccessCode: async ({ code }) => {
      if (hooks.duringExchange) await hooks.duringExchange();
      const idToken = codeToIdToken.get(code);
      return idToken ? { ok: true, idToken } : { ok: false, reason: "unknown access code" };
    },
    mcpHandler: (_req, res, identity) => {
      mcpCalls.push(identity);
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(identity));
    },
    now: () => new Date(clock.t),
    randomId,
    log: (line) => logs.push(line),
    ...deps,
  });
  await new Promise((r) => server.listen(0, host, r));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  const ctx = { server, base, port, store: db, stub, codeToIdToken, clock, logs, mcpCalls, hooks };
  ctx.req = (method, path, opts) => request(base, method, path, opts);
  return ctx;
}

async function stopServer(ctx) {
  if (!ctx) return;
  ctx.server.closeAllConnections();
  await new Promise((r) => ctx.server.close(r));
}

async function registerClient(ctx, { redirectUris = [REDIRECT_URI], clientName = "test client" } = {}) {
  return ctx.req("POST", "/register", {
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: redirectUris, client_name: clientName }),
  });
}

function authorizeQuery(clientId, challenge, { clientState = "client-state-1", method = "S256", redirectUri = REDIRECT_URI, resource } = {}) {
  const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, state: clientState, code_challenge: challenge });
  if (method) q.set("code_challenge_method", method);
  if (resource !== undefined) q.set("resource", resource);
  return `/authorize?${q}`;
}

/** GET /authorize: the consent page and the consent_id its form carries. */
async function openConsent(ctx, clientId, challenge, opts) {
  const res = await ctx.req("GET", authorizeQuery(clientId, challenge, opts));
  assert.equal(res.status, 200, res.text);
  const m = res.text.match(/name="consent_id" value="([A-Za-z0-9_-]+)"/);
  assert.ok(m, "the consent form carries a consent_id");
  return { page: res, consentId: m[1] };
}

function postConsent(ctx, consentId, decision, { origin = ORIGIN } = {}) {
  const headers = { ...formHeaders };
  if (origin !== null) headers.origin = origin; // null: send no Origin header at all
  return ctx.req("POST", "/authorize", { headers, body: form({ consent_id: consentId, decision }) });
}

/** Approve: the redirect to Access, our state and nonce, and the consent cookie. */
async function approve(ctx, consentId) {
  const res = await postConsent(ctx, consentId, "approve");
  assert.equal(res.status, 302, res.text);
  const loc = new URL(res.headers.location);
  const setCookie = res.headers["set-cookie"]?.[0] ?? "";
  const pair = setCookie.split(";")[0];
  return { res, loc, state: loc.searchParams.get("state"), nonce: loc.searchParams.get("nonce"), cookie: pair, setCookie };
}

function callback(ctx, state, code, cookie) {
  const headers = cookie ? { cookie } : {};
  return ctx.req("GET", `/oauth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { headers });
}

/** The whole sign-in up to our own code: register, consent, approve, Access, callback. */
async function signIn(ctx, { client, verifier = randomId(), email, clientState = "client-state-1", resource } = {}) {
  const c = client ?? (await registerClient(ctx)).json();
  const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(verifier), { clientState, resource });
  const a = await approve(ctx, consentId);
  const accessCode = `access-code-${randomId()}`;
  ctx.codeToIdToken.set(accessCode, ctx.stub.mintIdToken({ nonce: a.nonce, ...(email ? { email } : {}) }));
  const cb = await callback(ctx, a.state, accessCode, a.cookie);
  return { client: c, verifier, consentId, approve: a, callback: cb, code: cb.status === 302 ? new URL(cb.headers.location).searchParams.get("code") : null };
}

function tokenRequest(ctx, fields) {
  return ctx.req("POST", "/token", { headers: formHeaders, body: form(fields) });
}

function redeem(ctx, s, over = {}) {
  return tokenRequest(ctx, { grant_type: "authorization_code", code: s.code, redirect_uri: REDIRECT_URI, client_id: s.client.client_id, code_verifier: s.verifier, ...over });
}

function refresh(ctx, refreshToken, clientId) {
  const f = { grant_type: "refresh_token", refresh_token: refreshToken };
  if (clientId !== undefined) f.client_id = clientId;
  return tokenRequest(ctx, f);
}

let ctx;
afterEach(async () => {
  await stopServer(ctx);
  ctx = undefined;
});

describe("discovery documents", () => {
  beforeEach(async () => { ctx = await startServer(); });

  it("the protected-resource document names scope mcp and header bearer tokens", async () => {
    const res = await ctx.req("GET", "/.well-known/oauth-protected-resource");
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), {
      resource: `${ORIGIN}/mcp`,
      authorization_servers: [ORIGIN],
      scopes_supported: ["mcp"],
      bearer_methods_supported: ["header"],
    });
  });

  it("the authorization-server document derives every address from the public origin and lists scope mcp", async () => {
    const res = await ctx.req("GET", "/.well-known/oauth-authorization-server", { headers: { host: "evil.example.com" } });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), {
      issuer: ORIGIN,
      authorization_endpoint: `${ORIGIN}/authorize`,
      token_endpoint: `${ORIGIN}/token`,
      registration_endpoint: `${ORIGIN}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["mcp"],
    });
  });

  it("routes on the raw target: no path is decoded or normalised, a target that is not origin-form is 400, and the process stays up", async () => {
    // node:http sends an options-object path as written, so these reach the server raw.
    const raw = (target) => new Promise((resolve, reject) => {
      const { port } = ctx.server.address();
      const r = http.request({ host: "127.0.0.1", port, method: "GET", path: target }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      });
      r.setTimeout(3000, () => r.destroy(new Error(`no answer to ${target}`)));
      r.on("error", reject);
      r.end();
    });
    assert.equal(await raw("//"), 404);
    assert.equal(await raw("/x/../mcp"), 404);
    assert.equal(await raw("//evil/mcp"), 404);
    assert.equal(await raw("/%6Dcp"), 404);
    assert.equal(await raw("/mcp/"), 404);
    assert.equal(await raw("http://bridge.example.com/mcp"), 400);
    assert.equal(await raw("/mcp?x=1"), 405, "the query is cut off before routing (a GET of /mcp is 405, not 404)");
    assert.equal(ctx.mcpCalls.length, 0);
    assert.equal((await ctx.req("GET", "/.well-known/oauth-protected-resource")).status, 200, "a later request is still served");
    assert.ok(!ctx.logs.some((l) => l.includes("bridge.example.com") || l.includes("?")), "the log never carries a non-origin target or a query");
  });

  it("an unknown path is 404 and a wrong method on a known path is 405", async () => {
    assert.equal((await ctx.req("GET", "/nope")).status, 404);
    assert.equal((await ctx.req("POST", "/.well-known/oauth-protected-resource", { body: "" })).status, 405);
    assert.equal((await ctx.req("GET", "/token")).status, 405);
    assert.equal((await ctx.req("DELETE", "/authorize")).status, 405);
  });

  it("/mcp is POST only: GET and DELETE answer 405 (Allow: POST) before any token check or handler, even with a good token", async () => {
    const s = await signIn(ctx);
    const issued = (await redeem(ctx, s)).json().access_token;
    ctx.store.oauthClientsSetApproved(s.client.client_id, true);
    for (const method of ["GET", "DELETE"]) {
      for (const headers of [{}, { authorization: `Bearer ${issued}` }]) {
        const res = await ctx.req(method, "/mcp", { headers });
        assert.equal(res.status, 405, method);
        assert.equal(res.headers.allow, "POST", method);
        assert.equal(res.headers["www-authenticate"], undefined, method);
      }
    }
    assert.equal(ctx.mcpCalls.length, 0);
    assert.equal((await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${issued}` }, body: "{}" })).status, 200);
  });
});

describe("the /mcp bearer check", () => {
  beforeEach(async () => { ctx = await startServer(); });
  const metadata = `${ORIGIN}/.well-known/oauth-protected-resource`;
  const token = (over = {}) => signAccessToken({ clientId: "client-9", email: "operator@example.com", grantId: "grant-9", key: KEY_A, ttlSeconds: 3600, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, ...over });

  it("no token: 401 with the resource_metadata header and no error attribute", async () => {
    for (const headers of [{}, { authorization: "Basic abc" }, { authorization: "Bearer " }]) {
      const res = await ctx.req("POST", "/mcp", { headers, body: "{}" });
      assert.equal(res.status, 401);
      assert.equal(res.headers["www-authenticate"], `Bearer resource_metadata="${metadata}"`);
    }
    assert.equal(ctx.mcpCalls.length, 0);
  });

  it("a bad token: 401 adding error=\"invalid_token\", and the body never carries the verify reason", async () => {
    const hostileAlg = Buffer.from(JSON.stringify({ alg: "<script>evil</script>", typ: "JWT" })).toString("base64url");
    const cases = [
      "not-a-jwt",
      `${hostileAlg}.e30.sig`,
      token({ key: KEY_B }),
      token({ audience: "https://other.example.com/mcp" }),
      token({ issuer: "https://other.example.com" }),
      token({ now: new Date(Date.now() - 2 * 3600_000) }),
    ];
    for (const t of cases) {
      const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${t}` }, body: "{}" });
      assert.equal(res.status, 401);
      assert.equal(res.headers["www-authenticate"], `Bearer resource_metadata="${metadata}", error="invalid_token"`);
      assert.deepEqual(res.json(), { error: "invalid_token" });
      for (const word of ["script", "audience", "issuer", "signature", "expired", "malformed"]) assert.ok(!res.text.includes(word), word);
    }
    assert.equal(ctx.mcpCalls.length, 0);
  });

  it("a good token reaches the MCP handler with the token's identity", async () => {
    const s = await signIn(ctx);
    const issued = (await redeem(ctx, s)).json().access_token;
    ctx.store.oauthClientsSetApproved(s.client.client_id, true);
    const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${issued}` }, body: "{}" });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { clientId: s.client.client_id, email: "operator@example.com", allowedTools: [] });
    ctx.store.oauthClientsSetTools(s.client.client_id, ["search"]);
    const again = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${issued}` }, body: "{}" });
    assert.deepEqual(again.json().allowedTools, ["search"], "the handler gets the client's tool list as the store holds it now");
  });

  it("matches the Bearer scheme without regard to case (RFC 7235)", async () => {
    const s = await signIn(ctx);
    const issued = (await redeem(ctx, s)).json().access_token;
    ctx.store.oauthClientsSetApproved(s.client.client_id, true);
    for (const scheme of ["bearer", "BEARER", "BeArEr"]) {
      const res = await ctx.req("POST", "/mcp", { headers: { authorization: `${scheme} ${issued}` }, body: "{}" });
      assert.equal(res.status, 200, scheme);
    }
    // The scheme still needs its space: "Bearerx..." is no token at all.
    const glued = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer${issued}` }, body: "{}" });
    assert.equal(glued.status, 401);
    assert.equal(glued.headers["www-authenticate"], `Bearer resource_metadata="${metadata}"`);
  });
});

describe("every /mcp call re-checks the client and the grant", () => {
  beforeEach(async () => { ctx = await startServer(); });
  const metadata = `${ORIGIN}/.well-known/oauth-protected-resource`;

  /** One /mcp call; a refusal must be the fixed invalid_token answer. */
  async function mcpStatus(accessToken) {
    const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${accessToken}` }, body: "{}" });
    if (res.status === 401) {
      assert.equal(res.headers["www-authenticate"], `Bearer resource_metadata="${metadata}", error="invalid_token"`);
      assert.deepEqual(res.json(), { error: "invalid_token" });
    }
    return res.status;
  }

  async function signedIn(opts) {
    const s = await signIn(ctx, opts);
    const res = await redeem(ctx, s);
    assert.equal(res.status, 200, res.text);
    ctx.store.oauthClientsSetApproved(s.client.client_id, true);
    return { ...s, tokens: res.json() };
  }

  it("an email taken off the allowed list: its existing access token is refused at once, another email's keeps working", async () => {
    await stopServer(ctx);
    ctx = await startServer({ settings: { allowedEmails: ["operator@example.com", "second@example.com"] } });
    const s = await signedIn();
    const other = await signedIn({ clientState: "other", email: "second@example.com" });
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
    // A settings change is a restart with the same store and key.
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { allowedEmails: ["second@example.com"] } });
    assert.equal(await mcpStatus(s.tokens.access_token), 401);
    assert.equal(await mcpStatus(other.tokens.access_token), 200);
    // compared without case, like the sign-in
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { allowedEmails: ["OPERATOR@example.com"] } });
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
  });

  it("a client the operator has not approved is refused with 403 and a JSON-RPC error; approving lets its token in at once, and withdrawing it refuses at once", async () => {
    const s = await signIn(ctx);
    const tokens = (await redeem(ctx, s)).json();
    const unapproved = async () => {
      const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" });
      assert.equal(res.status, 403);
      assert.equal(res.headers["www-authenticate"], undefined, "a good token is not asked to sign in again");
      assert.match(res.headers["content-type"], /^application\/json/);
      const body = res.json();
      assert.deepEqual(Object.keys(body).sort(), ["error", "id", "jsonrpc"]);
      assert.equal(body.jsonrpc, "2.0");
      assert.equal(body.id, null);
      assert.equal(body.error.code, -32001);
      assert.match(body.error.message, /not approved/);
      assert.ok(!res.text.includes(tokens.access_token) && !res.text.includes(s.client.client_id), "no token or client id echoed");
    };
    await unapproved();
    assert.equal(ctx.store.oauthClientsSetApproved(s.client.client_id, true), true);
    assert.equal(await mcpStatus(tokens.access_token), 200);
    ctx.store.oauthClientsSetApproved(s.client.client_id, false);
    await unapproved();
    assert.equal(ctx.mcpCalls.length, 1);
  });

  it("refuses a correctly signed token whose client and grant the store does not hold", async () => {
    const forged = signAccessToken({ clientId: "client-9", email: "operator@example.com", grantId: "grant-9", key: KEY_A, ttlSeconds: 3600, issuer: ORIGIN, audience: `${ORIGIN}/mcp` });
    assert.equal(await mcpStatus(forged), 401);
    assert.equal(ctx.mcpCalls.length, 0);
  });

  it("a replayed code: the first redemption's access token is refused at once, another grant keeps working", async () => {
    const other = await signedIn({ clientState: "other" });
    const s = await signedIn();
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
    assert.equal((await redeem(ctx, s)).status, 400); // the replay
    assert.equal(await mcpStatus(s.tokens.access_token), 401);
    assert.equal(await mcpStatus(other.tokens.access_token), 200);
  });

  it("a removed client: its token is refused at once, another client's token keeps working", async () => {
    const other = await signedIn({ clientState: "other" });
    const s = await signedIn();
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
    // Only the row, its grants left unrevoked: the client check alone refuses the token.
    ctx.store.db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").run(s.client.client_id);
    assert.equal(await mcpStatus(s.tokens.access_token), 401);
    assert.equal(await mcpStatus(other.tokens.access_token), 200);
  });

  it("a revoked client (clients revoke): its live access token is refused at /mcp at once and its refresh token at /token; another client keeps working", async () => {
    const other = await signedIn({ clientState: "other" });
    const s = await signedIn();
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
    assert.equal(ctx.store.oauthClientsRevoke(s.client.client_id, new Date(ctx.clock.t).toISOString()), true);
    assert.equal(await mcpStatus(s.tokens.access_token), 401);
    const refused = await refresh(ctx, s.tokens.refresh_token, s.client.client_id);
    assert.equal(refused.status, 400);
    assert.equal(refused.json().error, "invalid_grant");
    assert.equal(await mcpStatus(other.tokens.access_token), 200);
    assert.equal((await refresh(ctx, other.tokens.refresh_token, other.client.client_id)).status, 200);
  });

  it("a refresh for a client deleted after its grant was issued is refused and revokes the grant", async () => {
    // What a revoke racing a code redemption in another process can leave: a live grant
    // whose client is gone.
    const s = await signedIn();
    ctx.store.db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").run(s.client.client_id);
    const res = await refresh(ctx, s.tokens.refresh_token, s.client.client_id);
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_grant");
    const gid = verifyAccessToken(s.tokens.access_token, { key: KEY_A, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) }).claims.gid;
    assert.equal(ctx.store.oauthGrantIsLive(gid, s.client.client_id, new Date(ctx.clock.t).toISOString()), false);
  });

  it("a served call records the client's last use, at most once a minute; an unapproved client's refused call records none", async () => {
    const s = await signIn(ctx);
    const tokens = (await redeem(ctx, s)).json();
    const id = s.client.client_id;
    assert.equal((await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" })).status, 403);
    assert.equal(ctx.store.oauthClientsGet(id)?.lastUsedAt, null, "a refused call is no use");
    ctx.store.oauthClientsSetApproved(id, true);
    const first = new Date(ctx.clock.t).toISOString();
    assert.equal(await mcpStatus(tokens.access_token), 200);
    assert.equal(ctx.store.oauthClientsGet(id)?.lastUsedAt, first);
    ctx.clock.t += 30_000;
    assert.equal(await mcpStatus(tokens.access_token), 200);
    assert.equal(ctx.store.oauthClientsGet(id)?.lastUsedAt, first, "inside the minute nothing is written");
    ctx.clock.t += 30_000;
    assert.equal(await mcpStatus(tokens.access_token), 200);
    assert.equal(ctx.store.oauthClientsGet(id)?.lastUsedAt, new Date(ctx.clock.t).toISOString());
  });

  it("a refresh reuse revokes the grant: every access token of that grant is refused at once", async () => {
    const s = await signedIn();
    const first = await refresh(ctx, s.tokens.refresh_token, s.client.client_id);
    assert.equal(first.status, 200);
    const next = first.json();
    // a normal rotation leaves the grant live: both access tokens work
    assert.equal(await mcpStatus(s.tokens.access_token), 200);
    assert.equal(await mcpStatus(next.access_token), 200);
    ctx.clock.t += REFRESH_GRACE_MS + 1000;
    assert.equal((await refresh(ctx, s.tokens.refresh_token, s.client.client_id)).status, 400); // reuse
    assert.equal(await mcpStatus(s.tokens.access_token), 401);
    assert.equal(await mcpStatus(next.access_token), 401);
  });

  it("refuses a token naming a real client with another client's live grant", async () => {
    const a = await signedIn({ clientState: "a" });
    const b = await signedIn({ clientState: "b" });
    const bGrant = verifyAccessToken(b.tokens.access_token, { key: KEY_A, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) }).claims.gid;
    const mixed = signAccessToken({ clientId: a.client.client_id, email: "operator@example.com", grantId: bGrant, key: KEY_A, ttlSeconds: 3600, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) });
    assert.equal(await mcpStatus(mixed), 401);
    assert.equal(await mcpStatus(a.tokens.access_token), 200);
  });
});

describe("the last-used write never holds up or fails a served call", () => {
  /** A server on a store file, a signed-in approved client, and a second handle on the file. */
  async function onFile(t) {
    const path = join(tmpDir(t), "bridge.sqlite");
    const store = new OAuthStore(path);
    const other = new OAuthStore(path);
    t.after(() => { if (other.db.isTransaction) other.db.exec("ROLLBACK"); other.close(); store.close(); });
    ctx = await startServer({ store });
    const s = await signIn(ctx);
    const tokens = (await redeem(ctx, s)).json();
    store.oauthClientsSetApproved(s.client.client_id, true);
    const call = async () => {
      const started = Date.now();
      const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" });
      return { status: res.status, ms: Date.now() - started };
    };
    return { store, other, call, id: s.client.client_id };
  }

  it("inside the throttle window a call takes no write lock: it answers 200 at once while another handle holds the write lock", async (t) => {
    const { store, other, call, id } = await onFile(t);
    assert.equal((await call()).status, 200);
    const first = store.oauthClientsGet(id)?.lastUsedAt;
    assert.notEqual(first, null);
    other.db.exec("BEGIN IMMEDIATE");
    ctx.clock.t += LAST_USED_WRITE_INTERVAL_MS - 1000;
    const r = await call();
    assert.equal(r.status, 200);
    assert.ok(r.ms < 1000, `answered in ${r.ms} ms, well under the 5 s busy timeout`);
    other.db.exec("ROLLBACK");
    assert.equal(store.oauthClientsGet(id)?.lastUsedAt, first);
  });

  it("outside the window, a write lock held past the busy timeout skips the write: the call still answers 200, and the log holds no error text", { timeout: 30_000 }, async (t) => {
    const { store, other, call, id } = await onFile(t);
    assert.equal((await call()).status, 200);
    const first = store.oauthClientsGet(id)?.lastUsedAt;
    other.db.exec("BEGIN IMMEDIATE");
    ctx.clock.t += LAST_USED_WRITE_INTERVAL_MS;
    assert.equal((await call()).status, 200);
    other.db.exec("ROLLBACK");
    assert.equal(store.oauthClientsGet(id)?.lastUsedAt, first, "the write was skipped");
    assert.ok(ctx.logs.includes("POST /mcp last-used not recorded"), ctx.logs.join("\n"));
    for (const line of ctx.logs) assert.ok(!/locked|busy|sqlite/i.test(line), line);
    assert.equal((await call()).status, 200);
    assert.equal(store.oauthClientsGet(id)?.lastUsedAt, new Date(ctx.clock.t).toISOString(), "the next call records it");
  });
});

describe("dynamic client registration", () => {
  beforeEach(async () => { ctx = await startServer(); });

  it("registers a public client with an allowlisted redirect_uri", async () => {
    const res = await registerClient(ctx);
    assert.equal(res.status, 201);
    const body = res.json();
    assert.match(body.client_id, /^[A-Za-z0-9_-]{16,}$/);
    assert.equal(body.token_endpoint_auth_method, "none");
    assert.deepEqual(body.redirect_uris, [REDIRECT_URI]);
    assert.equal(ctx.store.oauthClientsGet(body.client_id)?.clientName, "test client");
  });

  it("refuses a redirect_uri not on the allowlist, alone or beside an allowed one", async () => {
    for (const uris of [["https://evil.example.com/cb"], [REDIRECT_URI, "https://evil.example.com/cb"], [], "x"]) {
      const res = await registerClient(ctx, { redirectUris: uris });
      assert.equal(res.status, 400);
      assert.equal(res.json().error, "invalid_redirect_uri");
    }
  });

  it("refuses an http:// redirect_uri unless it is loopback, even one the allowlist holds", async () => {
    await stopServer(ctx);
    const plain = "http://app.example.com/cb";
    const loopback = ["http://localhost:8080/cb", "http://127.0.0.1:9000/cb", "http://[::1]:3000/cb"];
    ctx = await startServer({ settings: { redirectUris: [REDIRECT_URI, plain, ...loopback] } });
    for (const uris of [[plain], [REDIRECT_URI, plain]]) {
      const res = await registerClient(ctx, { redirectUris: uris });
      assert.equal(res.status, 400, String(uris));
      assert.equal(res.json().error, "invalid_redirect_uri");
    }
    assert.equal((await registerClient(ctx, { redirectUris: loopback })).status, 201);
    assert.equal(ctx.store.oauthClientsCountUnclaimed(), 1);
  });

  it("refuses a token_endpoint_auth_method other than none", async () => {
    const res = await ctx.req("POST", "/register", { headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: "client_secret_basic" }) });
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_client_metadata");
  });

  it("refuses an over-long client_name, a body that is not a JSON object, and a non-JSON content type", async () => {
    assert.equal((await registerClient(ctx, { clientName: "x".repeat(201) })).status, 400);
    for (const body of ["not json", "[1]", "null"]) {
      assert.equal((await ctx.req("POST", "/register", { headers: { "content-type": "application/json" }, body })).status, 400);
    }
    assert.equal((await ctx.req("POST", "/register", { headers: formHeaders, body: "redirect_uris=x" })).status, 415);
  });

  it("returns 413 for a body over 16 KB", async () => {
    const res = await ctx.req("POST", "/register", { headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [REDIRECT_URI], client_name: "x".repeat(20_000) }) });
    assert.equal(res.status, 413);
  });
});

describe("the registration cap: 20 unclaimed clients, swept after 1 hour", () => {
  beforeEach(async () => { ctx = await startServer(); });
  const MIN = 60_000;

  async function completeSignIn(s) {
    const res = await redeem(ctx, s);
    assert.equal(res.status, 200, res.text);
    return res.json();
  }

  it("the constants are the stated ones", () => {
    assert.equal(UNCLAIMED_CLIENT_CAP, 20);
    assert.equal(UNCLAIMED_CLIENT_TTL_MS, 60 * MIN);
  });

  it("20 unclaimed and none mid-sign-in: the 21st evicts the oldest and succeeds, and the count stays 20", async () => {
    const first = [];
    for (let i = 0; i < 20; i++) {
      const r = await registerClient(ctx);
      assert.equal(r.status, 201, `registration ${i + 1}`);
      first.push(r.json().client_id);
      ctx.clock.t += 1;
    }
    assert.equal((await registerClient(ctx)).status, 201);
    assert.equal(ctx.store.oauthClientsGet(first[0]), null);
    assert.notEqual(ctx.store.oauthClientsGet(first[1]), null);
    assert.equal(ctx.store.oauthClientsCountUnclaimed(), 20);
  });

  it("20 unclaimed, each with a sign-in under way: the 21st gets 429 with a clear JSON error and adds nothing; once those sign-ins expire it evicts and succeeds", async () => {
    const t0 = ctx.clock.t;
    const held = [];
    for (let i = 0; i < 20; i++) held.push((await registerClient(ctx)).json());
    ctx.clock.t = t0 + MIN;
    for (const c of held) await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const refused = await registerClient(ctx);
    assert.equal(refused.status, 429);
    assert.match(refused.headers["content-type"], /^application\/json/);
    const body = refused.json();
    assert.equal(body.error, "temporarily_unavailable");
    assert.match(body.error_description, /20 apps/);
    assert.match(body.error_description, /sign-in under way/);
    assert.equal(ctx.store.oauthClientsCountUnclaimed(), 20, "a refusal adds no client");
    ctx.clock.t = t0 + 31 * MIN; // the 30 minute sign-ins have expired
    assert.equal((await registerClient(ctx)).status, 201);
    assert.equal(ctx.store.oauthClientsCountUnclaimed(), 20);
  });

  it("20 completed clients plus one new registration succeeds", async () => {
    for (let i = 0; i < 20; i++) await completeSignIn(await signIn(ctx, { clientState: `s${i}` }));
    assert.equal(ctx.store.oauthClientsCountUnclaimed(), 0);
    assert.equal((await registerClient(ctx)).status, 201);
    // and completed clients are never swept
    ctx.clock.t += 2 * 60 * MIN;
    assert.equal((await registerClient(ctx)).status, 201);
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_clients WHERE first_completed_at IS NOT NULL").get().n, 20);
  });

  it("register at minute 0, authorize at 50, callback and token at 70 all succeed, though a registration at 61 ran the sweep", async () => {
    const t0 = ctx.clock.t;
    const slow = (await registerClient(ctx, { clientName: "slow" })).json();
    const idle = (await registerClient(ctx, { clientName: "idle" })).json();

    ctx.clock.t = t0 + 50 * MIN;
    const verifier = randomId();
    const { consentId } = await openConsent(ctx, slow.client_id, s256Challenge(verifier));
    const a = await approve(ctx, consentId);

    ctx.clock.t = t0 + 61 * MIN;
    assert.equal((await registerClient(ctx, { clientName: "later" })).status, 201);
    // the sweep really ran: the idle client is gone, the one mid-sign-in is kept
    assert.equal(ctx.store.oauthClientsGet(idle.client_id), null);
    assert.notEqual(ctx.store.oauthClientsGet(slow.client_id), null);

    ctx.clock.t = t0 + 70 * MIN;
    ctx.codeToIdToken.set("access-70", ctx.stub.mintIdToken({ nonce: a.nonce }));
    const cb = await callback(ctx, a.state, "access-70", a.cookie);
    assert.equal(cb.status, 302, cb.text);
    const code = new URL(cb.headers.location).searchParams.get("code");
    const tokens = await completeSignIn({ client: slow, verifier, code });
    ctx.store.oauthClientsSetApproved(slow.client_id, true);
    const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" });
    assert.equal(res.status, 200);
  });

  it("sign-ins opened in the clients' first hour hold the cap only until they expire; sign-ins opened later hold nothing", async () => {
    const t0 = ctx.clock.t;
    const held = [];
    for (let i = 0; i < 20; i++) held.push((await registerClient(ctx)).json());
    // a stranger opens a sign-in for each just before the hour (nobody approves them)
    ctx.clock.t = t0 + 59 * MIN;
    for (const c of held) await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    ctx.clock.t = t0 + 61 * MIN;
    assert.equal((await registerClient(ctx)).status, 429, "first-hour sign-ins protect until they expire at 89 min");
    // and reopens them after they expired: rows made after the first hour do not protect
    ctx.clock.t = t0 + 90 * MIN;
    for (const c of held) await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    assert.equal((await registerClient(ctx)).status, 201);
    for (const c of held) assert.equal(ctx.store.oauthClientsGet(c.client_id), null);
  });

  it("a sweep while the callback waits on the upstream cannot take the client mid-sign-in", async () => {
    const t0 = ctx.clock.t;
    const c = (await registerClient(ctx)).json();
    const idle = (await registerClient(ctx)).json();
    ctx.clock.t = t0 + 50 * MIN;
    const verifier = randomId();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(verifier));
    const a = await approve(ctx, consentId);
    ctx.clock.t = t0 + 70 * MIN;
    // another app registers (running the sweep) after the callback took the pending row and
    // before it wrote the code
    let swept = null;
    ctx.hooks.duringExchange = async () => {
      swept = (await registerClient(ctx)).status;
      ctx.hooks.duringExchange = null;
    };
    ctx.codeToIdToken.set("access-70", ctx.stub.mintIdToken({ nonce: a.nonce }));
    const cb = await callback(ctx, a.state, "access-70", a.cookie);
    assert.equal(swept, 201);
    assert.equal(ctx.store.oauthClientsGet(idle.client_id), null, "the sweep did run");
    assert.equal(cb.status, 302, cb.text);
    assert.notEqual(ctx.store.oauthClientsGet(c.client_id), null);
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending_authorizations WHERE client_id = ?").get(c.client_id).n, 0, "the pending row is gone once the code is written");
    await completeSignIn({ client: c, verifier, code: new URL(cb.headers.location).searchParams.get("code") });
  });

  it("a sign-in approved after the client's first hour protects nothing: approve at 61, a registration at 70 sweeps the client", async () => {
    const t0 = ctx.clock.t;
    const c = (await registerClient(ctx)).json();
    ctx.clock.t = t0 + 61 * MIN;
    const a = await approve(ctx, (await openConsent(ctx, c.client_id, s256Challenge(randomId()))).consentId);
    assert.ok(a.state);
    ctx.clock.t = t0 + 70 * MIN;
    assert.equal((await registerClient(ctx)).status, 201);
    assert.equal(ctx.store.oauthClientsGet(c.client_id), null);
  });

  it("at the cap, a stranger approving fresh sign-ins on young clients cannot hold /register shut past the first-hour bound", async () => {
    const t0 = ctx.clock.t;
    const held = [];
    for (let i = 0; i < 20; i++) held.push((await registerClient(ctx)).json());
    // approve a fresh sign-in on each every 25 minutes, so one is always live
    for (const minute of [1, 26, 51, 76]) {
      ctx.clock.t = t0 + minute * MIN;
      for (const c of held) await approve(ctx, (await openConsent(ctx, c.client_id, s256Challenge(randomId()))).consentId);
    }
    ctx.clock.t = t0 + 80 * MIN; // the rows from minute 51 expired at 81; only the minute-76 rows (after the hour) are live
    assert.equal((await registerClient(ctx)).status, 429, "the minute-51 rows, inside the first hour, still hold");
    ctx.clock.t = t0 + 81 * MIN;
    assert.equal((await registerClient(ctx)).status, 201, "rows approved after the first hour hold nothing");
  });

  it("a client holding an unexpired, unredeemed code is not swept", async () => {
    const t0 = ctx.clock.t;
    const c = (await registerClient(ctx)).json();
    ctx.clock.t = t0 + 59 * MIN;
    const verifier = randomId();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(verifier));
    const a = await approve(ctx, consentId);
    ctx.clock.t = t0 + 60 * MIN + 30_000;
    ctx.codeToIdToken.set("access-60", ctx.stub.mintIdToken({ nonce: a.nonce }));
    const cb = await callback(ctx, a.state, "access-60", a.cookie); // the pending row is gone, the code is live
    assert.equal(cb.status, 302);
    ctx.clock.t = t0 + 61 * MIN;
    assert.equal((await registerClient(ctx)).status, 201);
    ctx.clock.t = t0 + 61 * MIN + 10_000;
    await completeSignIn({ client: c, verifier, code: new URL(cb.headers.location).searchParams.get("code") });
  });
});

describe("GET /authorize validation", () => {
  let client;
  beforeEach(async () => {
    ctx = await startServer();
    client = (await registerClient(ctx)).json();
  });
  const challenge = s256Challenge("verifier-verifier-verifier-verifier-verifier");

  it("refuses a missing or plain code_challenge_method", async () => {
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, challenge, { method: null }))).status, 400);
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, challenge, { method: "plain" }))).status, 400);
  });

  it("refuses a code_challenge that is not 43 base64url characters (the S256 output), storing nothing", async () => {
    const ok = challenge;
    assert.equal(ok.length, 43);
    for (const bad of [ok.slice(0, 42), `${ok}A`, `${ok.slice(0, 42)}+`, `${ok.slice(0, 42)}=`, `${ok.slice(0, 42)}.`]) {
      const res = await ctx.req("GET", authorizeQuery(client.client_id, bad));
      assert.equal(res.status, 400, bad);
      assert.equal(res.json().error, "invalid_request");
    }
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending_authorizations").get().n, 0);
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, ok))).status, 200);
  });

  it("refuses an unregistered client, a missing state, and a response_type other than code", async () => {
    assert.equal((await ctx.req("GET", authorizeQuery("no-such-client", challenge))).status, 400);
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, challenge, { clientState: "" }))).status, 400);
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, challenge).replace("response_type=code", "response_type=token"))).status, 400);
  });

  it("refuses a redirect_uri the client did not register, never redirecting to it", async () => {
    const res = await ctx.req("GET", authorizeQuery(client.client_id, challenge, { redirectUri: "https://evil.example.com/cb" }));
    assert.equal(res.status, 400);
    assert.equal(res.headers.location, undefined);
  });

  it("refuses a redirect_uri on the allowlist that this client did not register (another client's)", async () => {
    const OTHER = "https://other-app.example.com/cb";
    await stopServer(ctx);
    ctx = await startServer({ settings: { redirectUris: [REDIRECT_URI, OTHER] } });
    const mine = (await registerClient(ctx)).json();
    assert.equal((await registerClient(ctx, { redirectUris: [OTHER] })).status, 201);
    const res = await ctx.req("GET", authorizeQuery(mine.client_id, challenge, { redirectUri: OTHER }));
    assert.equal(res.status, 400);
    assert.equal(res.headers.location, undefined);
    assert.equal((await ctx.req("GET", authorizeQuery(mine.client_id, challenge))).status, 200, "its own registered address is fine");
  });

  it("refuses a registered redirect_uri that has since left the allowlist", async () => {
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { redirectUris: ["https://other.example.com/cb"] } });
    assert.equal((await ctx.req("GET", authorizeQuery(client.client_id, challenge))).status, 400);
  });
});

describe("the consent page", () => {
  beforeEach(async () => { ctx = await startServer(); });

  it("renders a hostile client name escaped, with the redirect host and the warning", async () => {
    const hostile = `<script>alert("x")</script>&'`;
    const c = (await registerClient(ctx, { clientName: hostile })).json();
    const { page } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    assert.ok(!page.text.includes("<script>alert"), "no raw script tag");
    assert.ok(page.text.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;&#39;"));
    assert.ok(page.text.includes("app.example.com"));
    assert.ok(page.text.includes("only approve a sign-in you just started"));
    assert.match(page.text, /<form method="post" action="\/authorize">/);
    assert.match(page.text, /name="decision" value="approve"/);
    assert.match(page.text, /name="decision" value="deny"/);
  });

  it("carries the framing headers and nosniff, is not cached, and does not send Referrer-Policy: no-referrer", async () => {
    const c = (await registerClient(ctx)).json();
    const { page } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    assert.match(page.headers["content-type"], /^text\/html; charset=utf-8$/);
    assert.equal(page.headers["content-security-policy"], "frame-ancestors 'none'");
    assert.equal(page.headers["x-frame-options"], "DENY");
    assert.equal(page.headers["x-content-type-options"], "nosniff");
    assert.equal(page.headers["cache-control"], "no-store");
    assert.notEqual(page.headers["referrer-policy"], "no-referrer");
    assert.equal(page.headers["referrer-policy"], undefined);
  });

  it("the form's handle is its own consent_id, never the Access state", async () => {
    const c = (await registerClient(ctx)).json();
    const { page, consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const row = ctx.store.oauthPendingGetByConsent(consentId, new Date(ctx.clock.t).toISOString());
    assert.ok(row);
    assert.notEqual(row.state, consentId);
    assert.ok(!page.text.includes(row.state), "the Access state never appears on the page");
    assert.equal(row.consentCookieHash, null);
  });

  it("Approve sets a cookie named for the row and redirects to Access with our own state, nonce and PKCE", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const row = ctx.store.oauthPendingGetByConsent(consentId, new Date(ctx.clock.t).toISOString());
    const a = await approve(ctx, consentId);
    assert.equal(a.res.headers["set-cookie"].length, 1);
    const [pair, ...attrs] = a.setCookie.split("; ");
    // __Host-: the browser keeps it only if Secure, Path=/ and no Domain, so no sibling subdomain can plant it
    assert.match(pair, new RegExp(`^__Host-bridge_consent_${consentId}=[A-Za-z0-9_-]{43}$`));
    assert.deepEqual(attrs.sort(), ["HttpOnly", "Max-Age=1800", "Path=/", "SameSite=Lax", "Secure"]);
    assert.ok(!attrs.some((x) => /^domain=/i.test(x)));
    assert.equal(`${a.loc.origin}${a.loc.pathname}`, `${ctx.stub.issuer}/authorize`);
    assert.equal(a.loc.searchParams.get("response_type"), "code");
    assert.equal(a.loc.searchParams.get("client_id"), ctx.stub.audience);
    assert.equal(a.loc.searchParams.get("redirect_uri"), `${ORIGIN}/oauth/callback`);
    assert.equal(a.loc.searchParams.get("scope"), "openid email");
    assert.equal(a.state, row.state);
    assert.equal(a.nonce, row.nonce);
    assert.equal(a.loc.searchParams.get("code_challenge"), s256Challenge(row.codeVerifier));
    assert.equal(a.loc.searchParams.get("code_challenge_method"), "S256");
    const approved = ctx.store.oauthPendingGetByConsent(consentId, new Date(ctx.clock.t).toISOString());
    assert.match(approved.consentCookieHash, /^[0-9a-f]{64}$/);
    assert.ok(!a.setCookie.includes(approved.consentCookieHash));
  });

  it("refuses a cross-site Approve (a foreign Origin), a missing Origin and Origin: null, setting no cookie", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    for (const origin of ["https://evil.example.com", null, "null", `${ORIGIN}.evil.example.com`, "http://bridge.example.com"]) {
      const res = await postConsent(ctx, consentId, "approve", { origin });
      assert.equal(res.status, 403, String(origin));
      assert.equal(res.headers["set-cookie"], undefined);
      assert.equal(res.headers.location, undefined);
    }
    assert.equal(ctx.store.oauthPendingGetByConsent(consentId, new Date(ctx.clock.t).toISOString()).consentCookieHash, null);
    // The honest operator can still approve afterwards.
    await approve(ctx, consentId);
  });

  it("a cross-site Deny is refused too, and leaves the row usable", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    assert.equal((await postConsent(ctx, consentId, "deny", { origin: "https://evil.example.com" })).status, 403);
    await approve(ctx, consentId);
  });

  it("Deny returns access_denied with the client's own state to the redirect, and ends the sign-in", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()), { clientState: "their-state" });
    const res = await postConsent(ctx, consentId, "deny");
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.location);
    assert.equal(`${loc.origin}${loc.pathname}`, REDIRECT_URI);
    assert.equal(loc.searchParams.get("error"), "access_denied");
    assert.equal(loc.searchParams.get("state"), "their-state");
    assert.equal(loc.searchParams.get("code"), null);
    assert.equal(res.headers["set-cookie"], undefined);
    assert.equal((await postConsent(ctx, consentId, "approve")).status, 400);
  });

  it("refuses an unknown decision, an unknown or missing consent_id, and a second Approve", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    assert.equal((await postConsent(ctx, consentId, "maybe")).status, 400);
    assert.equal((await postConsent(ctx, "no-such-consent", "approve")).status, 400);
    assert.equal((await ctx.req("POST", "/authorize", { headers: { ...formHeaders, origin: ORIGIN }, body: "decision=approve" })).status, 400);
    await approve(ctx, consentId);
    const again = await postConsent(ctx, consentId, "approve");
    assert.equal(again.status, 400);
    assert.equal(again.headers["set-cookie"], undefined);
  });

  it("refuses an Approve after the 30 minute window", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    ctx.clock.t += PENDING_AUTHORIZATION_TTL_MS + 1000;
    assert.equal((await postConsent(ctx, consentId, "approve")).status, 400);
  });
});

describe("the callback is bound to the approving browser", () => {
  beforeEach(async () => { ctx = await startServer(); });

  async function approved() {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const a = await approve(ctx, consentId);
    const accessCode = `access-code-${randomId()}`;
    ctx.codeToIdToken.set(accessCode, ctx.stub.mintIdToken({ nonce: a.nonce }));
    return { consentId, accessCode, ...a };
  }

  it("refuses a callback with a valid state and no cookie, issuing no code", async () => {
    const a = await approved();
    const res = await callback(ctx, a.state, a.accessCode, undefined);
    assert.equal(res.status, 403);
    assert.equal(res.headers.location, undefined);
  });

  it("refuses a callback carrying the cookie of a different pending row", async () => {
    const a = await approved();
    const b = await approved();
    // B's cookie as it is (named for B), and B's value under A's name.
    assert.equal((await callback(ctx, a.state, a.accessCode, b.cookie)).status, 403);
    const c = await approved();
    const d = await approved();
    const dValue = d.cookie.split("=")[1];
    assert.equal((await callback(ctx, c.state, c.accessCode, `__Host-bridge_consent_${c.consentId}=${dValue}`)).status, 403);
  });

  it("ignores the right value under the old name, without the __Host- prefix (a name a sibling subdomain could set)", async () => {
    const a = await approved();
    assert.match(a.cookie, /^__Host-/);
    const res = await callback(ctx, a.state, a.accessCode, a.cookie.replace(/^__Host-/, ""));
    assert.equal(res.status, 403);
    assert.equal(res.headers.location, undefined);
  });

  it("refuses a callback for a row that was never approved", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const row = ctx.store.oauthPendingGetByConsent(consentId, new Date(ctx.clock.t).toISOString());
    const accessCode = "access-code-unapproved";
    ctx.codeToIdToken.set(accessCode, ctx.stub.mintIdToken({ nonce: row.nonce }));
    const res = await callback(ctx, row.state, accessCode, `__Host-bridge_consent_${consentId}=${randomId()}`);
    assert.equal(res.status, 403);
    assert.equal(res.headers.location, undefined);
  });

  it("a matching cookie completes the sign-in and is cleared", async () => {
    const a = await approved();
    const res = await callback(ctx, a.state, a.accessCode, a.cookie);
    assert.equal(res.status, 302);
    const [pair, ...attrs] = res.headers["set-cookie"][0].split("; ");
    assert.equal(pair, `__Host-bridge_consent_${a.consentId}=`);
    assert.deepEqual(attrs.sort(), ["HttpOnly", "Max-Age=0", "Path=/", "SameSite=Lax", "Secure"]);
  });

  it("two sign-ins at once each keep their own cookie and both complete", async () => {
    const a = await approved();
    const b = await approved();
    const both = `${a.cookie}; ${b.cookie}`;
    assert.equal((await callback(ctx, b.state, b.accessCode, both)).status, 302);
    assert.equal((await callback(ctx, a.state, a.accessCode, both)).status, 302);
  });

  it("an unknown state or a missing code is refused", async () => {
    assert.equal((await callback(ctx, "unknown", "x", undefined)).status, 400);
    const a = await approved();
    assert.equal((await ctx.req("GET", `/oauth/callback?state=${a.state}`, { headers: { cookie: a.cookie } })).status, 400);
  });
});

describe("the sign-in round trip and /token", () => {
  beforeEach(async () => { ctx = await startServer(); });

  it("keeps a pending sign-in open 30 minutes: a callback at 29 min completes, its state is single-use, one at 31 min is refused", async () => {
    assert.equal(PENDING_AUTHORIZATION_TTL_MS, 30 * 60_000);
    const c = (await registerClient(ctx)).json();

    const slow = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const slowA = await approve(ctx, slow.consentId);
    ctx.clock.t += 29 * 60_000;
    ctx.codeToIdToken.set("access-29", ctx.stub.mintIdToken({ nonce: slowA.nonce }));
    assert.equal((await callback(ctx, slowA.state, "access-29", slowA.cookie)).status, 302);
    assert.equal((await callback(ctx, slowA.state, "access-29", slowA.cookie)).status, 400);

    const late = await openConsent(ctx, c.client_id, s256Challenge(randomId()), { clientState: "client-state-2" });
    const lateA = await approve(ctx, late.consentId);
    ctx.clock.t += 31 * 60_000;
    ctx.codeToIdToken.set("access-31", ctx.stub.mintIdToken({ nonce: lateA.nonce }));
    assert.equal((await callback(ctx, lateA.state, "access-31", lateA.cookie)).status, 400);
  });

  it("issues an access and refresh token after a real sign-in, and refuses a replayed code", async () => {
    const s = await signIn(ctx);
    assert.equal(s.callback.status, 302);
    const dest = new URL(s.callback.headers.location);
    assert.equal(`${dest.origin}${dest.pathname}`, REDIRECT_URI);
    assert.equal(dest.searchParams.get("state"), "client-state-1");
    assert.ok(s.code);

    const res = await redeem(ctx, s);
    assert.equal(res.status, 200);
    assert.equal(res.headers["cache-control"], "no-store");
    const tokens = res.json();
    assert.equal(tokens.token_type, "Bearer");
    assert.equal(tokens.expires_in, 3600);
    assert.equal(tokens.refresh_token_expires_in, REFRESH_GRANT_TTL_MS / 1000);
    const v = verifyAccessToken(tokens.access_token, { key: KEY_A, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) });
    assert.equal(v.ok, true);
    assert.equal(v.claims.clientId, s.client.client_id);
    assert.equal(v.claims.email, "operator@example.com");
    assert.ok(ctx.store.oauthClientsGet(s.client.client_id).firstCompletedAt);

    const replay = await redeem(ctx, s);
    assert.equal(replay.status, 400);
    assert.equal(replay.json().error, "invalid_grant");
  });

  it("the issued access token passes the /mcp check", async () => {
    const s = await signIn(ctx);
    const tokens = (await redeem(ctx, s)).json();
    ctx.store.oauthClientsSetApproved(s.client.client_id, true);
    const res = await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" });
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { clientId: s.client.client_id, email: "operator@example.com", allowedTools: [] });
  });

  it("refuses another client's code, and the code stays spent (never re-added on a failed check)", async () => {
    const s = await signIn(ctx);
    const other = (await registerClient(ctx)).json();
    const res = await redeem(ctx, s, { client_id: other.client_id });
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_grant");
    assert.equal((await redeem(ctx, s)).status, 400);
  });

  it("refuses a wrong redirect_uri, and the code stays spent", async () => {
    const s = await signIn(ctx);
    assert.equal((await redeem(ctx, s, { redirect_uri: "https://app.example.com/other" })).json().error, "invalid_grant");
    assert.equal((await redeem(ctx, s)).status, 400);
  });

  it("refuses a wrong code_verifier, and the code stays spent", async () => {
    const s = await signIn(ctx);
    const res = await redeem(ctx, s, { code_verifier: randomId() });
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_grant");
    assert.equal((await redeem(ctx, s)).status, 400);
  });

  it("spends a code presented with an unknown client_id: invalid_grant, and the correct presentation then fails", async () => {
    const s = await signIn(ctx);
    const res = await redeem(ctx, s, { client_id: "no-such-client" });
    assert.equal(res.status, 400);
    assert.deepEqual(res.json(), { error: "invalid_grant" });
    assert.equal((await redeem(ctx, s)).json().error, "invalid_grant");
  });

  it("binds the code to the resource asked for at /authorize: the same one at /token succeeds, any other is invalid_grant and spends the code", async () => {
    const MCP = `${ORIGIN}/mcp`;
    const s = await signIn(ctx, { resource: MCP });
    assert.equal((await redeem(ctx, s, { resource: MCP })).status, 200);
    const cases = [
      { asked: MCP, over: {} },
      { asked: MCP, over: { resource: `${ORIGIN}/other` } },
      { asked: undefined, over: { resource: MCP } },
    ];
    for (const [i, { asked, over }] of cases.entries()) {
      const t = await signIn(ctx, { resource: asked, clientState: `r${i}` });
      const res = await redeem(ctx, t, over);
      assert.equal(res.status, 400, String(i));
      assert.equal(res.json().error, "invalid_grant");
      assert.equal((await redeem(ctx, t, asked === undefined ? {} : { resource: asked })).status, 400, `case ${i}: the code stays spent`);
    }
    const none = await signIn(ctx, { clientState: "none" });
    assert.equal((await redeem(ctx, none)).status, 200, "no resource on either side still works");
  });

  it("refuses a resource at /authorize that is not this server's /mcp, or given twice, storing nothing", async () => {
    const c = (await registerClient(ctx)).json();
    const challenge = s256Challenge(randomId());
    for (const resource of [`${ORIGIN}/other`, "https://evil.example.com/mcp", `${ORIGIN}/mcp/`, ""]) {
      const res = await ctx.req("GET", authorizeQuery(c.client_id, challenge, { resource }));
      assert.equal(res.status, 400, resource);
      assert.equal(res.json().error, "invalid_target");
    }
    const twice = await ctx.req("GET", `${authorizeQuery(c.client_id, challenge, { resource: `${ORIGIN}/mcp` })}&resource=${encodeURIComponent(`${ORIGIN}/mcp`)}`);
    assert.equal(twice.status, 400);
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending_authorizations").get().n, 0);
  });

  it("refuses a code after its 60 second life", async () => {
    const s = await signIn(ctx);
    ctx.clock.t += 61_000;
    assert.equal((await redeem(ctx, s)).json().error, "invalid_grant");
  });

  it("refuses an email off the allowlist with 403, issuing no code", async () => {
    const s = await signIn(ctx, { email: "stranger@example.com" });
    assert.equal(s.callback.status, 403);
    assert.equal(s.callback.headers.location, undefined);
  });

  it("matches the allowlist without regard to case", async () => {
    assert.equal((await signIn(ctx, { email: "OPERATOR@Example.COM" })).callback.status, 302);
    await stopServer(ctx);
    ctx = await startServer({ settings: { allowedEmails: ["Operator@Example.com"] } });
    assert.equal((await signIn(ctx)).callback.status, 302);
  });

  it("refuses an id_token with a bad signature, and the body carries no verify reason", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const a = await approve(ctx, consentId);
    const forged = createStubOidcIssuer(ctx.stub.issuer, ctx.stub.audience);
    ctx.codeToIdToken.set("forged", forged.mintIdToken({ nonce: a.nonce }));
    const res = await callback(ctx, a.state, "forged", a.cookie);
    assert.equal(res.status, 403);
    assert.ok(!res.text.includes("signature"));
  });

  it("refuses an id_token carrying another sign-in's nonce, issuing no code", async () => {
    const c = (await registerClient(ctx)).json();
    const first = await approve(ctx, (await openConsent(ctx, c.client_id, s256Challenge(randomId()), { clientState: "one" })).consentId);
    const second = await approve(ctx, (await openConsent(ctx, c.client_id, s256Challenge(randomId()), { clientState: "two" })).consentId);
    assert.notEqual(first.nonce, second.nonce);
    ctx.codeToIdToken.set("wrong-nonce", ctx.stub.mintIdToken({ nonce: second.nonce }));
    const res = await callback(ctx, first.state, "wrong-nonce", first.cookie);
    assert.equal(res.status, 403);
    assert.equal(res.headers.location, undefined);
    assert.ok(!res.text.includes("nonce"));
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_auth_codes").get().n, 0);
  });

  it("refuses a code whose client was removed after the code was issued, and the code stays spent", async () => {
    const s = await signIn(ctx);
    assert.ok(s.code);
    ctx.store.db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").run(s.client.client_id);
    const res = await redeem(ctx, s);
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_grant");
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens").get().n, 0, "no grant was issued");
    assert.notEqual(ctx.store.db.prepare("SELECT used_at FROM oauth_auth_codes").get().used_at, null);
  });

  it("a failed upstream exchange is a 502 that does not echo the upstream reason", async () => {
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const a = await approve(ctx, consentId);
    const res = await callback(ctx, a.state, "never-minted", a.cookie);
    assert.equal(res.status, 502);
    assert.ok(!res.text.includes("unknown access code"));
  });

  it("a used refresh token is refused, and reusing it revokes the whole grant", async () => {
    const s = await signIn(ctx);
    const first = (await redeem(ctx, s)).json().refresh_token;
    const rotated = await refresh(ctx, first, s.client.client_id);
    assert.equal(rotated.status, 200);
    const second = rotated.json().refresh_token;
    assert.notEqual(second, first);
    const v = verifyAccessToken(rotated.json().access_token, { key: KEY_A, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) });
    assert.equal(v.claims.email, "operator@example.com");

    // Past the retry grace, a reuse of the rotated-away token is refused and kills the grant.
    ctx.clock.t += REFRESH_GRACE_MS + 1000;
    const reuse = await refresh(ctx, first, s.client.client_id);
    assert.equal(reuse.status, 400);
    assert.equal(reuse.json().error, "invalid_grant");
    assert.equal((await refresh(ctx, second, s.client.client_id)).status, 400);
  });

  it("a retried refresh inside the grace gets a fresh pair, and only the newest refresh token stays live", async () => {
    const s = await signIn(ctx);
    const first = (await redeem(ctx, s)).json().refresh_token;
    const a = await refresh(ctx, first, s.client.client_id);
    ctx.clock.t += REFRESH_GRACE_MS - 1000;
    const b = await refresh(ctx, first, s.client.client_id);
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.notEqual(a.json().refresh_token, b.json().refresh_token);
    assert.equal((await refresh(ctx, b.json().refresh_token, s.client.client_id)).status, 200);
  });

  it("a replayed code is refused and revokes the grant its first redemption issued", async () => {
    const s = await signIn(ctx);
    const firstRedeem = await redeem(ctx, s);
    assert.equal(firstRedeem.status, 200);
    const { refresh_token: rt } = firstRedeem.json();
    // An unrelated grant must stay alive.
    const other = await signIn(ctx);
    const otherRt = (await redeem(ctx, other)).json().refresh_token;

    const replay = await redeem(ctx, s);
    assert.equal(replay.status, 400);
    assert.deepEqual(replay.json(), { error: "invalid_grant" });

    const after = await refresh(ctx, rt, s.client.client_id);
    assert.equal(after.status, 400);
    assert.equal(after.json().error, "invalid_grant");
    assert.equal((await refresh(ctx, otherRt, other.client.client_id)).status, 200);
  });

  it("refuses a refresh with no client_id or the wrong one, without disturbing the owner's token", async () => {
    const s = await signIn(ctx);
    const other = (await registerClient(ctx)).json();
    const rt = (await redeem(ctx, s)).json().refresh_token;
    assert.equal((await refresh(ctx, rt, undefined)).json().error, "invalid_request");
    assert.equal((await refresh(ctx, rt, other.client_id)).json().error, "invalid_grant");
    assert.equal((await refresh(ctx, rt, s.client.client_id)).status, 200);
  });

  it("a refresh for an email since removed from the allowlist is refused and revokes the whole grant", async () => {
    const s = await signIn(ctx);
    const rt = (await redeem(ctx, s)).json().refresh_token;
    // A second grant for another allowed email, which must stay untouched.
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { allowedEmails: ["operator@example.com", "second@example.com"] } });
    const other = await signIn(ctx, { email: "second@example.com" });
    const otherRt = (await redeem(ctx, other)).json().refresh_token;

    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { allowedEmails: ["second@example.com"] } });
    const res = await refresh(ctx, rt, s.client.client_id);
    assert.equal(res.status, 400);
    assert.deepEqual(Object.keys(res.json()), ["error"]);
    assert.equal(res.json().error, "invalid_grant");
    const rows = ctx.store.db.prepare("SELECT email, revoked_at FROM oauth_refresh_tokens").all();
    const removed = rows.filter((r) => r.email === "operator@example.com");
    assert.equal(removed.length, 2, "the presented token and the successor rotate inserted");
    assert.ok(removed.every((r) => r.revoked_at !== null), "every token of the grant is revoked");

    // Restoring the email does not revive the grant; the other grant still refreshes.
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { allowedEmails: ["operator@example.com", "second@example.com"] } });
    assert.equal((await refresh(ctx, rt, s.client.client_id)).status, 400);
    assert.equal((await refresh(ctx, otherRt, other.client.client_id)).status, 200);
  });

  it("changing the signing key revokes every refresh token issued under the old one", async () => {
    const s = await signIn(ctx);
    const rt = (await redeem(ctx, s)).json().refresh_token;
    await stopServer(ctx);
    ctx = await startServer({ store: ctx.store, settings: { signingKey: KEY_B } });
    const res = await refresh(ctx, rt, s.client.client_id);
    assert.equal(res.status, 400);
    assert.equal(res.json().error, "invalid_grant");
  });

  it("refuses a refresh token past its absolute grant lifetime, though never used", async () => {
    const s = await signIn(ctx);
    const rt = (await redeem(ctx, s)).json().refresh_token;
    ctx.clock.t += REFRESH_GRANT_TTL_MS + 1000;
    assert.equal((await refresh(ctx, rt, s.client.client_id)).json().error, "invalid_grant");
  });

  it("near the grant's absolute expiry, the access token's expires_in and exp stop at the grant's end", async () => {
    const s = await signIn(ctx);
    const first = await redeem(ctx, s);
    const grantEndMs = ctx.clock.t + REFRESH_GRANT_TTL_MS;
    // A full hour away: the normal one-hour token.
    ctx.clock.t = grantEndMs - 2 * 3600_000;
    const far = await refresh(ctx, first.json().refresh_token, s.client.client_id);
    assert.equal(far.json().expires_in, 3600);
    // Ten minutes and a half second left: 600 seconds, and the token's own exp agrees.
    ctx.clock.t = grantEndMs - 600_500;
    const near = await refresh(ctx, far.json().refresh_token, s.client.client_id);
    assert.equal(near.status, 200);
    const body = near.json();
    assert.equal(body.expires_in, 600);
    assert.equal(body.refresh_token_expires_in, 600);
    const v = verifyAccessToken(body.access_token, { key: KEY_A, issuer: ORIGIN, audience: `${ORIGIN}/mcp`, now: new Date(ctx.clock.t) });
    assert.equal(v.ok, true);
    assert.equal(v.claims.exp - v.claims.iat, 600);
    assert.ok(v.claims.exp * 1000 <= grantEndMs, "the access token never outlives the grant");
  });

  it("carries the absolute lifetime across rotations; refresh_token_expires_in counts down to it and never grows", async () => {
    const s = await signIn(ctx);
    const first = (await redeem(ctx, s)).json();
    ctx.clock.t += REFRESH_GRANT_TTL_MS / 2;
    const rotated = await refresh(ctx, first.refresh_token, s.client.client_id);
    assert.equal(rotated.status, 200);
    assert.equal(rotated.json().refresh_token_expires_in, REFRESH_GRANT_TTL_MS / 2 / 1000);
    ctx.clock.t += REFRESH_GRANT_TTL_MS / 2 + 1000;
    assert.equal((await refresh(ctx, rotated.json().refresh_token, s.client.client_id)).status, 400);
  });

  it("a store error during rotation is a generic 500 that carries no token or hash", async () => {
    const s = await signIn(ctx);
    const rt = (await redeem(ctx, s)).json().refresh_token;
    let seenHash = "";
    ctx.store.oauthRefreshRotate = (tokenHash) => {
      seenHash = tokenHash;
      throw new Error(`UNIQUE constraint failed for ${tokenHash}`);
    };
    const res = await refresh(ctx, rt, s.client.client_id);
    assert.equal(res.status, 500);
    assert.deepEqual(res.json(), { error: "server_error" });
    assert.ok(seenHash);
    for (const line of [res.text, ...ctx.logs]) {
      assert.ok(!line.includes(seenHash));
      assert.ok(!line.includes(rt));
    }
  });

  it("refuses a wrong content type, an unsupported grant, a missing field and a duplicate field", async () => {
    const json = await ctx.req("POST", "/token", { headers: { "content-type": "application/json" }, body: JSON.stringify({ grant_type: "refresh_token" }) });
    assert.equal(json.status, 400);
    assert.equal(json.json().error, "invalid_request");
    assert.equal((await tokenRequest(ctx, { grant_type: "password" })).json().error, "unsupported_grant_type");
    assert.equal((await tokenRequest(ctx, { grant_type: "authorization_code", code: "x" })).json().error, "invalid_request");
    const dup = await ctx.req("POST", "/token", { headers: formHeaders, body: "grant_type=refresh_token&client_id=a&client_id=b&refresh_token=x" });
    assert.equal(dup.json().error, "invalid_request");
  });

  it("returns 413 for a /token body over 16 KB", async () => {
    assert.equal((await tokenRequest(ctx, { grant_type: "refresh_token", refresh_token: "x".repeat(17_000) })).status, 413);
  });
});

describe("rate limits: one bucket per route and caller address, a backstop that normal use never trips", () => {
  beforeEach(async () => { ctx = await startServer(); });

  // One cheap request per bucket; each is refused by its handler, but still counts.
  const hit = {
    "/register": () => ctx.req("POST", "/register", { headers: formHeaders, body: "x=1" }),
    "/authorize": () => ctx.req("GET", "/authorize"),
    "/oauth/callback": () => ctx.req("GET", "/oauth/callback"),
    "/token authorization_code": () => tokenRequest(ctx, { grant_type: "authorization_code" }),
    "/token refresh_token": () => tokenRequest(ctx, { grant_type: "refresh_token" }),
  };
  const SIGN_IN_BUCKETS = ["/register", "/authorize", "/oauth/callback", "/token authorization_code"];
  /** Spends a bucket until it answers 429; fails, never hangs, if it never does. */
  async function fill(bucket) {
    for (let i = 0; i <= 200; i++) if ((await hit[bucket]()).status === 429) return;
    assert.fail(`${bucket} never answered 429`);
  }

  it("the stated values: per minute, /register 30, /authorize 60, /oauth/callback 30, the code grant 30, the refresh grant 120", () => {
    assert.equal(RATE_LIMIT_WINDOW_MS, 60_000);
    assert.deepEqual(RATE_LIMITS, { "/register": 30, "/authorize": 60, "/oauth/callback": 30, "/token authorization_code": 30, "/token refresh_token": 120 });
  });

  it("a burst that fills every sign-in bucket locks sign-in out for at most the minute: refused at 59.999 s, a whole sign-in succeeds at 60 s", async () => {
    for (const b of SIGN_IN_BUCKETS) await fill(b);
    ctx.clock.t += 59_999;
    for (const b of SIGN_IN_BUCKETS) assert.equal((await hit[b]()).status, 429, b);
    ctx.clock.t += 1;
    const s = await signIn(ctx);
    assert.equal(s.callback.status, 302);
    assert.equal((await redeem(ctx, s)).status, 200);
  });

  it("a flood of refreshes does not touch sign-in, and a flood of sign-ins does not touch refresh", async () => {
    const first = await signIn(ctx, { clientState: "first" });
    const tokens = (await redeem(ctx, first)).json();
    await fill("/token refresh_token");
    const s = await signIn(ctx, { clientState: "during-refresh-flood" });
    assert.equal((await redeem(ctx, s)).status, 200, "sign-in, its code redemption included, still works");
    ctx.clock.t += RATE_LIMIT_WINDOW_MS;
    for (const b of SIGN_IN_BUCKETS) await fill(b);
    assert.equal((await refresh(ctx, tokens.refresh_token, first.client.client_id)).status, 200, "refresh still works");
  });

  it("the bucket is keyed on the caller's socket address: a full bucket for one address leaves another address open", async () => {
    await stopServer(ctx);
    ctx = await startServer({ host: "::" }); // dual stack: 127.0.0.1 arrives IPv4-mapped, ::1 as itself: two addresses
    const v6 = (path) => request(`http://[::1]:${ctx.port}`, "GET", path);
    await fill("/authorize");
    assert.equal((await v6("/authorize")).status, 400, "another address has its own bucket");
    assert.equal((await hit["/authorize"]()).status, 429, "the full one stays full");
  });

  it("each route allows its limit in a minute, answers 429 with a JSON error and Retry-After after that, and allows again in the next minute", async () => {
    for (const [path, max] of Object.entries(RATE_LIMITS)) {
      ctx.clock.t += RATE_LIMIT_WINDOW_MS; // a fresh minute: the probes below spent calls in the last one
      for (let i = 0; i < max; i++) assert.notEqual((await hit[path]()).status, 429, `${path} call ${i + 1}`);
      const over = await hit[path]();
      assert.equal(over.status, 429, path);
      assert.deepEqual(over.json(), { error: "rate_limited", error_description: "too many requests to this address in the last minute; try again shortly" });
      assert.equal(over.headers["retry-after"], "60");
      // the other routes' buckets are untouched
      for (const other of Object.keys(RATE_LIMITS)) if (other !== path) assert.notEqual((await hit[other]()).status, 429, `${other} after ${path} ran out`);
    }
    ctx.clock.t += 59_999;
    assert.equal((await hit["/token refresh_token"]()).status, 429, "still the same minute");
    ctx.clock.t += 1;
    for (const path of Object.keys(RATE_LIMITS)) assert.notEqual((await hit[path]()).status, 429, `${path} in the next minute`);
  });

  it("GET and POST /authorize share the one /authorize bucket", async () => {
    for (let i = 0; i < 30; i++) await ctx.req("GET", "/authorize");
    for (let i = 0; i < 30; i++) await postConsent(ctx, "none", "approve");
    assert.equal((await ctx.req("GET", "/authorize")).status, 429);
    assert.equal((await postConsent(ctx, "none", "approve")).status, 429);
  });

  it("the discovery documents and /mcp have no bucket", async () => {
    for (let i = 0; i < 130; i++) {
      assert.equal((await ctx.req("GET", "/.well-known/oauth-authorization-server")).status, 200);
      assert.equal((await ctx.req("POST", "/mcp", { body: "{}" })).status, 401);
    }
  });

  it("ten clients sign in and then refresh their tokens inside one minute with no 429", async () => {
    const statuses = [];
    const signedIn = [];
    for (let i = 0; i < 10; i++) {
      const s = await signIn(ctx, { clientState: `c${i}` });
      statuses.push(s.callback.status);
      const res = await redeem(ctx, s);
      statuses.push(res.status);
      signedIn.push({ clientId: s.client.client_id, tokens: res.json() });
    }
    ctx.clock.t += 30_000;
    const refreshed = await Promise.all(signedIn.map((c) => refresh(ctx, c.tokens.refresh_token, c.clientId)));
    for (const r of refreshed) statuses.push(r.status);
    assert.ok(!statuses.includes(429), String(statuses));
    assert.deepEqual(refreshed.map((r) => r.status), Array(10).fill(200));
    assert.ok(!ctx.logs.some((l) => l.endsWith(" 429")), "no request in the whole run was limited");
  });
});

describe("logs hold method, path and status only", () => {
  beforeEach(async () => { ctx = await startServer(); });

  it("never logs a query string, a code, a state, a cookie or a token", async () => {
    const s = await signIn(ctx);
    const tokens = (await redeem(ctx, s)).json();
    await ctx.req("POST", "/mcp", { headers: { authorization: `Bearer ${tokens.access_token}` }, body: "{}" });
    await ctx.req("POST", "/mcp", { headers: { authorization: "Bearer bad" }, body: "{}" });
    await ctx.req("GET", "/nope/x");
    assert.ok(ctx.logs.length >= 8);
    for (const line of ctx.logs) assert.match(line, LOG_LINE);
    assert.ok(ctx.logs.includes('GET "/oauth/callback" 302'));
    assert.ok(ctx.logs.includes('POST "/token" 200'));
    assert.ok(ctx.logs.includes('POST "/mcp" 401'));
    assert.ok(ctx.logs.includes('GET "/nope/x" 404'), "a path no route matched is quoted too, as the gate logs it");
    const secrets = [s.code, s.approve.state, s.approve.nonce, s.approve.cookie.split("=")[1], tokens.access_token, tokens.refresh_token, s.consentId];
    for (const line of ctx.logs) for (const v of secrets) assert.ok(!line.includes(v));
  });
});

describe("a refused sign-in or a server error logs one line naming why, and nothing secret", () => {
  const SECRET = "client-secret-never-logged";

  /** Approve a sign-in, then send the callback for an Access code mapped to idToken (or to none). */
  async function refusedCallback(idTokenFor) {
    const c = (await registerClient(ctx)).json();
    const verifier = randomId();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(verifier));
    const a = await approve(ctx, consentId);
    const accessCode = `access-code-${randomId()}`;
    const idToken = idTokenFor ? idTokenFor(a.nonce) : null;
    if (idToken) ctx.codeToIdToken.set(accessCode, idToken);
    const res = await callback(ctx, a.state, accessCode, a.cookie);
    return { res, accessCode, idToken, verifier, a };
  }

  /** Every value that must never reach a log line. */
  const assertClean = (values) => {
    for (const line of ctx.logs) for (const v of values.filter(Boolean)) assert.ok(!line.includes(v), `${line} carries ${v}`);
  };

  it("a failing token exchange logs its reason; the line never carries the secret, the code or the verifier", async (t) => {
    let answer = 401;
    const tokenUrl = await localHttp(t, (req, res) => {
      const chunks = [];
      req.on("data", (d) => chunks.push(d));
      req.on("end", () => {
        // 200: echo the whole request body back as text, secret and code included.
        if (answer === 200) return res.writeHead(200, { "content-type": "text/plain" }).end(Buffer.concat(chunks));
        res.writeHead(answer).end();
      });
    });
    ctx = await startServer({ settings: { accessTokenUrl: `${tokenUrl}/token`, accessClientSecret: SECRET }, deps: { exchangeAccessCode: undefined } });
    const first = await refusedCallback(null);
    assert.equal(first.res.status, 502);
    assert.ok(ctx.logs.includes('GET /oauth/callback upstream: "access token exchange failed: 401"'), ctx.logs.join("\n"));
    answer = 200;
    const echoed = await refusedCallback(null);
    assert.equal(echoed.res.status, 502);
    assert.ok(ctx.logs.includes('GET /oauth/callback upstream: "access token response was not JSON"'), ctx.logs.join("\n"));
    assertClean([SECRET, first.accessCode, first.verifier, first.a.state, echoed.accessCode, echoed.verifier, echoed.a.state]);
  });

  it("an id_token that fails verification logs the reason; an email not on the list logs that, never the email or the token", async () => {
    ctx = await startServer();
    const wrongNonce = await refusedCallback(() => ctx.stub.mintIdToken({ nonce: "not-the-nonce" }));
    assert.equal(wrongNonce.res.status, 403);
    assert.ok(ctx.logs.includes('GET /oauth/callback upstream: "wrong nonce"'), ctx.logs.join("\n"));
    const wrongIssuer = await refusedCallback((nonce) => ctx.stub.mintIdToken({ nonce, iss: "https://other.example.com" }));
    assert.equal(wrongIssuer.res.status, 403);
    assert.ok(ctx.logs.includes('GET /oauth/callback upstream: "wrong issuer"'), ctx.logs.join("\n"));
    const stranger = await refusedCallback((nonce) => ctx.stub.mintIdToken({ nonce, email: "stranger@example.com" }));
    assert.equal(stranger.res.status, 403);
    assert.ok(ctx.logs.includes('GET /oauth/callback refused: "email not on BRIDGE_ALLOWED_EMAILS"'), ctx.logs.join("\n"));
    assertClean(["stranger@example.com", "operator@example.com", ...[wrongNonce, wrongIssuer, stranger].flatMap((r) => [r.idToken, r.accessCode, r.a.state])]);
  });

  it("an unknown state, a missing cookie and a missing code each log why", async () => {
    ctx = await startServer();
    await callback(ctx, "unknown", "x", undefined);
    assert.ok(ctx.logs.includes('GET /oauth/callback refused: "unknown or expired state"'), ctx.logs.join("\n"));
    const c = (await registerClient(ctx)).json();
    const { consentId } = await openConsent(ctx, c.client_id, s256Challenge(randomId()));
    const a = await approve(ctx, consentId);
    assert.equal((await callback(ctx, a.state, "x", undefined)).status, 403);
    assert.ok(ctx.logs.includes('GET /oauth/callback refused: "not approved in this browser"'), ctx.logs.join("\n"));
    const b = await approve(ctx, (await openConsent(ctx, c.client_id, s256Challenge(randomId()))).consentId);
    assert.equal((await ctx.req("GET", `/oauth/callback?state=${b.state}`, { headers: { cookie: b.cookie } })).status, 400);
    assert.ok(ctx.logs.includes('GET /oauth/callback refused: "no code: the upstream sign-in returned none"'), ctx.logs.join("\n"));
  });

  it("a 500 logs the error's name and code, never its message", async () => {
    ctx = await startServer();
    const s = await signIn(ctx);
    const rt = (await redeem(ctx, s)).json().refresh_token;
    ctx.store.oauthRefreshRotate = (tokenHash) => {
      const e = new Error(`database is locked near ${tokenHash}`);
      Object.assign(e, { code: "ERR_SQLITE_ERROR", errcode: 5 });
      throw e;
    };
    assert.equal((await refresh(ctx, rt, s.client.client_id)).status, 500);
    const line = ctx.logs.find((l) => l.includes(" error: "));
    assert.ok(line, ctx.logs.join("\n"));
    assert.match(line, /^POST \S*\/token\S* error: \{"name":"Error","code":"ERR_SQLITE_ERROR","errcode":5\}$/);
    assert.doesNotMatch(line, /locked|near/);
  });
});
