// The front's OAuth 2.1 authorization server, on plain node:http. Cloudflare Access (an Access
// for SaaS OIDC app) is only the upstream human login: this server issues the tokens the AI app
// uses, after Access has signed the person in and the operator has approved the sign-in on the
// consent page in the same browser.
//
// Paths: the two discovery documents, /register, /authorize (GET shows the consent page, POST
// is the Approve or Deny form), /oauth/callback, /token and /mcp (the bearer check, then the
// MCP handler the caller supplies). Every address is derived from the configured public
// origin, never from the request's Host header.
//
// Logs hold method, path and status, plus one line for each refused sign-in (its reason) and
// each 500 (the error's name and code). No log line or response carries a token, a hash, a
// key or an email, and no response carries the reason a check failed.
import http from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { s256Challenge, verifyPkce } from "./pkce.mjs";
import { createIdTokenVerifier, signAccessToken, verifyAccessToken } from "./jwt.mjs";
import { sha256Hex, refreshTokenHash } from "./hash.mjs";
import { createAccessCodeExchange } from "./accessExchange.mjs";
import { readBody, parseForm, parseCookies, BodyTooLarge, FormError } from "./http.mjs";
import { RateLimiter } from "./rateLimit.mjs";
import { isSafeRedirectUri } from "../config.mjs";
import { LAST_USED_WRITE_INTERVAL_MS } from "../store.mjs";

/** How long a sign-in waits between /authorize and /oauth/callback (an emailed code on a phone outran 10 minutes). */
export const PENDING_AUTHORIZATION_TTL_MS = 30 * 60_000;
export const ACCESS_TOKEN_TTL_SECONDS = 3600;
/** The absolute lifetime of a grant, carried unchanged across refresh rotations. */
export const REFRESH_GRANT_TTL_MS = 30 * 24 * 3_600_000;
export const AUTH_CODE_TTL_MS = 60_000;
/** At most this many clients registered and never signed in; completed clients never count. */
export const UNCLAIMED_CLIENT_CAP = 20;
/** An unclaimed client is swept this long after it registered, unless a live code, or a live sign-in opened in its first hour, holds it. */
export const UNCLAIMED_CLIENT_TTL_MS = 3_600_000;

// Rate limits: one fixed-window bucket per route and per socket address. No client-set
// header (X-Forwarded-For and the like) is ever trusted for the address. Behind the gate
// every caller arrives from 127.0.0.1, so each route is ONE bucket shared by everyone: a
// backstop against a flood, not per-caller protection. Real per-IP limits belong at the
// edge (the relay).
//
// Sizing. The window is one minute and fixed, so a burst that fills a bucket locks that
// route out until its window ends: at most one minute after the burst. A flood that keeps
// going holds the route for as long as it lasts; only the edge stops that. The sign-in
// routes and the refresh grant have separate buckets (/token is split by grant_type), so a
// flood of refreshes never blocks a sign-in and a flood of sign-ins never blocks a refresh.
// The values sit well above normal use: a sign-in costs one /register, two /authorize (the
// page and the form), one callback and one code grant, so 30 sign-ins a minute fit; a
// signed-in app refreshes about once an hour, so ten apps refreshing in the same minute use
// 10 of the refresh grant's 120, leaving room for grace retries. /register stays above the
// 20-client cap, so the cap, not the limiter, answers the 21st unclaimed registration.
export const RATE_LIMIT_WINDOW_MS = 60_000;
/** Requests allowed per window, per bucket and socket address. */
export const RATE_LIMITS = Object.freeze({
  "/register": 30,
  "/authorize": 60,
  "/oauth/callback": 30,
  "/token authorization_code": 30,
  "/token refresh_token": 120,
});

const MCP_SCOPE = "mcp";
const MAX_CLIENT_NAME_LEN = 200;
const MAX_REDIRECT_URI_LEN = 500;
// __Host-: a browser keeps the cookie only when it is Secure, has Path=/ and no Domain, so a
// page on a sibling subdomain cannot plant one (cookie tossing). The callback reads only
// this name.
const CONSENT_COOKIE_PREFIX = "__Host-bridge_consent_";
const CONSENT_COOKIE_ATTRS = "HttpOnly; Secure; SameSite=Lax; Path=/";
const UPSTREAM_SECRET_ENV = "BRIDGE_ACCESS_CLIENT_SECRET";

/** @param {number} [bytes] */
function defaultRandomId(bytes = 32) {
  return randomBytes(bytes).toString("base64url");
}

/** @param {string} s */
function esc(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
}

/** @param {string} a @param {string} b */
function hexEqual(a, b) {
  const x = Buffer.from(a, "hex");
  const y = Buffer.from(b, "hex");
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
}

/** @param {import("node:http").IncomingMessage} req */
function mediaType(req) {
  return String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
}

/**
 * @param {import("node:http").ServerResponse} res
 * @param {number} status
 * @param {unknown} body
 * @param {Record<string, string>} [headers]
 */
function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
  res.end(JSON.stringify(body));
}

/** @param {import("node:http").ServerResponse} res @param {URL} location */
function redirect(res, location) {
  res.writeHead(302, { location: location.toString(), "cache-control": "no-store" });
  res.end();
}

/** @param {string} clientName @param {string} redirectHost @param {string} consentId */
function consentPage(clientName, redirectHost, consentId) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Approve this sign-in?</title>
<style>
body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5;color:#222}
.warn{border-left:4px solid #b45309;padding:.5rem 1rem;background:#fffbeb}
button{font-size:1rem;padding:.5rem 1.25rem;margin-right:.5rem}
</style>
</head>
<body>
<main>
<h1>Approve this sign-in?</h1>
<p><strong>${esc(clientName || "An app with no name")}</strong> asks to use your MCP server through this bridge.</p>
<p>If you approve and then sign in, the app's address <strong>${esc(redirectHost)}</strong> receives the sign-in.</p>
<p class="warn">Do not approve unless you started this yourself a moment ago: only approve a sign-in you just started. A link someone sent you can show this same page.</p>
<form method="post" action="/authorize">
<input type="hidden" name="consent_id" value="${esc(consentId)}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
</main>
</body>
</html>
`;
}

/**
 * Reads a form body; null when the request is not a form.
 * @param {import("node:http").IncomingMessage} req
 */
async function readForm(req) {
  if (mediaType(req) !== "application/x-www-form-urlencoded") return null;
  return parseForm(await readBody(req));
}

/**
 * The value of a query parameter given at most once; null when it is repeated.
 * @param {URLSearchParams} q @param {string} name
 */
function single(q, name) {
  const all = q.getAll(name);
  return all.length > 1 ? null : (all[0] ?? "");
}

/**
 * @typedef {object} AuthServerDeps
 * @property {import("../config.mjs").Settings} settings
 * @property {import("../store.mjs").OAuthStore} store
 * @property {(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse, identity: {clientId: string, email: string, allowedTools: string[]}) => unknown} mcpHandler
 *   Runs for POST /mcp after a valid bearer token from an approved client with a live grant;
 *   allowedTools is that client's tool list as the store holds it now.
 * @property {(p: {code: string, codeVerifier: string, redirectUri: string}) => Promise<import("./types.mjs").AccessTokenExchangeResult>} [exchangeAccessCode]
 * @property {(idToken: string, nonce: string) => Promise<{ok: true, email: string} | {ok: false, reason: string}>} [verifyIdToken]
 * @property {() => Date} [now]
 * @property {(bytes?: number) => string} [randomId]
 * @property {(line: string) => void} [log]
 */

/**
 * @param {AuthServerDeps} deps
 * @returns {import("node:http").Server}
 */
export function createAuthServer(deps) {
  const { settings, store, mcpHandler } = deps;
  if (typeof mcpHandler !== "function") throw new Error("createAuthServer needs an mcpHandler");
  const now = deps.now ?? (() => new Date());
  const randomId = deps.randomId ?? defaultRandomId;
  const log = deps.log ?? ((line) => process.stdout.write(`${line}\n`));
  const exchangeAccessCode = deps.exchangeAccessCode ?? createAccessCodeExchange({
    tokenUrl: settings.accessTokenUrl,
    clientId: settings.accessClientId,
    clientSecret: settings.accessClientSecret,
    secretEnvName: UPSTREAM_SECRET_ENV,
  });
  const verifyIdToken = deps.verifyIdToken ?? createIdTokenVerifier({
    issuer: settings.accessIssuer,
    audience: settings.accessClientId,
    jwksUrl: settings.accessJwksUrl,
  });

  const origin = settings.publicOrigin;
  const audience = `${origin}/mcp`;
  const metadataUrl = `${origin}/.well-known/oauth-protected-resource`;
  const callbackUrl = `${origin}/oauth/callback`;
  const key = settings.signingKey;

  // ---- One function per store or token call, so each rule has one call site --------------

  // A replayed code revokes the grant its first use issued (RFC 6749 section 4.1.2), in the store.
  /** @param {string} code @param {string} nowIso @param {string} grantId */
  const consumeCode = (code, nowIso, grantId) => store.oauthCodesConsume(sha256Hex(code), nowIso, grantId);

  /** @param {string} refreshToken */
  const refreshHash = (refreshToken) => refreshTokenHash(key, refreshToken);

  /** @param {string} presented @param {string} successor @param {string} clientId @param {string} nowIso */
  const rotateRefresh = (presented, successor, clientId, nowIso) =>
    store.oauthRefreshRotate(refreshHash(presented), clientId, nowIso, { newTokenHash: refreshHash(successor), createdAt: nowIso });

  /** @param {string} clientId @param {string} email @param {string} grantId @param {number} ttlSeconds @param {Date} at */
  const issueAccessToken = (clientId, email, grantId, ttlSeconds, at) =>
    signAccessToken({ clientId, email, grantId, key, ttlSeconds, issuer: origin, audience, now: at });

  /** @param {string} token @param {Date} at */
  const verifyBearer = (token, at) => verifyAccessToken(token, { key, issuer: origin, audience, now: at });

  /** @param {string} idToken @param {string} nonce */
  const verifyIdentity = (idToken, nonce) => verifyIdToken(idToken, nonce);

  /** @param {string} grantId @param {string} nowIso */
  const revokeGrant = (grantId, nowIso) => store.oauthRefreshRevokeGrant(grantId, nowIso);

  // Compared without case: Access may normalise an address's case differently from the list.
  /** @param {string} email */
  const emailAllowed = (email) => settings.allowedEmails.some((e) => e.toLowerCase() === email.toLowerCase());

  // ---- Routes ------------------------------------------------------------------------------

  /** @typedef {(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse, query: URLSearchParams) => unknown} Handler */

  /** @type {Handler} */
  function protectedResource(_req, res) {
    sendJson(res, 200, {
      resource: audience,
      authorization_servers: [origin],
      // Muse refuses to register without a scope list; tool access is set per client, never by this string.
      scopes_supported: [MCP_SCOPE],
      bearer_methods_supported: ["header"],
    });
  }

  /** @type {Handler} */
  function authorizationServer(_req, res) {
    sendJson(res, 200, {
      issuer: origin,
      authorization_endpoint: `${origin}/authorize`,
      token_endpoint: `${origin}/token`,
      registration_endpoint: `${origin}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: [MCP_SCOPE],
    });
  }

  /** @type {Handler} Dynamic client registration (RFC 7591), public clients only. */
  async function register(req, res) {
    if (mediaType(req) !== "application/json") return sendJson(res, 415, { error: "invalid_client_metadata", error_description: "send application/json" });
    const text = await readBody(req);
    /** @type {unknown} */
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "the body is not JSON" });
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "the body must be a JSON object" });
    }
    const body = /** @type {Record<string, unknown>} */ (parsed);
    if (body.token_endpoint_auth_method !== undefined && body.token_endpoint_auth_method !== "none") {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "only token_endpoint_auth_method \"none\" (public clients) is accepted" });
    }
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || !redirectUris.every((u) => typeof u === "string" && u.length <= MAX_REDIRECT_URI_LEN)) {
      return sendJson(res, 400, { error: "invalid_redirect_uri", error_description: "redirect_uris must be a non-empty array of strings" });
    }
    // Checked here as well as at start: the server can be built from settings that never
    // went through loadSettings.
    if (!redirectUris.every(isSafeRedirectUri)) {
      return sendJson(res, 400, { error: "invalid_redirect_uri", error_description: "a redirect_uri must be https, or http only on localhost, 127.0.0.1 or [::1]" });
    }
    if (!redirectUris.every((u) => settings.redirectUris.includes(u))) {
      return sendJson(res, 400, { error: "invalid_redirect_uri", error_description: "every redirect_uri must exactly match the allowlist" });
    }
    const clientName = typeof body.client_name === "string" ? body.client_name : "";
    if (clientName.length > MAX_CLIENT_NAME_LEN) {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "client_name is too long" });
    }
    // The sweep, the count, an eviction at the cap and the insert are one transaction in the
    // store, so two processes registering at once cannot pass the cap.
    const clientId = randomId(16);
    const client = { clientId, clientName, redirectUris, createdAt: now().toISOString(), firstCompletedAt: null };
    if (!store.oauthClientsRegister(client, UNCLAIMED_CLIENT_TTL_MS, UNCLAIMED_CLIENT_CAP)) {
      return sendJson(res, 429, {
        error: "temporarily_unavailable",
        error_description: `${UNCLAIMED_CLIENT_CAP} apps are registered and not yet signed in, and every one has a sign-in under way; try again in a few minutes`,
      });
    }
    return sendJson(res, 201, { client_id: clientId, client_name: clientName, redirect_uris: redirectUris, token_endpoint_auth_method: "none" });
  }

  /** @type {Handler} Validates the request, stores a pending sign-in and shows the consent page. */
  function authorizeGet(_req, res, q) {
    const names = ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "resource"];
    /** @type {Record<string, string>} */
    const p = {};
    for (const n of names) {
      const v = single(q, n);
      if (v === null) return sendJson(res, 400, { error: "invalid_request", error_description: `${n} is given more than once` });
      p[n] = v;
    }
    // RFC 8707: the only resource this server issues for is its own /mcp. The one asked for
    // ("" when none) is bound to the code, and /token must present the same.
    if (q.has("resource") && p.resource !== audience) {
      return sendJson(res, 400, { error: "invalid_target", error_description: `resource must be ${audience}` });
    }
    // Every failure here is answered directly, never redirected: the redirect_uri is not
    // trusted until it has matched the registered client and the allowlist.
    if (p.response_type !== "code") return sendJson(res, 400, { error: "unsupported_response_type" });
    if (!p.state) return sendJson(res, 400, { error: "invalid_request", error_description: "state is required" });
    if (p.code_challenge_method !== "S256" || !p.code_challenge) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "code_challenge_method must be S256, with a challenge" });
    }
    // An S256 challenge is a SHA-256 digest in unpadded base64url: exactly 43 characters.
    if (!/^[A-Za-z0-9_-]{43}$/.test(p.code_challenge)) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "code_challenge must be 43 base64url characters" });
    }
    const client = store.oauthClientsGet(p.client_id);
    if (!client) return sendJson(res, 400, { error: "invalid_client" });
    if (!client.redirectUris.includes(p.redirect_uri) || !settings.redirectUris.includes(p.redirect_uri)) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "redirect_uri is not registered for this client" });
    }

    const at = now();
    const consentId = randomId();
    store.oauthPendingAdd({
      state: randomId(),
      consentId,
      clientId: client.clientId,
      redirectUri: p.redirect_uri,
      clientState: p.state,
      codeChallenge: p.code_challenge,
      resource: p.resource,
      nonce: randomId(),
      codeVerifier: randomId(),
      createdAt: at.toISOString(),
      expiresAt: new Date(at.getTime() + PENDING_AUTHORIZATION_TTL_MS).toISOString(),
    });
    // No Referrer-Policy: no-referrer here, or browsers send Origin: null on the form POST and
    // the Origin check below would refuse every honest Approve.
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": "frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    });
    res.end(consentPage(client.clientName, new URL(p.redirect_uri).host, consentId));
  }

  /** @type {Handler} The consent form: Approve binds the sign-in to this browser, Deny ends it. */
  async function authorizePost(req, res) {
    if (req.headers.origin !== origin) {
      return sendJson(res, 403, { error: "access_denied", error_description: "the decision must come from this server's own consent page" });
    }
    const form = await readForm(req);
    if (!form) return sendJson(res, 400, { error: "invalid_request", error_description: "send the consent form" });
    const decision = form.decision;
    if (decision !== "approve" && decision !== "deny") return sendJson(res, 400, { error: "invalid_request", error_description: "unknown decision" });
    const nowIso = now().toISOString();
    const consentId = form.consent_id ?? "";
    const pending = consentId ? store.oauthPendingGetByConsent(consentId, nowIso) : null;
    if (!pending) return sendJson(res, 400, { error: "invalid_request", error_description: "unknown or expired sign-in" });

    if (decision === "deny") {
      store.oauthPendingConsume(pending.state, nowIso);
      const dest = new URL(pending.redirectUri);
      dest.searchParams.set("error", "access_denied");
      dest.searchParams.set("state", pending.clientState);
      return redirect(res, dest);
    }

    const cookie = randomId();
    if (!store.oauthPendingApprove(consentId, sha256Hex(cookie), nowIso)) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "this sign-in was already approved or has expired" });
    }
    const upstream = new URL(settings.accessAuthorizeUrl);
    upstream.searchParams.set("response_type", "code");
    upstream.searchParams.set("client_id", settings.accessClientId);
    upstream.searchParams.set("redirect_uri", callbackUrl);
    upstream.searchParams.set("scope", "openid email");
    upstream.searchParams.set("state", pending.state);
    upstream.searchParams.set("nonce", pending.nonce);
    upstream.searchParams.set("code_challenge", s256Challenge(pending.codeVerifier));
    upstream.searchParams.set("code_challenge_method", "S256");
    res.setHeader("set-cookie", `${CONSENT_COOKIE_PREFIX}${consentId}=${cookie}; ${CONSENT_COOKIE_ATTRS}; Max-Age=${PENDING_AUTHORIZATION_TTL_MS / 1000}`);
    return redirect(res, upstream);
  }

  // One log line per refused sign-in, so a misconfigured Access app is diagnosable. Every
  // reason is fixed text, a status, or an error's message with the secret redacted
  // (accessExchange.mjs); none carries a code, a token or an email. JSON.stringify keeps
  // caller-chosen text (an id_token's alg) on one line.
  /** @param {"upstream" | "refused"} kind @param {string} reason */
  const logRefusal = (kind, reason) => log(`GET /oauth/callback ${kind}: ${JSON.stringify(reason)}`);

  /** @type {Handler} Access sends the person back here; the approving browser's cookie must match. */
  async function oauthCallback(req, res, query) {
    const state = single(query, "state");
    const code = single(query, "code");
    const at = now();
    const nowIso = at.toISOString();
    const pending = state ? store.oauthPendingConsume(state, nowIso) : null;
    if (!pending) {
      logRefusal("refused", "unknown or expired state");
      return sendJson(res, 400, { error: "invalid_request", error_description: "unknown or expired state" });
    }

    const cookieName = `${CONSENT_COOKIE_PREFIX}${pending.consentId}`;
    res.setHeader("set-cookie", `${cookieName}=; ${CONSENT_COOKIE_ATTRS}; Max-Age=0`);
    const presented = parseCookies(req.headers.cookie).get(cookieName);
    if (!pending.consentCookieHash || !presented || !hexEqual(sha256Hex(presented), pending.consentCookieHash)) {
      logRefusal("refused", "not approved in this browser");
      return sendJson(res, 403, { error: "access_denied", error_description: "this sign-in was not approved in this browser" });
    }
    if (!code) {
      logRefusal("refused", "no code: the upstream sign-in returned none");
      return sendJson(res, 400, { error: "invalid_request", error_description: "code is required" });
    }

    const exchanged = await exchangeAccessCode({ code, codeVerifier: pending.codeVerifier, redirectUri: callbackUrl });
    if (!exchanged.ok) {
      logRefusal("upstream", exchanged.reason);
      return sendJson(res, 502, { error: "server_error", error_description: "the upstream sign-in could not be completed" });
    }
    const verified = await verifyIdentity(exchanged.idToken, pending.nonce);
    if (!verified.ok) {
      logRefusal("upstream", verified.reason);
      return sendJson(res, 403, { error: "access_denied", error_description: "the upstream sign-in could not be verified" });
    }
    if (!emailAllowed(verified.email)) {
      logRefusal("refused", "email not on BRIDGE_ALLOWED_EMAILS");
      return sendJson(res, 403, { error: "access_denied", error_description: "this email is not allowed" });
    }

    const ourCode = randomId();
    store.oauthCodesAdd({
      codeHash: sha256Hex(ourCode),
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      codeChallenge: pending.codeChallenge,
      resource: pending.resource,
      email: verified.email,
      createdAt: nowIso,
      expiresAt: new Date(at.getTime() + AUTH_CODE_TTL_MS).toISOString(),
      usedAt: null,
    });
    // Only now, with the code written, does the consumed pending row go: until this point it
    // kept the client safe from a sweep run while we waited on the upstream.
    store.oauthPendingDelete(pending.state);
    const dest = new URL(pending.redirectUri);
    dest.searchParams.set("code", ourCode);
    dest.searchParams.set("state", pending.clientState);
    return redirect(res, dest);
  }

  /**
   * @param {import("node:http").ServerResponse} res
   * @param {{clientId: string, email: string, grantId: string, refreshToken: string, grantExpiresAt: string, at: Date}} t
   */
  function sendTokens(res, { clientId, email, grantId, refreshToken, grantExpiresAt, at }) {
    // Counts down to the grant's absolute expiry; a rotation never moves it later, and the
    // access token never outlives it (its exp is iat plus this, so at most the grant's end).
    const grantSecondsLeft = Math.max(0, Math.floor((Date.parse(grantExpiresAt) - at.getTime()) / 1000));
    const accessTtl = Math.min(ACCESS_TOKEN_TTL_SECONDS, grantSecondsLeft);
    sendJson(res, 200, {
      access_token: issueAccessToken(clientId, email, grantId, accessTtl, at),
      token_type: "Bearer",
      expires_in: accessTtl,
      refresh_token: refreshToken,
      refresh_token_expires_in: grantSecondsLeft,
    }, { pragma: "no-cache" });
  }

  /** @type {Handler} */
  async function token(req, res) {
    const form = await readForm(req);
    // The code grant finishes a sign-in; everything else spends the refresh bucket.
    if (overLimit(req, res, form?.grant_type === "authorization_code" ? "/token authorization_code" : "/token refresh_token")) return;
    if (!form) return sendJson(res, 400, { error: "invalid_request", error_description: "send application/x-www-form-urlencoded" });
    const at = now();
    const nowIso = at.toISOString();
    store.oauthRefreshSweepExpired(nowIso);

    if (form.grant_type === "authorization_code") {
      const { code = "", redirect_uri: redirectUri = "", client_id: clientId = "", code_verifier: codeVerifier = "", resource = "" } = form;
      if (!code || !redirectUri || !clientId || !codeVerifier) return sendJson(res, 400, { error: "invalid_request" });
      // Consumed first and checked after: a code that fails any check, an unknown client
      // included, stays spent. The grant id is made before the consume so a later replay of
      // this code can revoke the grant.
      const grantId = randomId();
      const auth = consumeCode(code, nowIso, grantId);
      if (!auth || auth.clientId !== clientId || !store.oauthClientsGet(clientId) || auth.redirectUri !== redirectUri || auth.resource !== resource || !verifyPkce(codeVerifier, auth.codeChallenge)) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      store.oauthClientsMarkCompleted(clientId, nowIso);
      const grantExpiresAt = new Date(at.getTime() + REFRESH_GRANT_TTL_MS).toISOString();
      const refreshToken = randomId();
      store.oauthRefreshAdd({
        tokenHash: refreshHash(refreshToken), grantId, clientId, email: auth.email,
        createdAt: nowIso, grantExpiresAt, usedAt: null, revokedAt: null,
      });
      return sendTokens(res, { clientId, email: auth.email, grantId, refreshToken, grantExpiresAt, at });
    }

    if (form.grant_type === "refresh_token") {
      const { refresh_token: presented = "", client_id: clientId = "" } = form;
      // Bound to the client it was issued to: a leaked refresh token alone is not enough.
      if (!presented || !clientId) return sendJson(res, 400, { error: "invalid_request" });
      const successor = randomId();
      const rotated = rotateRefresh(presented, successor, clientId, nowIso);
      if (!rotated) return sendJson(res, 400, { error: "invalid_grant" });
      // An email removed from the list since sign-in ends the grant at its next refresh, and so
      // does a client deleted since (a revoke can land between a code redemption's client
      // check and its refresh-token insert).
      if (!emailAllowed(rotated.email) || !store.oauthClientsGet(rotated.clientId)) {
        revokeGrant(rotated.grantId, nowIso);
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      return sendTokens(res, { clientId: rotated.clientId, email: rotated.email, grantId: rotated.grantId, refreshToken: successor, grantExpiresAt: rotated.grantExpiresAt, at });
    }

    return sendJson(res, 400, { error: "unsupported_grant_type" });
  }

  /**
   * @type {Handler} The bearer check; clients find the sign-in from the WWW-Authenticate header.
   * A good token from a client the operator has not approved is 403, not 401: signing in again
   * would not help, and the JSON-RPC error tells the app why.
   */
  function mcp(req, res) {
    const header = req.headers.authorization;
    // The scheme name is case-insensitive (RFC 7235).
    const bearer = typeof header === "string" && /^Bearer /i.test(header) ? header.slice(7).trim() : "";
    if (!bearer) {
      return sendJson(res, 401, { error: "access token required" }, { "www-authenticate": `Bearer resource_metadata="${metadataUrl}"` });
    }
    const at = now();
    const result = verifyBearer(bearer, at);
    // Every call re-checks the allowed emails and the store, so an email taken off the list, a
    // removed or unapproved client, or a revoked grant (a replayed code, a refresh reuse) stops
    // its access tokens now, not when they expire.
    const client = result.ok ? store.oauthClientsGet(result.claims.clientId) : null;
    if (!result.ok || !emailAllowed(result.claims.email) || !client || !store.oauthGrantIsLive(result.claims.gid, result.claims.clientId, at.toISOString())) {
      return sendJson(res, 401, { error: "invalid_token" }, { "www-authenticate": `Bearer resource_metadata="${metadataUrl}", error="invalid_token"` });
    }
    if (!client.approved) {
      return sendJson(res, 403, { jsonrpc: "2.0", id: null, error: { code: -32001, message: "this client is not approved yet; ask the operator of this server to approve it" } });
    }
    recordUse(client, at);
    return mcpHandler(req, res, { clientId: result.claims.clientId, email: result.claims.email, allowedTools: client.allowedTools ?? [] });
  }

  // The client's last use, bookkeeping only. A write is tried only when the row /mcp just read
  // is a minute old or more: even an UPDATE that matches nothing takes SQLite's write lock,
  // and waiting on it blocks this process for up to the busy timeout. The store's guarded
  // WHERE still decides between two racing calls. A failed write (another process held the
  // lock past the busy timeout) skips this one record and never fails the call; its log line
  // carries no error text.
  /** @param {import("./types.mjs").OAuthClient} client @param {Date} at */
  function recordUse(client, at) {
    const last = client.lastUsedAt == null ? -Infinity : Date.parse(client.lastUsedAt);
    if (at.getTime() - last < LAST_USED_WRITE_INTERVAL_MS) return;
    try {
      store.oauthClientsMarkUsed(client.clientId, at.toISOString());
    } catch {
      log("POST /mcp last-used not recorded");
    }
  }

  /** @type {Record<string, Record<string, Handler>>} */
  const routes = {
    "/.well-known/oauth-protected-resource": { GET: protectedResource },
    "/.well-known/oauth-authorization-server": { GET: authorizationServer },
    "/register": { POST: register },
    "/authorize": { GET: authorizeGet, POST: authorizePost },
    "/oauth/callback": { GET: oauthCallback },
    "/token": { POST: token },
    // POST only (v1): GET (a server-to-client stream) and DELETE (ending a session) are 405
    // here, before the token check, so no body of theirs ever reaches the forwarder.
    "/mcp": { POST: mcp },
  };

  /** @type {Record<string, RateLimiter>} */
  const limiters = Object.fromEntries(Object.entries(RATE_LIMITS).map(([bucket, max]) => [bucket, new RateLimiter({ windowMs: RATE_LIMIT_WINDOW_MS, max })]));

  /**
   * Counts one request against a bucket, keyed on the socket address (behind the gate that
   * is always 127.0.0.1: one bucket for everyone, see RATE_LIMITS). Answers 429 and returns
   * true when the bucket is full.
   * @param {import("node:http").IncomingMessage} req @param {import("node:http").ServerResponse} res @param {string} bucket
   */
  function overLimit(req, res, bucket) {
    if (limiters[bucket].check(req.socket.remoteAddress ?? "", now().getTime())) return false;
    sendJson(res, 429, { error: "rate_limited", error_description: "too many requests to this address in the last minute; try again shortly" }, { "retry-after": String(RATE_LIMIT_WINDOW_MS / 1000) });
    return true;
  }

  return http.createServer((req, res) => {
    // Routing is on the RAW path, the query cut off, nothing decoded or normalised (the
    // gate's rule): `/x/../mcp` or `//evil/mcp` is not /mcp. Only origin-form is served.
    const target = req.url ?? "";
    const method = req.method ?? "GET";
    if (!target.startsWith("/")) {
      res.on("finish", () => log(`${method} - ${res.statusCode}`));
      return sendJson(res, 400, { error: "invalid_request", error_description: "the request target must be a path" });
    }
    const q = target.indexOf("?");
    const path = q === -1 ? target : target.slice(0, q);
    const query = new URLSearchParams(q === -1 ? "" : target.slice(q + 1));
    // Quoted, as the gate logs it: a path the router never matched is caller text.
    const loggedPath = JSON.stringify(path);
    res.on("finish", () => log(`${method} ${loggedPath} ${res.statusCode}`));
    const route = Object.hasOwn(routes, path) ? routes[path] : null;
    if (!route) return sendJson(res, 404, { error: "not_found" });
    const handler = Object.hasOwn(route, method) ? route[method] : null;
    if (!handler) return sendJson(res, 405, { error: "method_not_allowed" }, { allow: Object.keys(route).join(", ") });
    // "/token" is not a bucket: it picks one by grant_type once its form is read (a body
    // too large or malformed is refused before that, uncounted, and touches no store).
    if (Object.hasOwn(limiters, path) && overLimit(req, res, path)) return;
    Promise.resolve()
      .then(() => handler(req, res, query))
      .catch((e) => {
        if (res.headersSent) return res.destroy();
        if (e instanceof BodyTooLarge) return sendJson(res, 413, { error: "invalid_request", error_description: "request body too large" }, { connection: "close" });
        if (e instanceof FormError) return sendJson(res, 400, { error: "invalid_request", error_description: "malformed form body" });
        // Never the error's message, in the answer or the log: a store error can carry a hash.
        // Its name and code (an SQLite error's errcode) say what failed without that.
        const err = /** @type {{name?: unknown, code?: unknown, errcode?: unknown}} */ (Object(e));
        log(`${method} ${loggedPath} error: ${JSON.stringify({ name: err.name, code: err.code, errcode: err.errcode })}`);
        return sendJson(res, 500, { error: "server_error" });
      });
  });
}
