// Two distinct JWT uses for the sign-in server:
//
// 1. Verifying the Access OIDC app's id_token (RS256, keys published as a JWKS): checked
//    for issuer, audience (the app's client id), nonce, expiry and, for a multi-audience
//    token, azp.
// 2. Signing and verifying this server's OWN access tokens (HS256). There is no second
//    party to hand a public key to, so a symmetric key is the point: rotating it
//    invalidates every outstanding token at once. The tokens carry iss and aud and both
//    are verified on every call.
//
// Never log a raw token, an id_token, or the signing key.
import { createPublicKey, createHmac, timingSafeEqual, verify as verifyRs256 } from "node:crypto";
import { MIN_KEY_BYTES } from "./signingKey.mjs";
import { subkey } from "./hash.mjs";

/** @typedef {(url: string, init: {redirect: "error", signal: AbortSignal}) => Promise<{ok: boolean, status: number, json(): Promise<unknown>}>} FetchLike */

// How long one outbound fetch (the JWKS here, the token exchange in accessExchange) may take.
export const FETCH_TIMEOUT_MS = 10_000;

/** @param {string} s */
function fromB64url(s) {
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}
/** @param {Buffer} buf */
function toB64url(buf) {
  return buf.toString("base64url");
}
/** @param {string} seg */
function decodeSegment(seg) {
  return JSON.parse(fromB64url(seg).toString("utf8"));
}
/** @param {unknown} v @returns {v is string} */
function nonEmpty(v) {
  return typeof v === "string" && v !== "";
}

// ---- id_token (RS256, JWKS) -------------------------------------------

/**
 * @typedef {object} IdTokenConfig
 * @property {string} issuer
 * @property {string} audience The Access OIDC app's client id.
 * @property {string} jwksUrl
 * @property {number} [timeoutMs] defaults to FETCH_TIMEOUT_MS
 */

/**
 * @param {IdTokenConfig} config
 * @param {FetchLike} [fetchImpl]
 */
export function createIdTokenVerifier(config, fetchImpl = /** @type {FetchLike} */ (/** @type {unknown} */ (fetch))) {
  /** @type {{jwks: {keys: {kid: string, kty: string, n: string, e: string}[]}, at: number} | null} */
  let cache = null;
  const JWKS_TTL_MS = 10 * 60_000;

  /** @param {boolean} force */
  async function loadJwks(force) {
    if (!force && cache && Date.now() - cache.at < JWKS_TTL_MS) return cache.jwks;
    // A redirect is refused (the JWKS address is configured exactly) and a hang is cut off.
    const res = await fetchImpl(config.jwksUrl, { redirect: "error", signal: AbortSignal.timeout(config.timeoutMs ?? FETCH_TIMEOUT_MS) });
    if (!res.ok) throw new Error(String(res.status));
    /** @type {NonNullable<typeof cache>["jwks"]} */
    let jwks;
    try {
      jwks = /** @type {typeof jwks} */ (await res.json());
    } catch (e) {
      // Node's parse error quotes the start of the body, so a non-JSON answer gets fixed text.
      if (e instanceof SyntaxError) throw new Error("response was not JSON");
      throw e;
    }
    cache = { jwks, at: Date.now() };
    return jwks;
  }

  /** @param {string} kid */
  async function findKey(kid) {
    const cached = await loadJwks(false);
    const hit = cached.keys.find((k) => k.kid === kid);
    if (hit) return hit;
    const fresh = await loadJwks(true);
    return fresh.keys.find((k) => k.kid === kid) ?? null;
  }

  /**
   * @param {string} idToken
   * @param {string} expectedNonce
   * @param {Date} [now]
   * @returns {Promise<{ok: true, email: string, claims: Record<string, unknown>} | {ok: false, reason: string}>}
   */
  return async function verify(idToken, expectedNonce, now = new Date()) {
    if (typeof idToken !== "string") return { ok: false, reason: "malformed id_token" };
    const parts = idToken.split(".");
    if (parts.length !== 3) return { ok: false, reason: "malformed id_token" };
    const [headerSeg, payloadSeg, sigSeg] = parts;
    let header;
    let payload;
    try {
      header = decodeSegment(headerSeg);
      payload = decodeSegment(payloadSeg);
    } catch {
      return { ok: false, reason: "malformed id_token" };
    }
    if (!header || typeof header !== "object" || !payload || typeof payload !== "object") return { ok: false, reason: "malformed id_token" };
    if (header.alg !== "RS256") return { ok: false, reason: `unsupported alg: ${header.alg ?? "none"}` };
    if (!header.kid) return { ok: false, reason: "missing kid" };
    let jwk;
    try {
      jwk = await findKey(header.kid);
    } catch (e) {
      return { ok: false, reason: `jwks fetch failed: ${e instanceof Error ? e.message : String(e)}` };
    }
    if (!jwk) return { ok: false, reason: "unknown key id" };
    let verified;
    try {
      const key = createPublicKey({ key: { kty: jwk.kty, n: jwk.n, e: jwk.e }, format: "jwk" });
      verified = verifyRs256("RSA-SHA256", Buffer.from(`${headerSeg}.${payloadSeg}`), key, fromB64url(sigSeg));
    } catch {
      return { ok: false, reason: "bad signature" };
    }
    if (!verified) return { ok: false, reason: "bad signature" };
    const nowSec = Math.floor(now.getTime() / 1000);
    if (typeof payload.exp !== "number" || nowSec >= payload.exp) return { ok: false, reason: "expired" };
    if (typeof payload.nbf === "number" && nowSec < payload.nbf) return { ok: false, reason: "not yet valid" };
    if (payload.iss !== config.issuer) return { ok: false, reason: "wrong issuer" };
    const auds = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
    if (!auds.includes(config.audience)) return { ok: false, reason: "wrong audience" };
    // OIDC requires an azp claim naming this client when aud carries more than one value:
    // "contains our audience" alone does not mean the token was issued FOR us.
    if (auds.length > 1 && payload.azp !== config.audience) return { ok: false, reason: "multi-audience id_token missing a matching azp" };
    // An unset expected nonce must never match a token that has none.
    if (!nonEmpty(expectedNonce) || payload.nonce !== expectedNonce) return { ok: false, reason: "wrong nonce" };
    if (!nonEmpty(payload.email)) return { ok: false, reason: "id_token has no email" };
    return { ok: true, email: payload.email, claims: payload };
  };
}

// ---- self-issued access tokens (HS256) ---------------------------------

/**
 * @typedef {object} AccessTokenClaims
 * @property {string} iss
 * @property {string} aud
 * @property {string} clientId
 * @property {string} email
 * @property {string} gid the grant the token was issued from; every /mcp call checks it is still live
 * @property {number} iat
 * @property {number} exp
 */

// A configuration slip (an unset issuer or audience, an empty key) must fail loudly, never
// silently turn a check off: with both sides undefined the iss/aud compare would pass, and
// an empty key makes tokens forgeable. Messages name the setting, never its value.
/** @param {unknown} key @param {unknown} issuer @param {unknown} audience */
function assertTokenSettings(key, issuer, audience) {
  if (!nonEmpty(issuer)) throw new Error("access token issuer is not set");
  if (!nonEmpty(audience)) throw new Error("access token audience is not set");
  if (!Buffer.isBuffer(key) || key.length < MIN_KEY_BYTES) throw new Error(`access token key must be at least ${MIN_KEY_BYTES} bytes`);
}

/**
 * @param {Buffer} key
 * @param {string} data
 */
function hmac(key, data) {
  return createHmac("sha256", subkey(key, "access-token")).update(data).digest();
}

/**
 * @param {{clientId: string, email: string, grantId: string, key: Buffer, ttlSeconds: number, issuer: string, audience: string, now?: Date}} o
 */
export function signAccessToken({ clientId, email, grantId, key, ttlSeconds, issuer, audience, now = new Date() }) {
  assertTokenSettings(key, issuer, audience);
  const iat = Math.floor(now.getTime() / 1000);
  const header = toB64url(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const claims = { iss: issuer, aud: audience, clientId, email, gid: grantId, iat, exp: iat + ttlSeconds };
  const payload = toB64url(Buffer.from(JSON.stringify(claims)));
  const sig = toB64url(hmac(key, `${header}.${payload}`));
  return `${header}.${payload}.${sig}`;
}

/**
 * @param {string} token
 * @param {{key: Buffer, issuer: string, audience: string, now?: Date}} o
 * @returns {{ok: true, claims: AccessTokenClaims} | {ok: false, reason: string}}
 */
export function verifyAccessToken(token, { key, issuer, audience, now = new Date() }) {
  assertTokenSettings(key, issuer, audience);
  if (typeof token !== "string") return { ok: false, reason: "malformed token" };
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed token" };
  const [headerSeg, payloadSeg, sigSeg] = parts;
  let header;
  let claims;
  try {
    header = decodeSegment(headerSeg);
    claims = decodeSegment(payloadSeg);
  } catch {
    return { ok: false, reason: "malformed token" };
  }
  if (!header || typeof header !== "object" || !claims || typeof claims !== "object") return { ok: false, reason: "malformed token" };
  if (header.alg !== "HS256") return { ok: false, reason: `unsupported alg: ${header.alg ?? "none"}` };
  const expected = hmac(key, `${headerSeg}.${payloadSeg}`);
  const provided = fromB64url(sigSeg);
  // A forged or truncated signature routinely has a different length; timingSafeEqual
  // throws on a length mismatch, so that case is refused before the compare.
  if (toB64url(provided) !== sigSeg || provided.length !== expected.length || !timingSafeEqual(provided, expected)) return { ok: false, reason: "bad signature" };
  const nowSec = Math.floor(now.getTime() / 1000);
  if (typeof claims.exp !== "number" || nowSec >= claims.exp) return { ok: false, reason: "expired" };
  if (claims.iss !== issuer) return { ok: false, reason: "wrong issuer" };
  if (claims.aud !== audience) return { ok: false, reason: "wrong audience" };
  if (typeof claims.clientId !== "string" || typeof claims.email !== "string" || !nonEmpty(claims.gid)) return { ok: false, reason: "malformed claims" };
  return { ok: true, claims };
}
