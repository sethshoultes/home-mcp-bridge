// The front's settings, read from BRIDGE_* environment variables. Eleven are required and
// have no default; the port and the store path have defaults. A missing or bad value refuses
// the start: loadSettings throws one error naming every bad variable, and never prints a
// value (two of them are secrets).
import { decodeSigningKey } from "./oauth/signingKey.mjs";
import { LOOPBACK } from "./gate.mjs";

// The gate's default next hop (gate.mjs DEFAULT_UPSTREAM), so gate -> front works with no settings.
export const DEFAULT_FRONT_PORT = 8766;
export const DEFAULT_STORE_PATH = "bridge.sqlite";

export const REQUIRED_SETTINGS = Object.freeze([
  "BRIDGE_PUBLIC_ORIGIN",
  "BRIDGE_ACCESS_ISSUER",
  "BRIDGE_ACCESS_CLIENT_ID",
  "BRIDGE_ACCESS_AUTHORIZE_URL",
  "BRIDGE_ACCESS_TOKEN_URL",
  "BRIDGE_ACCESS_JWKS_URL",
  "BRIDGE_ACCESS_CLIENT_SECRET",
  "BRIDGE_SIGNING_KEY",
  "BRIDGE_ALLOWED_EMAILS",
  "BRIDGE_REDIRECT_URIS",
  "BRIDGE_MCP_UPSTREAM",
]);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** @param {string} s @param {string[]} protocols */
function isUrl(s, protocols) {
  try {
    return protocols.includes(new URL(s).protocol);
  } catch {
    return false;
  }
}

/** An https address with no userinfo, query or fragment (the refusal never echoes it). @param {string} s */
function isPlainHttpsUrl(s) {
  try {
    const u = new URL(s);
    return u.protocol === "https:" && !u.username && !u.password && !u.search && !u.hash;
  } catch {
    return false;
  }
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * A redirect address the sign-in may send a code to: https, or http only to this machine
 * (localhost, 127.0.0.1, [::1]), where nothing crosses a network in the clear.
 * @param {string} s
 */
export function isSafeRedirectUri(s) {
  try {
    const u = new URL(s);
    return u.protocol === "https:" || (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname));
  } catch {
    return false;
  }
}

/**
 * The user's own MCP endpoint: http on a loopback host (the gate's rule for its next hop),
 * with no credentials, query or fragment. Unlike the gate's next hop it keeps its path,
 * because the forwarder posts to exactly this address.
 * @param {string} s
 */
function isLoopbackHttpEndpoint(s) {
  try {
    const u = new URL(s);
    return u.protocol === "http:" && LOOPBACK.test(u.hostname) && !u.username && !u.password && !u.search && !u.hash;
  } catch {
    return false;
  }
}

/**
 * The store file: BRIDGE_STORE_PATH, or bridge.sqlite in the working directory. The front
 * and the `clients` command both read it here, so they open the same file.
 * @param {Record<string, string|undefined>} [env]
 */
export function storePathFrom(env = process.env) {
  return (env.BRIDGE_STORE_PATH ?? "").trim() || DEFAULT_STORE_PATH;
}

/** @param {string} s */
const splitList = (s) => s.split(",").map((x) => x.trim()).filter((x) => x !== "");

/**
 * @typedef {object} Settings
 * @property {string} publicOrigin
 * @property {string} accessIssuer
 * @property {string} accessClientId
 * @property {string} accessAuthorizeUrl
 * @property {string} accessTokenUrl
 * @property {string} accessJwksUrl
 * @property {string} accessClientSecret
 * @property {Buffer} signingKey
 * @property {string[]} allowedEmails
 * @property {string[]} redirectUris
 * @property {string} mcpUpstream
 * @property {number} port
 * @property {string} storePath
 */

/**
 * @param {Record<string, string|undefined>} [env]
 * @returns {Settings}
 */
export function loadSettings(env = process.env) {
  /** @type {string[]} */
  const problems = [];
  /** @param {string} name */
  const get = (name) => (env[name] ?? "").trim();
  /** @param {string} name @param {string} why */
  const bad = (name, why) => problems.push(`${name} ${why}`);

  for (const name of REQUIRED_SETTINGS) if (get(name) === "") bad(name, "is required and not set");
  const has = (/** @type {string} */ name) => get(name) !== "";

  const publicOrigin = get("BRIDGE_PUBLIC_ORIGIN");
  if (has("BRIDGE_PUBLIC_ORIGIN") && !(isUrl(publicOrigin, ["https:"]) && new URL(publicOrigin).origin === publicOrigin)) {
    bad("BRIDGE_PUBLIC_ORIGIN", "must be a bare https origin, like https://bridge.example.com (no path, no trailing slash)");
  }

  for (const name of ["BRIDGE_ACCESS_ISSUER", "BRIDGE_ACCESS_AUTHORIZE_URL", "BRIDGE_ACCESS_TOKEN_URL", "BRIDGE_ACCESS_JWKS_URL"]) {
    if (has(name) && !isPlainHttpsUrl(get(name))) bad(name, "must be an https:// address with no credentials, query or fragment");
  }
  const accessIssuer = get("BRIDGE_ACCESS_ISSUER");
  const accessJwksUrl = get("BRIDGE_ACCESS_JWKS_URL");
  // The id-token keys are the Access app's own <issuer>/jwks; the account-wide certs
  // address holds other keys and is refused.
  if (has("BRIDGE_ACCESS_ISSUER") && has("BRIDGE_ACCESS_JWKS_URL") && accessJwksUrl !== `${accessIssuer}/jwks`) {
    bad("BRIDGE_ACCESS_JWKS_URL", "must be the Access app's own <issuer>/jwks address");
  }

  /** @type {Buffer} */
  let signingKey = Buffer.alloc(0);
  if (has("BRIDGE_SIGNING_KEY")) {
    try {
      signingKey = decodeSigningKey(get("BRIDGE_SIGNING_KEY"));
    } catch (e) {
      bad("BRIDGE_SIGNING_KEY", `is refused: ${e instanceof Error ? e.message : "invalid"}`);
    }
  }

  const allowedEmails = splitList(get("BRIDGE_ALLOWED_EMAILS"));
  if (has("BRIDGE_ALLOWED_EMAILS")) {
    if (allowedEmails.length === 0) bad("BRIDGE_ALLOWED_EMAILS", "holds no email address");
    else if (!allowedEmails.every((e) => EMAIL_RE.test(e))) bad("BRIDGE_ALLOWED_EMAILS", "holds an entry that is not an email address");
  }

  const redirectUris = splitList(get("BRIDGE_REDIRECT_URIS"));
  if (has("BRIDGE_REDIRECT_URIS")) {
    if (redirectUris.length === 0) bad("BRIDGE_REDIRECT_URIS", "holds no address");
    else if (!redirectUris.every(isSafeRedirectUri)) bad("BRIDGE_REDIRECT_URIS", "holds an entry that is not https, or http on localhost, 127.0.0.1 or [::1]");
  }

  const mcpUpstream = get("BRIDGE_MCP_UPSTREAM");
  if (has("BRIDGE_MCP_UPSTREAM") && !isLoopbackHttpEndpoint(mcpUpstream)) {
    bad("BRIDGE_MCP_UPSTREAM", "must be an http:// address on this machine (127.0.0.1, ::1, localhost), with no credentials, query or fragment");
  }

  const portText = get("BRIDGE_FRONT_PORT") || String(DEFAULT_FRONT_PORT);
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port < 1 || port > 65535) {
    bad("BRIDGE_FRONT_PORT", "must be a port number from 1 to 65535");
  }

  if (problems.length > 0) throw new Error(`refusing to start:\n  ${problems.join("\n  ")}`);

  return {
    publicOrigin,
    accessIssuer,
    accessClientId: get("BRIDGE_ACCESS_CLIENT_ID"),
    accessAuthorizeUrl: get("BRIDGE_ACCESS_AUTHORIZE_URL"),
    accessTokenUrl: get("BRIDGE_ACCESS_TOKEN_URL"),
    accessJwksUrl,
    accessClientSecret: get("BRIDGE_ACCESS_CLIENT_SECRET"),
    signingKey,
    allowedEmails,
    redirectUris,
    mcpUpstream,
    port,
    storePath: storePathFrom(env),
  };
}
