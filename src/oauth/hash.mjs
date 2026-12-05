// Hash-before-store for the sign-in server's persisted secrets (auth codes, refresh
// tokens): the database file is durable state and a code or token is a bearer
// credential, so only its digest reaches disk. A plain sha256 is fine because the input
// is already a high-entropy random value, never a low-entropy secret someone could
// dictionary-guess from the hash.
import { createHash, createHmac } from "node:crypto";

/** @param {string} value */
export function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

// The one signing key serves two uses, access-token signing and refresh-token hashing.
// Each use gets its own subkey, HMAC(key, label), so a value computed for one use never
// verifies in the other.
/** @typedef {"access-token" | "refresh-token"} KeyUse */
/**
 * @param {Buffer} key the decoded signing-key bytes
 * @param {KeyUse} use
 */
export function subkey(key, use) {
  return createHmac("sha256", key).update(`home-mcp-bridge/${use}/v1`).digest();
}

// Refresh-token hashes are keyed on the signing key, so rotating the key changes the hash
// a token looks up under: every previously issued refresh token stops matching any stored
// row. A plain sha256 would be independent of the key and rotation would revoke nothing.
/**
 * @param {Buffer} key the decoded signing-key bytes
 * @param {string} token
 */
export function refreshTokenHash(key, token) {
  return createHmac("sha256", subkey(key, "refresh-token")).update(token).digest("hex");
}
