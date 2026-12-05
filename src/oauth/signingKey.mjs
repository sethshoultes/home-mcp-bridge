// The signing key: one stated format, base64 or base64url only, decoded strictly. The
// decoded bytes are the HMAC key for both the access tokens and the refresh-token hashes,
// and the length is measured on them. Hex is not accepted, so the rule never guesses.
//
// Buffer.from(text, "base64") silently drops invalid characters, so the text must
// round-trip: decode, re-encode, compare (ignoring padding). Error messages never echo
// the key.

export const MIN_KEY_BYTES = 32;

/**
 * Decodes the key text or throws. Callers refuse to start on a throw.
 * @param {string|undefined|null} text
 * @returns {Buffer}
 */
export function decodeSigningKey(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") throw new Error("signing key is not set");
  const bare = raw.replace(/=+$/, "");
  if (/^[0-9a-fA-F]+$/.test(bare)) throw new Error("signing key looks like hex; supply base64 or base64url (a key from keygen never looks like this)");
  const bytes = Buffer.from(bare, "base64");
  const roundTrips = bytes.toString("base64").replace(/=+$/, "") === bare || bytes.toString("base64url") === bare;
  if (!roundTrips) throw new Error("signing key is not valid base64 or base64url");
  if (bytes.length < MIN_KEY_BYTES) throw new Error(`signing key decodes to ${bytes.length} bytes; at least ${MIN_KEY_BYTES} are required`);
  return bytes;
}
