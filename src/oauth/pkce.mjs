// PKCE S256 (RFC 7636). Only S256 challenges are accepted or produced; "plain" and a
// missing challenge are refused by the caller before this is ever reached.
import { createHash } from "node:crypto";

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

/** @param {string} verifier */
export function s256Challenge(verifier) {
  return createHash("sha256").update(verifier).digest().toString("base64url");
}

/**
 * @param {string} verifier
 * @param {string} challenge
 */
export function verifyPkce(verifier, challenge) {
  // RFC 7636 section 4.1: 43 to 128 unreserved characters.
  if (typeof verifier !== "string" || !VERIFIER.test(verifier)) return false;
  if (typeof challenge !== "string" || challenge === "") return false;
  return s256Challenge(verifier) === challenge;
}
