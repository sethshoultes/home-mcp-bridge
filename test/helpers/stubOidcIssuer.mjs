// A stub OIDC issuer for tests: a local RSA key pair, the JWKS document derived from it and
// an id_token minter. Nothing here makes a network call; the verifier's fetch is pointed at
// the stub's own fetch, which serves the JWKS and nothing else.
import { generateKeyPairSync, sign as signRs256 } from "node:crypto";

/** @param {Buffer} buf */
function b64url(buf) {
  return buf.toString("base64url");
}

export function createStubOidcIssuer(issuer = "https://stub-access.example.com", audience = "stub-client-id") {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = /** @type {{n: string, e: string, kty: string}} */ (publicKey.export({ format: "jwk" }));
  const kid = "stub-key-1";
  const jwksUrl = `${issuer}/jwks`;
  const jwks = { keys: [{ kid, kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256" }] };

  /** @param {Record<string, unknown> & {nonce: string}} claims */
  function mintIdToken(claims) {
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = { iss: issuer, aud: audience, exp: nowSec + 300, email: "operator@example.com", ...claims };
    const header = b64url(Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid })));
    const body = b64url(Buffer.from(JSON.stringify(payload)));
    const sig = b64url(signRs256("RSA-SHA256", Buffer.from(`${header}.${body}`), privateKey));
    return `${header}.${body}.${sig}`;
  }

  return {
    issuer,
    audience,
    jwksUrl,
    /** @param {string} url */
    async fetch(url) {
      if (url !== jwksUrl) return { ok: false, status: 404, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => jwks };
    },
    mintIdToken,
  };
}
