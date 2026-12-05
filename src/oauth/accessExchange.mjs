// The server's upstream token exchange with the Cloudflare Access OIDC app. The server is
// a CONFIDENTIAL client upstream: it sends the client secret as client_secret_post
// together with its PKCE code_verifier (PKCE stays on; the secret is added, nothing is
// dropped). The secret comes from an environment variable read by name, never from a
// config file.
//
// A missing secret is NOT a silent fallback to a public PKCE exchange: the exchange fails
// at once, naming the variable. The secret never appears in a returned reason or a log
// line, in its raw or its form-encoded spelling.

import { FETCH_TIMEOUT_MS } from "./jwt.mjs";

/** @typedef {import("./types.mjs").AccessTokenExchangeResult} AccessTokenExchangeResult */

// Every spelling of the secret an error message could carry: raw, form-urlencoded (what
// the request body used: '+' -> %2B, '/' -> %2F, '=' -> %3D) and encodeURIComponent.
/** @param {string} secret */
function secretSpellings(secret) {
  const forms = [secret, new URLSearchParams({ s: secret }).toString().slice(2), encodeURIComponent(secret)];
  return [...new Set(forms)].sort((a, b) => b.length - a.length);
}

/**
 * @param {string} msg
 * @param {string|null} secret
 */
export function redactSecret(msg, secret) {
  if (!secret) return msg;
  let out = msg;
  for (const s of secretSpellings(secret)) out = out.split(s).join("[redacted]");
  return out;
}

/**
 * @param {{tokenUrl: string, clientId: string, clientSecret: string|null, secretEnvName: string, fetchImpl?: typeof fetch, timeoutMs?: number}} opts
 */
export function createAccessCodeExchange(opts) {
  const doFetch = opts.fetchImpl ?? fetch;
  /**
   * @param {{code: string, codeVerifier: string, redirectUri: string}} args
   * @returns {Promise<AccessTokenExchangeResult>}
   */
  return async ({ code, codeVerifier, redirectUri }) => {
    if (!opts.clientSecret) {
      return { ok: false, reason: `upstream client secret not set: ${opts.secretEnvName} is empty or unset in the environment` };
    }
    try {
      const form = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri, client_id: opts.clientId, code_verifier: codeVerifier });
      form.set("client_secret", opts.clientSecret);
      // redirect "error": a 307 would resend the body, client secret included, to the new host.
      const res = await doFetch(opts.tokenUrl, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
        redirect: "error",
        signal: AbortSignal.timeout(opts.timeoutMs ?? FETCH_TIMEOUT_MS),
      });
      if (!res.ok) return { ok: false, reason: `access token exchange failed: ${res.status}` };
      /** @type {{id_token?: unknown}} */
      let body;
      try {
        body = await res.json();
      } catch (e) {
        // A JSON parse error quotes the start of the body, which could be a token: fixed text.
        if (e instanceof SyntaxError) return { ok: false, reason: "access token response was not JSON" };
        throw e;
      }
      if (typeof body?.id_token !== "string" || body.id_token === "") return { ok: false, reason: "access token response carried no id_token" };
      return { ok: true, idToken: body.id_token };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // A fetch error message could in principle echo the request; never let the secret out.
      return { ok: false, reason: redactSecret(msg, opts.clientSecret) };
    }
  };
}
