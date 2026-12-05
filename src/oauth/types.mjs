// Shapes the sign-in server persists and passes around, as JSDoc typedefs (no build step).

/**
 * A client registered through dynamic client registration (RFC 7591). Public clients
 * only, so there is no client secret to store.
 * @typedef {object} OAuthClient
 * @property {string} clientId
 * @property {string} clientName
 * @property {string[]} redirectUris
 * @property {string} createdAt
 * @property {string|null} firstCompletedAt Set the first time the client completes a
 *   sign-in. Null means "unclaimed": it counts toward the unclaimed cap and can be swept.
 * @property {boolean} [approved] Read back from the store (false until the operator approves
 *   the client); never written by oauthClientsAdd. /mcp refuses an unapproved client.
 * @property {string[]} [allowedTools] Read back from the store (empty until the operator sets
 *   it); never written by oauthClientsAdd. /mcp refuses a tools/call to any other name.
 * @property {string|null} [lastUsedAt] Read back from the store: when /mcp last served this
 *   client (written at most once a minute), or null if never.
 */

/**
 * One leg of a human sign-in through the upstream Access app, keyed by the STATE this
 * server (not the MCP client) generated for that hop. Everything the callback needs to
 * finish the original authorize request lives here.
 * @typedef {object} OAuthPendingAuthorization
 * @property {string} state
 * @property {string} consentId Random handle for the consent page form; never the state.
 * @property {string|null} consentCookieHash Hash of the browser cookie set on Approve;
 *   null until the operator approves.
 * @property {string} clientId
 * @property {string} redirectUri
 * @property {string} clientState The MCP client's own state, echoed on the final redirect.
 * @property {string} codeChallenge The MCP client's S256 challenge.
 * @property {string} nonce Sent upstream, checked against the id_token.
 * @property {string} codeVerifier This server's own PKCE verifier for the upstream exchange.
 * @property {string} resource The RFC 8707 resource the client asked for; "" when it gave none.
 * @property {string} createdAt
 * @property {string} expiresAt
 */

/**
 * A one-time authorization code, bound to the client, its redirect address and PKCE
 * challenge, and the verified email. Only the hash of the code is stored.
 * @typedef {object} OAuthAuthCode
 * @property {string} codeHash
 * @property {string} clientId
 * @property {string} redirectUri
 * @property {string} codeChallenge
 * @property {string} resource Copied from the pending row; /token must present the same one.
 * @property {string} email
 * @property {string} createdAt
 * @property {string} expiresAt
 * @property {string|null} usedAt
 * @property {string|null} [grantId] the grant issued from this code's use; set by oauthCodesConsume
 */

/**
 * A rotating refresh token. grantId is stable across rotations of one sign-in; reusing an
 * already-rotated token (outside the 30-second retry grace, or after its successor was
 * used) revokes every row sharing its grantId. grantExpiresAt is set once
 * from the first issuance and copied forward on rotation: an absolute lifetime, not a
 * sliding one.
 * @typedef {object} OAuthRefreshToken
 * @property {string} tokenHash
 * @property {string} grantId
 * @property {string} clientId
 * @property {string} email
 * @property {string} createdAt
 * @property {string} grantExpiresAt
 * @property {string|null} usedAt
 * @property {string|null} revokedAt
 */

/**
 * Result of the upstream code exchange.
 * @typedef {{ok: true, idToken: string} | {ok: false, reason: string}} AccessTokenExchangeResult
 */

export {};
