// The sign-in server's tables and the rules that live in their SQL, on node:sqlite.
// Only the hash of a code or refresh token is ever stored: these tables hold bearer
// credentials, not content to look up by value. Single-use rules are guarded writes
// (an UPDATE ... WHERE used_at IS NULL plus a changes-count check), never a read followed
// by a write with a gap for a second caller to land in. WAL mode and a busy timeout are
// set from the start because a second process may open the same file.
//
// Every time is an ISO-8601 string passed in by the caller, so tests control the clock.
import { chmodSync, closeSync, existsSync, openSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const BUSY_TIMEOUT_MS = 5000;
// Switching a fresh file to WAL takes a read lock, then upgrades it to exclusive. The read
// lock waits in the busy handler (so the busy timeout must already be set), but SQLite
// never calls the busy handler for the upgrade, because two openers both waiting while
// each holds a read lock would deadlock: it returns BUSY at once. A short bounded retry
// covers the upgrade; once the file is in WAL the switch is a read-only no-op.
const WAL_RETRIES = 10;
const WAL_RETRY_SLEEP_MS = 20;
const SQLITE_BUSY = 5;
const SQLITE_LOCKED = 6;

/** @param {number} ms */
function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** @param {DatabaseSync} db */
function switchToWal(db) {
  for (let attempt = 1; ; attempt++) {
    try {
      db.exec("PRAGMA journal_mode = WAL");
      return;
    } catch (e) {
      const code = Number(/** @type {any} */ (e)?.errcode) & 0xff;
      if ((code !== SQLITE_BUSY && code !== SQLITE_LOCKED) || attempt >= WAL_RETRIES) throw e;
      sleepSync(WAL_RETRY_SLEEP_MS);
    }
  }
}

/** @typedef {import("./oauth/types.mjs").OAuthClient} OAuthClient */
/** @typedef {import("./oauth/types.mjs").OAuthPendingAuthorization} OAuthPendingAuthorization */
/** @typedef {import("./oauth/types.mjs").OAuthAuthCode} OAuthAuthCode */
/** @typedef {import("./oauth/types.mjs").OAuthRefreshToken} OAuthRefreshToken */

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris_json TEXT NOT NULL,
    created_at TEXT NOT NULL, first_completed_at TEXT, approved INTEGER NOT NULL DEFAULT 0,
    allowed_tools_json TEXT NOT NULL DEFAULT '[]', last_used_at TEXT
  );
  CREATE TABLE IF NOT EXISTS oauth_pending_authorizations (
    state TEXT PRIMARY KEY, consent_id TEXT NOT NULL UNIQUE, consent_cookie_hash TEXT,
    client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, client_state TEXT NOT NULL,
    code_challenge TEXT NOT NULL, nonce TEXT NOT NULL, code_verifier TEXT NOT NULL, resource TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
  );
  CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, resource TEXT NOT NULL,
    email TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT,
    grant_id TEXT, replayed_at TEXT
  );
  CREATE INDEX IF NOT EXISTS oauth_auth_codes_grant ON oauth_auth_codes (grant_id);
  CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL, client_id TEXT NOT NULL, email TEXT NOT NULL,
    created_at TEXT NOT NULL, grant_expires_at TEXT NOT NULL, used_at TEXT, revoked_at TEXT,
    parent_hash TEXT, replaced_at TEXT
  );
  CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_grant ON oauth_refresh_tokens (grant_id);
  CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_parent ON oauth_refresh_tokens (parent_hash);
`;

// A retry of an already-rotated refresh token this soon after its first use is taken as
// a lost response or a parallel request, not as theft (see oauthRefreshRotate).
export const REFRESH_GRACE_MS = 30_000;

// A client's last use is written at most this often. /mcp tries the write only when the row it
// read is this old or older, so inside the window a call takes no write lock at all;
// oauthClientsMarkUsed's WHERE settles two calls racing at the edge.
export const LAST_USED_WRITE_INTERVAL_MS = 60_000;

/** @typedef {Record<string, any>} Row */

// A stored tool list counts only as an array of non-empty strings. Anything else (a JSON
// string, which `includes` would match by substring, an object, null, broken JSON, no column
// at all) is no tools: fail closed.
/** @param {unknown} text @returns {string[]} */
function toolListOf(text) {
  try {
    const v = JSON.parse(String(text));
    return Array.isArray(v) && v.every((n) => typeof n === "string" && n !== "") ? v : [];
  } catch {
    return [];
  }
}

/** @param {Row} r @returns {OAuthClient} */
function clientOf(r) {
  return {
    clientId: String(r.client_id),
    clientName: String(r.client_name),
    redirectUris: JSON.parse(String(r.redirect_uris_json)),
    createdAt: String(r.created_at),
    firstCompletedAt: r.first_completed_at === null ? null : String(r.first_completed_at),
    approved: r.approved === 1,
    allowedTools: toolListOf(r.allowed_tools_json),
  };
}

/** @param {Row} r @returns {OAuthPendingAuthorization} */
function pendingOf(r) {
  return {
    state: String(r.state),
    consentId: String(r.consent_id),
    consentCookieHash: r.consent_cookie_hash === null ? null : String(r.consent_cookie_hash),
    clientId: String(r.client_id),
    redirectUri: String(r.redirect_uri),
    clientState: String(r.client_state),
    codeChallenge: String(r.code_challenge),
    nonce: String(r.nonce),
    codeVerifier: String(r.code_verifier),
    resource: String(r.resource),
    createdAt: String(r.created_at),
    expiresAt: String(r.expires_at),
  };
}

/** @param {Row} r @returns {OAuthAuthCode} */
function codeOf(r) {
  return {
    codeHash: String(r.code_hash),
    clientId: String(r.client_id),
    redirectUri: String(r.redirect_uri),
    codeChallenge: String(r.code_challenge),
    resource: String(r.resource),
    email: String(r.email),
    createdAt: String(r.created_at),
    expiresAt: String(r.expires_at),
    usedAt: r.used_at === null ? null : String(r.used_at),
    grantId: r.grant_id === null ? null : String(r.grant_id),
  };
}

// An unclaimed client the sweep and the cap's eviction may delete. A client is PROTECTED by:
// - an unexpired, unredeemed code;
// - an unexpired pending authorization made within ttlMs of the client's registration,
//   approved or not. A later row does not protect, approved or not: anyone can open the
//   consent page and Approve in their own browser, so neither step proves the operator acted,
//   and a stranger could otherwise hold a client for ever by reopening sign-ins. An approval
//   can only follow its row's creation, so "approved in the first hour" is already inside
//   this rule: an operator who approves in the first hour (the 0/50/70 flow) is never swept.
// A consumed row (a callback waiting on the upstream) protects like any other until the
// callback deletes it after writing the code. strftime with %f gives the YYYY-MM-DDTHH:MM:SS.sssZ
// shape of toISOString, so every compare is a string compare like the other expiries here.
const UNPROTECTED_CLIENT = `
  oauth_clients.first_completed_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM oauth_pending_authorizations p WHERE p.client_id = oauth_clients.client_id AND p.expires_at > :now
    AND p.created_at < strftime('%Y-%m-%dT%H:%M:%fZ', oauth_clients.created_at, :window))
  AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes c WHERE c.client_id = oauth_clients.client_id AND c.used_at IS NULL AND c.expires_at > :now)
`;

/** @param {string} nowIso @param {number} ttlMs */
function protectionParams(nowIso, ttlMs) {
  if (!Number.isInteger(ttlMs) || ttlMs <= 0) throw new Error("the sweep ttl must be a positive whole number of milliseconds");
  return { now: nowIso, window: `+${ttlMs / 1000} seconds` };
}

// oauth_clients columns added after the table was first defined. A store made before one of
// them lacks it, and it is added at open: every existing client starts with no tools and no
// last use.
const ADDED_CLIENT_COLUMNS = Object.freeze([
  ["allowed_tools_json", "TEXT NOT NULL DEFAULT '[]'"],
  ["last_used_at", "TEXT"],
]);

// Adds one oauth_clients column if it is missing. Another process may add it first, between
// the check and the ALTER: that is fine, and only a failure that leaves it missing throws.
/** @param {Pick<DatabaseSync, "prepare" | "exec">} db @param {string} name @param {string} definition */
export function addClientColumn(db, name, definition) {
  const has = () => db.prepare("PRAGMA table_info(oauth_clients)").all().some((c) => c.name === name);
  if (has()) return;
  try {
    db.exec(`ALTER TABLE oauth_clients ADD COLUMN ${name} ${definition}`);
  } catch (e) {
    if (!has()) throw e;
  }
}

/** A client row with its last use, which clientOf leaves out. @param {Row} r @returns {OAuthClient} */
function clientWithUseOf(r) {
  return { ...clientOf(r), lastUsedAt: r.last_used_at == null ? null : String(r.last_used_at) };
}

export class OAuthStore {
  /** @param {string} path a file path, or ":memory:" */
  constructor(path) {
    const onDisk = path !== ":memory:";
    // The file holds pending sign-ins (state, nonce, the upstream code_verifier) in plain
    // text: owner-only from creation, and tightened if it already existed looser.
    if (onDisk) {
      closeSync(openSync(path, "a", 0o600));
      chmodSync(path, 0o600);
    }
    this.db = new DatabaseSync(path);
    // The busy timeout comes FIRST, so the WAL switch below already waits for a lock held by
    // another process opening the same file.
    this.db.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`);
    switchToWal(this.db);
    this.db.exec(SCHEMA);
    for (const [name, definition] of ADDED_CLIENT_COLUMNS) addClientColumn(this.db, name, definition);
    // SQLite creates -wal and -shm with the main file's mode; a pair left looser by an
    // earlier run is tightened here.
    if (onDisk) for (const f of [`${path}-wal`, `${path}-shm`]) if (existsSync(f)) chmodSync(f, 0o600);
  }

  close() {
    this.db.close();
  }

  // ---- clients -----------------------------------------------------------

  // Counts only UNCLAIMED clients (registered, never signed in). Completed clients never
  // count toward the cap, or the Nth completed sign-in would block every later
  // registration for good.
  oauthClientsCountUnclaimed() {
    return Number(/** @type {Row} */ (this.db.prepare("SELECT COUNT(*) AS n FROM oauth_clients WHERE first_completed_at IS NULL").get()).n);
  }

  /** @param {OAuthClient} c */
  oauthClientsAdd(c) {
    this.db.prepare(
      "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at, first_completed_at) VALUES (?, ?, ?, ?, ?)",
    ).run(c.clientId, c.clientName, JSON.stringify(c.redirectUris), c.createdAt, c.firstCompletedAt);
  }

  /** @param {string} clientId @returns {OAuthClient|null} */
  oauthClientsGet(clientId) {
    const row = this.db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").get(clientId);
    return row ? clientWithUseOf(row) : null;
  }

  // The operator's approval. A client starts unapproved (the column's default) and /mcp
  // refuses it until this sets it; clearing it refuses the client's tokens at once.
  // Returns false when no such client exists.
  /** @param {string} clientId @param {boolean} approved */
  oauthClientsSetApproved(clientId, approved) {
    const r = this.db.prepare("UPDATE oauth_clients SET approved = ? WHERE client_id = ?").run(approved ? 1 : 0, clientId);
    return Number(r.changes) === 1;
  }

  // The tool names this client may call through /mcp (tools/call). A client starts with
  // none; the list is replaced as a whole. Returns false when no such client exists.
  /** @param {string} clientId @param {string[]} names */
  oauthClientsSetTools(clientId, names) {
    if (!Array.isArray(names) || !names.every((n) => typeof n === "string" && n !== "")) {
      throw new TypeError("oauthClientsSetTools needs an array of non-empty tool names");
    }
    const r = this.db.prepare("UPDATE oauth_clients SET allowed_tools_json = ? WHERE client_id = ?").run(JSON.stringify(names), clientId);
    return Number(r.changes) === 1;
  }

  // The operator's `clients approve`: the tool list and the approval land together in one
  // write transaction, so /mcp never sees an approved client with a half-written list. An
  // empty list is refused: an approval with no tools lets nothing through. Returns false
  // when no such client exists.
  /** @param {string} clientId @param {string[]} names */
  oauthClientsApprove(clientId, names) {
    if (!Array.isArray(names) || names.length === 0) throw new TypeError("oauthClientsApprove needs at least one tool name");
    return this.#inWriteTransaction(() => this.oauthClientsSetTools(clientId, names) && this.oauthClientsSetApproved(clientId, true));
  }

  /** @returns {OAuthClient[]} every client, oldest first */
  oauthClientsList() {
    return this.db.prepare("SELECT * FROM oauth_clients ORDER BY created_at, client_id").all().map(clientWithUseOf);
  }

  // Set when /mcp serves an approved client's call. The WHERE leaves a last use under
  // LAST_USED_WRITE_INTERVAL_MS old alone, but even a no-op UPDATE takes the write lock, so
  // the caller checks the row it already read first (see that constant).
  /** @param {string} clientId @param {string} nowIso */
  oauthClientsMarkUsed(clientId, nowIso) {
    const cutoffIso = new Date(Date.parse(nowIso) - LAST_USED_WRITE_INTERVAL_MS).toISOString();
    this.db.prepare("UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ? AND (last_used_at IS NULL OR last_used_at <= ?)").run(nowIso, clientId, cutoffIso);
  }

  // The operator's `clients revoke`, in one write transaction: every grant of the client is
  // revoked (so its access tokens are refused at /mcp on their next call and its refresh
  // tokens at /token), then the client is deleted with its pending sign-ins and codes. The
  // revoked refresh rows stay until their grant expires, so no late insert revives a grant.
  // Returns false, touching nothing, when no such client exists.
  /** @param {string} clientId @param {string} nowIso */
  oauthClientsRevoke(clientId, nowIso) {
    return this.#inWriteTransaction(() => {
      if (!this.oauthClientsGet(clientId)) return false;
      const grants = this.db.prepare("SELECT DISTINCT grant_id FROM oauth_refresh_tokens WHERE client_id = ?").all(clientId);
      for (const g of grants) this.oauthRefreshRevokeGrant(String(g.grant_id), nowIso);
      this.db.prepare("DELETE FROM oauth_pending_authorizations WHERE client_id = ?").run(clientId);
      this.db.prepare("DELETE FROM oauth_auth_codes WHERE client_id = ?").run(clientId);
      this.db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").run(clientId);
      return true;
    });
  }

  // Marks only the FIRST completion (COALESCE): the column means "ever finished".
  /** @param {string} clientId @param {string} at */
  oauthClientsMarkCompleted(clientId, at) {
    this.db.prepare("UPDATE oauth_clients SET first_completed_at = COALESCE(first_completed_at, ?) WHERE client_id = ?").run(at, clientId);
  }

  // Deletes unclaimed clients registered more than ttlMs before nowIso, except a protected
  // one (UNPROTECTED_CLIENT). Completed clients are never swept.
  /** @param {string} nowIso @param {number} ttlMs */
  oauthClientsSweepUnclaimed(nowIso, ttlMs) {
    const params = protectionParams(nowIso, ttlMs);
    const cutoffIso = new Date(Date.parse(nowIso) - ttlMs).toISOString();
    this.db.prepare(`DELETE FROM oauth_clients WHERE created_at < :cutoff AND ${UNPROTECTED_CLIENT}`).run({ cutoff: cutoffIso, ...params });
  }

  // Registration under the unclaimed cap. The sweep, the count, any eviction and the insert
  // run in one write transaction, so two processes registering at once never pass the cap.
  // At the cap the oldest unprotected unclaimed client makes room (see UNPROTECTED_CLIENT),
  // so a flood of registrations cannot shut /register. Returns true when the client was
  // added, false only when every unclaimed client is protected.
  /** @param {OAuthClient} c @param {number} ttlMs @param {number} cap @returns {boolean} */
  oauthClientsRegister(c, ttlMs, cap) {
    return this.#inWriteTransaction(() => {
      this.oauthClientsSweepUnclaimed(c.createdAt, ttlMs);
      const params = protectionParams(c.createdAt, ttlMs);
      const evict = this.db.prepare(`
        DELETE FROM oauth_clients WHERE client_id =
          (SELECT client_id FROM oauth_clients WHERE ${UNPROTECTED_CLIENT} ORDER BY created_at, client_id LIMIT 1)
      `);
      while (this.oauthClientsCountUnclaimed() >= cap) {
        if (Number(evict.run(params).changes) === 0) return false;
      }
      this.oauthClientsAdd(c);
      return true;
    });
  }

  // ---- pending authorizations -------------------------------------------

  /** @param {Omit<OAuthPendingAuthorization, "consentCookieHash">} p */
  oauthPendingAdd(p) {
    this.db.prepare("DELETE FROM oauth_pending_authorizations WHERE expires_at < ?").run(p.createdAt);
    this.db.prepare(
      "INSERT INTO oauth_pending_authorizations (state, consent_id, consent_cookie_hash, client_id, redirect_uri, client_state, code_challenge, nonce, code_verifier, resource, created_at, expires_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).run(p.state, p.consentId, p.clientId, p.redirectUri, p.clientState, p.codeChallenge, p.nonce, p.codeVerifier, p.resource, p.createdAt, p.expiresAt);
  }

  // Looks a row up by the consent page's own handle without consuming it; null when
  // unknown or expired.
  /** @param {string} consentId @param {string} nowIso @returns {OAuthPendingAuthorization|null} */
  oauthPendingGetByConsent(consentId, nowIso) {
    const row = this.db.prepare("SELECT * FROM oauth_pending_authorizations WHERE consent_id = ? AND consumed_at IS NULL").get(consentId);
    if (!row || String(row.expires_at) <= nowIso) return null;
    return pendingOf(row);
  }

  // Records the hash of the browser cookie set when the operator approves. Lands only on
  // a live row that has not been approved yet, so a second Approve cannot swap the
  // cookie. Returns true when it landed.
  /** @param {string} consentId @param {string} cookieHash @param {string} nowIso */
  oauthPendingApprove(consentId, cookieHash, nowIso) {
    const r = this.db.prepare(
      "UPDATE oauth_pending_authorizations SET consent_cookie_hash = ? WHERE consent_id = ? AND consent_cookie_hash IS NULL AND consumed_at IS NULL AND expires_at > ?",
    ).run(cookieHash, consentId, nowIso);
    return Number(r.changes) === 1;
  }

  // Single-use: one guarded UPDATE ... RETURNING marks the row consumed, so of two callers
  // (even in two processes) only one ever gets it. A live row is kept, marked, so it goes on
  // protecting its client from the sweep while the callback waits on the upstream; the
  // callback deletes it (oauthPendingDelete) only after the code is written. An expired row
  // is refused and deleted at once.
  /** @param {string} state @param {string} nowIso @returns {OAuthPendingAuthorization|null} */
  oauthPendingConsume(state, nowIso) {
    const row = this.db.prepare(
      "UPDATE oauth_pending_authorizations SET consumed_at = ? WHERE state = ? AND consumed_at IS NULL RETURNING *",
    ).get(nowIso, state);
    if (!row) return null;
    if (String(row.expires_at) <= nowIso) {
      this.oauthPendingDelete(state);
      return null;
    }
    return pendingOf(row);
  }

  /** @param {string} state */
  oauthPendingDelete(state) {
    this.db.prepare("DELETE FROM oauth_pending_authorizations WHERE state = ?").run(state);
  }

  // ---- authorization codes ----------------------------------------------

  /** @param {OAuthAuthCode} c */
  oauthCodesAdd(c) {
    this.db.prepare("DELETE FROM oauth_auth_codes WHERE expires_at < ?").run(c.createdAt);
    this.db.prepare(
      "INSERT INTO oauth_auth_codes (code_hash, client_id, redirect_uri, code_challenge, resource, email, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).run(c.codeHash, c.clientId, c.redirectUri, c.codeChallenge, c.resource, c.email, c.createdAt, c.expiresAt, c.usedAt);
  }

  // Single-use: one UPDATE ... RETURNING lands only on an unused, unexpired code, and
  // records grantId, the grant the caller will issue from this use (the caller makes the id
  // before consuming). A replay (the code already used) returns null and revokes that
  // grant (RFC 6749 section 4.1.2): the code is marked replayed FIRST, then the grant's
  // refresh tokens are revoked, so a first issuance that lands in between or after is
  // still born revoked (oauthRefreshAdd reads the mark).
  /** @param {string} codeHash @param {string} nowIso @param {string} grantId @returns {OAuthAuthCode|null} */
  oauthCodesConsume(codeHash, nowIso, grantId) {
    if (typeof grantId !== "string" || grantId === "") throw new Error("oauthCodesConsume needs the grant id this use will issue");
    const row = this.db.prepare(
      "UPDATE oauth_auth_codes SET used_at = ?, grant_id = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING *",
    ).get(nowIso, grantId, codeHash, nowIso);
    if (row) return codeOf(row);
    const used = this.db.prepare("SELECT grant_id FROM oauth_auth_codes WHERE code_hash = ? AND used_at IS NOT NULL").get(codeHash);
    if (used) {
      this.db.prepare("UPDATE oauth_auth_codes SET replayed_at = COALESCE(replayed_at, ?) WHERE code_hash = ?").run(nowIso, codeHash);
      if (used.grant_id !== null) this.oauthRefreshRevokeGrant(String(used.grant_id), nowIso);
    }
    return null;
  }

  // ---- refresh tokens ---------------------------------------------------

  // The first refresh token of a grant (the authorization-code grant). Rotation inserts
  // its successors itself. A row added to a grant that is already revoked, or whose code
  // was replayed, is born revoked, so no late insert can revive a dead grant.
  /** @param {OAuthRefreshToken} t */
  oauthRefreshAdd(t) {
    this.db.prepare(
      `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, client_id, email, created_at, grant_expires_at, used_at, revoked_at, parent_hash, replaced_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, COALESCE(?,
         (SELECT MIN(revoked_at) FROM oauth_refresh_tokens WHERE grant_id = ? AND revoked_at IS NOT NULL),
         (SELECT MIN(replayed_at) FROM oauth_auth_codes WHERE grant_id = ? AND replayed_at IS NOT NULL)), NULL, NULL)`,
    ).run(t.tokenHash, t.grantId, t.clientId, t.email, t.createdAt, t.grantExpiresAt, t.usedAt, t.revokedAt, t.grantId, t.grantId);
  }

  // The token endpoint's refresh: the only way a refresh token is spent. Everything runs
  // inside one BEGIN IMMEDIATE transaction, so no other handle writes in between.
  //
  // Refusals that touch nothing: an unknown token, another client's token, a revoked
  // grant, a grant past its absolute expiry.
  //
  // 1. Normal rotation: one guarded UPDATE marks the presented token used, only if it is
  //    unused, unrevoked and not replaced. If it changed a row, a child token is inserted
  //    (parent_hash = the presented token) and the grant is returned.
  // 2. Grace: the presented token was already used, at most REFRESH_GRACE_MS ago. This is a
  //    retry of a lost response or a parallel request, unless the client has moved on: if
  //    any child of the presented token has been used, it is reuse and the grant is
  //    revoked. Otherwise new tokens are issued only if one guarded UPDATE marks the
  //    presented token's live child replaced; then a new child is inserted. If that UPDATE
  //    changed no row there is nothing live to take over: null, and the grant is left alone.
  // 3. Anything else on a known token (used outside the grace, or a token a grace retry
  //    replaced) is reuse: the whole grant is revoked and null returned.
  //
  // So a grant never has two live refresh tokens: every path that inserts one has just
  // spent or replaced the only live one. The caller supplies only the new token's hash and
  // creation time; grantId, clientId, email and grantExpiresAt are copied from the
  // presented row, so a successor can neither leave its grant nor extend its lifetime.
  // Revokes a refusal performs are committed. On an error the transaction is rolled back
  // (the presented token is then unchanged) and the original error is rethrown; a failing
  // rollback is attached as `rollbackError`.
  /**
   * @param {string} tokenHash
   * @param {string} clientId
   * @param {string} nowIso
   * @param {{newTokenHash: string, createdAt: string}} successor
   * @returns {{grantId: string, clientId: string, email: string, grantExpiresAt: string}|null}
   */
  oauthRefreshRotate(tokenHash, clientId, nowIso, { newTokenHash, createdAt }) {
    return this.#inWriteTransaction(() => this.#rotate(tokenHash, clientId, nowIso, newTokenHash, createdAt));
  }

  // Runs fn inside BEGIN IMMEDIATE: the write lock is taken first, so no other handle (or
  // process) writes between fn's reads and its writes. A throw rolls back; a failing
  // rollback is attached to the original error as `rollbackError`.
  /** @template T @param {() => T} fn @returns {T} */
  #inWriteTransaction(fn) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (e) {
      try {
        this.db.exec("ROLLBACK");
      } catch (rollbackError) {
        if (e && typeof e === "object") /** @type {any} */ (e).rollbackError = rollbackError;
      }
      throw e;
    }
  }

  /**
   * @param {string} tokenHash @param {string} clientId @param {string} nowIso
   * @param {string} newTokenHash @param {string} createdAt
   */
  #rotate(tokenHash, clientId, nowIso, newTokenHash, createdAt) {
    const row = this.db.prepare("SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?").get(tokenHash);
    if (!row) return null;
    if (String(row.client_id) !== clientId) return null;
    if (row.revoked_at != null) return null;
    if (String(row.grant_expires_at) <= nowIso) return null;
    const grant = { grantId: String(row.grant_id), clientId: String(row.client_id), email: String(row.email), grantExpiresAt: String(row.grant_expires_at) };
    const issueChild = () => {
      this.db.prepare(
        `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, client_id, email, created_at, grant_expires_at, used_at, revoked_at, parent_hash, replaced_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL)`,
      ).run(newTokenHash, grant.grantId, grant.clientId, grant.email, createdAt, grant.grantExpiresAt, tokenHash);
      return grant;
    };

    const spent = this.db.prepare(
      "UPDATE oauth_refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND replaced_at IS NULL",
    ).run(nowIso, tokenHash);
    if (Number(spent.changes) === 1) return issueChild();

    if (row.used_at != null && Date.parse(nowIso) - Date.parse(String(row.used_at)) <= REFRESH_GRACE_MS) {
      const movedOn = this.db.prepare("SELECT 1 FROM oauth_refresh_tokens WHERE parent_hash = ? AND used_at IS NOT NULL").get(tokenHash);
      if (!movedOn) {
        const replaced = this.db.prepare(
          "UPDATE oauth_refresh_tokens SET replaced_at = ? WHERE parent_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND replaced_at IS NULL",
        ).run(nowIso, tokenHash);
        return Number(replaced.changes) === 1 ? issueChild() : null;
      }
    }

    this.oauthRefreshRevokeGrant(grant.grantId, nowIso);
    return null;
  }

  // Revokes every token of one grant; a token already revoked keeps its first revoke time.
  // Used by a reuse, a code replay, and the server when a grant's email leaves the allowlist.
  /** @param {string} grantId @param {string} nowIso */
  oauthRefreshRevokeGrant(grantId, nowIso) {
    this.db.prepare("UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL").run(nowIso, grantId);
  }

  // The per-call check at /mcp: true while the grant belongs to this client, is inside its
  // absolute lifetime, and has never been revoked. A revoke always marks every row of the
  // grant (reuse, code replay, an email off the allowlist), and a normal rotation never
  // does, so one revoked row means the whole grant is dead and its access tokens stop now.
  /** @param {string} grantId @param {string} clientId @param {string} nowIso @returns {boolean} */
  oauthGrantIsLive(grantId, clientId, nowIso) {
    const row = this.db.prepare(`
      SELECT 1 FROM oauth_refresh_tokens r
      WHERE r.grant_id = ? AND r.client_id = ? AND r.grant_expires_at > ?
        AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens x WHERE x.grant_id = r.grant_id AND x.revoked_at IS NOT NULL)
      LIMIT 1
    `).get(grantId, clientId, nowIso);
    return row !== undefined;
  }

  // Deletes refresh-token rows whose absolute grant lifetime has passed.
  /** @param {string} nowIso */
  oauthRefreshSweepExpired(nowIso) {
    this.db.prepare("DELETE FROM oauth_refresh_tokens WHERE grant_expires_at <= ?").run(nowIso);
  }
}
