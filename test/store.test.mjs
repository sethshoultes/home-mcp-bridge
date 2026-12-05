import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { OAuthStore, addClientColumn } from "../src/store.mjs";
import { tmpDir } from "./helpers/tmpDir.mjs";

const WORKER = fileURLToPath(new URL("./helpers/storeWorker.mjs", import.meta.url));
/** Runs the store worker in its own process; resolves to its trimmed stdout. */
function runWorker(args) {
  return new Promise((resolve, reject) => {
    const c = spawn(process.execPath, [WORKER, ...args], { stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    c.stdout.on("data", (d) => { out += d; });
    c.on("error", reject);
    c.on("close", () => resolve(out.trim()));
  });
}
/** Starts a lock holder on a fresh file; resolves once it holds the lock, to a promise of its exit code. */
async function startHolder(path, ms, kind) {
  const holder = spawn(process.execPath, [WORKER, "hold", path, ms, kind], { stdio: ["ignore", "pipe", "inherit"] });
  const closed = new Promise((resolve) => holder.on("close", resolve));
  await new Promise((resolve, reject) => {
    holder.stdout.on("data", (d) => { if (String(d).includes("locked")) resolve(undefined); });
    holder.on("close", (code) => reject(new Error(`holder exited with code ${code} before locking (its stderr says why)`)));
  });
  return { closed };
}

// Everything here runs on a real node:sqlite database, never a fake.
const T0 = "2026-01-01T00:00:00.000Z";
const at = (min) => new Date(Date.parse(T0) + min * 60_000).toISOString();
const ms = (n) => new Date(Date.parse(T0) + n).toISOString();
const HOUR = 3_600_000;

const client = (id, over = {}) => ({ clientId: id, clientName: `name ${id}`, redirectUris: ["https://app.example/cb"], createdAt: T0, firstCompletedAt: null, ...over });
const pending = (state, clientId, over = {}) => ({
  state, consentId: `consent-${state}`, clientId, redirectUri: "https://app.example/cb", clientState: "cs",
  codeChallenge: "ch", nonce: "n", codeVerifier: "v", resource: "https://bridge.example/mcp", createdAt: T0, expiresAt: at(30), ...over,
});
const code = (hash, clientId, over = {}) => ({
  codeHash: hash, clientId, redirectUri: "https://app.example/cb", codeChallenge: "ch", resource: "https://bridge.example/mcp", email: "operator@example.com",
  createdAt: T0, expiresAt: at(10), usedAt: null, ...over,
});
const refresh = (over = {}) => ({
  tokenHash: "hash-1", grantId: "grant-1", clientId: "client-1", email: "operator@example.com",
  createdAt: "2026-01-01T00:00:00.000Z", grantExpiresAt: "2026-01-31T00:00:00.000Z", usedAt: null, revokedAt: null, ...over,
});
const sec = (s) => new Date(Date.parse(T0) + s * 1000).toISOString();
const GRANT = { grantId: "grant-1", clientId: "client-1", email: "operator@example.com", grantExpiresAt: "2026-01-31T00:00:00.000Z" };
const rotate = (st, hash, nowIso, newHash, clientId = "client-1") => st.oauthRefreshRotate(hash, clientId, nowIso, { newTokenHash: newHash, createdAt: nowIso });
// The refresh tokens of a grant that would still rotate: unused, not revoked, not replaced.
const liveHashes = (st, grantId = "grant-1") => st.db.prepare(
  "SELECT token_hash FROM oauth_refresh_tokens WHERE grant_id = ? AND used_at IS NULL AND revoked_at IS NULL AND replaced_at IS NULL ORDER BY token_hash",
).all(grantId).map((r) => r.token_hash);

describe("OAuthStore", () => {
  let s;
  beforeEach(() => { s = new OAuthStore(":memory:"); });
  afterEach(() => { s.close(); });

  describe("single-use authorization code", () => {
    it("consumes a live code once, recording the grant its use issues; the replay loses", () => {
      s.oauthCodesAdd(code("h1", "c1"));
      const first = s.oauthCodesConsume("h1", at(1), "g-code");
      assert.equal(first?.clientId, "c1");
      assert.equal(first?.email, "operator@example.com");
      assert.equal(first?.grantId, "g-code");
      assert.equal(first?.resource, "https://bridge.example/mcp");
      s.oauthCodesAdd(code("h2", "c1", { resource: "" }));
      assert.equal(s.oauthCodesConsume("h2", at(1), "g-2")?.resource, "", "no resource asked for is stored as the empty string");
      assert.equal(s.oauthCodesConsume("h1", at(2), "g-other"), null);
      assert.equal(s.db.prepare("SELECT grant_id FROM oauth_auth_codes WHERE code_hash = 'h1'").get().grant_id, "g-code");
    });

    it("refuses an unknown code, and an expired code at and after its expiry", () => {
      assert.equal(s.oauthCodesConsume("nope", at(1), "g1"), null);
      s.oauthCodesAdd(code("h1", "c1"));
      assert.equal(s.oauthCodesConsume("h1", at(10), "g1"), null); // exactly at expiry
      assert.equal(s.oauthCodesConsume("h1", at(11), "g1"), null);
    });

    it("an expired refusal does not mark the code used or replayed (the guard is the write's own WHERE)", () => {
      s.oauthCodesAdd(code("h1", "c1"));
      assert.equal(s.oauthCodesConsume("h1", at(20), "g1"), null);
      const row = s.db.prepare("SELECT used_at, grant_id, replayed_at FROM oauth_auth_codes WHERE code_hash = 'h1'").get();
      assert.deepEqual({ ...row }, { used_at: null, grant_id: null, replayed_at: null });
    });

    it("a replayed code revokes the grant its first use issued, and only that grant", () => {
      s.oauthCodesAdd(code("h1", "c1"));
      s.oauthCodesConsume("h1", at(1), "g-code");
      s.oauthRefreshAdd(refresh({ tokenHash: "r1", grantId: "g-code" }));
      assert.equal(rotate(s, "r1", at(1), "r2")?.grantId, "g-code");
      s.oauthRefreshAdd(refresh({ tokenHash: "x1", grantId: "g-else" }));
      assert.equal(s.oauthCodesConsume("h1", at(2), "g-replay"), null);
      assert.deepEqual(liveHashes(s, "g-code"), []);
      assert.equal(rotate(s, "r2", at(3), "r3"), null);
      assert.deepEqual(liveHashes(s, "g-else"), ["x1"]);
    });

    it("a replay that lands before the first refresh token is stored still revokes that token", () => {
      s.oauthCodesAdd(code("h1", "c1"));
      s.oauthCodesConsume("h1", at(1), "g-code");
      assert.equal(s.oauthCodesConsume("h1", at(1), "g-replay"), null);
      s.oauthRefreshAdd(refresh({ tokenHash: "r1", grantId: "g-code" }));
      assert.deepEqual(liveHashes(s, "g-code"), []);
      assert.equal(rotate(s, "r1", at(2), "r2"), null);
    });

    it("throws when no grant id is given to record", () => {
      s.oauthCodesAdd(code("h1", "c1"));
      for (const bad of [undefined, "", 5]) assert.throws(() => s.oauthCodesConsume("h1", at(1), bad), /grant id/);
      assert.equal(s.oauthCodesConsume("h1", at(1), "g1")?.grantId, "g1");
    });
  });

  describe("refresh token rotation and reuse", () => {
    it("rotates once; reusing the rotated token after the grace revokes the whole grant, its successor included", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      assert.deepEqual(rotate(s, "t1", at(1), "t2"), GRANT);
      assert.equal(rotate(s, "t1", at(2), "t3"), null); // 60 s later: past the grace
      assert.equal(rotate(s, "t2", at(3), "t4"), null);
      const rows = s.db.prepare("SELECT token_hash, revoked_at FROM oauth_refresh_tokens ORDER BY token_hash").all();
      assert.deepEqual(rows.map((r) => r.token_hash), ["t1", "t2"]);
      assert.ok(rows.every((r) => r.revoked_at === at(2)));
    });

    it("reuse of one grant leaves another grant alone", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "a1", grantId: "ga" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "b1", grantId: "gb" }));
      rotate(s, "a1", at(1), "a2");
      assert.equal(rotate(s, "a1", at(2), "a3"), null);
      assert.notEqual(rotate(s, "b1", at(3), "b2"), null);
    });

    it("a wrong client id is refused without touching the row", () => {
      s.oauthRefreshAdd(refresh());
      assert.equal(rotate(s, "hash-1", at(1), "n1", "someone-else"), null);
      assert.notEqual(rotate(s, "hash-1", at(2), "n2"), null);
    });

    it("refuses an unknown token", () => {
      assert.equal(rotate(s, "nope", at(1), "n1"), null);
    });
  });

  // The client that sends two refreshes at once, or retries after a lost response, must
  // not be signed out; and there is never more than one live refresh token per grant.
  describe("refresh grace: a retry within 30 seconds", () => {
    it("a retry of the rotated token gets a new token, the lost one dies, and exactly one stays live", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      assert.deepEqual(rotate(s, "t0", sec(0), "t1"), GRANT);
      assert.deepEqual(rotate(s, "t0", sec(20), "t2"), GRANT);
      assert.deepEqual(liveHashes(s), ["t2"]);
      assert.deepEqual(rotate(s, "t0", sec(30), "t3"), GRANT); // exactly 30 s after the first use: still inside
      assert.deepEqual(liveHashes(s), ["t3"]);
      assert.deepEqual(rotate(s, "t3", sec(40), "t4"), GRANT); // the client carries on with the live token
      assert.deepEqual(liveHashes(s), ["t4"]);
      assert.equal(s.db.prepare("SELECT parent_hash FROM oauth_refresh_tokens WHERE token_hash = 't3'").get().parent_hash, "t0");
    });

    it("the grace runs from the token's first use, not its creation", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" })); // created at sec(0)
      assert.deepEqual(rotate(s, "t0", sec(100), "t1"), GRANT);
      assert.deepEqual(rotate(s, "t0", sec(110), "t2"), GRANT);
      assert.deepEqual(liveHashes(s), ["t2"]);
    });

    it("a retry after the grace is reuse and revokes the grant", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      rotate(s, "t0", sec(0), "t1");
      assert.equal(rotate(s, "t0", sec(31), "t2"), null);
      assert.deepEqual(liveHashes(s), []);
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE token_hash = 't2'").get().n, 0);
    });

    it("a retry after the new token was used is reuse and revokes the grant, even inside the grace", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      rotate(s, "t0", sec(0), "t1");
      rotate(s, "t1", sec(5), "t2");
      assert.equal(rotate(s, "t0", sec(10), "t3"), null);
      assert.deepEqual(liveHashes(s), []);
    });

    it("presenting the token a grace retry replaced revokes the grant", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      rotate(s, "t0", sec(0), "t1");
      rotate(s, "t0", sec(5), "t2");
      assert.equal(rotate(s, "t1", sec(6), "t3"), null);
      assert.deepEqual(liveHashes(s), []);
    });

    it("issues nothing when the retried token has no live child, and leaves the grant alone", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      rotate(s, "t0", sec(0), "t1");
      s.db.prepare("DELETE FROM oauth_refresh_tokens WHERE token_hash = 't1'").run();
      assert.equal(rotate(s, "t0", sec(5), "t2"), null);
      assert.equal(s.db.prepare("SELECT revoked_at FROM oauth_refresh_tokens WHERE token_hash = 't0'").get().revoked_at, null);
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE token_hash = 't2'").get().n, 0);
    });

    it("oauthRefreshConsume is not a public way around the rotation", () => {
      assert.equal(typeof s.oauthRefreshConsume, "undefined");
    });

    it("oauthRefreshRevokeGrant revokes every token of one grant, keeps the first revoke time, and leaves another grant alone", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "a1", grantId: "ga" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "a2", grantId: "ga", usedAt: at(1) }));
      s.oauthRefreshAdd(refresh({ tokenHash: "b1", grantId: "gb" }));
      s.oauthRefreshRevokeGrant("ga", at(2));
      s.oauthRefreshRevokeGrant("ga", at(3));
      const rows = s.db.prepare("SELECT token_hash, revoked_at FROM oauth_refresh_tokens ORDER BY token_hash").all();
      assert.deepEqual(rows.map((r) => [r.token_hash, r.revoked_at]), [["a1", at(2)], ["a2", at(2)], ["b1", null]]);
      assert.equal(rotate(s, "a1", at(4), "a1-next"), null);
      assert.notEqual(rotate(s, "b1", at(4), "b1-next"), null);
    });

    it("oauthGrantIsLive: true for a live grant of that client, and after a normal rotation", () => {
      s.oauthRefreshAdd(refresh());
      assert.equal(s.oauthGrantIsLive("grant-1", "client-1", at(1)), true);
      assert.notEqual(rotate(s, "hash-1", at(2), "hash-2"), null);
      assert.equal(s.oauthGrantIsLive("grant-1", "client-1", at(3)), true);
    });

    it("oauthGrantIsLive: false for an unknown grant, another client's grant, a revoked grant and an expired grant", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "a1", grantId: "ga" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "b1", grantId: "gb" }));
      assert.equal(s.oauthGrantIsLive("nope", "client-1", at(1)), false);
      assert.equal(s.oauthGrantIsLive("ga", "client-2", at(1)), false);
      s.oauthRefreshRevokeGrant("ga", at(2));
      assert.equal(s.oauthGrantIsLive("ga", "client-1", at(3)), false);
      assert.equal(s.oauthGrantIsLive("gb", "client-1", at(3)), true);
      // grantExpiresAt is an inclusive cutoff, as in the rotation
      assert.equal(s.oauthGrantIsLive("gb", "client-1", "2026-01-30T23:59:59.000Z"), true);
      assert.equal(s.oauthGrantIsLive("gb", "client-1", "2026-01-31T00:00:00.000Z"), false);
    });

    it("oauthGrantIsLive: false once a reuse revokes the grant, and once its code is replayed", () => {
      s.oauthRefreshAdd(refresh());
      assert.notEqual(rotate(s, "hash-1", at(1), "hash-2"), null);
      assert.equal(rotate(s, "hash-1", at(5), "hash-3"), null); // reuse outside the grace
      assert.equal(s.oauthGrantIsLive("grant-1", "client-1", at(6)), false);

      s.oauthCodesAdd(code("code-1", "client-1"));
      assert.notEqual(s.oauthCodesConsume("code-1", at(1), "grant-c"), null);
      s.oauthRefreshAdd(refresh({ tokenHash: "c1", grantId: "grant-c" }));
      assert.equal(s.oauthGrantIsLive("grant-c", "client-1", at(2)), true);
      assert.equal(s.oauthCodesConsume("code-1", at(2), "grant-other"), null);
      assert.equal(s.oauthGrantIsLive("grant-c", "client-1", at(3)), false);
    });
  });

  // Absolute grant lifetime, exercised on the store's own guard: going through the server
  // would also run the sweep, which deletes the same row for a different reason and would
  // mask a broken guard behind a "not found".
  describe("refresh token absolute grant lifetime", () => {
    it("refuses a row whose grantExpiresAt is past, without marking it used", () => {
      s.oauthRefreshAdd(refresh());
      assert.equal(rotate(s, "hash-1", "2026-02-01T00:00:00.000Z", "n1"), null);
      assert.notEqual(rotate(s, "hash-1", "2026-01-15T00:00:00.000Z", "n2"), null);
    });

    it("treats exactly grantExpiresAt as expired (an inclusive cutoff)", () => {
      s.oauthRefreshAdd(refresh());
      assert.equal(rotate(s, "hash-1", "2026-01-31T00:00:00.000Z", "n1"), null);
      assert.notEqual(rotate(s, "hash-1", "2026-01-30T23:59:59.000Z", "n2"), null);
    });

    it("oauthRefreshSweepExpired deletes only rows past grantExpiresAt", () => {
      s.oauthRefreshAdd(refresh({ tokenHash: "expired-1", grantId: "g-expired" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "live-1", grantId: "g-live", grantExpiresAt: "2026-06-01T00:00:00.000Z" }));
      s.oauthRefreshSweepExpired("2026-02-01T00:00:00.000Z");
      const left = s.db.prepare("SELECT token_hash FROM oauth_refresh_tokens").all().map((r) => r.token_hash);
      assert.deepEqual(left, ["live-1"]);
    });
  });

  describe("unclaimed clients: count and sweep", () => {
    it("oauthClientsCountUnclaimed counts registered-never-signed-in clients only", () => {
      assert.equal(s.oauthClientsCountUnclaimed(), 0);
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      s.oauthClientsAdd(client("done", { firstCompletedAt: at(1) }));
      assert.equal(s.oauthClientsCountUnclaimed(), 2);
      s.oauthClientsMarkCompleted("a", at(2));
      assert.equal(s.oauthClientsCountUnclaimed(), 1);
    });

    it("20 completed clients leave the unclaimed count at zero", () => {
      for (let i = 0; i < 20; i++) s.oauthClientsAdd(client(`c${i}`, { firstCompletedAt: at(1) }));
      assert.equal(s.oauthClientsCountUnclaimed(), 0);
    });

    it("oauthClientsRegister at the cap evicts the oldest unprotected unclaimed client; with every one protected it adds nothing", () => {
      s.oauthClientsAdd(client("done", { firstCompletedAt: at(1) }));
      for (let i = 0; i < 20; i++) assert.equal(s.oauthClientsRegister(client(`c${i}`, { createdAt: ms(i) }), HOUR, 20), true);
      assert.equal(s.oauthClientsCountUnclaimed(), 20, "a completed client does not count");
      assert.equal(s.oauthClientsRegister(client("n1", { createdAt: at(1) }), HOUR, 20), true);
      assert.equal(s.oauthClientsGet("c0"), null, "the oldest unprotected one made room");
      assert.notEqual(s.oauthClientsGet("c1"), null);
      assert.equal(s.oauthClientsCountUnclaimed(), 20);
      // protect every unclaimed client but c5: a code, an approved sign-in, or a first-hour sign-in
      const ids = s.db.prepare("SELECT client_id FROM oauth_clients WHERE first_completed_at IS NULL").all().map((r) => String(r.client_id));
      for (const [i, id] of ids.entries()) {
        if (id === "c5") continue;
        if (i % 3 === 0) s.oauthCodesAdd(code(`h-${id}`, id, { createdAt: at(1), expiresAt: at(10) }));
        else s.oauthPendingAdd(pending(`st-${id}`, id, { createdAt: at(1), expiresAt: at(31) }));
      }
      s.oauthPendingApprove("consent-st-c1", "cookie-hash", at(1));
      assert.equal(s.oauthClientsRegister(client("n2", { createdAt: at(2) }), HOUR, 20), true);
      assert.equal(s.oauthClientsGet("c5"), null, "the only unprotected one goes, though older ones exist");
      assert.notEqual(s.oauthClientsGet("c1"), null);
      assert.equal(s.oauthClientsRegister(client("n3", { createdAt: at(3) }), HOUR, 20), true, "n2 itself is unprotected");
      assert.equal(s.oauthClientsGet("n2"), null);
      s.oauthPendingAdd(pending("st-n3", "n3", { createdAt: at(3), expiresAt: at(33) }));
      assert.equal(s.oauthClientsRegister(client("n4", { createdAt: at(4) }), HOUR, 20), false, "every unclaimed client is protected");
      assert.equal(s.oauthClientsGet("n4"), null);
      assert.equal(s.oauthClientsCountUnclaimed(), 20);
      assert.notEqual(s.oauthClientsGet("done"), null, "a completed client is never evicted");
      assert.throws(() => s.oauthClientsRegister(client("bad"), 0, 20), /ttl/);
      assert.equal(s.oauthClientsGet("bad"), null, "a refused call leaves no client and no open transaction");
      assert.equal(s.db.isTransaction, false);
    });

    it("a client starts unapproved; oauthClientsSetApproved sets and clears it, and is false for an unknown client", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      assert.equal(s.oauthClientsGet("a")?.approved, false);
      assert.equal(s.oauthClientsSetApproved("a", true), true);
      assert.equal(s.oauthClientsGet("a")?.approved, true);
      assert.equal(s.oauthClientsGet("b")?.approved, false, "only that client");
      assert.equal(s.oauthClientsSetApproved("a", false), true);
      assert.equal(s.oauthClientsGet("a")?.approved, false);
      assert.equal(s.oauthClientsSetApproved("nobody", true), false);
      assert.equal(s.oauthClientsGet("nobody"), null);
    });

    it("a client starts with no allowed tools; oauthClientsSetTools replaces the list, and is false for an unknown client", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, []);
      assert.equal(s.oauthClientsSetTools("a", ["search", "read_note"]), true);
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, ["search", "read_note"]);
      assert.deepEqual(s.oauthClientsGet("b")?.allowedTools, [], "only that client");
      assert.equal(s.oauthClientsSetTools("a", ["search"]), true);
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, ["search"], "the list is replaced, not merged");
      assert.equal(s.oauthClientsSetTools("a", []), true);
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, []);
      assert.equal(s.oauthClientsSetTools("nobody", ["search"]), false);
    });

    it("oauthClientsSetTools refuses a list that is not an array of non-empty strings, and writes nothing", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsSetTools("a", ["search"]);
      for (const bad of ["search", null, [1], [""], [["search"]], [{ name: "search" }]]) {
        assert.throws(() => s.oauthClientsSetTools("a", /** @type {any} */ (bad)), TypeError, JSON.stringify(bad));
      }
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, ["search"]);
    });

    it("reads a stored tool list only if it is an array of non-empty strings; anything else is [] (fail closed)", () => {
      s.oauthClientsAdd(client("a"));
      const stored = (json) => {
        s.db.prepare("UPDATE oauth_clients SET allowed_tools_json = ? WHERE client_id = 'a'").run(json);
        return s.oauthClientsGet("a")?.allowedTools;
      };
      for (const bad of ['"read_file"', "{}", "null", "[1]", '[""]', '["ok", 2]', '[["ok"]]', "42", "true", '["broken', ""]) {
        assert.deepEqual(stored(bad), [], bad);
      }
      assert.deepEqual(stored('["read_file","search"]'), ["read_file", "search"]);
    });

    it("opens a store made before the tool list existed: the column is added, the client reads [] and its list can be set", (t) => {
      const path = join(tmpDir(t), "old.sqlite");
      const old = new DatabaseSync(path);
      old.exec(`CREATE TABLE oauth_clients (
        client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris_json TEXT NOT NULL,
        created_at TEXT NOT NULL, first_completed_at TEXT, approved INTEGER NOT NULL DEFAULT 0)`);
      old.prepare("INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at, approved) VALUES ('a', 'app', '[]', ?, 1)").run(T0);
      old.close();
      const s2 = new OAuthStore(path);
      const got = s2.oauthClientsGet("a");
      assert.equal(got?.approved, true);
      assert.deepEqual(got?.allowedTools, []);
      assert.equal(s2.oauthClientsSetTools("a", ["search"]), true);
      assert.deepEqual(s2.oauthClientsGet("a")?.allowedTools, ["search"]);
      s2.close();
      const s3 = new OAuthStore(path);
      t.after(() => s3.close());
      assert.deepEqual(s3.oauthClientsGet("a")?.allowedTools, ["search"], "reopening a migrated file adds nothing twice");
    });

    it("the migration tolerates another handle adding the column between its check and its ALTER, and still throws a real failure", (t) => {
      const path = join(tmpDir(t), "race.sqlite");
      const make = () => {
        const d = new DatabaseSync(path);
        d.exec("CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris_json TEXT NOT NULL, created_at TEXT NOT NULL, first_completed_at TEXT, approved INTEGER NOT NULL DEFAULT 0)");
        return d;
      };
      const mine = make();
      const other = make();
      t.after(() => { mine.close(); other.close(); });
      let first = true;
      // The first column check sees the old table; right after it, the other handle adds the column.
      const racing = {
        prepare(sql) {
          const st = mine.prepare(sql);
          if (!first) return st;
          first = false;
          const rows = st.all();
          other.exec("ALTER TABLE oauth_clients ADD COLUMN allowed_tools_json TEXT NOT NULL DEFAULT '[]'");
          return { all: () => rows };
        },
        exec: (sql) => mine.exec(sql),
      };
      assert.doesNotThrow(() => addClientColumn(/** @type {any} */ (racing), "allowed_tools_json", "TEXT NOT NULL DEFAULT '[]'"));
      assert.ok(mine.prepare("PRAGMA table_info(oauth_clients)").all().some((c) => c.name === "allowed_tools_json"));
      // An ALTER that fails for another reason, the column still missing, is not swallowed.
      const fresh = new DatabaseSync(":memory:");
      t.after(() => fresh.close());
      fresh.exec("CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY)");
      const broken = { prepare: (sql) => fresh.prepare(sql), exec: () => { throw new Error("disk I/O error"); } };
      assert.throws(() => addClientColumn(/** @type {any} */ (broken), "allowed_tools_json", "TEXT NOT NULL DEFAULT '[]'"), /disk I\/O error/);
    });

    it("oauthClientsApprove sets approved and the tool list together, is false for an unknown client, and refuses an empty or bad list writing nothing", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      assert.equal(s.oauthClientsApprove("a", ["search", "read_note"]), true);
      const a = s.oauthClientsGet("a");
      assert.equal(a?.approved, true);
      assert.deepEqual(a?.allowedTools, ["search", "read_note"]);
      assert.equal(s.oauthClientsGet("b")?.approved, false, "only that client");
      assert.equal(s.oauthClientsApprove("nobody", ["search"]), false);
      for (const bad of [[], [""], "search", null, [1]]) {
        assert.throws(() => s.oauthClientsApprove("b", /** @type {any} */ (bad)), TypeError, JSON.stringify(bad));
      }
      assert.equal(s.oauthClientsGet("b")?.approved, false, "a refused list approves nothing");
      assert.deepEqual(s.oauthClientsGet("b")?.allowedTools, []);
      assert.equal(s.db.isTransaction, false);
    });

    it("oauthClientsApprove is one write transaction: a failure after the tool list is written rolls it back", () => {
      s.oauthClientsAdd(client("a"));
      s.db.exec("CREATE TRIGGER no_approve BEFORE UPDATE OF approved ON oauth_clients BEGIN SELECT RAISE(ABORT, 'refused by test'); END");
      assert.throws(() => s.oauthClientsApprove("a", ["search"]), /refused by test/);
      assert.deepEqual(s.oauthClientsGet("a")?.allowedTools, [], "the tool list was rolled back with the approval");
      assert.equal(s.db.isTransaction, false);
    });

    it("oauthClientsList returns every client with its approval, tools and last use, oldest first", () => {
      assert.deepEqual(s.oauthClientsList(), []);
      s.oauthClientsAdd(client("b", { createdAt: at(1) }));
      s.oauthClientsAdd(client("a", { createdAt: at(2) }));
      s.oauthClientsApprove("a", ["search"]);
      const list = s.oauthClientsList();
      assert.deepEqual(list.map((c) => c.clientId), ["b", "a"]);
      assert.deepEqual(list.map((c) => [c.approved, c.allowedTools, c.lastUsedAt]), [[false, [], null], [true, ["search"], null]]);
      assert.deepEqual(list[0].redirectUris, ["https://app.example/cb"]);
    });

    it("oauthClientsMarkUsed records the last use, writing at most once a minute per client", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      assert.equal(s.oauthClientsGet("a")?.lastUsedAt, null);
      s.oauthClientsMarkUsed("a", sec(10));
      assert.equal(s.oauthClientsGet("a")?.lastUsedAt, sec(10));
      assert.equal(s.oauthClientsGet("b")?.lastUsedAt, null, "only that client");
      s.oauthClientsMarkUsed("a", sec(69));
      assert.equal(s.oauthClientsGet("a")?.lastUsedAt, sec(10), "inside the minute nothing is written");
      s.oauthClientsMarkUsed("a", sec(70));
      assert.equal(s.oauthClientsGet("a")?.lastUsedAt, sec(70), "a minute on it is written again");
      s.oauthClientsMarkUsed("nobody", sec(80));
      assert.equal(s.oauthClientsGet("nobody"), null);
    });

    it("oauthClientsRevoke revokes every grant of the client, deletes it with its pending rows and codes, and leaves another client alone", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      s.oauthClientsApprove("a", ["search"]);
      s.oauthRefreshAdd(refresh({ tokenHash: "a1", grantId: "ga1", clientId: "a" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "a2", grantId: "ga2", clientId: "a" }));
      s.oauthRefreshAdd(refresh({ tokenHash: "b1", grantId: "gb", clientId: "b" }));
      s.oauthPendingAdd(pending("sa", "a"));
      s.oauthPendingAdd(pending("sb", "b"));
      s.oauthCodesAdd(code("ca", "a"));
      s.oauthCodesAdd(code("cb", "b"));
      assert.equal(s.oauthClientsRevoke("a", at(1)), true);
      assert.equal(s.oauthClientsGet("a"), null);
      assert.equal(s.oauthGrantIsLive("ga1", "a", at(2)), false);
      assert.equal(s.oauthGrantIsLive("ga2", "a", at(2)), false);
      assert.equal(rotate(s, "a1", at(2), "a1-next", "a"), null, "its refresh token no longer rotates");
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending_authorizations WHERE client_id = 'a'").get().n, 0);
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_auth_codes WHERE client_id = 'a'").get().n, 0);
      assert.notEqual(s.oauthClientsGet("b"), null);
      assert.equal(s.oauthGrantIsLive("gb", "b", at(2)), true);
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending_authorizations WHERE client_id = 'b'").get().n, 1);
      assert.equal(s.db.prepare("SELECT COUNT(*) AS n FROM oauth_auth_codes WHERE client_id = 'b'").get().n, 1);
      assert.equal(s.oauthClientsRevoke("a", at(3)), false, "an unknown client is false");
      assert.equal(s.db.isTransaction, false);
    });

    it("oauthClientsRevoke is one write transaction: a failure deleting the client keeps its grants live", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthRefreshAdd(refresh({ tokenHash: "a1", grantId: "ga1", clientId: "a" }));
      s.db.exec("CREATE TRIGGER no_delete BEFORE DELETE ON oauth_clients BEGIN SELECT RAISE(ABORT, 'refused by test'); END");
      assert.throws(() => s.oauthClientsRevoke("a", at(1)), /refused by test/);
      assert.equal(s.oauthGrantIsLive("ga1", "a", at(2)), true, "the grant revoke was rolled back");
      assert.notEqual(s.oauthClientsGet("a"), null);
      assert.equal(s.db.isTransaction, false);
    });

    it("markCompleted records only the first completion", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsMarkCompleted("a", at(1));
      s.oauthClientsMarkCompleted("a", at(5));
      assert.equal(s.oauthClientsGet("a")?.firstCompletedAt, at(1));
    });

    it("sweeps an unclaimed client older than the hour, and keeps a younger one", () => {
      s.oauthClientsAdd(client("old"));
      s.oauthClientsAdd(client("young", { createdAt: at(30) }));
      s.oauthClientsSweepUnclaimed(at(61), HOUR);
      assert.equal(s.oauthClientsGet("old"), null);
      assert.notEqual(s.oauthClientsGet("young"), null);
    });

    it("keeps a client registered exactly one hour ago, sweeps it a millisecond later", () => {
      s.oauthClientsAdd(client("edge"));
      s.oauthClientsSweepUnclaimed(at(60), HOUR);
      assert.notEqual(s.oauthClientsGet("edge"), null);
      s.oauthClientsSweepUnclaimed(ms(HOUR + 1), HOUR);
      assert.equal(s.oauthClientsGet("edge"), null);
    });

    it("never sweeps a completed client", () => {
      s.oauthClientsAdd(client("done", { firstCompletedAt: at(1) }));
      s.oauthClientsSweepUnclaimed(at(1001), HOUR);
      assert.notEqual(s.oauthClientsGet("done"), null);
    });

    it("refuses a ttl that is not a positive whole number of milliseconds", () => {
      for (const bad of [0, -1, 1.5, "3600000", undefined]) assert.throws(() => s.oauthClientsSweepUnclaimed(at(61), bad), /ttl/);
    });

    it("an unexpired pending authorization made in the client's first hour protects it, approved or not, until it expires", () => {
      s.oauthClientsAdd(client("mid"));
      s.oauthPendingAdd(pending("st1", "mid", { createdAt: at(50), expiresAt: at(80) }));
      s.oauthClientsSweepUnclaimed(at(61), HOUR);
      assert.notEqual(s.oauthClientsGet("mid"), null);
      s.oauthClientsSweepUnclaimed(at(81), HOUR);
      assert.equal(s.oauthClientsGet("mid"), null);
    });

    it("an approval protects only inside the client's first hour: approved at 50 holds at 70, approved at 61 does not", () => {
      s.oauthClientsAdd(client("early"));
      s.oauthClientsAdd(client("late"));
      s.oauthPendingAdd(pending("p1", "early", { createdAt: at(50), expiresAt: at(80) }));
      s.oauthPendingAdd(pending("p2", "late", { createdAt: at(61), expiresAt: at(91) }));
      assert.equal(s.oauthPendingApprove("consent-p1", "cookie-hash", at(50)), true);
      assert.equal(s.oauthPendingApprove("consent-p2", "cookie-hash", at(61)), true);
      s.oauthClientsSweepUnclaimed(at(70), HOUR);
      assert.notEqual(s.oauthClientsGet("early"), null, "approved at minute 50, protects at 70");
      assert.equal(s.oauthClientsGet("late"), null, "approved at minute 61, after the first hour: no protection");
      s.oauthClientsSweepUnclaimed(at(80), HOUR);
      assert.equal(s.oauthClientsGet("early"), null, "only until the row expires");
    });

    it("approving fresh sign-ins after the first hour cannot keep a client from eviction at the cap", () => {
      for (let i = 0; i < 20; i++) s.oauthClientsAdd(client(`c${i}`, { createdAt: ms(i) }));
      // a stranger opens and approves a fresh sign-in on every client at minute 61
      for (let i = 0; i < 20; i++) {
        s.oauthPendingAdd(pending(`st${i}`, `c${i}`, { createdAt: at(61), expiresAt: at(91) }));
        assert.equal(s.oauthPendingApprove(`consent-st${i}`, "cookie-hash", at(61)), true);
      }
      // approvals made after the clients' first hour protect nothing, so the registration
      // clears them and lands
      assert.equal(s.oauthClientsRegister(client("new", { createdAt: at(62) }), HOUR, 20), true);
      assert.equal(s.oauthClientsGet("c0"), null);
    });

    it("a pending authorization made after the client's first hour does not protect it (the edge is exclusive)", () => {
      // GET /authorize makes a pending row with no operator action; without this a stranger
      // could hold the cap for ever by reopening sign-ins.
      s.oauthClientsAdd(client("late"));
      s.oauthClientsAdd(client("edge"));
      s.oauthPendingAdd(pending("st1", "late", { createdAt: at(60), expiresAt: at(90) }));
      s.oauthPendingAdd(pending("st2", "edge", { createdAt: ms(HOUR - 1), expiresAt: at(90) }));
      s.oauthClientsSweepUnclaimed(at(61), HOUR);
      assert.equal(s.oauthClientsGet("late"), null);
      assert.notEqual(s.oauthClientsGet("edge"), null);
    });

    it("a pending row consumed by the callback still protects its client until it is deleted after the code is written", () => {
      s.oauthClientsAdd(client("mid"));
      s.oauthPendingAdd(pending("st1", "mid", { createdAt: at(50), expiresAt: at(80) }));
      assert.notEqual(s.oauthPendingConsume("st1", at(70)), null);
      s.oauthClientsSweepUnclaimed(at(70), HOUR); // the callback is waiting on the upstream
      assert.notEqual(s.oauthClientsGet("mid"), null);
      s.oauthCodesAdd(code("h1", "mid", { createdAt: at(70), expiresAt: at(71) }));
      s.oauthPendingDelete("st1");
      s.oauthClientsSweepUnclaimed(at(70), HOUR); // now the code protects it
      assert.notEqual(s.oauthClientsGet("mid"), null);
      s.oauthClientsSweepUnclaimed(at(72), HOUR); // and nothing once the code expired
      assert.equal(s.oauthClientsGet("mid"), null);
    });

    it("skips a client with an unexpired unredeemed code; sweeps it once the code expires or is used", () => {
      s.oauthClientsAdd(client("a"));
      s.oauthClientsAdd(client("b"));
      s.oauthCodesAdd(code("ha", "a", { expiresAt: at(70) }));
      s.oauthCodesAdd(code("hb", "b", { expiresAt: at(70) }));
      s.oauthClientsSweepUnclaimed(at(61), HOUR);
      assert.notEqual(s.oauthClientsGet("a"), null);
      assert.notEqual(s.oauthClientsGet("b"), null);
      s.oauthCodesConsume("hb", at(62), "g-b"); // redeemed
      s.oauthClientsSweepUnclaimed(at(63), HOUR);
      assert.equal(s.oauthClientsGet("b"), null); // redeemed code no longer protects it
      assert.notEqual(s.oauthClientsGet("a"), null);
      s.oauthClientsSweepUnclaimed(at(71), HOUR); // code expired unredeemed
      assert.equal(s.oauthClientsGet("a"), null);
    });

    it("the sweep guards only its own client's rows", () => {
      s.oauthClientsAdd(client("mid"));
      s.oauthClientsAdd(client("idle"));
      s.oauthPendingAdd(pending("st1", "mid", { createdAt: at(50), expiresAt: at(80) }));
      s.oauthClientsSweepUnclaimed(at(61), HOUR);
      assert.notEqual(s.oauthClientsGet("mid"), null);
      assert.equal(s.oauthClientsGet("idle"), null);
    });
  });

  describe("pending authorizations and the consent handle", () => {
    it("consume is single-use; a live row stays, marked, until deleted; an expired row is refused and deleted", () => {
      s.oauthPendingAdd(pending("st1", "c1"));
      assert.equal(s.oauthPendingConsume("st1", at(1))?.clientState, "cs");
      assert.equal(s.oauthPendingConsume("st1", at(2)), null);
      s.oauthPendingAdd(pending("st2", "c1"));
      assert.equal(s.oauthPendingConsume("st2", at(30)), null); // exactly at expiry
      const rows = () => s.db.prepare("SELECT state, consumed_at FROM oauth_pending_authorizations ORDER BY state").all().map((r) => [r.state, r.consumed_at]);
      assert.deepEqual(rows(), [["st1", at(1)]]);
      s.oauthPendingDelete("st1");
      assert.deepEqual(rows(), []);
    });

    it("a consumed row is closed to the consent handle: no lookup, no approve", () => {
      s.oauthPendingAdd(pending("st1", "c1"));
      s.oauthPendingAdd(pending("st2", "c1"));
      assert.notEqual(s.oauthPendingConsume("st1", at(1)), null);
      assert.equal(s.oauthPendingGetByConsent("consent-st1", at(2)), null);
      assert.equal(s.oauthPendingApprove("consent-st1", "h", at(2)), false);
      assert.notEqual(s.oauthPendingGetByConsent("consent-st2", at(2)), null);
      assert.equal(s.oauthPendingApprove("consent-st2", "h", at(2)), true);
    });

    it("a pending row carries the resource the client asked for to the lookup and the consume", () => {
      s.oauthPendingAdd(pending("st1", "c1"));
      s.oauthPendingAdd(pending("st2", "c1", { resource: "" }));
      assert.equal(s.oauthPendingGetByConsent("consent-st1", at(1))?.resource, "https://bridge.example/mcp");
      assert.equal(s.oauthPendingConsume("st1", at(1))?.resource, "https://bridge.example/mcp");
      assert.equal(s.oauthPendingConsume("st2", at(1))?.resource, "");
    });

    it("looks a row up by its consent id without consuming it", () => {
      s.oauthPendingAdd(pending("st1", "c1"));
      const p = s.oauthPendingGetByConsent("consent-st1", at(1));
      assert.equal(p?.state, "st1");
      assert.equal(p?.consentCookieHash, null);
      assert.notEqual(s.oauthPendingGetByConsent("consent-st1", at(2)), null);
      assert.equal(s.oauthPendingGetByConsent("consent-st1", at(30)), null);
      assert.equal(s.oauthPendingGetByConsent("st1", at(1)), null); // the state is not the handle
    });

    it("approve stores the cookie hash once; a second approve cannot swap it", () => {
      s.oauthPendingAdd(pending("st1", "c1"));
      assert.equal(s.oauthPendingApprove("consent-st1", "hash-a", at(1)), true);
      assert.equal(s.oauthPendingApprove("consent-st1", "hash-b", at(2)), false);
      assert.equal(s.oauthPendingConsume("st1", at(3))?.consentCookieHash, "hash-a");
    });

    it("approve refuses an unknown or expired row", () => {
      assert.equal(s.oauthPendingApprove("nope", "h", at(1)), false);
      s.oauthPendingAdd(pending("st1", "c1"));
      assert.equal(s.oauthPendingApprove("consent-st1", "h", at(31)), false);
    });
  });

  describe("two handles on one database file (two processes)", () => {
    let a, b;
    beforeEach((t) => {
      const path = join(tmpDir(t), "bridge.db");
      a = new OAuthStore(path);
      b = new OAuthStore(path);
    });
    afterEach(() => {
      a.close();
      b.close();
    });

    it("a pending state is consumed by exactly one handle", () => {
      a.oauthPendingAdd(pending("st1", "c1"));
      // simulate the race: b's consume lands between a's read and a's write
      const realPrepare = a.db.prepare.bind(a.db);
      let raced = false;
      a.db.prepare = (sql) => {
        if (!raced && /^\s*UPDATE oauth_pending_authorizations SET consumed_at/.test(sql)) {
          raced = true;
          assert.equal(b.oauthPendingConsume("st1", at(1))?.state, "st1");
        }
        return realPrepare(sql);
      };
      assert.equal(a.oauthPendingConsume("st1", at(1)), null);
      assert.equal(b.oauthPendingConsume("st1", at(2)), null);
    });

    it("sequentially, the second handle gets null and an expired row is refused by both", () => {
      a.oauthPendingAdd(pending("st1", "c1"));
      assert.notEqual(a.oauthPendingConsume("st1", at(1)), null);
      assert.equal(b.oauthPendingConsume("st1", at(2)), null);
      a.oauthPendingAdd(pending("st2", "c1"));
      assert.equal(b.oauthPendingConsume("st2", at(30)), null);
      assert.equal(a.oauthPendingConsume("st2", at(31)), null);
    });

    it("six processes refreshing one token at the same instant all get a token, and exactly one stays live", { timeout: 60_000 }, async (t) => {
      const path = join(tmpDir(t), "race.db");
      const s0 = new OAuthStore(path);
      t.after(() => s0.close());
      s0.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      const startAt = String(Date.now() + 1500);
      const outs = await Promise.all(Array.from({ length: 6 }, (_, i) => runWorker(["rotate", path, startAt, "t0", "client-1", sec(1), `n${i}`])));
      for (const o of outs) assert.deepEqual(JSON.parse(o), GRANT, o);
      const live = liveHashes(s0);
      assert.equal(live.length, 1);
      assert.match(live[0], /^n[0-5]$/);
      assert.equal(s0.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE revoked_at IS NOT NULL").get().n, 0);
      assert.deepEqual(rotate(s0, live[0], sec(10), "next"), GRANT); // not signed out
      assert.deepEqual(liveHashes(s0), ["next"]);
    });

    it("a retry through another handle within the grace succeeds and leaves one live token", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t0" }));
      assert.deepEqual(rotate(a, "t0", sec(0), "t1"), GRANT);
      assert.deepEqual(rotate(b, "t0", sec(3), "t2"), GRANT);
      assert.deepEqual(liveHashes(a), ["t2"]);
    });

    it("oauthRefreshAdd into a revoked grant yields a revoked row, so a late insert cannot revive it", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      rotate(a, "t1", at(1), "t2");
      assert.equal(rotate(a, "t1", at(2), "tx"), null); // reuse after the grace: grant revoked
      a.oauthRefreshAdd(refresh({ tokenHash: "t3", createdAt: at(3) }));
      assert.notEqual(b.db.prepare("SELECT revoked_at FROM oauth_refresh_tokens WHERE token_hash = 't3'").get().revoked_at, null);
      assert.equal(rotate(b, "t3", at(4), "t4"), null);
      // another grant is unaffected
      a.oauthRefreshAdd(refresh({ tokenHash: "x1", grantId: "other" }));
      assert.notEqual(rotate(b, "x1", at(4), "x2"), null);
    });

    it("oauthRefreshRotate consumes and inserts the successor; a replay of the old token after the grace revokes the successor", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      const got = b.oauthRefreshRotate("t1", "client-1", at(1), { newTokenHash: "t2", createdAt: at(1) });
      assert.deepEqual(got, { grantId: "grant-1", clientId: "client-1", email: "operator@example.com", grantExpiresAt: "2026-01-31T00:00:00.000Z" });
      assert.equal(a.oauthRefreshRotate("t1", "client-1", at(2), { newTokenHash: "t3", createdAt: at(2) }), null);
      assert.equal(a.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE token_hash = 't3'").get().n, 0); // no successor on a refusal
      assert.equal(rotate(b, "t2", at(3), "t4"), null); // grant revoked
    });

    it("oauthRefreshRotate refuses without inserting for a wrong client, an unknown token and an expired grant", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      const succ = (h) => ({ newTokenHash: h, createdAt: at(1) });
      assert.equal(a.oauthRefreshRotate("t1", "other", at(1), succ("s1")), null);
      assert.equal(a.oauthRefreshRotate("nope", "client-1", at(1), succ("s2")), null);
      assert.equal(a.oauthRefreshRotate("t1", "client-1", "2026-02-01T00:00:00.000Z", succ("s3")), null);
      assert.equal(a.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens").get().n, 1);
    });

    it("the successor carries the consumed row's grant fields, and the grant expiry stays the original", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1", grantId: "g-keep", email: "keep@example.com", grantExpiresAt: "2026-01-20T00:00:00.000Z" }));
      // a caller tries to smuggle other grant fields in: the signature has no place for them
      const got = a.oauthRefreshRotate("t1", "client-1", at(1), { newTokenHash: "t2", createdAt: at(1), grantId: "g-escape", email: "evil@example.com", grantExpiresAt: "2099-01-01T00:00:00.000Z", clientId: "other" });
      assert.deepEqual(got, { grantId: "g-keep", clientId: "client-1", email: "keep@example.com", grantExpiresAt: "2026-01-20T00:00:00.000Z" });
      const row = b.db.prepare("SELECT * FROM oauth_refresh_tokens WHERE token_hash = 't2'").get();
      assert.equal(row.grant_id, "g-keep");
      assert.equal(row.client_id, "client-1");
      assert.equal(row.email, "keep@example.com");
      assert.equal(row.grant_expires_at, "2026-01-20T00:00:00.000Z");
      assert.equal(row.created_at, at(1));
      // the absolute expiry holds across a second rotation, and a grant revoke reaches the successor
      assert.equal(b.oauthRefreshRotate("t2", "client-1", at(2), { newTokenHash: "t3", createdAt: at(2) })?.grantExpiresAt, "2026-01-20T00:00:00.000Z");
      assert.equal(a.oauthRefreshRotate("t3", "client-1", "2026-01-20T00:00:00.000Z", { newTokenHash: "t4", createdAt: at(3) }), null);
      assert.equal(rotate(a, "t2", at(4), "t5"), null); // reuse of a rotated token after the grace revokes the grant, including t3
      assert.equal(rotate(b, "t3", at(5), "t6"), null);
    });

    it("an error inside a rotation rolls the consume back and leaves no open transaction", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      a.oauthRefreshAdd(refresh({ tokenHash: "taken", grantId: "g-other" }));
      assert.throws(() => a.oauthRefreshRotate("t1", "client-1", at(1), { newTokenHash: "taken", createdAt: at(1) }), /constraint|UNIQUE/i);
      // the consume was rolled back: the presented token is still unused, so it works exactly once
      assert.equal(a.db.prepare("SELECT used_at FROM oauth_refresh_tokens WHERE token_hash = 't1'").get().used_at, null);
      // no transaction is left open: the other handle can write now
      b.db.exec("PRAGMA busy_timeout = 50");
      b.oauthRefreshAdd(refresh({ tokenHash: "after", grantId: "g-after" }));
      assert.deepEqual(a.oauthRefreshRotate("t1", "client-1", at(2), { newTokenHash: "t2", createdAt: at(2) })?.grantId, "grant-1");
      assert.equal(a.oauthRefreshRotate("t1", "client-1", at(3), { newTokenHash: "t5", createdAt: at(3) }), null);
    });

    it("a failing ROLLBACK keeps the original error and attaches the rollback error", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      a.oauthRefreshAdd(refresh({ tokenHash: "taken", grantId: "g-other" }));
      const realExec = a.db.exec.bind(a.db);
      a.db.exec = (sql) => {
        if (sql === "ROLLBACK") throw new Error("rollback boom");
        return realExec(sql);
      };
      let caught;
      try {
        a.oauthRefreshRotate("t1", "client-1", at(1), { newTokenHash: "taken", createdAt: at(1) });
      } catch (e) {
        caught = e;
      }
      a.db.exec = realExec;
      realExec("ROLLBACK"); // tidy the transaction the broken rollback left open
      assert.match(String(caught?.message), /constraint|UNIQUE/i);
      assert.equal(caught.rollbackError?.message, "rollback boom");
    });

    it("the rotation is one write transaction: another handle cannot write inside it", () => {
      a.oauthRefreshAdd(refresh({ tokenHash: "t1" }));
      b.db.exec("PRAGMA busy_timeout = 50");
      const realPrepare = a.db.prepare.bind(a.db);
      let probed = false;
      a.db.prepare = (sql) => {
        if (!probed && /^\s*SELECT \* FROM oauth_refresh_tokens/.test(sql)) {
          probed = true; // the first statement after BEGIN: the write lock must already be held
          assert.throws(() => b.oauthRefreshAdd(refresh({ tokenHash: "intruder", grantId: "g-x" })), /locked|busy/i);
          assert.throws(() => rotate(b, "t1", at(1), "t9"), /locked|busy/i);
        }
        return realPrepare(sql);
      };
      assert.equal(a.oauthRefreshRotate("t1", "client-1", at(1), { newTokenHash: "t2", createdAt: at(1) })?.grantId, "grant-1");
      assert.equal(probed, true);
      assert.equal(a.db.prepare("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE token_hash IN ('t2','intruder')").get().n, 1);
    });

    it("a registration is one write transaction: another handle cannot register between its count and its insert", () => {
      for (let i = 0; i < 19; i++) a.oauthClientsAdd(client(`c${i}`));
      b.db.exec("PRAGMA busy_timeout = 50");
      const realPrepare = a.db.prepare.bind(a.db);
      let probed = false;
      a.db.prepare = (sql) => {
        if (!probed && /^\s*INSERT INTO oauth_clients/.test(sql)) {
          probed = true; // a has counted 19; b must not land a 20th now
          assert.throws(() => b.oauthClientsRegister(client("intruder"), HOUR, 20), /locked|busy/i);
        }
        return realPrepare(sql);
      };
      assert.equal(a.oauthClientsRegister(client("mine"), HOUR, 20), true);
      assert.equal(probed, true);
      assert.equal(b.oauthClientsGet("intruder"), null);
      assert.equal(b.oauthClientsCountUnclaimed(), 20);
      assert.equal(b.oauthClientsRegister(client("late"), HOUR, 20), true, "at the cap it evicts");
      assert.equal(a.oauthClientsCountUnclaimed(), 20);
    });

    it("an eviction is inside the same transaction: another handle cannot register between the eviction and the insert", () => {
      for (let i = 0; i < 20; i++) a.oauthClientsAdd(client(`c${i}`, { createdAt: ms(i) }));
      b.db.exec("PRAGMA busy_timeout = 50");
      const realPrepare = a.db.prepare.bind(a.db);
      let probed = false;
      a.db.prepare = (sql) => {
        if (!probed && /^\s*INSERT INTO oauth_clients/.test(sql)) {
          probed = true; // a has evicted one; b must not take that place now
          assert.throws(() => b.oauthClientsRegister(client("intruder"), HOUR, 20), /locked|busy/i);
        }
        return realPrepare(sql);
      };
      assert.equal(a.oauthClientsRegister(client("mine", { createdAt: at(1) }), HOUR, 20), true);
      assert.equal(probed, true);
      assert.equal(b.oauthClientsGet("intruder"), null);
      assert.equal(b.oauthClientsCountUnclaimed(), 20);
    });

    it("six processes registering at the same instant with 19 unclaimed all land, evicting as they go: the cap is never passed", { timeout: 60_000 }, async (t) => {
      const path = join(tmpDir(t), "cap.db");
      const s0 = new OAuthStore(path);
      t.after(() => s0.close());
      for (let i = 0; i < 19; i++) s0.oauthClientsAdd(client(`c${i}`));
      const startAt = String(Date.now() + 1500);
      const outs = await Promise.all(Array.from({ length: 6 }, (_, i) => runWorker(["register", path, startAt, `p${i}`, at(1), String(HOUR), "20"])));
      assert.deepEqual(outs, Array(6).fill("true"), String(outs));
      assert.equal(s0.oauthClientsCountUnclaimed(), 20);
      for (let i = 0; i < 6; i++) assert.notEqual(s0.oauthClientsGet(`p${i}`), null, `p${i}`);
    });
  });

  describe("opening one file from several processes", () => {
    // The busy timeout must be set before the WAL switch: the switch first takes a read lock,
    // which waits in the busy handler while another process holds an exclusive lock for
    // longer than the WAL retry's short budget.
    it("waits out another process's exclusive lock while switching a fresh file to WAL", { timeout: 20_000 }, async (t) => {
      const path = join(tmpDir(t), "bridge.db");
      const { closed } = await startHolder(path, "1500", "exclusive");
      const started = Date.now();
      const s = new OAuthStore(path); // blocks until the holder commits
      const waited = Date.now() - started;
      t.after(() => s.close());
      assert.equal(s.db.prepare("PRAGMA journal_mode").get().journal_mode, "wal");
      assert.ok(waited >= 500, `the open waited ${waited} ms; the lock was meant to be held`);
      assert.equal(await closed, 0);
    });

    // Against a reserved lock the upgrade never calls the busy handler; the bounded WAL
    // retry outlasts a short write lock held by another process.
    it("retries the WAL switch while another process holds a write lock briefly", { timeout: 20_000 }, async (t) => {
      const path = join(tmpDir(t), "bridge.db");
      const { closed } = await startHolder(path, "80", "reserved");
      const s = new OAuthStore(path);
      t.after(() => s.close());
      assert.equal(s.db.prepare("PRAGMA journal_mode").get().journal_mode, "wal");
      assert.equal(await closed, 0);
    });

    it("twelve processes opening one fresh file at the same instant all succeed", { timeout: 60_000 }, async (t) => {
      const dir = tmpDir(t);
      for (let round = 0; round < 4; round++) {
        const path = join(dir, `bridge-${round}.db`);
        const startAt = String(Date.now() + 1500);
        const outs = await Promise.all(Array.from({ length: 12 }, () => runWorker(["open", path, startAt])));
        assert.deepEqual(outs.filter((o) => o !== "ok"), [], `round ${round}`);
      }
    });
  });

  it("the database file and its -wal and -shm files are mode 0600, a pre-existing looser file included", (t) => {
    const oldMask = process.umask(0o022);
    t.after(() => process.umask(oldMask));
    const dir = tmpDir(t);
    const fresh = join(dir, "fresh.db");
    const loose = join(dir, "loose.db");
    writeFileSync(loose, "", { mode: 0o644 });
    for (const path of [fresh, loose]) {
      const s = new OAuthStore(path);
      t.after(() => s.close());
      s.oauthClientsAdd(client("x"));
      for (const f of [path, `${path}-wal`, `${path}-shm`]) {
        assert.equal((statSync(f).mode & 0o777).toString(8), "600", f.slice(dir.length));
      }
    }
    // -wal and -shm left looser by an earlier process (still open here, as after a crash)
    const left = join(dir, "left.db");
    const raw = new DatabaseSync(left);
    t.after(() => raw.close());
    raw.exec("PRAGMA journal_mode = WAL");
    raw.exec("CREATE TABLE t (x INTEGER)");
    for (const f of [`${left}-wal`, `${left}-shm`]) chmodSync(f, 0o644);
    const s = new OAuthStore(left);
    t.after(() => s.close());
    for (const f of [left, `${left}-wal`, `${left}-shm`]) {
      assert.equal((statSync(f).mode & 0o777).toString(8), "600", f.slice(dir.length));
    }
  });

  it("adds the last-used column to a store made before it existed, keeping its clients", (t) => {
    const path = join(tmpDir(t), "bridge.db");
    const raw = new DatabaseSync(path);
    raw.exec(`CREATE TABLE oauth_clients (
      client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris_json TEXT NOT NULL,
      created_at TEXT NOT NULL, first_completed_at TEXT, approved INTEGER NOT NULL DEFAULT 0,
      allowed_tools_json TEXT NOT NULL DEFAULT '[]')`);
    raw.exec(`INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES ('old', 'Old', '["https://app.example/cb"]', '${T0}')`);
    raw.close();
    const a = new OAuthStore(path);
    const b = new OAuthStore(path);
    t.after(() => { a.close(); b.close(); });
    assert.equal(a.oauthClientsGet("old")?.lastUsedAt, null);
    a.oauthClientsMarkUsed("old", at(1));
    assert.equal(b.oauthClientsList()[0].lastUsedAt, at(1));
  });

  it("opens a file database in WAL mode with a busy timeout, and a second handle sees the data", (t) => {
    const path = join(tmpDir(t), "bridge.db");
    const a = new OAuthStore(path);
    const b = new OAuthStore(path);
    t.after(() => { a.close(); b.close(); });
    assert.equal(a.db.prepare("PRAGMA journal_mode").get().journal_mode, "wal");
    assert.equal(a.db.prepare("PRAGMA busy_timeout").get().timeout, 5000);
    a.oauthClientsAdd(client("shared"));
    assert.notEqual(b.oauthClientsGet("shared"), null);
  });
});
