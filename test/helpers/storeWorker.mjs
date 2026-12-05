// A child process for the store's multi-process tests. Run with no arguments (as
// `node --test` does when it walks test/) it does nothing.
//
//   hold <dbPath> <ms> <kind>     open the file raw (not in WAL), take an "exclusive" or a
//                                 "reserved" lock, print "locked", hold it <ms>, commit
//   open <dbPath> <startAtMs>     at <startAtMs> (epoch ms) open an OAuthStore; print "ok"
//                                 or "err <message>"
//   rotate <dbPath> <startAtMs> <tokenHash> <clientId> <nowIso> <newTokenHash>
//                                 open first, then at <startAtMs> rotate; print the JSON
//                                 result (null on a refusal) or "err <message>"
//   register <dbPath> <startAtMs> <clientId> <nowIso> <ttlMs> <cap>
//                                 open first, then at <startAtMs> register one client under
//                                 the cap; print "true" (added), "false" (at the cap) or
//                                 "err <message>"
import { DatabaseSync } from "node:sqlite";
import { OAuthStore } from "../../src/store.mjs";

const [mode, dbPath, ...rest] = process.argv.slice(2);

/** @param {number} ms */
function sleep(ms) {
  if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
/** @param {number} at */
function waitUntil(at) {
  sleep(at - Date.now());
}
/** @param {unknown} e */
function errLine(e) {
  return `err ${e instanceof Error ? e.message : String(e)}\n`;
}
/** @param {unknown} e */
function msgOf(e) {
  return e instanceof Error ? e.message : String(e);
}

if (mode === "hold") {
  // Exit codes: 2 = could not take the lock (nothing printed), 3 = could not commit it.
  // Each failure names itself on stderr, so a failing test says which step broke.
  const kind = rest[1];
  let db;
  try {
    db = new DatabaseSync(dbPath);
    // The commit needs an exclusive lock, which fails at once while the opener's WAL-switch
    // attempt briefly holds a read lock. Waiting in the busy handler makes the commit
    // independent of where the opener is in its retry loop and of machine load.
    db.exec("PRAGMA busy_timeout = 5000");
    db.exec("CREATE TABLE IF NOT EXISTS holder (x INTEGER)");
    if (kind === "reserved") {
      // A reserved (write) lock: an opener's WAL switch gets its own read lock but cannot
      // upgrade it, and SQLite answers that upgrade with BUSY at once, never calling the busy
      // handler (waiting there could deadlock).
      db.exec("BEGIN IMMEDIATE");
    } else {
      // EXCLUSIVE in rollback-journal mode: no other connection can even take a read lock
      // until the commit, so an opener must wait in its busy handler.
      db.exec("BEGIN EXCLUSIVE");
    }
    db.exec("INSERT INTO holder VALUES (1)");
  } catch (e) {
    process.stderr.write(`holder: could not take the ${kind} lock: ${msgOf(e)}\n`);
    process.exit(2);
  }
  process.stdout.write("locked\n");
  sleep(Number(rest[0]));
  try {
    db.exec("COMMIT");
    db.close();
  } catch (e) {
    process.stderr.write(`holder: could not commit the ${kind} lock: ${msgOf(e)}\n`);
    process.exit(3);
  }
} else if (mode === "open") {
  waitUntil(Number(rest[0]));
  try {
    new OAuthStore(dbPath).close();
    process.stdout.write("ok\n");
  } catch (e) {
    process.stdout.write(errLine(e));
  }
} else if (mode === "rotate") {
  const [startAt, tokenHash, clientId, nowIso, newTokenHash] = rest;
  try {
    const s = new OAuthStore(dbPath);
    waitUntil(Number(startAt));
    const r = s.oauthRefreshRotate(tokenHash, clientId, nowIso, { newTokenHash, createdAt: nowIso });
    s.close();
    process.stdout.write(`${JSON.stringify(r)}\n`);
  } catch (e) {
    process.stdout.write(errLine(e));
  }
} else if (mode === "register") {
  const [startAt, clientId, nowIso, ttlMs, cap] = rest;
  try {
    const s = new OAuthStore(dbPath);
    waitUntil(Number(startAt));
    const added = s.oauthClientsRegister(
      { clientId, clientName: clientId, redirectUris: ["https://app.example/cb"], createdAt: nowIso, firstCompletedAt: null },
      Number(ttlMs), Number(cap),
    );
    s.close();
    process.stdout.write(`${added}\n`);
  } catch (e) {
    process.stdout.write(errLine(e));
  }
}
