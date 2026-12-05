// The operator's `clients` command (`npm run clients -- ...`, `node src/clients.mjs`), run as
// its own process against a real node:sqlite file in a scratch directory, never a fake store.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { join } from "node:path";
import { existsSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { OAuthStore } from "../src/store.mjs";
import { signAccessToken } from "../src/oauth/jwt.mjs";
import { tmpDir } from "./helpers/tmpDir.mjs";
import { localHttp } from "./helpers/localHttp.mjs";
import { ORIGIN, REDIRECT_URI, SIGNING_KEY, startFront } from "./helpers/frontProcess.mjs";

const CLIENTS = fileURLToPath(new URL("../src/clients.mjs", import.meta.url));
const NOW = new Date().toISOString();
const LATER = new Date(Date.now() + 30 * 24 * 3600_000).toISOString();
const EMAIL = "operator@example.com";

/** Runs the command; the store file comes from BRIDGE_STORE_PATH unless storePath is null. */
function clients(args, storePath, { cwd } = {}) {
  const env = { PATH: process.env.PATH ?? "", ...(storePath === null ? {} : { BRIDGE_STORE_PATH: storePath }) };
  return spawnSync(process.execPath, [CLIENTS, ...args], { encoding: "utf8", env, cwd, timeout: 20_000 });
}

/** The same command without blocking this process, so a server in it keeps answering. */
function clientsAsync(args, storePath) {
  return new Promise((resolve, reject) => {
    const c = spawn(process.execPath, [CLIENTS, ...args], { env: { PATH: process.env.PATH ?? "", BRIDGE_STORE_PATH: storePath }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    c.stdout.on("data", (d) => { stdout += d; });
    c.stderr.on("data", (d) => { stderr += d; });
    c.on("error", reject);
    c.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

/** A client with one live grant; returns its grant id and the hash and email the store holds. */
function seed(store, id, { name = `app ${id}`, redirectUris = [REDIRECT_URI], createdAt = NOW, signedIn = true } = {}) {
  store.oauthClientsAdd({ clientId: id, clientName: name, redirectUris, createdAt, firstCompletedAt: signedIn ? createdAt : null });
  const grantId = `grant-${id}`;
  store.oauthRefreshAdd({ tokenHash: `refresh-hash-${id}`, grantId, clientId: id, email: EMAIL, createdAt, grantExpiresAt: LATER, usedAt: null, revokedAt: null });
  return grantId;
}

const C0_DEL_C1 = /[\x00-\x09\x0b-\x1f\x7f-\x9f]/;
// The right-to-left override, built from its code point so no raw one sits in this file.
const RLO = String.fromCodePoint(0x202e);
// RLM, zero-width space, soft hyphen, tag letter A, a private-use and an unassigned code point.
const INVISIBLES = String.fromCodePoint(0x200f, 0x200b, 0x00ad, 0xe0041, 0xe000, 0x0378);
const HIDDEN_CLASSES = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/u;

describe("clients list", () => {
  it("says so when no client has registered", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    new OAuthStore(path).close();
    const r = clients(["list"], path);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /no clients/);
  });

  it("prints id, name, redirect host, registered, signed in, approved and last used, and never a path, secret, token, hash or email", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    const s = new OAuthStore(path);
    seed(s, "client-old", { name: "Muse", redirectUris: ["https://app.example.com/oauth/callback?k=v"], createdAt: "2026-01-01T00:00:00.000Z" });
    seed(s, "client-new", { name: "Other", redirectUris: ["http://127.0.0.1:9000/cb", "https://other.example.net/cb"], createdAt: "2026-01-02T00:00:00.000Z", signedIn: false });
    s.oauthClientsApprove("client-old", ["search"]);
    s.oauthClientsMarkUsed("client-old", "2026-02-03T04:05:06.000Z");
    s.oauthPendingAdd({ state: "pending-state-value", consentId: "consent-id-value", clientId: "client-new", redirectUri: REDIRECT_URI, clientState: "cs", codeChallenge: "challenge-value", nonce: "nonce-value", codeVerifier: "verifier-value", resource: "", createdAt: NOW, expiresAt: LATER });
    s.oauthCodesAdd({ codeHash: "code-hash-value", clientId: "client-new", redirectUri: REDIRECT_URI, codeChallenge: "challenge-value", resource: "", email: EMAIL, createdAt: NOW, expiresAt: LATER, usedAt: null });
    s.close();
    const r = clients(["list"], path);
    assert.equal(r.status, 0, r.stderr);
    const lines = r.stdout.trimEnd().split("\n");
    assert.equal(lines.length, 3);
    assert.match(lines[0], /^ID +NAME +REDIRECT HOST +REGISTERED +SIGNED IN +APPROVED +LAST USED$/);
    assert.match(lines[1], /^client-old +Muse +app\.example\.com +2026-01-01T00:00:00\.000Z +yes +yes +2026-02-03T04:05:06\.000Z$/);
    assert.match(lines[2], /^client-new +Other +127\.0\.0\.1:9000,other\.example\.net +2026-01-02T00:00:00\.000Z +no +no +never$/);
    for (const hidden of ["/oauth/callback", "k=v", "refresh-hash", "code-hash-value", "verifier-value", "nonce-value", "pending-state-value", "consent-id-value", "challenge-value", EMAIL, "search"]) {
      assert.ok(!r.stdout.includes(hidden) && !r.stderr.includes(hidden), hidden);
    }
  });

  it("escapes control characters in an attacker-chosen name as visible text, and truncates it", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    const s = new OAuthStore(path);
    seed(s, "client-evil", { name: `\x1b[31mEVIL\x1b[0m\x07\x9b2J\x7fnew\nline\\x1b${RLO}` });
    seed(s, "client-long", { name: "L".repeat(200) });
    seed(s, "client-hidden", { name: `a${INVISIBLES}b` });
    s.close();
    const r = clients(["list"], path);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!C0_DEL_C1.test(r.stdout), "no raw control character reaches the terminal");
    assert.ok(!r.stdout.includes(RLO), "no raw bidi override reaches the terminal");
    assert.ok(!HIDDEN_CLASSES.test(r.stdout.replaceAll("\n", "")), "no raw format, separator, private-use or unassigned code point reaches the terminal");
    assert.ok(r.stdout.includes("a\\u200f\\u200b\\u00ad\\u{e0041}\\ue000\\u0378b"), r.stdout);
    assert.ok(r.stdout.includes("\\x1b[31mEVIL\\x1b[0m\\x07\\x9b2J\\x7fnew\\x0aline\\\\x1b\\u202e"), r.stdout);
    assert.equal(r.stdout.trimEnd().split("\n").length, 4, "a newline in a name does not start a row");
    assert.ok(r.stdout.includes(`${"L".repeat(64)}...`));
    assert.ok(!r.stdout.includes("L".repeat(65)));
  });
});

describe("clients approve", () => {
  it("approves the client with its tool list", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    const s = new OAuthStore(path);
    seed(s, "client-a");
    seed(s, "client-b");
    const r = clients(["approve", "client-a", "--tools", "search, read_note,search"], path);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /approved client-a/);
    assert.deepEqual([s.oauthClientsGet("client-a")?.approved, s.oauthClientsGet("client-a")?.allowedTools], [true, ["search", "read_note"]]);
    assert.equal(s.oauthClientsGet("client-b")?.approved, false, "only that client");
    s.close();
  });

  it("refuses a missing or empty --tools, and an unknown id, approving nothing", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    const s = new OAuthStore(path);
    seed(s, "client-a");
    for (const args of [["approve", "client-a"], ["approve", "client-a", "--tools"], ["approve", "client-a", "--tools", ""], ["approve", "client-a", "--tools", " , "], ["approve", "client-a", "--tools", "search,,read_note"], ["approve", "client-a", "--tools", "search, "], ["approve", "client-a", "--tools", "a", "extra"]]) {
      const r = clients(args, path);
      assert.equal(r.status, 2, JSON.stringify(args));
      assert.match(r.stderr, /--tools/, JSON.stringify(args));
    }
    const unknown = clients(["approve", "nobody", "--tools", "search"], path);
    assert.equal(unknown.status, 1);
    assert.match(unknown.stderr, /no client with id nobody/);
    assert.equal(s.oauthClientsGet("client-a")?.approved, false);
    assert.deepEqual(s.oauthClientsGet("client-a")?.allowedTools, []);
    s.close();
  });
});

describe("clients revoke", () => {
  it("revokes every grant of the client and deletes it; another client is untouched; an unknown id exits 1", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    const s = new OAuthStore(path);
    const gA = seed(s, "client-a");
    const gB = seed(s, "client-b");
    const r = clients(["revoke", "client-a"], path);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /revoked client-a/);
    assert.equal(s.oauthClientsGet("client-a"), null);
    assert.equal(s.oauthGrantIsLive(gA, "client-a", NOW), false);
    assert.equal(s.oauthGrantIsLive(gB, "client-b", NOW), true);
    const again = clients(["revoke", "client-a"], path);
    assert.equal(again.status, 1);
    assert.match(again.stderr, /no client with id client-a/);
    s.close();
  });
});

describe("the command line", () => {
  it("an unknown or missing command prints the usage and exits 2", (t) => {
    const path = join(tmpDir(t), "bridge.sqlite");
    for (const args of [[], ["delete", "x"], ["list", "extra"], ["revoke"]]) {
      const r = clients(args, path);
      assert.equal(r.status, 2, JSON.stringify(args));
      assert.match(r.stderr, /usage:/);
    }
  });

  it("with no BRIDGE_STORE_PATH it opens bridge.sqlite in the working directory, the front's default", (t) => {
    const dir = tmpDir(t);
    const s = new OAuthStore(join(dir, "bridge.sqlite"));
    seed(s, "client-here");
    s.close();
    const r = clients(["list"], null, { cwd: dir });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /client-here/);
  });

  it("with no store file it refuses, names the full path and the fix, exits 1, and creates nothing", (t) => {
    const dir = tmpDir(t);
    const set = join(dir, "elsewhere.sqlite");
    const cases = [
      { args: ["list"], storePath: set, expected: set },
      { args: ["approve", "client-a", "--tools", "search"], storePath: set, expected: set },
      { args: ["revoke", "client-a"], storePath: set, expected: set },
      // Unset, in a directory with no store: the default, resolved against the working directory
      // (which the child sees with symlinks resolved, /private/var on macOS).
      { args: ["list"], storePath: null, expected: join(realpathSync(dir), "bridge.sqlite"), cwd: dir },
    ];
    for (const { args, storePath, expected, cwd } of cases) {
      const r = clients(args, storePath, { cwd });
      assert.equal(r.status, 1, JSON.stringify(args));
      assert.equal(r.stdout, "");
      assert.ok(r.stderr.includes(`no store at ${expected}`), r.stderr);
      assert.match(r.stderr, /the directory you ran npm start in/);
      assert.match(r.stderr, /BRIDGE_STORE_PATH/);
      assert.ok(!existsSync(expected), `no empty store left at ${expected}`);
    }
  });
});

describe("clients against the running front", () => {
  /** A tools/call through the front with the client's access token. */
  const call = (front, accessToken, name) => fetch(`${front.base}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }),
  });
  const tokenFor = (clientId, grantId) => signAccessToken({ clientId, email: EMAIL, grantId, key: SIGNING_KEY, ttlSeconds: 3600, issuer: ORIGIN, audience: `${ORIGIN}/mcp` });

  it("clients approve with a tool list is the only way a tool call gets through, and clients revoke stops it on the next call", async (t) => {
    const dir = tmpDir(t);
    const path = join(dir, "bridge.sqlite");
    const upstreamCalls = [];
    const upstream = await localHttp(t, (req, res) => {
      upstreamCalls.push(req.url);
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [] } }));
    });
    const s = new OAuthStore(path);
    const grantId = seed(s, "client-a");
    s.close();
    const front = await startFront(t, dir, `${upstream}/mcp`);
    const token = tokenFor("client-a", grantId);

    assert.equal((await call(front, token, "search")).status, 403, "not approved yet");
    assert.equal((await clientsAsync(["approve", "client-a", "--tools", "read_note"], path)).status, 0);
    assert.equal((await call(front, token, "search")).status, 403, "approved, but search is not on its list");
    assert.equal(upstreamCalls.length, 0);
    assert.equal((await clientsAsync(["approve", "client-a", "--tools", "read_note,search"], path)).status, 0);
    assert.equal((await call(front, token, "search")).status, 200);
    assert.equal(upstreamCalls.length, 1);
    assert.match((await clientsAsync(["list"], path)).stdout, /client-a .* yes +\d{4}-\d\d-\d\dT/, "the served call is its last use");
    assert.equal((await clientsAsync(["revoke", "client-a"], path)).status, 0);
    assert.equal((await call(front, token, "search")).status, 401);
    assert.equal(upstreamCalls.length, 1);
  });

  it("clients approve runs while the front serves requests on the same file, with no \"database is locked\"", { timeout: 60_000 }, async (t) => {
    const dir = tmpDir(t);
    const path = join(dir, "bridge.sqlite");
    const upstream = await localHttp(t, (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [] } }));
    });
    const s = new OAuthStore(path);
    const grantId = seed(s, "client-a");
    s.oauthClientsApprove("client-a", ["search"]);
    for (let i = 0; i < 10; i++) seed(s, `client-${i}`);
    s.close();
    const front = await startFront(t, dir, `${upstream}/mcp`);
    const token = tokenFor("client-a", grantId);

    // Traffic that reads and writes the store: tool calls (the client check, the grant check,
    // the last-used write) and registrations (a write transaction each), until approvals end.
    // Paced and capped at MCP_CALL_CAP tool calls, well under the per-client /mcp rate limit,
    // so every answer is the store's doing, not a 429.
    const MCP_CALL_CAP = 200;
    let approving = true;
    let mcpCalls = 0;
    const statuses = [];
    const traffic = (async () => {
      let registered = 0;
      while (approving && mcpCalls < MCP_CALL_CAP) {
        mcpCalls += 2;
        await new Promise((r) => setTimeout(r, 25));
        const batch = [call(front, token, "search"), call(front, token, "search")];
        if (registered < 15) {
          registered++;
          batch.push(fetch(`${front.base}/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [REDIRECT_URI], client_name: `burst ${registered}` }) }));
        }
        for (const r of await Promise.all(batch)) statuses.push(r.status);
      }
    })();
    const runs = [];
    for (let i = 0; i < 10; i++) {
      runs.push(await clientsAsync(["approve", `client-${i}`, "--tools", "search"], path));
      runs.push(await clientsAsync(["approve", "client-a", "--tools", i % 2 ? "search,read_note" : "search"], path));
    }
    approving = false;
    await traffic;

    for (const r of runs) {
      assert.equal(r.status, 0, r.stderr);
      assert.ok(!/locked|busy/i.test(r.stderr + r.stdout), r.stderr);
    }
    assert.ok(statuses.length >= 20, `requests flowed during the approvals (${statuses.length})`);
    assert.ok(statuses.every((code) => code === 200 || code === 201), `only 200 and 201: ${statuses}`);
    assert.ok(statuses.includes(200) && statuses.includes(201));
    assert.ok(!/locked|busy/i.test(front.err), front.err);
    assert.ok(!/ 500$/m.test(front.out), "the front logged no 500");
    const check = new OAuthStore(path);
    t.after(() => check.close());
    for (let i = 0; i < 10; i++) assert.equal(check.oauthClientsGet(`client-${i}`)?.approved, true, `client-${i}`);
  });
});
