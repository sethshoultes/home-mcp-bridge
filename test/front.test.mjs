// The start command (`npm start`, `node src/front.mjs`): it refuses bad settings, and with good
// ones it serves the sign-in server and the /mcp forwarder on 127.0.0.1. Each test stops the
// process it started, by its PID.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { existsSync } from "node:fs";
import net from "node:net";
import { tmpDir } from "./helpers/tmpDir.mjs";
import { localHttp } from "./helpers/localHttp.mjs";
import { FRONT, SECRET, goodEnv, startFront } from "./helpers/frontProcess.mjs";

describe("the start command", () => {
  it("refuses to start without its settings, naming them and printing no value", () => {
    const env = { PATH: process.env.PATH ?? "", BRIDGE_ACCESS_CLIENT_SECRET: SECRET };
    const r = spawnSync(process.execPath, [FRONT], { encoding: "utf8", env, timeout: 10_000 });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /refusing to start/);
    assert.match(r.stderr, /BRIDGE_MCP_UPSTREAM/);
    assert.ok(!r.stderr.includes(SECRET) && !r.stdout.includes(SECRET));
  });

  it("starts on 127.0.0.1 with good settings: /mcp without a token is 401, GET /mcp is 405, and the store file is made", async (t) => {
    const dir = tmpDir(t);
    const upstream = await localHttp(t, (_req, res) => res.writeHead(500).end());
    const front = await startFront(t, dir, `${upstream}/mcp`);
    assert.equal(front.out, `front listening on 127.0.0.1:${front.port}\n`);
    const noToken = await fetch(`${front.base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(noToken.status, 401);
    assert.match(noToken.headers.get("www-authenticate") ?? "", /resource_metadata="https:\/\/bridge\.example\.com\/\.well-known\/oauth-protected-resource"/);
    assert.equal((await fetch(`${front.base}/mcp`)).status, 405);
    assert.ok(existsSync(join(dir, "bridge.sqlite")));
    assert.ok(!front.out.includes(SECRET));
  });

  /** stderr without Node's SQLite ExperimentalWarning, which every run prints. */
  const ownLines = (stderr) => stderr.split("\n").filter((l) => l !== "" && !/ExperimentalWarning|--trace-warnings/.test(l));

  it("a store path in a missing directory is one line and exit 1, no stack trace", (t) => {
    const dir = tmpDir(t);
    const storePath = join(dir, "missing", "bridge.sqlite");
    const env = { ...goodEnv(dir, 8766, "http://127.0.0.1:3000/mcp"), BRIDGE_STORE_PATH: storePath };
    const r = spawnSync(process.execPath, [FRONT], { encoding: "utf8", env, timeout: 10_000 });
    assert.equal(r.status, 1, r.stderr);
    assert.deepEqual(ownLines(r.stderr), [`front: cannot open the store at ${JSON.stringify(storePath)}: ENOENT`]);
    assert.equal(r.stdout, "");
  });

  it("a port in use is one line and exit 1, no stack trace", async (t) => {
    const dir = tmpDir(t);
    const holder = net.createServer();
    const port = await new Promise((resolve) => holder.listen(0, "127.0.0.1", () => resolve(holder.address().port)));
    t.after(() => holder.close());
    const r = spawnSync(process.execPath, [FRONT], { encoding: "utf8", env: goodEnv(dir, port, "http://127.0.0.1:3000/mcp"), timeout: 10_000 });
    assert.equal(r.status, 1, r.stderr);
    assert.deepEqual(ownLines(r.stderr), [`front: cannot listen on 127.0.0.1:${port}: EADDRINUSE`]);
    assert.equal(r.stdout, "");
  });
});
