// `npm start` (or `node src/front.mjs`): the front. It reads the BRIDGE_* settings (see
// config.mjs), opens the store, and serves the sign-in server with the /mcp forwarder behind
// its token check, on 127.0.0.1 only: the gate (src/gate.mjs, its own process) is what faces
// the relay. Bad settings refuse the start with one message naming every bad variable and no
// value; a store it cannot open or a port it cannot listen on is one line naming the error's
// code. Each start failure exits 1. Logs are one line per request: method, path, status.
import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadSettings } from "./config.mjs";
import { OAuthStore } from "./store.mjs";
import { createAuthServer } from "./oauth/authServer.mjs";
import { createMcpForwarder } from "./forwarder.mjs";

/** @param {import("./config.mjs").Settings} settings */
export function createFront(settings) {
  const store = new OAuthStore(settings.storePath);
  const server = createAuthServer({ settings, store, mcpHandler: createMcpForwarder({ upstream: settings.mcpUpstream }) });
  server.on("close", () => store.close());
  return server;
}

// Both sides resolved, as in keygen.mjs: run through a symlinked path argv[1] is the link.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  /** @param {string} message @returns {never} */
  const fail = (message) => {
    process.stderr.write(`${message}\n`);
    process.exit(1);
  };
  /** An error's code (ENOENT, EADDRINUSE, ERR_SQLITE_ERROR), never its message. @param {unknown} e */
  const codeOf = (e) => {
    const o = /** @type {{code?: unknown, name?: unknown}} */ (Object(e));
    return String(o.code ?? o.name ?? "unknown error");
  };
  /** @type {import("./config.mjs").Settings} */
  let settings;
  try {
    settings = loadSettings();
  } catch (e) {
    fail(e instanceof Error ? e.message : "refusing to start");
  }
  /** @type {import("node:http").Server} */
  let server;
  try {
    server = createFront(settings);
  } catch (e) {
    fail(`front: cannot open the store at ${JSON.stringify(resolve(settings.storePath))}: ${codeOf(e)}`);
  }
  server.on("error", (e) => fail(`front: cannot listen on 127.0.0.1:${settings.port}: ${codeOf(e)}`));
  server.listen(settings.port, "127.0.0.1", () => {
    process.stdout.write(`front listening on 127.0.0.1:${settings.port}\n`);
  });
}
