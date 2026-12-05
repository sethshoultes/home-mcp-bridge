// The front (`node src/front.mjs`) as its own process, for tests that need the real start
// command. startFront stops the process it started, by its PID, when the test ends.
import { spawn } from "node:child_process";
import net from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const FRONT = fileURLToPath(new URL("../../src/front.mjs", import.meta.url));
export const SECRET = "client-secret-value-never-printed";
export const ORIGIN = "https://bridge.example.com";
export const SIGNING_KEY = Buffer.alloc(32, 9);
export const REDIRECT_URI = "https://app.example.com/oauth/callback";

/** @param {string} dir @param {number} port @param {string} upstream */
export function goodEnv(dir, port, upstream) {
  return {
    PATH: process.env.PATH ?? "",
    BRIDGE_PUBLIC_ORIGIN: ORIGIN,
    BRIDGE_ACCESS_ISSUER: "https://team.example.com/cdn-cgi/access/sso/oidc/abc",
    BRIDGE_ACCESS_CLIENT_ID: "abc",
    BRIDGE_ACCESS_AUTHORIZE_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/abc/authorization",
    BRIDGE_ACCESS_TOKEN_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/abc/token",
    BRIDGE_ACCESS_JWKS_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/abc/jwks",
    BRIDGE_ACCESS_CLIENT_SECRET: SECRET,
    BRIDGE_SIGNING_KEY: SIGNING_KEY.toString("base64"),
    BRIDGE_ALLOWED_EMAILS: "operator@example.com",
    BRIDGE_REDIRECT_URIS: REDIRECT_URI,
    BRIDGE_MCP_UPSTREAM: upstream,
    BRIDGE_FRONT_PORT: String(port),
    BRIDGE_STORE_PATH: join(dir, "bridge.sqlite"),
  };
}

/** A port that was free a moment ago. @returns {Promise<number>} */
export const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, "127.0.0.1", () => { const p = /** @type {net.AddressInfo} */ (s.address()).port; s.close(() => resolve(p)); });
});

/**
 * Starts the front on a free port with goodEnv; resolves once it prints its start line.
 * @param {{after(fn: () => void): void}} t
 * @param {string} dir @param {string} upstream
 */
export async function startFront(t, dir, upstream) {
  const port = await freePort();
  const child = spawn(process.execPath, [FRONT], { env: goodEnv(dir, port, upstream), stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => { if (child.exitCode === null) child.kill("SIGTERM"); });
  const front = { child, port, base: `http://127.0.0.1:${port}`, out: "", err: "" };
  child.stderr.on("data", (c) => { front.err += c; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`no start line: ${front.out}`)), 10_000);
    child.stdout.on("data", (c) => { front.out += c; if (front.out.includes("\n")) { clearTimeout(timer); resolve(undefined); } });
    child.on("exit", (code) => { clearTimeout(timer); reject(new Error(`exited ${code}`)); });
  });
  return front;
}
