// A real HTTP server on 127.0.0.1 for one test, closed (open connections included) when
// that test ends. Lets a test drive the real fetch: redirects, hangs.
import { createServer } from "node:http";

/**
 * @param {{after(fn: () => void): void}} t
 * @param {import("node:http").RequestListener} handler
 * @returns {Promise<string>} the base URL, e.g. http://127.0.0.1:54321
 */
export async function localHttp(t, handler) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(undefined)));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const addr = /** @type {import("node:net").AddressInfo} */ (server.address());
  return `http://127.0.0.1:${addr.port}`;
}
