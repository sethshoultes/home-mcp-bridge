// Small request helpers for the sign-in routes, written by hand so the kit has no
// dependencies: a body reader with a hard byte limit, a strict form parser and a cookie reader.

/** The largest request body a sign-in route reads, in bytes. */
export const BODY_LIMIT_BYTES = 16 * 1024;

export class BodyTooLarge extends Error {}
export class FormError extends Error {}

/**
 * Reads the whole request body as UTF-8 text, refusing more than `limit` bytes. A declared
 * Content-Length over the limit is refused before any of the body is read.
 * @param {import("node:http").IncomingMessage} req
 * @param {number} [limit]
 * @returns {Promise<string>}
 */
export function readBody(req, limit = BODY_LIMIT_BYTES) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > limit) {
      req.resume();
      reject(new BodyTooLarge("request body too large"));
      return;
    }
    /** @type {Buffer[]} */
    const chunks = [];
    let size = 0;
    let done = false;
    req.on("data", (/** @type {Buffer} */ chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > limit) {
        done = true;
        chunks.length = 0;
        reject(new BodyTooLarge("request body too large"));
        return; // the stream keeps flowing and the rest is discarded
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (e) => {
      if (done) return;
      done = true;
      reject(e);
    });
  });
}

/** @param {string} s */
function decodeFormComponent(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    throw new FormError("malformed form body");
  }
}

/**
 * Parses an application/x-www-form-urlencoded body. A duplicate field or a malformed escape
 * throws, so two readers can never disagree on what a field holds. The result has no
 * prototype.
 * @param {string} text
 * @returns {Record<string, string>}
 */
export function parseForm(text) {
  /** @type {Record<string, string>} */
  const out = Object.create(null);
  for (const pair of text.split("&")) {
    if (pair === "") continue;
    const eq = pair.indexOf("=");
    const key = decodeFormComponent(eq < 0 ? pair : pair.slice(0, eq));
    const value = eq < 0 ? "" : decodeFormComponent(pair.slice(eq + 1));
    if (Object.hasOwn(out, key)) throw new FormError("duplicate field in form body");
    out[key] = value;
  }
  return out;
}

/**
 * Reads a Cookie header into a map of name to raw value. The first cookie of a name wins.
 * @param {string|undefined} header
 * @returns {Map<string, string>}
 */
export function parseCookies(header) {
  /** @type {Map<string, string>} */
  const out = new Map();
  if (!header) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim();
    if (name && !out.has(name)) out.set(name, part.slice(eq + 1).trim());
  }
  return out;
}
