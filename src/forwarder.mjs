// The /mcp forwarder: the last step of the front. The sign-in server hands it a POST /mcp
// that passed the bearer check (a live grant of an approved client) together with that
// client's identity and tool list; it forwards the request to the user's own MCP server.
//
// Before anything is forwarded the body is checked: one JSON-RPC 2.0 request or notification
// (no batches, no replies to server requests), a method on the allowlist, an id that is a
// string or a safe integer, and for tools/call a string params.name on the client's tool list.
// Every number anywhere in the body must keep its value through parse and re-serialise
// (see isLosslessNumber). A refusal is a JSON-RPC error and nothing reaches the upstream.
//
// Sessions: the forwarder remembers which client, and which signed-in email of it, each
// Mcp-Session-Id the upstream issued belongs to. A request carrying a session id must carry
// one of its own (same client and same email); an unknown, expired or anyone else's id is
// 404 (the client then starts a new session).
// The map lives in memory and forgets a session idle for longer than MCP_SESSION_IDLE_MS
// (DELETE is 405, so nothing else would ever clear it). Each client holds at most
// MCP_SESSIONS_PER_CLIENT sessions: a client at its limit loses its OWN least recently used
// one, so no client can push another's sessions out. MCP_SESSION_CAP over all clients is only
// a memory backstop, set well above the per-client limit times any likely number of clients.
// Every session the front forgets (a limit, the backstop, the idle expiry) is also ended
// upstream: a DELETE with its Mcp-Session-Id, fire-and-forget, with a short timeout.
//
// A tools/list answer is filtered down to the client's tools, as a courtesy: the tools/call
// check above is the boundary. A JSON answer is read whole and rewritten; an SSE answer is
// rewritten event by event (the event answering this request; others pass unchanged). An
// answer that cannot be read is a 502, never the unfiltered list.
//
// Each client has a rate bucket: MCP_RATE_PER_MINUTE requests in a fixed minute, then 429
// until the minute ends. Normal use never comes near it.
//
// What reaches the upstream is the RE-SERIALISED parsed body, never the original bytes, with
// a Content-Length that is its byte length and no Transfer-Encoding. Request headers pass a
// short list (Authorization is never on it, so the token stops here), and so do response
// headers, so nothing the upstream names in its Connection header reaches the client.
// Answers stream back as they arrive (MCP answers with SSE).
//
// Logs only the DELETEs it sends upstream (method, path, status); the sign-in server logs
// method, path and status for every request.
import http from "node:http";
import { readBody, BodyTooLarge } from "./oauth/http.mjs";
import { RateLimiter } from "./oauth/rateLimit.mjs";

/** Requests one client may send in a minute; the 601st waits for the next minute (at most one). */
export const MCP_RATE_PER_MINUTE = 600;
const RATE_WINDOW_MS = 60_000;

/** How long the DELETE that ends an evicted session upstream may take. */
export const UPSTREAM_DELETE_TIMEOUT_MS = 5_000;

/** The largest /mcp request body, in bytes (the gate's cap). */
export const MCP_BODY_LIMIT_BYTES = 1024 * 1024;

/** The most sessions one client holds; at the limit its own least recently used one goes. */
export const MCP_SESSIONS_PER_CLIENT = 50;

/**
 * The most sessions held over all clients, a memory backstop: ten times the per-client
 * limit for 20 clients. Only a full map forgets the least recently used session of any client.
 */
export const MCP_SESSION_CAP = 10_000;

/** A session unused for longer than this is forgotten. */
export const MCP_SESSION_IDLE_MS = 60 * 60_000;

/** The methods a client may send; every notifications/* method is allowed too. */
export const ALLOWED_METHODS = Object.freeze(["initialize", "ping", "tools/list", "tools/call"]);

// Request headers the upstream receives from the client; Content-Type and Content-Length are
// set by the forwarder, Host by node.
const FORWARDED_REQUEST_HEADERS = ["accept", "mcp-protocol-version"];

// Response headers the client receives from the upstream. Everything else is dropped:
// Connection and the names it lists, Keep-Alive, Transfer-Encoding (node frames the answer
// itself), cookies and any WWW-Authenticate of the upstream's own.
const FORWARDED_RESPONSE_HEADERS = ["content-type", "content-length", "content-encoding", "cache-control", "mcp-session-id"];

/**
 * @param {import("node:http").ServerResponse} res
 * @param {number} status
 * @param {string|number|null} id
 * @param {number} code
 * @param {string} message
 */
function sendRpcError(res, status, id, code, message) {
  const body = JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(body) }).end(body);
}

/** @typedef {{clientId: string, email: string}} Owner */

/**
 * Mcp-Session-Id to the owner that opened it: a client and the email signed in to it. Maps and
 * Sets keep insertion order, and each use re-inserts its entry, so the first entry of `entries`
 * (over all clients) and of each client's set is the least recently used. The per-client limit
 * counts a client's sessions over all its emails.
 */
class SessionMap {
  /** @param {number} cap @param {number} perClient @param {number} idleMs @param {(id: string) => void} onEvict */
  constructor(cap, perClient, idleMs, onEvict) {
    this.cap = cap;
    this.perClient = perClient;
    this.idleMs = idleMs;
    this.onEvict = onEvict;
    /** @type {Map<string, {owner: Owner, lastUsed: number}>} */
    this.entries = new Map();
    /** @type {Map<string, Set<string>>} */
    this.byClient = new Map();
  }

  /** Every call is an eviction: the limit, the backstop or the expiry. @param {string | undefined} id */
  #forget(id) {
    const e = id === undefined ? undefined : this.entries.get(id);
    if (!e || id === undefined) return;
    this.entries.delete(id);
    const own = this.byClient.get(e.owner.clientId);
    own?.delete(id);
    if (own?.size === 0) this.byClient.delete(e.owner.clientId);
    this.onEvict(id);
  }

  /** Moves the session to the most recently used end of both orders. @param {string} id @param {Owner} owner @param {number} t */
  #touch(id, owner, t) {
    this.entries.delete(id);
    this.entries.set(id, { owner, lastUsed: t });
    let own = this.byClient.get(owner.clientId);
    if (!own) this.byClient.set(owner.clientId, (own = new Set()));
    own.delete(id);
    own.add(id);
  }

  /** Forgets every session idle past the expiry; they sit at the front. @param {number} t */
  #expire(t) {
    for (const [id, e] of this.entries) {
      if (t - e.lastUsed <= this.idleMs) break;
      this.#forget(id);
    }
  }

  /** @param {Owner} a @param {Owner} b */
  static #same(a, b) {
    return a.clientId === b.clientId && a.email === b.email;
  }

  /**
   * True when the session belongs to this owner; the use then counts as activity.
   * @param {string} id @param {Owner} owner @param {number} t
   */
  use(id, owner, t) {
    this.#expire(t);
    const e = this.entries.get(id);
    if (!e || !SessionMap.#same(e.owner, owner)) return false;
    this.#touch(id, owner, t);
    return true;
  }

  /**
   * Records a session the upstream issued to this owner. One already held by another owner
   * stays with that owner.
   * @param {string} id @param {Owner} owner @param {number} t
   */
  open(id, owner, t) {
    this.#expire(t);
    const e = this.entries.get(id);
    if (e && !SessionMap.#same(e.owner, owner)) return;
    if (!e) {
      const own = this.byClient.get(owner.clientId);
      if (own && own.size >= this.perClient) this.#forget(own.values().next().value);
      if (this.entries.size >= this.cap) this.#forget(this.entries.keys().next().value);
    }
    this.#touch(id, owner, t);
  }
}

// A JSON number in decimal canonical form, `<sign><digits>e<exponent>`: no leading or
// trailing zeros in the digits, every zero as "0". Two spellings of one value ("1.0", "1e2"
// and "100") give the same form. JSON_NUMBER is linear: each quantified part is followed by a
// different character class or the end, so no input makes it backtrack. Zeros are stripped
// with plain loops, never a regex: /0+$/ backtracks quadratically on a long run of zeros
// followed by another digit.
const JSON_NUMBER = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/;

/** The longest number literal judged at all. A double needs about 17 significant digits plus an exponent. */
export const MAX_NUMBER_SOURCE_CHARS = 400;

const ZERO = 48; // "0"

/** @param {string} text a JSON number, or a number as String() writes it ("Infinity" is not a JSON number: null) */
function canonicalDecimal(text) {
  const m = JSON_NUMBER.exec(text);
  if (!m) return null;
  const [, sign, int, frac = "", exp = "0"] = m;
  const all = int + frac;
  let first = 0;
  while (first < all.length && all.charCodeAt(first) === ZERO) first++;
  if (first === all.length) return "0";
  let end = all.length;
  while (all.charCodeAt(end - 1) === ZERO) end--;
  const e = Number(exp) - frac.length + (all.length - end);
  return `${sign}${all.slice(first, end)}e${e}`;
}

/**
 * The rule for numbers: the value the forwarder sends must be the value the client wrote,
 * not the same spelling. A number is refused when its source text and the number it parses
 * to are different decimal values: past the double range (1e400 parses to Infinity and is
 * sent as null), an integer past 2^53 that rounds, a decimal that rounds. "1.0", "1e2" and
 * "9007199254740992" pass. -0 passes and is sent as 0: JSON numbers compare equal, so no
 * tool reads a different value. A literal longer than MAX_NUMBER_SOURCE_CHARS (400) is
 * refused the same way before anything else looks at it.
 * @param {number} value @param {string} source
 */
function isLosslessNumber(value, source) {
  if (source.length > MAX_NUMBER_SOURCE_CHARS) return false;
  return canonicalDecimal(source) === canonicalDecimal(String(Math.abs(value) === 0 ? 0 : value));
}

/**
 * JSON.parse that also reports whether any number would change in transit. Node 24 passes
 * each primitive's source text to the reviver.
 * @param {string} text
 */
function parseChecked(text) {
  let lossy = false;
  const msg = JSON.parse(text, (_key, value, context) => {
    if (typeof value === "number" && !isLosslessNumber(value, context.source)) lossy = true;
    return value;
  });
  return { msg, lossy };
}

/** @param {unknown} v */
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

/** @param {string} method */
const isAllowedMethod = (method) => ALLOWED_METHODS.includes(method) || /^notifications\/./.test(method);

/**
 * Checks one parsed message against the rules above. Returns the refusal, or null to forward.
 * @param {any} msg
 * @param {string[]} allowedTools
 * @returns {{status: number, code: number, message: string} | null}
 */
function refusal(msg, allowedTools) {
  if (Array.isArray(msg)) return { status: 400, code: -32600, message: "batches are not supported; send one message per request" };
  if (!isPlainObject(msg) || msg.jsonrpc !== "2.0") return { status: 400, code: -32600, message: "the body must be one JSON-RPC 2.0 message" };
  // An id that would change on the round trip (past 2^53, a fraction) could not match its answer.
  if (Object.hasOwn(msg, "id") && !(typeof msg.id === "string" || Number.isSafeInteger(msg.id))) {
    return { status: 400, code: -32600, message: "the id must be a string or a safe integer" };
  }
  if (typeof msg.method !== "string") {
    return { status: 400, code: -32600, message: "only requests and notifications are accepted; this server does not send requests to clients" };
  }
  if (!isAllowedMethod(msg.method)) return { status: 403, code: -32601, message: "this method is not available through this server" };
  if (msg.method === "tools/call") {
    if (!isPlainObject(msg.params) || typeof msg.params.name !== "string") {
      return { status: 400, code: -32602, message: "tools/call needs params.name as a string" };
    }
    // An exact element of an array, never `includes` on a string (a substring match).
    if (!Array.isArray(allowedTools) || !allowedTools.includes(msg.params.name)) return { status: 403, code: -32001, message: "this client may not call that tool; the operator sets which tools it may call" };
  }
  return null;
}

/**
 * The largest tools/list answer the filter reads, in BYTES: a JSON answer whole, or the part
 * of an SSE stream not yet cut into events (one event, in practice).
 */
export const TOOLS_LIST_REPLY_LIMIT_BYTES = 4 * 1024 * 1024;

class Unfilterable extends Error {}

/**
 * Filters one parsed message if it is the answer to request `id`; another message is
 * returned as it is. The answer must carry result.tools as an array, or be an error answer.
 * @param {any} msg @param {string|number|null} id @param {string[]} allowedTools
 */
function filterAnswer(msg, id, allowedTools) {
  if (!isPlainObject(msg) || msg.id !== id) return msg;
  if (!Object.hasOwn(msg, "result") && isPlainObject(msg.error)) return msg;
  if (!isPlainObject(msg.result) || !Array.isArray(msg.result.tools)) throw new Unfilterable();
  const tools = msg.result.tools.filter((tool) => isPlainObject(tool) && typeof tool.name === "string" && allowedTools.includes(tool.name));
  return { ...msg, result: { ...msg.result, tools } };
}

/**
 * Parses one message of the answer. Bad JSON always throws (its id cannot be known); a lossy
 * number throws only in the message that answers this request, the one that is re-serialised.
 * @param {string} text @param {string|number|null} id
 */
function parseReply(text, id) {
  const { msg, lossy } = parseChecked(text);
  if (lossy && isPlainObject(msg) && msg.id === id) throw new Unfilterable();
  return msg;
}

/**
 * Sends a tools/list answer filtered to the client's tools, or a 502 when it cannot be read.
 * It latches: after the first failure nothing more is read or written, and no late event
 * (a queued 'end', a client error) can write to a finished response.
 * @param {import("node:http").IncomingMessage} ur the upstream answer
 * @param {import("node:http").ServerResponse} res
 * @param {number} status @param {Record<string, string|string[]>} out headers to pass
 * @param {string|number|null} id @param {string[]} allowedTools
 */
function sendFilteredToolsList(ur, res, status, out, id, allowedTools) {
  let done = false;
  const fail = () => {
    if (done) return;
    done = true;
    ur.destroy();
    if (res.headersSent) return res.destroy(); // mid-stream: break it rather than pass anything unfiltered
    sendRpcError(res, 502, id, -32603, "the MCP server on this machine gave a tools/list answer that could not be read");
  };
  const writable = () => !done && !res.writableEnded && !res.destroyed;
  res.on("error", () => {
    done = true;
    ur.destroy();
  });
  ur.on("error", fail);
  const type = String(ur.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  const { "content-length": _length, ...headers } = out;
  if (ur.headers["content-encoding"] || (type !== "application/json" && type !== "text/event-stream")) return fail();

  if (type === "application/json") {
    /** @type {Buffer[]} */
    const chunks = [];
    let bytes = 0;
    ur.on("data", (/** @type {Buffer} */ chunk) => {
      if (done) return;
      bytes += chunk.length;
      if (bytes > TOOLS_LIST_REPLY_LIMIT_BYTES) return fail();
      chunks.push(chunk);
    });
    ur.on("end", () => {
      if (!writable()) return;
      try {
        const msg = parseReply(Buffer.concat(chunks).toString("utf8"), id);
        if (!isPlainObject(msg) || msg.id !== id) throw new Unfilterable();
        const body = JSON.stringify(filterAnswer(msg, id, allowedTools));
        done = true;
        res.writeHead(status, { ...headers, "content-length": Buffer.byteLength(body) }).end(body);
      } catch {
        fail();
      }
    });
    return;
  }

  // SSE: events end at a blank line; CR, LF and CRLF all end a line. Each chunk is normalised
  // on its own, holding back a final CR until the next chunk shows whether an LF follows, and
  // only the new text is searched for the blank line (plus one character before it). Headers
  // go out with the first event, so an unreadable first event is still a 502. The write honours
  // backpressure: a client that stops reading stops the reading of the upstream.
  ur.setEncoding("utf8");
  let buf = ""; // normalised text not yet cut into events
  let heldCr = false;
  let pendingBytes = 0;

  /** @param {string} event @returns {string} */
  const rewrite = (event) => {
    const lines = event.split("\n");
    const data = lines.filter((l) => l.startsWith("data:")).map((l) => l.slice(l.startsWith("data: ") ? 6 : 5));
    if (data.length === 0) return event;
    const msg = parseReply(data.join("\n"), id);
    const filtered = filterAnswer(msg, id, allowedTools);
    if (filtered === msg) return event;
    return [...lines.filter((l) => !l.startsWith("data:")), `data: ${JSON.stringify(filtered)}`].join("\n");
  };
  /** @param {string} text */
  const emit = (text) => {
    if (!writable()) return;
    if (!res.headersSent) res.writeHead(status, headers);
    // One 'drain' listener per pause: further events cut from the same read while paused add none.
    if (!res.write(text) && !ur.isPaused()) {
      ur.pause();
      res.once("drain", () => ur.resume());
    }
  };
  /** @param {string} chunk @param {boolean} last */
  const take = (chunk, last) => {
    let text = (heldCr ? "\r" : "") + chunk;
    heldCr = !last && text.endsWith("\r");
    if (heldCr) text = text.slice(0, -1);
    text = text.replace(/\r\n?/g, "\n");
    let from = Math.max(0, buf.length - 1); // a blank line may straddle the old and new text
    buf += text;
    pendingBytes += Buffer.byteLength(text);
    let cut;
    let cutAny = false;
    while (writable() && (cut = buf.indexOf("\n\n", from)) !== -1) {
      const event = buf.slice(0, cut);
      buf = buf.slice(cut + 2);
      from = 0;
      cutAny = true;
      if (event !== "") emit(`${rewrite(event)}\n\n`);
    }
    if (cutAny) pendingBytes = Buffer.byteLength(buf); // only the tail of this chunk is left
    if (pendingBytes > TOOLS_LIST_REPLY_LIMIT_BYTES) throw new Unfilterable();
    if (last && buf !== "" && writable()) {
      const event = buf;
      buf = "";
      emit(`${rewrite(event)}\n\n`);
    }
  };
  ur.on("data", (/** @type {string} */ chunk) => {
    if (done) return;
    try {
      take(chunk, false);
    } catch {
      fail();
    }
  });
  ur.on("end", () => {
    if (!writable()) return;
    try {
      take("", true);
      if (!writable()) return;
      if (!res.headersSent) res.writeHead(status, headers);
      done = true;
      res.end();
    } catch {
      fail();
    }
  });
}

/**
 * @typedef {object} ForwarderOptions
 * @property {string} upstream the user's MCP server on loopback, e.g. http://127.0.0.1:3000/mcp (config.mjs refuses anything else)
 * @property {() => number} [now] milliseconds
 * @property {number} [sessionCap]
 * @property {number} [sessionsPerClient]
 * @property {number} [sessionIdleMs]
 * @property {number} [ratePerMinute]
 * @property {number} [deleteTimeoutMs]
 * @property {(line: string) => void} [log]
 */

/**
 * @param {ForwarderOptions} opts
 * @returns {(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse, identity: {clientId: string, email: string, allowedTools: string[]}) => Promise<void>}
 */
export function createMcpForwarder(opts) {
  const upstream = new URL(opts.upstream);
  const now = opts.now ?? Date.now;
  const log = opts.log ?? ((line) => process.stdout.write(`${line}\n`));
  const deleteTimeoutMs = opts.deleteTimeoutMs ?? UPSTREAM_DELETE_TIMEOUT_MS;
  const limiter = new RateLimiter({ windowMs: RATE_WINDOW_MS, max: opts.ratePerMinute ?? MCP_RATE_PER_MINUTE });

  /**
   * Ends a forgotten session upstream. Fire-and-forget: never throws, never awaited, one log
   * line (method, path, status or "failed").
   * @param {string} sessionId
   */
  function endUpstreamSession(sessionId) {
    let logged = false;
    /** @param {string} outcome */
    const done = (outcome) => {
      if (logged) return;
      logged = true;
      log(`upstream DELETE ${upstream.pathname} ${outcome}`);
    };
    try {
      const del = http.request(upstream, { method: "DELETE", headers: { "mcp-session-id": sessionId } }, (r) => {
        r.resume();
        done(String(r.statusCode));
      });
      del.setTimeout(deleteTimeoutMs, () => del.destroy());
      del.on("error", () => done("failed"));
      del.on("close", () => done("failed")); // destroyed by the timeout before any answer
      del.end();
    } catch {
      done("failed");
    }
  }

  const sessions = new SessionMap(opts.sessionCap ?? MCP_SESSION_CAP, opts.sessionsPerClient ?? MCP_SESSIONS_PER_CLIENT, opts.sessionIdleMs ?? MCP_SESSION_IDLE_MS, endUpstreamSession);

  return async function forward(req, res, identity) {
    if (!limiter.check(identity.clientId, now())) {
      res.setHeader("retry-after", String(RATE_WINDOW_MS / 1000));
      return sendRpcError(res, 429, null, -32000, "too many requests from this app in the last minute; try again shortly");
    }
    /** @type {string} */
    let text;
    try {
      text = await readBody(req, MCP_BODY_LIMIT_BYTES);
    } catch (e) {
      if (e instanceof BodyTooLarge) {
        res.setHeader("connection", "close");
        return sendRpcError(res, 413, null, -32600, "request body too large");
      }
      throw e;
    }
    /** @type {any} */
    let msg;
    let lossy = false;
    try {
      ({ msg, lossy } = parseChecked(text));
    } catch {
      return sendRpcError(res, 400, null, -32700, "the body is not JSON");
    }
    const id = isPlainObject(msg) && (typeof msg.id === "string" || Number.isSafeInteger(msg.id)) ? msg.id : null;
    const refused = refusal(msg, identity.allowedTools);
    if (refused) return sendRpcError(res, refused.status, id, refused.code, refused.message);
    if (lossy) return sendRpcError(res, 400, id, -32600, "a number in the message would change value in transit (too large, or more precise than a double)");
    const owner = { clientId: identity.clientId, email: identity.email };
    const sessionId = req.headers["mcp-session-id"];
    if (sessionId !== undefined && !(typeof sessionId === "string" && sessions.use(sessionId, owner, now()))) {
      return sendRpcError(res, 404, id, -32000, "unknown or expired session; start a new one with initialize and no session id");
    }
    // The checked parse is what is sent, so no second parser can read the body differently.
    const body = JSON.stringify(msg);

    /** @type {Record<string, string>} */
    const headers = { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) };
    if (typeof sessionId === "string") headers["mcp-session-id"] = sessionId;
    for (const name of FORWARDED_REQUEST_HEADERS) {
      const v = req.headers[name];
      if (typeof v === "string") headers[name] = v;
    }

    /** Answers 502 once, and closes the upstream request and its socket. */
    const badAnswer = () => {
      if (!res.headersSent) sendRpcError(res, 502, id, -32603, "the MCP server on this machine gave an invalid answer");
      up.destroy();
    };
    const up = http.request(upstream, { method: "POST", headers }, (ur) => {
      const status = ur.statusCode ?? 0;
      // Already answered (a 1xx was read with this response in the same packet): drop it.
      if (res.headersSent) return ur.resume();
      if (status < 200 || status > 599) return badAnswer();
      /** @type {Record<string, string|string[]>} */
      const out = {};
      for (const name of FORWARDED_RESPONSE_HEADERS) {
        const v = ur.headers[name];
        if (v !== undefined) out[name] = v;
      }
      const issued = ur.headers["mcp-session-id"];
      if (typeof issued === "string" && issued !== "") sessions.open(issued, owner, now());
      if (msg.method === "tools/list") {
        return sendFilteredToolsList(ur, res, status, out, id, Array.isArray(identity.allowedTools) ? identity.allowedTools : []);
      }
      res.writeHead(status, out);
      ur.on("error", () => res.destroy());
      ur.pipe(res);
    });
    // Any 1xx is a 502. A 101 is never upgraded: the 'upgrade' listener takes the socket only
    // to destroy it (without one node would also close it, but leave the client unanswered).
    // An informational 1xx (103) is not waited past.
    up.on("upgrade", (_ur, socket) => {
      socket.destroy();
      badAnswer();
    });
    up.on("information", badAnswer);
    up.on("error", () => {
      if (res.headersSent) {
        if (!res.writableFinished) res.destroy();
        return;
      }
      sendRpcError(res, 502, id, -32603, "the MCP server on this machine did not answer");
    });
    // A client that hangs up stops the upstream request and its stream.
    res.on("close", () => {
      if (!res.writableFinished) up.destroy();
    });
    up.end(body);
  };
}
