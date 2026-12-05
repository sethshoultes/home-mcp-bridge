#!/usr/bin/env node
// The gate: an HTTP front that allows exactly seven paths and forwards them to the next hop.
// Every other path is answered 404 here and never reaches the next hop.
//
// A path must match EXACTLY (query stripped, no decoding, no normalising): `/mcp/`, `/MCP`,
// `//mcp`, `/%2Fmcp`, `/mcp;a=b`, `/mcp#x`, `/mcp/../x` and absolute-form targets are all 404.
// Bodies stream both ways (MCP answers with SSE), with no response timeout. A request body
// over BODY_CAP bytes is refused with 413.
// Request headers pass an allowlist (FORWARDED_REQUEST_HEADERS); every other one, client-address
// headers included, is dropped, so a caller cannot rotate them to dodge per-address limits
// behind the gate. The gate does not touch Authorization; the forwarder behind it owns that header.
// Logs one line per request: method, path, status. Never headers, query strings or bodies.
//
// Environment: BRIDGE_GATE_PORT (listen port, default 8765, bound to 127.0.0.1 only) and
// BRIDGE_UPSTREAM (the next hop, default http://127.0.0.1:8766). The next hop must be a bare
// http:// address on this machine: a path, query, fragment, credentials or another host is
// refused at start.
import http from "node:http";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const BODY_CAP = 1024 * 1024;
export const DEFAULT_GATE_PORT = 8765;
export const DEFAULT_UPSTREAM = "http://127.0.0.1:8766";
const CUT_GRACE_MS = 2000;
// How long a client has to send its whole request (headers within the shorter bound). A client
// trickling a body would otherwise hold a gate socket and an upstream socket open forever.
const REQUEST_TIMEOUT_MS = 30_000;
const HEADERS_TIMEOUT_MS = 10_000;

const ALLOWED = new Set([
  "/mcp",
  "/.well-known/oauth-protected-resource",
  "/.well-known/oauth-authorization-server",
  "/authorize",
  "/register",
  "/token",
  "/oauth/callback",
]);
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
// The only request headers forwarded to the next hop; every other one is dropped. A denylist
// of client-address headers always misses one (cf-connecting-ipv6, x-cluster-client-ip, via),
// and any of them would let a caller dodge per-address limits behind the gate.
// Host is not on the list: the gate always sets it to the next hop's address.
const FORWARDED_REQUEST_HEADERS = new Set([
  "content-type", // JSON-RPC bodies on /mcp, form bodies on /token and /register.
  "content-length", // POST framing; without it Node re-frames the body as chunked.
  "accept", // MCP streamable HTTP needs "application/json, text/event-stream" to answer.
  "accept-encoding", // Lets the next hop compress; the response is piped through untouched.
  "user-agent", // Harmless, and the only hint of which app is calling.
  "authorization", // The bearer token; the forwarder checks it and strips it, not the gate.
  "cookie", // The consent cookie that /oauth/callback must match to the pending sign-in.
  "origin", // POST /authorize (Approve) refuses any Origin but the public one.
  "mcp-session-id", // MCP session, bound by the forwarder to the client that opened it.
  "mcp-protocol-version", // MCP version negotiated at initialize, sent on every later call.
  "last-event-id", // Resumes an SSE stream after a dropped connection.
]);

function forwardedRequestHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    if (FORWARDED_REQUEST_HEADERS.has(k)) out[k] = v;
  }
  return out;
}

// Response headers: only the fixed hop-by-hop list is removed. Names listed in a Connection
// header are not honoured.
function stripHopByHop(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!HOP_BY_HOP.has(k)) out[k] = v;
  }
  return out;
}

function reply(res, status, body, keepOpen = false) {
  const headers = { "content-type": "text/plain; charset=utf-8" };
  if (!keepOpen) headers.connection = "close";
  res.writeHead(status, headers);
  res.end(body);
}

function defaultLog(method, path, status) {
  process.stdout.write(`${new Date().toISOString()} ${method} ${JSON.stringify(path)} ${status}\n`);
}

// A loopback host as URL.hostname writes it; config.mjs uses it for BRIDGE_MCP_UPSTREAM too.
export const LOOPBACK = /^(localhost|\[::1\]|127\.\d{1,3}\.\d{1,3}\.\d{1,3})$/;

// Parse the next-hop address. Anything the gate would silently ignore or that would send
// bearer tokens across the network in clear throws, so a bad setting fails at start.
function parseUpstream(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("BRIDGE_UPSTREAM is not a URL");
  }
  if (url.protocol !== "http:") throw new Error("BRIDGE_UPSTREAM must be an http:// address");
  if (url.username || url.password) throw new Error("BRIDGE_UPSTREAM must not carry credentials");
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new Error("BRIDGE_UPSTREAM must not carry a path, query or fragment");
  }
  if (!LOOPBACK.test(url.hostname)) throw new Error("BRIDGE_UPSTREAM must be a loopback address (127.0.0.1, ::1, localhost)");
  return { host: url.hostname.replace(/^\[(.*)\]$/, "$1"), port: Number(url.port || 80), hostHeader: url.host };
}

export function createGate({ upstream, log = defaultLog }) {
  const next = parseUpstream(upstream);

  const server = http.createServer({ requestTimeout: REQUEST_TIMEOUT_MS, headersTimeout: HEADERS_TIMEOUT_MS }, (req, res) => {
    const target = req.url ?? "";
    const q = target.indexOf("?");
    const path = q === -1 ? target : target.slice(0, q);
    const method = req.method ?? "GET";

    if (!ALLOWED.has(path)) {
      reply(res, 404, "not found\n");
      log(method, path, 404);
      req.resume();
      return;
    }

    // Only POST may carry a body. A GET, HEAD, DELETE or OPTIONS with a body would go to the next
    // hop unframed, and the next hop would read the body as a second request that never met the
    // allowlist (request smuggling). Refuse it before anything is forwarded.
    const declared = req.headers["content-length"];
    if (method !== "POST" && (req.headers["transfer-encoding"] !== undefined || (declared !== undefined && declared !== "0"))) {
      reply(res, 400, "bad request\n");
      log(method, path, 400);
      req.resume();
      return;
    }

    if (declared !== undefined && Number(declared) > BODY_CAP) {
      reply(res, 413, "request body too large\n");
      log(method, path, 413);
      req.resume();
      return;
    }

    const headers = forwardedRequestHeaders(req.headers);
    headers.host = next.hostHeader;
    let cut = false;
    // Set when the client goes away before its answer is finished.
    let gone = false;
    const out = http.request({ host: next.host, port: next.port, method, path: target, headers }, (up) => {
      if (cut || gone) return up.destroy();
      // No throw may escape this callback: it would take the whole process down.
      try {
        const status = up.statusCode;
        if (!Number.isInteger(status) || status < 100 || status > 599) {
          up.destroy();
          if (!res.headersSent) {
            reply(res, 502, "upstream sent an invalid status\n");
            log(method, path, 502);
          } else res.destroy();
          return;
        }
        res.writeHead(status, up.statusMessage, stripHopByHop(up.headers));
        res.flushHeaders();
        log(method, path, status);
        up.pipe(res);
        up.on("error", () => res.destroy());
      } catch {
        up.destroy();
        res.destroy();
        log(method, path, 502);
      }
    });
    out.on("error", () => {
      if (cut || gone) return;
      if (res.headersSent) {
        res.destroy();
        return;
      }
      reply(res, 502, "upstream unavailable\n");
      log(method, path, 502);
    });
    // The client hung up before its answer was finished: cut the upstream request. With no
    // answer sent yet, log 499 (client closed request); there is no one to send a 502 to.
    const leave = () => {
      if (gone || res.writableFinished) return;
      gone = true;
      if (!cut && !res.headersSent) log(method, path, 499);
      out.destroy();
    };
    res.on("close", leave);
    req.on("error", leave);

    // Count the bytes as they stream; a body past the cap is cut and never completed upstream.
    let size = 0;
    req.on("data", (chunk) => {
      if (cut) return;
      size += chunk.length;
      if (size > BODY_CAP) {
        // Answer first, then drop the upstream request; its error must not cut the 413 off.
        // The connection stays open while the rest of the body is discarded, because closing
        // with unread data resets the socket and can wipe the 413 before the client reads it.
        // A client that keeps sending is cut off after a short grace.
        // If the next hop has already answered, send no second answer; destroying the upstream
        // request cuts any part of its response still in flight.
        cut = true;
        if (!res.headersSent) {
          reply(res, 413, "request body too large\n", true);
          log(method, path, 413);
        }
        out.destroy();
        req.resume();
        setTimeout(() => req.destroy(), CUT_GRACE_MS).unref();
        return;
      }
      // Keep to the next hop's pace: stop reading the client until the upstream request drains.
      // (The response side is up.pipe(res), which already does this.)
      if (!out.write(chunk)) {
        req.pause();
        out.once("drain", () => req.resume());
      }
    });
    req.on("end", () => {
      if (!cut) out.end();
    });
  });

  // No socket timeout: an MCP SSE response may stay open for a long time. The request itself
  // (headers and body) must still arrive within REQUEST_TIMEOUT_MS.
  server.timeout = 0;
  return server;
}

// Both sides resolved, as in front.mjs: run through a symlinked path argv[1] is the link.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const fail = (message) => {
    process.stderr.write(`${message}\n`);
    process.exit(1);
  };
  // Digits only, and at least 1: Number("") and Number("  ") are 0, and 0 would listen on a
  // random port.
  const portText = process.env.BRIDGE_GATE_PORT ?? String(DEFAULT_GATE_PORT);
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port < 1 || port > 65535) fail("BRIDGE_GATE_PORT must be a port number from 1 to 65535");
  const upstream = process.env.BRIDGE_UPSTREAM ?? DEFAULT_UPSTREAM;
  let gate;
  try {
    gate = createGate({ upstream });
  } catch (e) {
    fail(e.message);
  }
  gate.listen(port, "127.0.0.1", () => {
    process.stdout.write(`gate listening on 127.0.0.1:${gate.address().port} -> ${upstream}\n`);
  });
}
