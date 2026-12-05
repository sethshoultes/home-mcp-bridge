// `npm run clients -- <command>` (or `node src/clients.mjs <command>`): the operator's view of
// the apps that registered with the sign-in server, and the only way to let one call tools.
//
//   list                            id, name, redirect host, registered, signed in, approved, last used
//   approve <id> --tools a,b,c      approve the client and set the tools it may call
//   revoke <id>                     revoke every grant of the client and delete it
//
// It opens the store file the front uses (BRIDGE_STORE_PATH, default bridge.sqlite in the
// working directory), refuses when that file does not exist, and may run while the front is
// serving: the store is in WAL mode with a
// busy timeout, and approve and revoke are each one write transaction. Changes take effect on
// the next /mcp call. It never prints a secret, token, hash or email. A client's name and
// redirect address are chosen by whoever registered it, so they are printed escaped.
import { existsSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { storePathFrom } from "./config.mjs";
import { OAuthStore } from "./store.mjs";

/** The longest name printed, counted after escaping; a longer one ends in "...". */
const NAME_MAX = 64;

const USAGE = `usage:
  npm run clients -- list
  npm run clients -- approve <id> --tools a,b,c
  npm run clients -- revoke <id>`;

// Code points that can hide, break or reorder a terminal line, by Unicode category: controls
// (Cc), format characters (Cf: bidi controls, LRM and RLM, zero-width characters, the soft
// hyphen, the BOM, tag characters), the line and paragraph separators (Zl, Zp), private use
// (Co) and unassigned (Cn).
const HIDDEN = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]$/u;

/**
 * Text from a client, made safe for a terminal: a control character (C0, DEL, C1) prints as
 * \xHH (ESC as \x1b), any other HIDDEN code point as \uHHHH (\u{HHHHH} above U+FFFF), and a
 * backslash doubled so no escape can be faked. Cut at max characters, with "..." added when cut.
 * @param {string} s @param {number} [max]
 */
function escapeText(s, max = Infinity) {
  let out = "";
  for (const ch of s) {
    const c = /** @type {number} */ (ch.codePointAt(0));
    let piece = ch;
    if (ch === "\\") piece = "\\\\";
    else if (HIDDEN.test(ch)) piece = c <= 0x9f ? `\\x${c.toString(16).padStart(2, "0")}` : c > 0xffff ? `\\u{${c.toString(16)}}` : `\\u${c.toString(16).padStart(4, "0")}`;
    if (out.length + piece.length > max) return `${out}...`;
    out += piece;
  }
  return out;
}

/** The host of each redirect address, never its path or query. @param {string[]} uris */
function redirectHosts(uris) {
  const hosts = uris.map((u) => {
    try {
      return new URL(u).host;
    } catch {
      return "(not an address)";
    }
  });
  return escapeText([...new Set(hosts)].join(","));
}

/** @param {string[][]} rows the first row is the header @returns {string} */
function table(rows) {
  const widths = rows[0].map((_, i) => Math.max(...rows.map((r) => r[i].length)));
  return rows.map((r) => r.map((cell, i) => (i === r.length - 1 ? cell : cell.padEnd(widths[i]))).join("  ")).join("\n");
}

/**
 * @typedef {{cmd: "list"} | {cmd: "approve", id: string, tools: string[]} | {cmd: "revoke", id: string}} Command
 * @param {string[]} args @returns {Command | {error: string}}
 */
function parseArgs(args) {
  const [cmd, id, ...rest] = args;
  if (cmd === "list" && args.length === 1) return { cmd };
  if (cmd === "revoke" && args.length === 2) return { cmd, id };
  if (cmd === "approve" && id !== undefined) {
    // Trimmed and de-duplicated; an empty name anywhere in the list is a typo, so it is refused.
    const names = rest[0] === "--tools" && rest.length === 2 ? rest[1].split(",").map((x) => x.trim()) : [""];
    if (names.includes("")) return { error: "approve needs --tools with one or more tool names and no empty one, like: approve <id> --tools search,read_note" };
    return { cmd, id, tools: [...new Set(names)] };
  }
  return { error: USAGE };
}

/**
 * Runs one parsed command against an open store.
 * @param {Command} c @param {OAuthStore} store @param {{out: (s: string) => void, err: (s: string) => void, now?: () => Date}} io
 * @returns {number} the exit code
 */
function runCommand(c, store, { out, err, now = () => new Date() }) {
  if (c.cmd === "list") {
    const list = store.oauthClientsList();
    if (list.length === 0) {
      out("no clients registered yet");
      return 0;
    }
    out(table([
      // REGISTERED and SIGNED IN tell apart rows with the same name and redirect host (every
      // Muse account shares Muse's): approve the one that finished your sign-in.
      ["ID", "NAME", "REDIRECT HOST", "REGISTERED", "SIGNED IN", "APPROVED", "LAST USED"],
      ...list.map((cl) => [escapeText(cl.clientId), escapeText(cl.clientName, NAME_MAX), redirectHosts(cl.redirectUris), cl.createdAt, cl.firstCompletedAt ? "yes" : "no", cl.approved ? "yes" : "no", cl.lastUsedAt ?? "never"]),
    ]));
    return 0;
  }
  const id = escapeText(c.id);
  const done = c.cmd === "approve" ? store.oauthClientsApprove(c.id, c.tools) : store.oauthClientsRevoke(c.id, now().toISOString());
  if (!done) {
    err(`no client with id ${id}; see: npm run clients -- list`);
    return 1;
  }
  if (c.cmd === "approve") out(`approved ${id}; from its next call it may use: ${c.tools.map((t) => escapeText(t)).join(", ")}`);
  else out(`revoked ${id}: its tokens are refused from their next use, and the client is deleted`);
  return 0;
}

// Both sides resolved, as in front.mjs: run through a symlinked path argv[1] is the link.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const out = (/** @type {string} */ s) => process.stdout.write(`${s}\n`);
  const err = (/** @type {string} */ s) => process.stderr.write(`${s}\n`);
  const parsed = parseArgs(process.argv.slice(2));
  if ("error" in parsed) {
    err(parsed.error);
    process.exit(2);
  }
  const storePath = resolve(storePathFrom());
  /** @type {OAuthStore | undefined} */
  let store;
  try {
    // Never a new, empty store: run from the wrong directory it would answer "no clients"
    // as if that were true. Only the front creates the store.
    if (!existsSync(storePath)) throw new Error(`no store at ${storePath}; run this from the directory you ran npm start in, or set BRIDGE_STORE_PATH to the same file the front uses`);
    store = new OAuthStore(storePath);
    process.exitCode = runCommand(parsed, store, { out, err });
  } catch (e) {
    err(`clients: ${e instanceof Error ? e.message : "failed"}`);
    process.exitCode = 1;
  } finally {
    store?.close();
  }
}
