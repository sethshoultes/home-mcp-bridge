# home-mcp-bridge

Call the tools of your own MCP server from Muse, Claude or ChatGPT, after you approve the app, with only the tools you list for it. The MCP server keeps running on your own computer. The kit puts it behind a public front door, an exact-path gate and an OAuth sign-in that uses Cloudflare Access as the login, so the app can reach it from the internet and nobody else can.

What an app can and cannot do once you approve it is listed in [What an AI app can do through it](#what-an-ai-app-can-do-through-it).

```
AI app (Muse, Claude, ChatGPT)
  -> https://bridge.example.com    your relay: 7 exact paths, every other path 404
  -> the gate        127.0.0.1:8765   exact-path allowlist, drops client-address headers
  -> the front       127.0.0.1:8766   OAuth sign-in, per-app rules, /mcp forwarder
  -> your MCP server 127.0.0.1:3000   the address you set as BRIDGE_MCP_UPSTREAM
```

Node 24 or later. No runtime dependencies.

## The ten-minute path

This path ends with the sample server in `examples/echo-mcp.mjs` connected to an app. Swap in your own MCP server later by changing `BRIDGE_MCP_UPSTREAM`.

1. **Clone it.** Replace `<owner>` with the account that publishes the kit.

   ```
   git clone https://github.com/<owner>/home-mcp-bridge.git
   cd home-mcp-bridge
   ```

2. **Make the login.** Follow [docs/access-oidc-app.md](docs/access-oidc-app.md) to create the Cloudflare Access sign-in app by hand. It gives you the client id, the client secret and the issuer, authorize, token and JWKS addresses for the settings table below.

3. **Generate the signing key.** It prints 32 random bytes as base64. Never write a key by hand.

   ```
   npm run keygen
   ```

4. **Set the settings.** Put them in one private file, `~/.config/home-mcp-bridge/bridge.env`, outside the clone. It holds the settings from [the table](#the-settings) as `KEY=value` lines, and it holds the signing key and the Access secret, so make it mode 0600. Eleven settings are required; two more have defaults. Load it into the shell you start the front from:

   ```
   mkdir -p ~/.config/home-mcp-bridge
   touch ~/.config/home-mcp-bridge/bridge.env
   chmod 600 ~/.config/home-mcp-bridge/bridge.env
   # edit the file and add the settings, then:
   set -a; . ~/.config/home-mcp-bridge/bridge.env; set +a
   ```

   The shell reads the file, so quote a value that holds spaces or shell characters.

   Run it again in every new terminal that runs `npm start` or `npm run clients`.

5. **Start your MCP server.** To try the kit first, start the sample, which listens on `127.0.0.1:3000`:

   ```
   npm run example
   ```

6. **Start the front, then the gate**, each in its own terminal:

   ```
   npm start
   npm run gate
   ```

   `npm start` refuses to start and names every setting that is missing or bad. With nothing set it prints:

   ```
   refusing to start:
     BRIDGE_PUBLIC_ORIGIN is required and not set
     BRIDGE_ACCESS_ISSUER is required and not set
     ...
   ```

   The gate defaults to `127.0.0.1:8765` and forwards to the front's default port 8766, so no port settings are needed.

   On Node 24, `npm start` and every `npm run clients` print `ExperimentalWarning: SQLite is an experimental feature` each time. That is expected and not an error.

7. **Open the relay.** Pick one recipe, which sends your public name's seven paths to the gate:
   - [docs/relay-cloudflare-tunnel.md](docs/relay-cloudflare-tunnel.md): no server of your own; `cloudflared` on this machine.
   - [docs/relay-vps.md](docs/relay-vps.md): a small VPS with a reverse SSH tunnel and nginx.

   Never put a Cloudflare Access application on the public hostname; it would lock out the AI apps' servers.

8. **Add the connector** in the app. See [One table per app](#one-table-per-app). The app registers itself, sends you to the Access login, then shows the bridge's consent page. **Only approve a sign-in you just started.**

9. **Approve the app and name its tools.** It can call nothing until you do. Run this in the same directory as `npm start`:

   ```
   npm run clients -- list
   npm run clients -- approve <id> --tools echo
   ```

   `list` shows the app's id. `approve` takes effect on the app's next call. The app now lists and calls `echo`, and nothing else.

## The settings

The front reads these `BRIDGE_*` environment variables (the code is `src/config.mjs`). A missing or bad value stops the start. Two of them are secrets and are never printed.

| Setting | What it is | Example |
|---|---|---|
| `BRIDGE_PUBLIC_ORIGIN` | Your public address: https, no path, no trailing slash | `https://bridge.example.com` |
| `BRIDGE_ACCESS_ISSUER` | The Access app's issuer (https) | `https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client-id>` |
| `BRIDGE_ACCESS_CLIENT_ID` | The Access app's client id | from the app page |
| `BRIDGE_ACCESS_AUTHORIZE_URL` | The Access app's authorization endpoint (https) | `<issuer>/authorization` |
| `BRIDGE_ACCESS_TOKEN_URL` | The Access app's token endpoint (https) | `<issuer>/token` |
| `BRIDGE_ACCESS_JWKS_URL` | The Access app's own keys address; it must be exactly `<issuer>/jwks` | `<issuer>/jwks` |
| `BRIDGE_ACCESS_CLIENT_SECRET` | The Access app's client secret (secret) | from the app page |
| `BRIDGE_SIGNING_KEY` | The key from step 3 (secret); base64 or base64url, at least 32 bytes | from `npm run keygen` |
| `BRIDGE_ALLOWED_EMAILS` | Comma-separated emails that may sign in; the same list as the Access policy | `you@example.com` |
| `BRIDGE_REDIRECT_URIS` | Comma-separated callback addresses of the apps you allow (https, or http on localhost, 127.0.0.1 or [::1]) | the addresses in the per-app tables |
| `BRIDGE_MCP_UPSTREAM` | Your MCP server: an `http://` address on this machine, with its path, no credentials, query or fragment | `http://127.0.0.1:3000/mcp` |
| `BRIDGE_FRONT_PORT` | Optional. The front's port | default `8766` |
| `BRIDGE_STORE_PATH` | Optional. The store file the front and `clients` share | default `bridge.sqlite` in the working directory |

The gate has two settings of its own, both optional: `BRIDGE_GATE_PORT` (default 8765) and `BRIDGE_UPSTREAM` (the next hop, default `http://127.0.0.1:8766`). If you change the front's port, change `BRIDGE_UPSTREAM` to match. `BRIDGE_UPSTREAM` must be a bare `http://` address on this machine.

## One table per app

Each app needs its callback address in `BRIDGE_REDIRECT_URIS` before you add the connector. Restart the front after changing it.

Proven end to end so far: **Claude** (December 2026, from a fresh clone, through the Cloudflare Tunnel recipe). Muse and ChatGPT have not been run against this kit yet; their rows say what is known.

### Muse

| | |
|---|---|
| Where | The connector screen in Muse, with the bridge's public address plus `/mcp` as the server address |
| Callback address | `https://agent.meta.ai/api/hatch/oauth/callback` |
| What it needs | The discovery documents must list `scopes_supported`, or Muse asks for a "Client ID" and will not register. The kit publishes `["mcp"]` in both documents. |
| Proven | Not yet against this kit |
| Watch for | Muse registers a new client every time you remove and add the connector, so approve the new one each time. Google sign-in does not load inside Muse's built-in browser: choose the emailed code on the Access page. |

### Claude

| | |
|---|---|
| Where | claude.ai, a custom connector, with the bridge's public address plus `/mcp` as the server address |
| Callback address | `https://claude.ai/api/mcp/auth_callback` |
| What it needs | Nothing beyond the callback address in `BRIDGE_REDIRECT_URIS` |
| Proven | Yes. Claude registered, signed in, was refused until `clients approve`, then listed and called only the approved tool. |
| Watch for | Reconnect, as well as removing and adding the connector, registers a new client; approve the new one. Until you do, claude.ai says it signed in but the server refused its request. |

### ChatGPT

| | |
|---|---|
| Where | ChatGPT's connector screen, or developer mode |
| Callback address | Not yet known for this kit: read it off the connector screen. This README does not guess it. |
| What it needs | Its callback address in `BRIDGE_REDIRECT_URIS`, once you have read it |
| Proven | Not yet |
| Watch for | Removing and adding the connector is expected to register a new client; approve it again |

## When something breaks

Find the symptom, apply the fix, then check each hop with the table in your relay recipe.

| What you see | Why | Fix |
|---|---|---|
| Muse asks for a **"Client ID"** when you add the connector, then fails with "access token required" | The discovery documents named no scope, so Muse would not register itself | The kit lists `scopes_supported: ["mcp"]` in both documents. If it comes back, open `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server` and check each still lists it. |
| Sign-in ends with **"unknown or expired state"** | The sign-in was open too long before you finished it (the emailed code can take a while), or the front restarted in the middle | A sign-in stays open 30 minutes. Start it again. |
| `npm start` says **`BRIDGE_ACCESS_JWKS_URL must be the Access app's own <issuer>/jwks address`** | The value points at the account-wide certs address, which does not hold the Access app's signing keys, or at anything other than `<issuer>/jwks` | Set it to the app's own `<issuer>/jwks`, as in [docs/access-oidc-app.md](docs/access-oidc-app.md). |
| The connector signs in but **lists no tools**, or lacks one you expect | The app is not approved, or it registered as a new client (Muse does this every time the connector is removed and added, and Claude on every Reconnect too) and the new client has no tool list | `npm run clients -- list`, then `npm run clients -- approve <id> --tools a,b,c` for the new id. Take the old one off with `clients revoke`. |
| **No Access login page appears**: the app goes straight to the bridge's consent page | That browser already holds a session with your Access team, so Access sends you straight back without asking. The bridge still exchanges Access's code and checks the signed email before it issues anything. | Nothing to fix. To see the login, sign out of Access (`https://<team>.cloudflareaccess.com/cdn-cgi/access/logout`) or use a private window. |
| **Google sign-in does not load** inside Muse's built-in browser | Google's sign-in page does not load in that embedded browser | On the Access page, choose the emailed code instead and type it in. |
| Public `/mcp` returns **502** | The relay, the tunnel or the gate is down | Check each hop, from the gate outward, with the table in your relay recipe: [Cloudflare Tunnel](docs/relay-cloudflare-tunnel.md), [VPS](docs/relay-vps.md). Restart what is down. |
| The gate answers **502** on a path that should reach the front | The front is not running | Start it with `npm start`. It names any missing setting. |
| **404** on a path that should work | It is not one of the seven exact paths, or it differs in case, a trailing slash or encoding. Nothing is normalised. | Use the path exactly as in the relay recipe. |
| Sign-in, `/token` or `/register` answers **429**, for up to a minute (a rate-limit lockout) | A rate limit tripped: the front's own bucket for that route (one bucket for every caller, because the gate hides client addresses), or the relay's per-IP rule | Wait a minute and retry. If your own normal use trips the relay's per-IP rule, raise that rule. See [Rate limits](#rate-limits). |
| A new connector cannot register: `/register` answers **429** with `temporarily_unavailable` (a client-cap lockout) | 20 unclaimed registrations (apps that registered and never finished a sign-in) block new ones until they are swept, 1 hour after each registered; a sign-in opened near the end of that hour holds its client up to 30 minutes longer, so the lockout can last up to about 90 minutes | Wait up to about 90 minutes, or run `npm run clients -- revoke <id>` for the unclaimed ones in `clients list`. |
| A sign-in answers **`invalid_client`** after the app sat idle (an unknown client after a long pause) | The sign-in was abandoned at the consent page, or left open for hours, and retried after its client was swept | Remove the connector in the app and add it again. |
| **403** "not approved" on `/mcp` | The app signed in but you have not approved it | `npm run clients -- approve <id> --tools a,b,c`. |
| **403** on one tool call or one method | The tool is not on that app's list, or the method is not one the front forwards | Add the tool name with `approve` (it replaces the list, so name them all). See [What an AI app can do through it](#what-an-ai-app-can-do-through-it). |
| `npm start` says **refusing to start** | A setting is missing or bad | Read the lines it prints; each names one setting and what is wrong. Values are never printed. |

## What an AI app can do through it

Once you approve an app, it can start a session with your MCP server, list its tools and call the tools you named for that app. Nothing more:

- **Nothing until you approve it.** A signed-in app you have not approved gets `403` and a JSON-RPC error saying so.
- **Methods:** `initialize`, `ping`, `tools/list`, `tools/call` and `notifications/*`. Resources, prompts, completion, logging and anything else are refused (`403`).
- **Tools:** each app has its own list of tool names, empty until you set it. A `tools/call` to any other name is refused (`403`) before it reaches your server. Its `tools/list` answer also shows only the tools on its list (an answer the front cannot read is a `502`, never the full list); the `tools/call` check is the actual boundary.
- **What your server receives:** the request the front checked, parsed and written out again (never the original bytes), with no `Authorization` header and no client address.
- **Numbers keep their value:** a message holding a number that would change on the way (past the double range like `1e400`, an integer past 2^53, a decimal that rounds) is refused with `400`; another spelling of the same value (`1.0`, `1e2`) passes, and `-0` arrives as `0`. A number written with more than 400 characters is refused too.
- **The access token is readable:** it carries the signed-in email in plain base64, not encrypted, so the app holding it can read that email.
- **No timeout of the kit's own on your server's answer:** a server that accepts a call and never answers holds it until the relay gives up, after about 100 seconds on Cloudflare and 1 hour in the nginx recipe (`proxy_read_timeout 1h` in [docs/examples/bridge-proxy.conf](docs/examples/bridge-proxy.conf)).
- **Sessions:** a session id belongs to the app and the signed-in person that opened it; anyone else's use of it, an unknown one (after the front restarts) or one idle for more than an hour answers `404`, and the app starts a new session. Each app holds at most 50 sessions; past that its own least recently used one is forgotten, never another app's. A session the front forgets is also ended on your server (a `DELETE` with its `Mcp-Session-Id`, 5-second timeout).

v1 forwards `POST /mcp` only. `GET /mcp` and `DELETE /mcp` answer `405`, batches are refused, and so is a message with no method (an app's reply to a request from the server). **An MCP server that needs to send messages of its own to the app (server-initiated requests, a GET stream) is out of scope for v1.** Answers to a POST may stream (SSE).

## The `clients` command

An app that signs in can do nothing until you approve it here. Run it from the same directory as `npm start`, with the same `BRIDGE_STORE_PATH` if you set one, so both open the same file. It is safe to run while the front is serving.

```
npm run clients -- list
npm run clients -- approve <id> --tools search,read_note
npm run clients -- revoke <id>
```

- **`list`** prints each registered app: its id, its name, the host of its redirect address, when it registered, whether it has finished a sign-in (`SIGNED IN`), whether it is approved, and when it last made a call (or `never`). Two rows can share a name and a redirect host (every Muse account shares Muse's); approve the one that registered and signed in when you did. The name is chosen by whoever registered the app, so control characters print as visible escapes such as `\x1b`, and invisible ones (bidi and other format characters, separators, private-use and unassigned code points) as `\u200f` or `\u{e0041}`, and a name longer than 64 characters is cut. It never prints a token, a hash or an email address.
- **`approve <id> --tools a,b,c`** approves the app and sets the tools it may call, replacing any earlier list. At least one tool name is required; names are trimmed and de-duplicated, and an empty one (`a,,b`) is refused. It takes effect on the app's next call. Approve only after the app has finished its sign-in (`SIGNED IN` is `yes`): a client that never signed in can still be swept or evicted, approved or not, and the approval goes with it.
- **`revoke <id>`** ends every sign-in of the app and deletes it. Its access tokens are refused on their next call and its refresh tokens at `/token`. To let it back in, the app registers and signs in again, and you approve it again.

An unknown id exits with status 1, a usage mistake with status 2. With no store file where it looks, it creates none: it exits with status 1 and names the full path it tried, so run it from the directory you ran `npm start` in or set `BRIDGE_STORE_PATH`. The last-used time is written at most once a minute per app. A store file from an earlier version gains its last-used column when the front or `clients` opens it.

## The signing key

`npm run keygen` (or `node src/keygen.mjs`) prints 32 random bytes, base64, to stdout. The kit checks the key's format and length (base64 or base64url, at least 32 bytes once decoded) but cannot check its entropy: a long-enough key is accepted even if it is guessable, so never write one by hand.

## The public hostname

Every sign-in stops at a consent page on the bridge, with Approve and Deny. **Only approve a sign-in you just started.** An app's redirect address (Muse's, for one) is shared by every account of that app, so a link a stranger started from their own account shows the same genuine-looking page.

The consent page sets a cookie that binds a sign-in to the browser that approved it. A page on a sibling subdomain (say `evil.example.com` beside `bridge.example.com`) can set cookies for the shared parent domain. A stranger could use that to plant a consent cookie from a sign-in they approved in their own browser, then send the operator the sign-in link. To stop this, the cookie is named `__Host-bridge_consent_<id>`. Browsers keep a `__Host-` cookie only when the bridge's own host sets it, with `Secure`, `Path=/` and no `Domain`, so a sibling cannot plant one. The callback reads no other name. A hostname whose sibling subdomains you control is still the safer choice.

## Rate limits

The sign-in server limits each route per socket address, in fixed one-minute windows: `/register` 30, `/authorize` 60 (the page and the form together), `/oauth/callback` 30, `/token` code grant 30, `/token` refresh grant 120. It never trusts a client-set header such as `X-Forwarded-For`.

Behind the gate every caller arrives from 127.0.0.1, so each route is **one bucket shared by every caller**. It is a backstop against a flood, not per-caller protection:

- A burst that fills a bucket locks that route out until the window ends, so for at most one minute. A flood that keeps going holds the route for as long as it lasts.
- Sign-in and refresh have separate buckets, so a flood of refreshes never blocks a sign-in, and a flood of sign-ins never blocks a refresh.
- One stranger flooding the refresh grant can block every honest refresh for that minute.

The server also caps **unclaimed clients at 20**: apps that registered and never finished a sign-in. An unclaimed client is swept 1 hour after it registered. Completed clients never count toward the cap. When the cap is full, a new registration evicts the oldest unclaimed client that is not protected. A client is protected while it holds an unredeemed code, or a sign-in opened in its first hour that has not expired (30 minutes). Registrations alone cannot hold the cap full; the 30-a-minute bucket on `/register` still can, for at most a minute at a time.

Known limits: the redirect addresses on your allowlist are public (every Muse account shares Muse's), so a stranger can register too.

- A stranger who registers 20 clients and opens a sign-in on each in its first hour gets every new registration a 429. That lasts until those sign-ins expire: up to about 90 minutes after the clients registered. They can then do it again with a fresh batch.
- A flood of registrations can evict a new connector that has registered but not yet opened its sign-in. The app registers again.
- Clients that already finished a sign-in are never counted or evicted, and can always sign in again.

A per-IP limit on `/register` and `/authorize` at the edge is what stops a determined stranger.

`/mcp` has its own bucket per app (per client id, not per address): 600 requests in a fixed minute, then `429` with a JSON-RPC error and `Retry-After: 60`, for at most the rest of that minute. One app over its bucket never slows another.

Put the real per-IP limits at the edge: nginx `limit_req` in front of the gate, or a Cloudflare rate-limiting rule.

## Run the tests

```
npm test
```
