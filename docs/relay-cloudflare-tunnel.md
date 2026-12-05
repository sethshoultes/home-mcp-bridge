# Relay, Recipe B: Cloudflare Tunnel

Proven end to end in December 2026 on a test hostname, with Claude connecting from a fresh clone of the kit: every check in the table below matched.

This is the lead recipe. It needs no server of your own. `cloudflared` runs on the home machine and opens an outbound connection to Cloudflare. Cloudflare serves your public name and sends only seven exact paths down that connection to the gate.

The other recipe is [relay-vps.md](relay-vps.md): a small VPS, a reverse SSH tunnel and nginx.

## What you need

- A domain on Cloudflare (DNS managed there). Below it is `example.com`, and the public name is `bridge.example.com`.
- The gate running on the home machine, on `127.0.0.1:8765` (`BRIDGE_GATE_PORT`, default 8765).
- `cloudflared` installed on the home machine.

The gate listens on 127.0.0.1 at `BRIDGE_GATE_PORT` (default 8765) and forwards to `BRIDGE_UPSTREAM` (default `http://127.0.0.1:8766`). A bad `BRIDGE_UPSTREAM` (a path, query, credentials or a non-loopback host) is refused at start. The README lists every setting. If you change the port, change it in every `service:` line below.

## Access is only the upstream login

Read this before you start.

Do not put a Cloudflare Access application in front of `bridge.example.com`. Access would stop Muse, Claude and ChatGPT's servers at the door, because they cannot sign in to Access. The hostname has no Access application.

The Access for SaaS OIDC app is a different thing. It is the login the front sends a person to after a client registers. It lives on its own, and you make it by hand: see [access-oidc-app.md](access-oidc-app.md).

## The seven paths

`/mcp`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/authorize`, `/register`, `/token`, `/oauth/callback`.

Never route the whole host to the gate. One route per exact path, and a final rule that answers 404 for everything else.

## Steps

1. Sign in and create the tunnel on the home machine:

   ```
   cloudflared tunnel login
   cloudflared tunnel create bridge
   ```

   The second command prints a tunnel id and writes a credentials file. Keep that file private.

2. Point the name at the tunnel:

   ```
   cloudflared tunnel route dns bridge bridge.example.com
   ```

3. Write the config. A `path` in `ingress` is a regular expression, so anchor each one with `^` and `$` and escape the dots. Replace `<tunnel-id>` and the credentials path with yours.

   ```yaml
   tunnel: <tunnel-id>
   credentials-file: /path/to/<tunnel-id>.json

   ingress:
     - hostname: bridge.example.com
       path: ^/mcp$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/\.well-known/oauth-protected-resource$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/\.well-known/oauth-authorization-server$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/authorize$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/register$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/token$
       service: http://127.0.0.1:8765
     - hostname: bridge.example.com
       path: ^/oauth/callback$
       service: http://127.0.0.1:8765
     - service: http_status:404
   ```

   Check it: `cloudflared tunnel ingress validate`. To see which rule a path hits: `cloudflared tunnel ingress rule https://bridge.example.com/api/state` should print the 404 rule.

4. Run it as a service so it survives a reboot: `cloudflared service install` (see Cloudflare's docs for your operating system), or run `cloudflared tunnel run bridge` under launchd or systemd.

## Rate limit per client address

The front sees every caller as `127.0.0.1`, because the gate drops the client-address headers. The front's own limits are one shared bucket per route: a backstop, not protection per caller. Real per-IP limiting belongs here.

In the Cloudflare dashboard, for the zone `example.com`, create a rate limiting rule (Security, then WAF, then Rate limiting rules):

- Match: hostname equals `bridge.example.com`.
- Count requests per client IP address (the characteristic is the IP).
- Pick a limit that normal use never reaches: a person signing in makes a handful of requests. A starting point is 60 requests per minute per IP. Which periods and limits you can choose depends on your Cloudflare plan; check the dashboard.
- Action: block, for a short time.

## Check each hop

Work from the inside out. A different code names the broken hop. Replace `bridge.example.com` with your name.

| Hop | Command | Expect |
|---|---|---|
| Gate, open path | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/.well-known/oauth-protected-resource` | 200 |
| Gate, other path | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/api/state` | 404 |
| Tunnel running | `cloudflared tunnel info bridge` | at least one connector listed |
| Public, open path | `curl -s -o /dev/null -w '%{http_code}\n' https://bridge.example.com/.well-known/oauth-protected-resource` | 200 |
| Public, no token | `curl -s -i -X POST https://bridge.example.com/mcp` | 401, with `WWW-Authenticate: Bearer resource_metadata="https://bridge.example.com/.well-known/oauth-protected-resource"` |
| Public, anything else | `curl -s -o /dev/null -w '%{http_code}\n' https://bridge.example.com/api/state` | 404 |

If the public open path answers a Cloudflare Access login page or a 403 instead of 200, an Access application covers the hostname. Remove it.

## When it breaks

- **502 or 1033 from Cloudflare.** The tunnel is not connected. Check `cloudflared tunnel info bridge` and the service log.
- **502 with the gate check failing.** The gate is down. Start it.
- **404 on a path that should work.** It is not one of the seven, or the case, a trailing slash or the encoding differs. The routes match exactly.
- **429.** The rate limiting rule fired. Raise the limit if normal use trips it.
- **Stop everything.** Stop the `cloudflared` service. Nothing then reaches the home machine.
