# Relay, Recipe A: a small VPS

This is the second recipe. The first one, [relay-cloudflare-tunnel.md](relay-cloudflare-tunnel.md), needs no server. Use this one if you already run a VPS or do not want Cloudflare in the path.

The path:

```
Client (Muse, Claude, ChatGPT)
  -> https://bridge.example.com      nginx and Let's Encrypt on the VPS (203.0.113.10); 7 exact paths, every other path 404
  -> 127.0.0.1:18377 on the VPS      the end of a reverse SSH tunnel
  -> home machine, 127.0.0.1:8765    the gate (BRIDGE_GATE_PORT, default 8765)
```

Placeholders used here: domain `example.com`, public name `bridge.example.com`, VPS address `203.0.113.10`, tunnel user `tunnel`. Replace them with yours.

The gate listens on 127.0.0.1 at `BRIDGE_GATE_PORT` (default 8765) and forwards to `BRIDGE_UPSTREAM` (default `http://127.0.0.1:8766`). A bad `BRIDGE_UPSTREAM` (a path, query, credentials or a non-loopback host) is refused at start. The README lists every setting. If you change the port, change the home-side port in the `-R` argument to match.

## The seven paths

`/mcp`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/authorize`, `/register`, `/token`, `/oauth/callback`.

The remote port 18377 is only the VPS-side end of the tunnel. It is not the gate port, and it can be any free port as long as the key line, the `-R` argument and the nginx snippet agree.

Why the tunnel ends at the gate and not at your MCP server: a reverse tunnel delivers every request to the home machine from its own loopback, and a server there trusts loopback. Anything else on the VPS could call `127.0.0.1:18377` past nginx. The gate lets only the seven paths through, and the front behind it requires a token on `/mcp`.

## 1. DNS and nginx

Point an A record for `bridge.example.com` at `203.0.113.10`. Install nginx and certbot.

Put the site in `/etc/nginx/sites-available/bridge.example.com.conf` and link it into `sites-enabled`. The file is [examples/bridge.example.com.nginx.conf](examples/bridge.example.com.nginx.conf). It has:

- seven `location =` blocks, one per path. `=` means an exact match, so `/mcp/`, `/MCP` and `/mcp/x` are not matched;
- `location /` returning 404 for everything else;
- `limit_req` on `$binary_remote_addr`: one bucket per caller address. This is the real per-caller limit. The front's own limits are one shared bucket, a backstop only, because every caller reaches it from `127.0.0.1`;
- no buffering and a long read timeout, because `/mcp` answers with an event stream.

The seven blocks share one snippet, [examples/bridge-proxy.conf](examples/bridge-proxy.conf). Save it as `/etc/nginx/snippets/bridge-proxy.conf`.

## 2. Certificate (certbot, webroot)

The port-80 server in the site file serves `/.well-known/acme-challenge/` from `/var/www/certbot`. Before the certificate exists, nginx will not start with the 443 block, so comment that block out for the first run, then:

```
sudo mkdir -p /var/www/certbot
sudo nginx -t && sudo systemctl reload nginx
sudo certbot certonly --webroot -w /var/www/certbot -d bridge.example.com
```

Restore the 443 block, then `sudo nginx -t && sudo systemctl reload nginx`. Renewal runs from certbot's own timer. Test it: `sudo certbot renew --dry-run`. Renewal needs port 80 to keep serving the challenge path.

## 3. The tunnel user and key

The home machine runs a job that holds a key all day with no one watching. That key must not give a shell.

On the VPS, make a user with no shell and no password:

```
sudo useradd --system --create-home --shell /usr/sbin/nologin tunnel
sudo mkdir -p /home/tunnel/.ssh
sudo chmod 700 /home/tunnel/.ssh
```

On the home machine, make a key used for nothing else:

```
ssh-keygen -t ed25519 -N '' -f /path/to/tunnel_key -C bridge-tunnel
```

On the VPS, put the public key in `/home/tunnel/.ssh/authorized_keys` as one line, limited like this:

```
restrict,port-forwarding,permitlisten="127.0.0.1:18377" ssh-ed25519 AAAA...public-key-here... bridge-tunnel
```

- `restrict` turns everything off: no shell command, no terminal, no agent or X11 forwarding.
- `port-forwarding` turns back on only what the tunnel needs.
- `permitlisten="127.0.0.1:18377"` allows that one remote listener and no other. Use the same port in the nginx snippet and in the `-R` argument.

Then:

```
sudo chown -R tunnel:tunnel /home/tunnel/.ssh
sudo chmod 600 /home/tunnel/.ssh/authorized_keys
```

Check the limit holds. This should fail or print nothing useful, and never give a shell:

```
ssh -i /path/to/tunnel_key tunnel@203.0.113.10 id
```

## 4. The tunnel command

On the home machine:

```
ssh -N -i /path/to/tunnel_key \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -R 127.0.0.1:18377:127.0.0.1:8765 tunnel@203.0.113.10
```

- `-N` runs no command; it only forwards.
- `-R 127.0.0.1:18377:127.0.0.1:8765` listens on the VPS loopback at 18377 and sends each connection to the gate on the home machine. The listener is loopback only, so nothing but nginx on the VPS can reach it.
- `ExitOnForwardFailure=yes` makes ssh exit if it cannot take port 18377, so the service manager retries instead of leaving a dead tunnel that looks alive.
- `ServerAliveInterval=30` with `ServerAliveCountMax=3` drops a dead connection after about 90 seconds, so the job restarts and reconnects.
- `BatchMode=yes` means it never waits for a password.

Run it once by hand now, before you install a unit. The units use `BatchMode=yes`, which cannot ask whether to trust the VPS host key. If the key is not yet in `known_hosts`, an unattended run fails every time.

1. Run the command above in a terminal. ssh prints the VPS host key fingerprint and asks whether to continue.
2. On the VPS, print the real fingerprint: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Compare it with what ssh showed. Only if they match, answer `yes`.
3. Stop the command (Ctrl-C). The key is now in `known_hosts`.

## 5. Keep it running

- macOS: [examples/bridge-tunnel.plist](examples/bridge-tunnel.plist). Save it in `~/Library/LaunchAgents/`, then `launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.bridge-tunnel.plist`. Stop it with `launchctl bootout "gui/$(id -u)/com.example.bridge-tunnel"`.
- Linux: [examples/bridge-tunnel.service](examples/bridge-tunnel.service). Save it in `~/.config/systemd/user/`, then `systemctl --user daemon-reload && systemctl --user enable --now bridge-tunnel`. On a machine with no one logged in, also run `loginctl enable-linger "$USER"`.

If it keeps failing with a forward error, an old `ssh` session still holds 18377 on the VPS. Close that session there.

## Check each hop

Work from the inside out. A different code names the broken hop.

| Hop | Command | Expect |
|---|---|---|
| Gate, open path (home machine) | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/.well-known/oauth-protected-resource` | 200 |
| Gate, other path (home machine) | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/api/state` | 404 |
| Tunnel end (on the VPS) | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18377/.well-known/oauth-protected-resource` | 200 |
| Public, open path | `curl -s -o /dev/null -w '%{http_code}\n' https://bridge.example.com/.well-known/oauth-protected-resource` | 200 |
| Public, no token | `curl -s -i -X POST https://bridge.example.com/mcp` | 401, with `WWW-Authenticate: Bearer resource_metadata="https://bridge.example.com/.well-known/oauth-protected-resource"` |
| Public, anything else | `curl -s -o /dev/null -w '%{http_code}\n' https://bridge.example.com/api/state` | 404 |

## When it breaks

- **The unit restarts in a loop with "Host key verification failed".** The VPS host key is not in `known_hosts` for the user the unit runs as. Do the by-hand run in step 4 as that user.
- **502 from nginx.** The tunnel is down or the gate is down. Run the tunnel-end check on the VPS, then the gate checks at home.
- **Gate answers 502 itself.** The upstream MCP server is down.
- **404 on a path that should work.** It is not one of the seven, or the case, a trailing slash or the encoding differs.
- **429.** `limit_req` fired. Raise `rate` or `burst` in the site file if normal use trips it.
- **TLS error.** The certificate expired. `sudo certbot certificates`, then `sudo certbot renew` and reload nginx.
- **Stop everything.** Stop the tunnel job. Nothing on the VPS then reaches the home machine, and public `/mcp` returns 502.
