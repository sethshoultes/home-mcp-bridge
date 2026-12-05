# The Access for SaaS OIDC app, made by hand

The front (`npm start`) is its own OAuth server. After a client registers, the front sends the person to an upstream login and lets in only the emails you allow. This page makes that upstream login in Cloudflare Zero Trust by hand. A script that automates this does not ship with the kit.

This app is not placed in front of your public hostname. A normal Access application on the hostname would block the clients' servers (see [relay-cloudflare-tunnel.md](relay-cloudflare-tunnel.md)). This one is a separate SaaS app that only issues sign-ins.

Placeholders: public name `bridge.example.com`, your Zero Trust team name `<team>`.

## Create it

Dashboard labels change now and then. If a name below differs, look for the nearest one. Not checked against the current dashboard.

1. Open Cloudflare Zero Trust, then Access, then Applications, then Add an application, then SaaS.
2. Name it, for example `bridge-mcp`. Choose OIDC as the authentication protocol.
3. Redirect URL, one entry: `https://bridge.example.com/oauth/callback`. This is the front's own callback, the same address as your `BRIDGE_PUBLIC_ORIGIN` plus `/oauth/callback`. It must match exactly: scheme, host, path, no trailing slash.
4. Scopes: `openid` and `email`. Add `profile` if the form offers it and you want it.
5. Add a policy with the action Allow. Under Include, choose Emails and list each address that may sign in. These are the same addresses you give the front in `BRIDGE_ALLOWED_EMAILS`. A person not listed cannot get a token.
6. Save the app.

## What to copy

The app's page shows these. Copy each into the front's settings, in `~/.config/home-mcp-bridge/bridge.env` (mode 0600; never in the repo). The README's [settings table](../README.md#the-settings) lists them all.

| Copy this | Looks like | Goes in |
|---|---|---|
| Client ID | a long hex string | `BRIDGE_ACCESS_CLIENT_ID` |
| Client secret | a long secret, shown once or on request | `BRIDGE_ACCESS_CLIENT_SECRET` |
| Issuer | `https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client-id>` | `BRIDGE_ACCESS_ISSUER` |
| Authorization endpoint | `<issuer>/authorization` | `BRIDGE_ACCESS_AUTHORIZE_URL` |
| Token endpoint | `<issuer>/token` | `BRIDGE_ACCESS_TOKEN_URL` |
| Public keys (JWKS) endpoint | `<issuer>/jwks` | `BRIDGE_ACCESS_JWKS_URL` |

Use the three addresses exactly as the app page shows them. If the page shows a different form from the one above, the page is right.

## The JWKS address must be the app's own

Set `BRIDGE_ACCESS_JWKS_URL` to the app's own `<issuer>/jwks`. Do not use the account-wide `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`: that address does not hold this app's signing keys. The front refuses to start with any value other than `<issuer>/jwks`.

## The secret

The app is a confidential client. The front sends the client secret, along with PKCE, when it swaps the code for a token. Without `BRIDGE_ACCESS_CLIENT_SECRET` the front refuses to start; with a wrong one, every sign-in fails after the Access page. To rotate it, use the app's page to generate a new secret, replace the line in your private env file, load the file again and restart the front. Restarting the gate changes nothing: it holds no sign-in settings.

## Check

1. Restart the front (`npm start`) with the new settings.
2. Add the connector in your client. You should be sent to the Access page for your team, then back to `https://bridge.example.com/oauth/callback`, then the client should finish.
3. Sign in with an email that is not on the list. Access should refuse it.

Failure signs. The front prints the start refusals to its terminal before it serves anything, and one log line for each refused sign-in while it runs.

| What you see | Why |
|---|---|
| Access says the redirect is not allowed | The Redirect URL in step 3 does not match `BRIDGE_PUBLIC_ORIGIN` plus `/oauth/callback`. |
| `refusing to start:` then `BRIDGE_ACCESS_CLIENT_SECRET is required and not set` | The secret is not in the environment `npm start` ran in. Load the env file in that terminal. |
| `refusing to start:` then `BRIDGE_ACCESS_JWKS_URL must be the Access app's own <issuer>/jwks address` | The JWKS address is the account-wide certs address, or does not match `BRIDGE_ACCESS_ISSUER` plus `/jwks`. |
| `GET /oauth/callback upstream: "access token exchange failed: 401"` (or another 4xx) | Access refused the code swap: the client secret or the client id is wrong. |
| `GET /oauth/callback upstream: "wrong issuer"` | `BRIDGE_ACCESS_ISSUER` does not match the issuer on the app page exactly. |
| `GET /oauth/callback upstream: "wrong audience"` | `BRIDGE_ACCESS_CLIENT_ID` is not this app's client id. |
| `GET /oauth/callback upstream: "unknown key id"` | The keys at `BRIDGE_ACCESS_JWKS_URL` did not sign the token: the issuer, and with it the JWKS address, belongs to another app. |
| `GET /oauth/callback refused: "email not on BRIDGE_ALLOWED_EMAILS"` | Access let the email in, but it is not on the front's list. Keep the Access policy and `BRIDGE_ALLOWED_EMAILS` the same. |
| `GET /oauth/callback refused: "not approved in this browser"` | Access sent the person back to a different browser from the one that approved the consent page. Finish the sign-in in one browser. |

Google sign-in does not load inside some clients' built-in browser. On the Access page choose the one-time email code instead.
