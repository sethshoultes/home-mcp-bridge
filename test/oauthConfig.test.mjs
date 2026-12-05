// The front's start check: every setting comes from a BRIDGE_* environment variable, the
// required ones have no default, and a bad value refuses the start (a thrown error that names
// the variable, never its value).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { loadSettings, REQUIRED_SETTINGS, DEFAULT_FRONT_PORT, DEFAULT_STORE_PATH } from "../src/config.mjs";
import { DEFAULT_UPSTREAM } from "../src/gate.mjs";

const KEY_32 = Buffer.alloc(32, 7).toString("base64");
const SECRET = "access-client-secret-value-xyz";

const FULL_ENV = Object.freeze({
  BRIDGE_PUBLIC_ORIGIN: "https://bridge.example.com",
  BRIDGE_ACCESS_ISSUER: "https://team.example.com/cdn-cgi/access/sso/oidc/app-1",
  BRIDGE_ACCESS_CLIENT_ID: "access-client-id-123",
  BRIDGE_ACCESS_AUTHORIZE_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/app-1/authorization",
  BRIDGE_ACCESS_TOKEN_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/app-1/token",
  BRIDGE_ACCESS_JWKS_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/app-1/jwks",
  BRIDGE_ACCESS_CLIENT_SECRET: SECRET,
  BRIDGE_SIGNING_KEY: KEY_32,
  BRIDGE_ALLOWED_EMAILS: "operator@example.com",
  BRIDGE_REDIRECT_URIS: "https://app.example.com/oauth/callback",
  BRIDGE_MCP_UPSTREAM: "http://127.0.0.1:9000/mcp",
});

const env = (over = {}) => {
  const e = { ...FULL_ENV, ...over };
  for (const [k, v] of Object.entries(e)) if (v === undefined) delete e[k];
  return e;
};

/** Asserts the start is refused with a message naming `name`, and never echoing a secret. */
function assertRefused(e, name) {
  assert.throws(() => loadSettings(e), (err) => {
    assert.ok(err instanceof Error);
    assert.match(err.message, new RegExp(name));
    assert.ok(!err.message.includes(SECRET), "the client secret is never echoed");
    assert.ok(!err.message.includes(KEY_32), "the signing key is never echoed");
    return true;
  });
}

describe("settings: the start check", () => {
  it("starts with all eleven required settings and fills the two defaults", () => {
    const s = loadSettings(env());
    assert.equal(s.publicOrigin, "https://bridge.example.com");
    assert.equal(s.accessIssuer, FULL_ENV.BRIDGE_ACCESS_ISSUER);
    assert.equal(s.accessClientId, "access-client-id-123");
    assert.equal(s.accessAuthorizeUrl, FULL_ENV.BRIDGE_ACCESS_AUTHORIZE_URL);
    assert.equal(s.accessTokenUrl, FULL_ENV.BRIDGE_ACCESS_TOKEN_URL);
    assert.equal(s.accessJwksUrl, FULL_ENV.BRIDGE_ACCESS_JWKS_URL);
    assert.equal(s.accessClientSecret, SECRET);
    assert.ok(Buffer.isBuffer(s.signingKey));
    assert.equal(s.signingKey.length, 32);
    assert.deepEqual(s.allowedEmails, ["operator@example.com"]);
    assert.deepEqual(s.redirectUris, ["https://app.example.com/oauth/callback"]);
    assert.equal(s.mcpUpstream, "http://127.0.0.1:9000/mcp");
    assert.equal(s.port, DEFAULT_FRONT_PORT);
    assert.equal(s.port, 8766);
    assert.equal(s.storePath, DEFAULT_STORE_PATH);
  });

  it("lists exactly the eleven required settings", () => {
    assert.deepEqual([...REQUIRED_SETTINGS].sort(), Object.keys(FULL_ENV).sort());
    assert.equal(REQUIRED_SETTINGS.length, 11);
  });

  it("refuses to start when any one required setting is unset or blank, naming it", () => {
    for (const name of Object.keys(FULL_ENV)) {
      assertRefused(env({ [name]: undefined }), name);
      assertRefused(env({ [name]: "   " }), name);
    }
  });

  it("names every problem at once, not only the first", () => {
    assert.throws(() => loadSettings({}), (err) => {
      for (const name of Object.keys(FULL_ENV)) assert.match(err.message, new RegExp(name));
      return true;
    });
  });

  it("refuses a public origin that is not a bare https origin (a path, a trailing slash, or http)", () => {
    for (const bad of ["https://bridge.example.com/", "https://bridge.example.com/x", "http://bridge.example.com", "bridge.example.com"]) {
      assertRefused(env({ BRIDGE_PUBLIC_ORIGIN: bad }), "BRIDGE_PUBLIC_ORIGIN");
    }
  });

  it("refuses an http:// Access issuer, authorize, token or JWKS address", () => {
    for (const name of ["BRIDGE_ACCESS_ISSUER", "BRIDGE_ACCESS_AUTHORIZE_URL", "BRIDGE_ACCESS_TOKEN_URL", "BRIDGE_ACCESS_JWKS_URL"]) {
      assertRefused(env({ [name]: FULL_ENV[name].replace("https://", "http://") }), name);
    }
  });

  it("refuses an Access address that is not a URL", () => {
    for (const name of ["BRIDGE_ACCESS_ISSUER", "BRIDGE_ACCESS_AUTHORIZE_URL", "BRIDGE_ACCESS_TOKEN_URL", "BRIDGE_ACCESS_JWKS_URL"]) {
      assertRefused(env({ [name]: "not-a-url" }), name);
    }
  });

  it("refuses credentials, a query or a fragment on each Access address, and never echoes the address", () => {
    const PW = "hunter2-pw-marker";
    for (const name of ["BRIDGE_ACCESS_ISSUER", "BRIDGE_ACCESS_AUTHORIZE_URL", "BRIDGE_ACCESS_TOKEN_URL", "BRIDGE_ACCESS_JWKS_URL"]) {
      const base = FULL_ENV[name];
      for (const bad of [
        base.replace("https://", `https://user:${PW}@`),
        base.replace("https://", `https://${PW}@`),
        `${base}?q=${PW}`,
        `${base}#${PW}`,
      ]) {
        // The JWKS address must equal <issuer>/jwks, so that rule may also fire; the refusal still must not echo.
        assert.throws(() => loadSettings(env({ [name]: bad })), (err) => {
          assert.match(err.message, new RegExp(`${name} .*no credentials, query or fragment`), bad);
          assert.ok(!err.message.includes(PW), `${name}: the address is never echoed`);
          return true;
        }, bad);
      }
    }
  });

  it("takes the id-token keys from the Access app's own <issuer>/jwks, never the account-wide certs address", () => {
    assertRefused(env({ BRIDGE_ACCESS_JWKS_URL: "https://team.example.com/cdn-cgi/access/certs" }), "BRIDGE_ACCESS_JWKS_URL");
    assertRefused(env({ BRIDGE_ACCESS_JWKS_URL: `${FULL_ENV.BRIDGE_ACCESS_ISSUER}/jwks/` }), "BRIDGE_ACCESS_JWKS_URL");
    assertRefused(env({ BRIDGE_ACCESS_JWKS_URL: "https://team.example.com/cdn-cgi/access/sso/oidc/app-2/jwks" }), "BRIDGE_ACCESS_JWKS_URL");
    assert.equal(loadSettings(env()).accessJwksUrl, `${FULL_ENV.BRIDGE_ACCESS_ISSUER}/jwks`);
  });

  it("refuses an allowed-emails list with one bad entry (never a partly applied list)", () => {
    assertRefused(env({ BRIDGE_ALLOWED_EMAILS: "operator@example.com,not-an-email" }), "BRIDGE_ALLOWED_EMAILS");
  });

  it("refuses an allowed-emails list that is empty once split, rather than refusing every sign-in later", () => {
    for (const bad of [",", " , ", ",,"]) assertRefused(env({ BRIDGE_ALLOWED_EMAILS: bad }), "BRIDGE_ALLOWED_EMAILS");
  });

  it("accepts a comma-separated allowed-emails list, trimmed", () => {
    const s = loadSettings(env({ BRIDGE_ALLOWED_EMAILS: " operator@example.com , second@example.com " }));
    assert.deepEqual(s.allowedEmails, ["operator@example.com", "second@example.com"]);
  });

  it("refuses a redirect allowlist entry that is not an http(s) URL, or an empty list", () => {
    assertRefused(env({ BRIDGE_REDIRECT_URIS: "not-a-url" }), "BRIDGE_REDIRECT_URIS");
    assertRefused(env({ BRIDGE_REDIRECT_URIS: "https://app.example.com/cb,javascript:alert(1)" }), "BRIDGE_REDIRECT_URIS");
    assertRefused(env({ BRIDGE_REDIRECT_URIS: " , " }), "BRIDGE_REDIRECT_URIS");
  });

  it("refuses an http:// redirect address unless its host is localhost, 127.0.0.1 or [::1]", () => {
    for (const bad of ["http://app.example.com/cb", "http://localhost.evil.example/cb", "http://192.0.2.1/cb", "http://203.0.113.5/cb", "https://app.example.com/cb,http://app.example.com/cb"]) {
      assertRefused(env({ BRIDGE_REDIRECT_URIS: bad }), "BRIDGE_REDIRECT_URIS");
    }
    const ok = ["http://localhost:8080/cb", "http://127.0.0.1/cb", "http://[::1]:3000/cb", "https://app.example.com/cb"];
    assert.deepEqual(loadSettings(env({ BRIDGE_REDIRECT_URIS: ok.join(",") })).redirectUris, ok);
  });

  it("accepts a comma-separated redirect allowlist", () => {
    const s = loadSettings(env({ BRIDGE_REDIRECT_URIS: "https://a.example.com/cb, https://b.example.com/cb" }));
    assert.deepEqual(s.redirectUris, ["https://a.example.com/cb", "https://b.example.com/cb"]);
  });

  it("refuses a signing key that is changeme, hex, short or not base64, without echoing it; a 32-byte key starts", () => {
    for (const bad of ["changeme", "0123456789abcdef0123456789abcdef", Buffer.alloc(31, 1).toString("base64"), `${KEY_32.slice(0, -2)}!=`]) {
      assert.throws(() => loadSettings(env({ BRIDGE_SIGNING_KEY: bad })), (err) => {
        assert.match(err.message, /BRIDGE_SIGNING_KEY/);
        assert.ok(!err.message.includes(bad), "the key text is never echoed");
        return true;
      });
    }
    assert.equal(loadSettings(env({ BRIDGE_SIGNING_KEY: Buffer.alloc(32, 9).toString("base64url") })).signingKey.length, 32);
  });

  it("the defaults line up: the gate's default next hop is the front's default address", () => {
    const next = new URL(DEFAULT_UPSTREAM);
    assert.equal(next.hostname, "127.0.0.1", "the front listens on 127.0.0.1 only");
    assert.equal(Number(next.port), DEFAULT_FRONT_PORT);
  });

  it("refuses an upstream MCP address that is not a plain loopback http URL, naming the variable and never the value", () => {
    for (const bad of [
      "not-a-url",
      "ftp://127.0.0.1/mcp",
      "https://127.0.0.1:9000/mcp",
      "http://192.0.2.10:9000/mcp",
      "http://mcp.example.com:9000/mcp",
      "http://127.0.0.1.example.com/mcp",
      "http://user:pw-xyz@127.0.0.1:9000/mcp",
      "http://user@127.0.0.1:9000/mcp",
      "http://127.0.0.1:9000/mcp?token=abc-xyz",
      "http://127.0.0.1:9000/mcp#frag-xyz",
    ]) {
      assert.throws(() => loadSettings(env({ BRIDGE_MCP_UPSTREAM: bad })), (err) => {
        assert.match(err.message, /BRIDGE_MCP_UPSTREAM/, bad);
        assert.ok(!err.message.includes(bad) && !err.message.includes("xyz"), `the value is never echoed: ${bad}`);
        return true;
      });
    }
    // The address of the user's MCP endpoint keeps its path; the forwarder posts to it.
    for (const good of ["http://127.0.0.1:9000/mcp", "http://localhost:9000/", "http://[::1]:9000/mcp", "http://127.0.0.1:9001/x/mcp"]) {
      assert.equal(loadSettings(env({ BRIDGE_MCP_UPSTREAM: good })).mcpUpstream, good, good);
    }
  });

  it("takes the port and store path from the environment, and refuses a bad port", () => {
    const s = loadSettings(env({ BRIDGE_FRONT_PORT: "9100", BRIDGE_STORE_PATH: "/var/lib/bridge/store.sqlite" }));
    assert.equal(s.port, 9100);
    assert.equal(s.storePath, "/var/lib/bridge/store.sqlite");
    for (const bad of ["0", "65536", "80a", "-1", "1.5"]) assertRefused(env({ BRIDGE_FRONT_PORT: bad }), "BRIDGE_FRONT_PORT");
  });
});
