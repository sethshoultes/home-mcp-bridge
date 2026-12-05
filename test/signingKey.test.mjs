import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { symlinkSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeSigningKey } from "../src/oauth/signingKey.mjs";
import { generateKey } from "../src/keygen.mjs";
import { tmpDir } from "./helpers/tmpDir.mjs";

const bytes = (n) => randomBytes(n);

describe("decodeSigningKey", () => {
  it("accepts a 32-byte key as base64, as base64url and with padding", () => {
    const b = bytes(32);
    for (const text of [b.toString("base64"), b.toString("base64url"), `  ${b.toString("base64")}\n`]) {
      assert.deepEqual(decodeSigningKey(text), b);
    }
    assert.ok(b.toString("base64").endsWith("=")); // the padded form is covered above
  });

  it("accepts a longer key and measures the length on the decoded bytes", () => {
    assert.equal(decodeSigningKey(bytes(64).toString("base64")).length, 64);
  });

  it("refuses an unset or empty key", () => {
    for (const v of [undefined, null, "", "   "]) assert.throws(() => decodeSigningKey(v), /not set/);
  });

  it("refuses changeme", () => {
    assert.throws(() => decodeSigningKey("changeme"), /at least 32/);
  });

  it("refuses a 32-character hex string (16 bytes) and a 64-character hex string", () => {
    assert.throws(() => decodeSigningKey(randomBytes(16).toString("hex")), /hex/);
    assert.throws(() => decodeSigningKey(randomBytes(32).toString("hex")), /hex/);
    assert.throws(() => decodeSigningKey(`${randomBytes(32).toString("hex")}=`), /hex/);
    assert.throws(() => decodeSigningKey(`${randomBytes(32).toString("hex")}==`), /hex/);
    assert.throws(() => decodeSigningKey(randomBytes(32).toString("hex")), /keygen/);
  });

  it("refuses a 31-byte key", () => {
    assert.throws(() => decodeSigningKey(bytes(31).toString("base64")), /decodes to 31 bytes/);
    assert.throws(() => decodeSigningKey(bytes(31).toString("base64url")), /decodes to 31 bytes/);
  });

  it("refuses a key with an invalid base64 character, though Buffer.from would drop it silently", () => {
    const good = bytes(32).toString("base64url");
    assert.ok(decodeSigningKey(good));
    for (const bad of [`${good}!`, `${good.slice(0, 10)}!${good.slice(10)}`, `${good.slice(0, 10)} ${good.slice(10)}`, `${good.slice(0, 10)}*${good.slice(10)}`]) {
      assert.throws(() => decodeSigningKey(bad), /not valid base64/);
    }
  });

  it("refuses a key that mixes the base64 and base64url alphabets", () => {
    let b;
    do { b = bytes(48); } while (!b.toString("base64").includes("+") || !b.toString("base64").includes("/"));
    const mixed = b.toString("base64").replace("+", "-");
    assert.throws(() => decodeSigningKey(mixed), /not valid base64/);
  });

  it("never echoes the key in an error", () => {
    const secret = "Zm9vYmFy!secret-ish-text-1234567890";
    try { decodeSigningKey(secret); assert.fail("should have thrown"); } catch (e) { assert.equal(String(e.message).includes(secret), false); }
    const short = bytes(20).toString("base64");
    try { decodeSigningKey(short); assert.fail("should have thrown"); } catch (e) { assert.equal(String(e.message).includes(short), false); }
  });
});

describe("keygen", () => {
  it("generateKey returns 32 fresh bytes as base64 that decodeSigningKey accepts", () => {
    const a = generateKey();
    assert.equal(decodeSigningKey(a).length, 32);
    assert.notEqual(a, generateKey());
  });

  it("the command prints the key to stdout and nothing to stderr", () => {
    const r = spawnSync(process.execPath, [fileURLToPath(new URL("../src/keygen.mjs", import.meta.url))], { encoding: "utf8" });
    assert.equal(r.status, 0);
    assert.equal(r.stderr, "");
    assert.equal(decodeSigningKey(r.stdout.trim()).length, 32);
    assert.equal(r.stdout.trim().split("\n").length, 1);
  });

  it("the command prints a key when run through a symlinked path", (t) => {
    const link = join(tmpDir(t), "keygen-link.mjs");
    symlinkSync(fileURLToPath(new URL("../src/keygen.mjs", import.meta.url)), link);
    const r = spawnSync(process.execPath, [link], { encoding: "utf8" });
    assert.equal(r.status, 0);
    assert.equal(r.stderr, "");
    assert.equal(decodeSigningKey(r.stdout.trim()).length, 32);
  });
});
