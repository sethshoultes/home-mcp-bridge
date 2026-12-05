import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { RateLimiter } from "../src/oauth/rateLimit.mjs";

describe("RateLimiter", () => {
  it("allows up to max in a window, refuses the next, and resets after the window", () => {
    const l = new RateLimiter({ windowMs: 1000, max: 2 });
    assert.equal(l.check("k", 0), true);
    assert.equal(l.check("k", 1), true);
    assert.equal(l.check("k", 2), false);
    assert.equal(l.check("other", 2), true);
    assert.equal(l.check("k", 1000), true);
  });

  it("check() sweeps expired entries once the map passes the size threshold", () => {
    const l = new RateLimiter({ windowMs: 1000, max: 100 });
    for (let i = 0; i < 1200; i++) l.check(`ip-${i}`, 0);
    assert.equal(l.size(), 1200);
    l.check("a-fresh-key", 2000);
    assert.equal(l.size(), 1);
  });

  it("does not sweep away an entry still inside its window", () => {
    const l = new RateLimiter({ windowMs: 60_000, max: 5 });
    for (let i = 0; i < 1200; i++) l.check(`ip-${i}`, 0);
    l.check("still-fresh", 10_000);
    assert.equal(l.size(), 1201);
  });

  it("never grows past its hard cap, even when every entry is inside a live window", () => {
    const l = new RateLimiter({ windowMs: 60_000, max: 100 });
    for (let i = 0; i < 5100; i++) l.check(`ip-${i}`, i);
    assert.equal(l.size(), 5000);
  });

  it("evicts the OLDEST entry first at the hard cap", () => {
    const l = new RateLimiter({ windowMs: 60_000, max: 1 });
    for (let i = 0; i < 5000; i++) l.check(`ip-${i}`, i);
    assert.equal(l.size(), 5000);
    l.check("newcomer", 5000);
    assert.equal(l.size(), 5000);
    // ip-0 was used once already; with max 1 a second call in the window is refused unless
    // its row was evicted and restarted.
    assert.equal(l.check("ip-0", 5001), true);
    // ip-2 was not the oldest: it is still there and still refused.
    assert.equal(l.check("ip-2", 5002), false);
  });
});
