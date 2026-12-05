// A fixed-window in-memory rate limiter for the sign-in server's public endpoints. Not
// persisted: a restart resetting every counter is an acceptable cost for one process.
// A fixed window, not a token bucket: the only requirement is "429 when exceeded".

// Above this many distinct keys, check() sweeps expired entries before adding a new one:
// without it the map grows by one entry per distinct key for the process's whole life.
// Gating on a size threshold keeps the common case at a plain O(1) check.
const SWEEP_ABOVE_SIZE = 1000;

// sweep() only removes keys whose window already elapsed, so many distinct keys inside
// ONE window would still grow the map without bound. This is the true bound: check()
// never lets the map hold more than this many entries, evicting the oldest first.
const HARD_CAP_ENTRIES = 5000;

export class RateLimiter {
  /** @param {{windowMs: number, max: number}} opts */
  constructor(opts) {
    this.opts = opts;
    /** @type {Map<string, {windowStart: number, count: number}>} */
    this.hits = new Map();
  }

  // Returns true when the call is allowed (and counts it); false when the key is over its
  // limit for the current window.
  /**
   * @param {string} key
   * @param {number} [now]
   */
  check(key, now = Date.now()) {
    const entry = this.hits.get(key);
    if (!entry || now - entry.windowStart >= this.opts.windowMs) {
      if (!entry) {
        if (this.hits.size >= SWEEP_ABOVE_SIZE) this.sweep(now);
        if (this.hits.size >= HARD_CAP_ENTRIES) this.#evictOldest();
      }
      this.hits.set(key, { windowStart: now, count: 1 });
      return true;
    }
    if (entry.count >= this.opts.max) return false;
    entry.count += 1;
    return true;
  }

  #evictOldest() {
    let oldestKey;
    let oldestStart = Infinity;
    for (const [key, entry] of this.hits) {
      if (entry.windowStart < oldestStart) {
        oldestStart = entry.windowStart;
        oldestKey = key;
      }
    }
    if (oldestKey !== undefined) this.hits.delete(oldestKey);
  }

  /** @param {number} [now] */
  sweep(now = Date.now()) {
    for (const [key, entry] of this.hits) {
      if (now - entry.windowStart >= this.opts.windowMs) this.hits.delete(key);
    }
  }

  // The map has no other observable surface; tests read it here.
  size() {
    return this.hits.size;
  }
}
