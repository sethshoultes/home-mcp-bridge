// One scratch directory per test, removed when that test ends (pass or fail).
// Usage inside a test: `const dir = tmpDir(t);`
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * @param {{after(fn: () => void): void}} t the test context (or a suite context)
 * @returns {string}
 */
export function tmpDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "bridge-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
