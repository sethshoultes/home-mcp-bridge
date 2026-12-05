// `node src/keygen.mjs` prints 32 fresh random bytes, base64, to stdout. Nothing else is
// written anywhere: the key is shown only when asked for.
import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function generateKey() {
  return randomBytes(32).toString("base64");
}

// Both sides resolved: run through a symlinked path (a clone under a symlinked directory,
// or /tmp on macOS) argv[1] is the link while import.meta.url is the real file.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  process.stdout.write(`${generateKey()}\n`);
}
