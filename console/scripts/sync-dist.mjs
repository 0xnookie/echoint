// Copy the static export (out/) into the Python package so `echoint console` can serve it
// without Node.js installed.
import { cpSync, existsSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..", "out");
const dest = join(here, "..", "..", "echoint", "console_dist");

if (!existsSync(join(out, "index.html"))) {
  console.error("out/index.html missing - run `next build` first");
  process.exit(1);
}
rmSync(dest, { recursive: true, force: true });
cpSync(out, dest, { recursive: true });
console.log(`console exported -> ${dest}`);
