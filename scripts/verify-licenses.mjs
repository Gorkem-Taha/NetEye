#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");

const raw = execFileSync("cargo", ["metadata", "--format-version", "1"], {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
});

const metadata = JSON.parse(raw);
const violations = [];

for (const pkg of metadata.packages ?? []) {
  const lic = String(pkg.license ?? "");
  if (!lic) continue;
  const upper = lic.toUpperCase();
  // Reject any GPL or AGPL copyleft dependency while permitting permissive dual-licensed
  // crates (e.g. "MIT OR Apache-2.0 OR LGPL-2.1-or-later").
  const hasPermissiveAlternative =
    /\b(MIT|APACHE-2\.0|BSD|ISC|ZLIB|UNLICENSE|CC0-1\.0|MPL-2\.0)\b/.test(upper) &&
    upper.includes(" OR ");
  const hasStrongCopyleft = /\bA?GPL(?:-[0-9.]+)?(?:-ONLY|-OR-LATER)?\b/.test(upper);

  if (hasStrongCopyleft && !hasPermissiveAlternative) {
    violations.push({ name: pkg.name, version: pkg.version, license: lic });
  }
}

if (violations.length > 0) {
  console.error("ERROR: Forbidden GPL/AGPL dependency detected:");
  for (const v of violations) {
    console.error(`  ${v.name}@${v.version}: ${v.license}`);
  }
  process.exit(1);
}

console.log(
  `OK: Verified ${(metadata.packages ?? []).length} Cargo packages — 0 GPL/AGPL violations.`,
);
