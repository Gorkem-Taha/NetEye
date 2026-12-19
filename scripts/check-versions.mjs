#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");

const cargoToml = readFileSync(resolve(root, "Cargo.toml"), "utf8");
const cargoMatch = cargoToml.match(/\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
if (!cargoMatch) {
  console.error("ERROR: Could not parse [workspace.package] version from Cargo.toml");
  process.exit(1);
}
const cargoVersion = cargoMatch[1];

const pkgJson = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
const tauriConf = JSON.parse(readFileSync(resolve(root, "src-tauri/tauri.conf.json"), "utf8"));

const versions = {
  "Cargo.toml": cargoVersion,
  "package.json": pkgJson.version,
  "src-tauri/tauri.conf.json": tauriConf.version,
};

const unique = new Set(Object.values(versions));
if (unique.size !== 1) {
  console.error("ERROR: Version mismatch detected across workspace manifests:");
  for (const [file, ver] of Object.entries(versions)) {
    console.error(`  ${file}: ${ver}`);
  }
  process.exit(1);
}

console.log(`OK: All workspace manifests aligned at version ${cargoVersion}`);
