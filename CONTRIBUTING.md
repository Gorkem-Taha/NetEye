# Contributing to NetEye

Thank you for your interest in contributing to **NetEye**!

## Core Rules

1. **Zero GPL / AGPL Dependencies:** NetEye is dual-licensed under **MIT OR Apache-2.0**. Every new Rust or JavaScript dependency must use a permissive or weak-copyleft compatible license (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `MPL-2.0`, `Zlib`, `CDLA-Permissive-2.0`, `CC0-1.0`). CI enforces this automatically via `scripts/verify-licenses.mjs`.
2. **Offline-First & Least Privilege:** Never add background telemetry, analytics, or unsolicited outbound network calls.
3. **Version Alignment:** Keep `Cargo.toml`, `package.json`, and `src-tauri/tauri.conf.json` versions synchronized (`node scripts/check-versions.mjs`).

## Development Setup

```bash
pnpm install
pnpm tauri dev
```

To run the standalone privileged daemon locally on Linux:

```bash
cargo run -p neteye-daemon -- --serve
```

## Verification Before Opening a Pull Request

Run the full verification suite locally — all checks must pass with zero warnings:

```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck && pnpm lint && pnpm test && pnpm build
node --test extensions/browser-companion/tests/companion.test.mjs
node scripts/check-versions.mjs
node scripts/verify-licenses.mjs
```

## Pull Request Guidelines

- Write code, comments, commit messages, and PR descriptions in **English**.
- Keep changes focused on a single feature or bug fix and include unit/integration tests for new behavior.
- If a user-facing string is added, update both `src/i18n/locales/en.json` and `src/i18n/locales/tr.json`.
