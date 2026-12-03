# NetEye

Cross-platform network intelligence, live traffic monitor, interactive firewall, data exfiltration shield, and privacy manager for Linux, Windows, and Android (APK).

## Stack
- **Shell:** Tauri v2
- **Backend:** Rust workspace (`neteye-core`, `neteye-platform`, `neteye-daemon`, `src-tauri`)
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, `i18next` (TR / EN)

## Quick Start
```bash
pnpm install
pnpm tauri dev
```

## Verification
```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck && pnpm lint && pnpm test
```

See [SPEC.md](./SPEC.md) for the full technical specification and phased roadmap.
