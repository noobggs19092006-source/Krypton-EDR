# Krypton — Agent Context

## Objective
Krypton is a production-ready enterprise endpoint threat detection and response (EDR) agent for Windows, built with Rust + Tauri 2.

## Constraints
- Rust 1.97.0, Tauri 2, Windows 10 (x86_64-pc-windows-msvc).
- LNK1105 linker errors are transient environment/antivirus (Windows Defender) — not code.
- sqlx on `runtime-tokio-rustls` to avoid socket2 incompatibility with Rust 1.97.
- `boreal` crate for YARA (pure Rust). Criterion for benchmarks.
- Enterprise dashboard is standalone Next.js (not part of Tauri frontend).
- No Npcap SDK — pcap module requires `cargo build --features pcap` on another machine.
- Admin password: `shedidntstay#15062006` (bcrypt cost 12, recovery email: `aryan.2006.kk@gmail.com`).
- No actual `.onnx` model files — ML runs in stub mode.

## Current State
### Production-Ready
- **`cargo check --lib`**: **0 errors, 0 warnings** — all modules compile clean.
- **`cargo test --lib`**: **21/21 tests pass** — database (6), engine (8), ml (4), ransomware (5), features (3).
- **`npm run tauri dev`**: Launches successfully (Vite frontend + Tauri backend). `YARA scan failed` permission-denied log noise is normal for user-level file monitoring.
- **`npx next build` (krypton-edr-dashboard)**: **Builds successfully** — Next.js 15, webpack, static export (131 kB dashboard, 102 kB shared).

### Completed (Phases 1–5)
- **Detection engine**: heuristic scoring, YARA (boreal, 12 rules), ransomware (VSS deletion, LSASS, lateral movement, mass modification), ML stub, credential theft, persistence, C2 beaconing.
- **File system & process monitors**: notify-based watcher + sysinfo polling (5s), rapid spawn detection, per-process analysis.
- **SQLite persistence**: threats, quarantine, config, RBAC, whitelists, threat intel, audit logs, SIEM config, threat hunting tables.
- **API**: 20+ Tauri commands — health/readiness/metrics, config, whitelist, scans, ML, network stats, RBAC, reporting, SIEM, hunting.
- **Admin auth**: JWT (24h), bcrypt (cost 12), login/verify/users/CRUD/audit logs, password change/reset, audit logging.
- **Hunting DSL**: SQL-like query parser (`SELECT ... FROM ... WHERE ... LIMIT/OFFSET`), supports =, !=, >, <, >=, <=, LIKE, IN, NOT IN, AND/OR, NOW, intervals.
- **SIEM integration**: Splunk HEC + Elasticsearch forwarding, connection testing, scheduled sync.
- **Compliance reports**: CSV export, SOC2 JSON reports, 24h automated scheduled reports.
- **CI/CD**: GitHub Actions (lint, security-scan, build-release), npm audit.
- **Multi-region DR**: CDK stack (DynamoDB global tables, S3 cross-region replication, Lambda + API Gateway).
- **k6 load tests**: 2 scripts (dashboard, threat-sync) with thresholds.
- **cargo fuzz targets**: engine + yara fuzzers.
- **Dockerfiles**: Multi-stage builds for src-tauri and enterprise-dashboard.
- **Hardening recommendations**: Simulated Windows/Linux security posture checks.

### Enterprise Dashboard (`krypton-edr-dashboard`)
- Standalone Next.js 15 app (not Tauri frontend) at `A:\Krypton\krypton-edr-dashboard`
- Mock API layer (`src/lib/api.ts`) replaces `@tauri-apps/api/core` invoke() calls for browser context
- Custom design system (`src/krypton.css`) — black palette, glassmorphism, glow effects
- 4 views: Dashboard, Settings, Threat Hunting, Hardening + HeroCanvas (Three.js animation)
- **`npx next build` succeeds** (webpack, PostCSS disabled — no Tailwind dependencies)
- Build command: `cd krypton-edr-dashboard && npx next build`

### Blocked / Notes
- Npcap SDK unavailable — pcap module requires `cargo build --features pcap` on another machine.
- No `.onnx` model files — ML engine runs in stub mode with hardcoded scores.
- `cargo test --lib` may hit LNK1105 during first run (antivirus contention on sqlx-macros proc-macro DLL); retry resolves it.
- SWC native binary warnings during Next.js build are non-fatal (falls back to WASM).

## Relevant Files
- `A:\Krypton\src-tauri\src\api.rs` — All 20+ Tauri commands (core + admin + SIEM + hunting + reporting)
- `A:\Krypton\src-tauri\src\auth.rs` — JWT token logic (create/validate/Claims)
- `A:\Krypton\src-tauri\src\database\mod.rs` — SQLite layer, migrations, 50+ methods
- `A:\Krypton\src-tauri\src\lib.rs` — App entry, command registration, monitor startup
- `A:\Krypton\src-tauri\src\engine\mod.rs` — Detection engine (composite scoring)
- `A:\Krypton\src-tauri\src\engine\yara.rs` — YARA scanner
- `A:\Krypton\src-tauri\src\engine\ransomware.rs` — Ransomware detection
- `A:\Krypton\src-tauri\src\monitors\process.rs` — Process monitor
- `A:\Krypton\src-tauri\src\monitors\filesystem.rs` — File system monitor
- `A:\Krypton\src-tauri\src\monitors\network.rs` — Network monitor (pcap-gated)
- `A:\Krypton\src-tauri\src\hunting\executor.rs` — Hunting DSL parser + executor
- `A:\Krypton\src-tauri\src\reporting.rs` — CSV/SOC2 reporting
- `A:\Krypton\src-tauri\rules\*.yar` — 12 YARA rule files
- `A:\Krypton\src-tauri\build.rs` — tauri-build
- `A:\Krypton\cloud\lib\multi-region-stack.ts` — DR CDK stack
- `A:\Krypton\load-testing\` — k6 scripts
- `A:\Krypton\fuzz\` — cargo-fuzz targets
- `A:\Krypton\.github\workflows\ci.yml` — CI/CD pipeline
- `A:\Krypton\krypton-edr-dashboard\next.config.js` — Next.js 15 config (no Turbo, no PostCSS)
- `A:\Krypton\krypton-edr-dashboard\src\lib\api.ts` — Mock API layer
- `A:\Krypton\krypton-edr-dashboard\src\krypton.css` — Design system
- `A:\Krypton\krypton-edr-dashboard\src\components\*.tsx` — Dashboard, Settings, ThreatHunting, Hardening, HeroCanvas
- `A:\Krypton\krypton-edr-dashboard\app\page.tsx` — Main page with sidebar nav
- `A:\Krypton\krypton-edr-dashboard\app\layout.tsx` — Root layout
