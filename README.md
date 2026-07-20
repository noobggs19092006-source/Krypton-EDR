# Krypton — AI-Powered Cybersecurity Defense

A lightweight, AI-driven endpoint security system built with Rust + Tauri.
Monitors file system, processes, and network activity in real time using
heuristic + ML-based threat detection with optional cloud sync and enterprise management.

## Features (Phase 1-5)

### Advanced Detection & Incident Response (Phase 4 & 5)
- **YARA Rules Engine** — Pure-Rust `boreal` engine automatically compiling `.yar` signatures.
- **Ransomware Prevention** — Heuristics for Volume Shadow Copy (VSS) deletion and mass-file modification tracking.
- **Threat Hunting DSL** — SQL-like query language (`SELECT * FROM threats WHERE severity >= 70`) for analysts to investigate historical data.
- **SIEM Integration** — Real-time forwarding of high-severity alerts to Splunk HEC.
- **Automated Playbooks** — YAML-defined automated response actions (e.g., quarantine) triggered by complex threat conditions.
- **CI/CD & Benchmarking** — GitHub Actions pipeline and `criterion` benchmarks for enterprise-grade stability.

### Detection Engine
- Heuristic scoring with entropy analysis, extension checks, system path detection
- **Threat Intelligence lookup** — SHA-256 hashes checked against local threat intel database before heuristic analysis
- ML scoring via ONNX runtime (optional, stub fallback when models absent)
- Behavioral weighting combining heuristic + ML scores
- Configurable sensitivity — `detection_sensitivity` (0.0–1.0) multiplies all composite scores

### Monitors
- **Filesystem** — `notify-debouncer-full` recursive watcher, temp-file filtering, auto-recovery
- **Process** — `sysinfo` polling every 5s, rapid-spawn detection (>10 new PIDs)
- **Network** — pcap-based packet capture (optional `pcap` feature) with per-flow analysis; sysinfo fallback

### Threat Intelligence (Phase 3)
- SQLite-backed threat intel database with `threat_intel` table
- Fast SHA-256 hash lookup (< 5ms) integrated into file analysis
- Supports hash, IP, domain, and CVE lookups
- Designed for periodic feed sync from abuse.ch, MISP, or cloud S3

### Cloud Integration (Phase 3)
- **AWS CDK** infrastructure: S3, DynamoDB, Lambda (Node.js 20), API Gateway v1
- **Device registration** with per-device API key generation
- **Threat sync** with exponential backoff (3 retries, 1s/2s/4s)
- **Heartbeat** every 60s to maintain device online status
- **Policy fetch** — cloud configuration pushed to devices
- **Offline fallback** — local detection continues if cloud is unreachable

### Audit Logging & Compliance (Phase 3)
- `audit_logs` table in SQLite tracking all actions (user, device, action, resource, timestamps)
- Integrated with RBAC permission checks
- Designed for CEF/SIEM export

### RBAC (Phase 3)
- Three roles: `admin`, `analyst`, `viewer`
- Granular permissions: `view_threats`, `quarantine_files`, `manage_policies`, `manage_users`, `sync_cloud`
- Permission checks on all API endpoints

### Enterprise Dashboard (Phase 3)
- Next.js dashboard with live polling (10s interval)
- Stats cards: endpoints, threats, quarantined files, model sync rate
- Threat activity area chart (recharts)
- Real-time alerts panel
- Graceful fallback when cloud API is unreachable

### Frontend (Local)
- React + TypeScript dashboard with live polling (10s interval)
- Severity pie chart, ML status badge, loading states
- Settings panel with cloud/enterprise toggles wired to backend

## Quick Start

### Prerequisites

- [Rust](https://rustup.rs/) 1.70+
- [Node.js](https://nodejs.org/) 18+
- Platform-specific Tauri dependencies: [Tauri v2 Prerequisites](https://v2.tauri.app/start/prerequisites/)
- **Optional — pcap capture**: [Npcap SDK](https://npcap.com/#download) on Windows
- **Optional — AWS deployment**: [AWS CDK](https://docs.aws.amazon.com/cdk/latest/guide/getting_started.html)

### Verify Build (No Frontend Required)

Run these first to confirm the Rust backend compiles clean and all tests pass:

```powershell
# From the repository root (A:\Krypton)

# 1. Verify the backend compiles with zero errors and zero warnings
cd src-tauri
cargo check --lib -j 1

# 2. Run all 21 unit tests (database, engine, ML, ransomware, hunting)
cargo test --lib -j 1
```

> **Note:** If you see `LNK1105` during `cargo test`, it is a transient lock from Windows Defender on the `sqlx-macros` proc-macro DLL. Simply re-run the same command — the lock clears within seconds.

### Build & Run (With Frontend)

```powershell
# From the repository root (A:\Krypton)

# 1. Install JS dependencies (one-time)
npm install --legacy-peer-deps

# 2. Run in development mode (hot-reload with Tauri desktop window)
npm run tauri dev

# 3. Build a release binary
npm run tauri build
```

### Deploy Cloud Infrastructure

```bash
cd cloud
npm install
npx cdk deploy
```

## Architecture

```
src-tauri/src/
├── main.rs               # Entry point
├── lib.rs                # Tauri setup, tray, initialization
├── api.rs                # IPC command handlers (frontend <-> backend)
├── config.rs             # App configuration struct
├── cloud/
│   └── mod.rs            # Cloud sync, device registration, heartbeat, policy fetch
├── database/
│   └── mod.rs            # SQLite pool, migrations, CRUD, threat intel, audit logs, RBAC
├── engine/
│   └── mod.rs            # Detection engine: file/process/network/threat-intel analysis
├── ml/
│   ├── mod.rs            # ONNX engine (optional), stub fallback, model fetch
│   └── feature_extraction.rs  # Feature vectors for file/process/network
├── monitors/
│   ├── mod.rs            # Spawns all monitor tasks + SysBaseline helper
│   ├── filesystem.rs     # notify-debouncer-full recursive file watcher
│   ├── process.rs        # sysinfo-based process scanner
│   └── network.rs        # pcap capture (feature-gated) + sysinfo fallback
└── threat_response/
    └── mod.rs            # Quarantine & process termination

cloud/
├── bin/cloud.ts          # CDK app entry point
├── lib/cloud-stack.ts    # AWS CDK stack (S3, DynamoDB, Lambda, API Gateway)
├── lambda/
│   ├── threats.js        # Threat ingestion & query Lambda handler
│   └── devices.js        # Device registration & heartbeat Lambda handler
└── test/cloud.test.ts    # CDK infrastructure tests

enterprise-dashboard/
└── src/app/
    ├── page.tsx          # Enterprise dashboard (Next.js)
    ├── layout.tsx        # Root layout
    └── api.ts            # API client with fallback
```

### Data Flow

```
Monitor Event (file / process / packet)
        │
        v
   DetectionEngine.analyze_*()
        │
        ├── Threat Intel lookup (SHA-256 hash) → fast path if known
        ├── Heuristic scoring (entropy, extension, directory, system path)
        ├── ML inference (ONNX or stub)
        └── Behavioral weighting
        │
        v
   Sensitivity-adjusted Composite Score (0–100)
        │
        v
   Whitelist check → log_threat() → SQLite DB
        │
        v
   Cloud sync (every 60s; EXP backoff; offline fallback)
        │
        v
   API Gateway → Lambda → DynamoDB
```

## IPC Commands

| Command | Description |
|---------|-------------|
| `get_dashboard_stats` | Returns threat counts, recent threats, severity breakdown |
| `get_threats` | Returns all logged threats |
| `get_whitelist` | Returns whitelisted entities |
| `add_whitelist` | Adds entity to whitelist |
| `remove_whitelist` | Removes entity from whitelist |
| `quick_scan` | Scans user home directory for threats |
| `get_ml_status` | Returns ML engine status |
| `get_network_stats` | Returns recent network threat events |
| `save_config` | Persists configuration to SQLite |
| `load_config` | Loads persisted config from SQLite |
| `get_audit_logs` | Returns audit log entries (Phase 3) |
| `get_users` | Returns all users for RBAC (Phase 3) |
| `check_permission` | Checks if role has permission (Phase 3) |
| `get_threat_intel_stats` | Returns threat intelligence signature count (Phase 3) |
| `get_device_info` | Returns local device hostname/OS/arch (Phase 3) |
| `execute_hunting_query` | Executes a SQL-like Threat Hunting DSL query (Phase 5) |
| `get_hunting_tables` | Lists available tables and columns for hunting (Phase 5) |
| `save_siem_config` | Configures Splunk HEC / Elasticsearch integration (Phase 5) |
| `get_siem_config` | Returns current SIEM configuration (Phase 5) |
| `test_siem_connection` | Tests connectivity to Splunk HEC or Elasticsearch (Phase 5) |
| `forward_threats_to_siem` | Forwards unsynced threats to configured SIEM (Phase 5) |
| `export_csv_report` | Exports threats to CSV file (Phase 4) |
| `export_soc2_report` | Exports SOC2 compliance report as JSON (Phase 4) |
| `schedule_report` | Starts 24h automated report generation (Phase 4) |
| `get_hardening_recommendations` | Returns simulated OS security hardening checks (Phase 4) |
| `admin_login` | Authenticates admin user, returns JWT token (Phase 4) |
| `admin_verify_token` | Validates admin JWT and returns user info (Phase 4) |
| `admin_get_users` | Lists all users (admin only) (Phase 4) |
| `admin_create_user` | Creates a new user (admin only) (Phase 4) |
| `admin_delete_user` | Deletes a user (admin only) (Phase 4) |
| `admin_change_password` | Changes own password (admin only) (Phase 4) |
| `admin_reset_user_password` | Resets another user's password (admin only) (Phase 4) |
| `admin_get_audit_logs` | Returns admin audit log entries (Phase 4) |

## Database Schema

### SQLite (Local)
- `threats` — threat detections with sync tracking
- `quarantine` — quarantined files
- `whitelist` — whitelisted entities
- `scan_history` — scan records
- `config` — app configuration
- `threat_intel` — threat intelligence signatures (hash, IP, domain, CVE)
- `audit_logs` — all actions with user/device/timestamp
- `users` — RBAC users with roles
- `permissions` — role-to-action permission mappings

### DynamoDB (Cloud)
- `KryptonThreats` — partition key: `cloudId`
- `KryptonDevices` — partition key: `deviceId`, stores per-device API keys

## Feature Flags

- `ml` — enables ONNX Runtime integration (requires `.onnx` model files)
- `pcap` — enables packet capture via pcap (requires Npcap SDK on Windows)

Default: neither feature is enabled; ML runs in stub mode with hardcoded scores, network uses sysinfo fallback.

## Testing

```bash
# Rust backend tests (21 unit tests — database, engine, ML, ransomware, hunting DSL)
cd src-tauri && cargo test --lib -j 1

# CDK infrastructure tests
cd cloud && npm test

# TypeScript checks
npx tsc --noEmit
```

> **Troubleshooting:** `LNK1105` is a Windows Defender lock on `sqlx-macros.dll` — retry the command and it will resolve.

## Security

- No hardcoded API keys in source code (CDK-generated keys stored in SSM)
- S3 bucket: encrypted (AES-256), SSL enforced, public access blocked
- DynamoDB: encryption at rest, point-in-time recovery enabled
- API Gateway: rate-limited (100 req/s, 200 burst) with daily quota (100k)
- Per-device API keys generated on registration (32-byte random hex)
- All endpoints require API key authentication
- CORS restricted to specific origin (`https://krypton.example.com`)
- API versioned under `/v1/` for backward compatibility

## License

MIT
