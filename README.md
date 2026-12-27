# PTDF — Production-Time Deterministic Forensics

A modular Rust workspace for process execution recording, append-only segment storage, deterministic replay, and forensic querying. See `docs/ARCHITECTURE.md` for the full design.

## Features

- **Core Types & Causality (`ptdf-types`)**: Event model and Hybrid Logical Clock (HLC) for cross-host ordering.
- **Platform Abstraction (`ptdf-pal`, `ptdf-pal-linux`)**: Trait boundary with a Linux x86_64 `ptrace(2)` interceptor.
- **Recording & Bounded Buffering (`ptdf-recorder-core`, `ptdf-recorder`)**: Sequence allocation, backpressure handling, and segment persistence.
- **Storage & Metadata (`ptdf-storage`, `ptdf-metadata`)**: Checksummed (CRC32), optionally Zstd-compressed binary segments and metadata store trait.
- **Deterministic Replay & Distributed Merge (`ptdf-replay-engine`, `ptdf-distributed`)**: Per-thread deterministic scheduler, divergence checks, checkpoint/resume, and multi-host causal merge.
- **Security, API & CLI (`ptdf-security`, `ptdf-rest-api`, `ptdfctl`)**: SHA-256 API-key auth, RBAC, AES-256-GCM encryption, append-only audit logs, HTTP/1.1 query server, and segment inspection CLI.

## Tech Stack

- **Language**: Rust (2021 edition workspace, 15 crates)
- **Key Crates**: `thiserror`, `serde`, `toml`, `tracing`, `zstd`, `libc`, `aes-gcm`, `sha2`, `clap`
- **Tooling**: GitHub Actions CI, `cargo-deny` (`deny.toml`), `scripts/ci-check.sh`

## Local Setup & Build

### Prerequisites
- Rust stable toolchain (`rustup`, `cargo`, `rustfmt`, `clippy`)
- Linux x86_64 is required for `ptdf-pal-linux`

```bash
git clone https://github.com/nithin-reddy2118/Production-Time-Deterministic-Forensics.git
cd Production-Time-Deterministic-Forensics

# Build & test all crates on Linux x86_64
cargo build --workspace
cargo test --workspace

# On Windows or macOS, exclude the Linux-only PAL crate
cargo build --workspace --exclude ptdf-pal-linux
cargo test --workspace --exclude ptdf-pal-linux

# Lints & docs
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
```

You can also run `./scripts/ci-check.sh` to run the full local check suite (automatically excludes `ptdf-pal-linux` on non-Linux hosts).

## Environment Variables

Copy `.env.example` to `.env` when running `ptdf-rest-api` locally:

| Variable | Default | Description |
| --- | --- | --- |
| `PTDF_API_BIND_ADDR` | `127.0.0.1:8080` | Bind address for `ptdf-rest-api` |
| `PTDF_AUDIT_LOG_PATH` | `./ptdf-audit.log` | File path for security audit logs |

## Project Structure

```text
Production-Time-Deterministic-Forensics/
├── Cargo.toml                     # Workspace root and centralized dependency versions
├── Cargo.lock
├── deny.toml                      # License, advisory, and source policy
├── .env.example
├── .github/workflows/ci.yml
├── docs/
│   └── ARCHITECTURE.md
├── scripts/
│   └── ci-check.sh                # Local pre-push check script
└── crates/
    ├── ptdf-types/                # Event, EventKind, EventId, HLC
    ├── ptdf-pal/                  # PlatformInterceptor and ReplayDriver traits
    ├── ptdf-pal-linux/            # Linux x86_64 ptrace(2) interceptor
    ├── ptdf-recorder-core/        # SeqAllocator and bounded sinks
    ├── ptdf-recorder/             # Recorder pipeline orchestration
    ├── ptdf-storage/              # Segment writer/reader, CRC32, Zstd
    ├── ptdf-metadata/             # MetadataStore trait and in-memory store
    ├── ptdf-replay-engine/        # Deterministic scheduler, divergence, checkpoints
    ├── ptdf-distributed/          # HLC wire codec and cross-host causal merge
    ├── ptdf-config/               # Layered TOML + env configuration
    ├── ptdf-logging/              # Structured logging via tracing
    ├── ptdf-metrics/              # Counters, gauges, Prometheus exposition
    ├── ptdf-security/             # API-key auth, RBAC, AES-256-GCM, audit log
    ├── ptdf-rest-api/             # HTTP/1.1 query API
    └── ptdfctl/                   # CLI for inspecting and verifying segments
```

## Contributors

- **Nithin Reddy** ([@nithin-reddy2118](https://github.com/nithin-reddy2118))

## License

MIT License — see [LICENSE](./LICENSE).
