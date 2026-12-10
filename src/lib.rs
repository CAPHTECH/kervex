//! Kervex — Verified self-growing App Seed (Kernel + Verify + Extend).
//!
//! Layers:
//! - `pal`: Thin Platform Abstraction Layer (`macos-aarch64`, `linux-x86_64`).
//! - `twin`: Immutable Micro-Supervisor + Twin Core (A/B) handoff & watchdog.
//! - `evolve`: Core self-evolution loop with immutable boundary guard & Twin Core staging.
//! - `hostcall`: Controlled, bounded C-ABI Hostcall Table for verified peripherals.
//! - `journal`: Crash-safe append-only Audit & Rollback Journal.
//! - `audit`: Reproducible Audit Journal, Twin Core, attestation & bundle verifier.
//! - `slot`: Slot Registry, Generation Table, atomic swap & rollback.
//! - `linked`: Runtime `mukoz.link/1` multi-module loader & per-module hot-swap.
//! - `gate`: Fail-closed `mukoz` Verification Gate (CLI default + excluded `kervex-mukoz-api`).
//! - `regression`: Monotonic `suite.toml` runtime-fault regression capture.
//! - `rewrite`: Raw-binary autonomous self-rewriting loop (Option B, no assembler).
//! - `loop_host`: Persistent interactive Agent Loop Host (`kervex run` REPL + auto-heal).
//! - `core`: Trusted Core orchestrator.
//! - `agent`: Pluggable multi-backend AI synthesis agent adapters.

pub mod agent;
pub mod audit;
pub mod core;
pub mod evolve;
pub mod extend;
pub mod gate;
pub mod hostcall;
pub mod journal;
mod json;
pub mod ledger;
pub mod linked;
pub mod loop_host;
pub mod overlay;
pub mod pal;
pub mod paths;
pub mod regression;
pub mod rewrite;
pub mod slot;
mod toml;
pub mod twin;
pub mod upgrade;
