//! Zero-dependency, `unsafe`-free Phase-B implementation of `kervex-evolve-spec`.
//!
//! Provides pluggable `AgentBackend` synthesis adapters, fail-closed
//! `BoundaryGuard` / `PatchCodec` enforcement, isolated Cargo `WorkspaceBuilder`,
//! crash-safe generation-bound Evolution Ledger (v4), cumulative Core
//! Self-Evolution Loop, and intent-based upstream Core Upgrader.

#![forbid(unsafe_code)]

mod agent;
mod boundary;
mod build;
mod evolve;
mod ledger;
mod upgrade;
mod util;

pub use agent::{
    default_agy_config, default_claude_config, default_codex_config, AgyBackend, BackendRegistry,
    ClaudeCodeBackend, CodexAppServerBackend, DefaultBackendRegistry,
};
pub use boundary::{ConfiguredPatchCodec, DefaultBoundaryGuard, DefaultPatchCodec};
pub use build::{ConfiguredWorkspaceBuilder, DefaultWorkspaceBuilder, WorkspaceBuilderConfig};
pub use evolve::DefaultCoreEvolver;
pub use ledger::DefaultLedgerStore;
pub use upgrade::DefaultCoreUpgrader;

#[cfg(test)]
mod tests;
