//! Persistent boundary specification for `kervex-native`.
//!
//! `kervex-native` encapsulates the ISA-specific `W^X` / C-ABI / `SA_ONSTACK` trap PAL,
//! `SlotRegistry`, bounded `Hostcall` ABI, `LinkedAssembly` (`mukoz.link/1`), fail-closed
//! `mukoz` `VerificationGate`, read-only-safe `AuditJournal`, monotonic `Regression` store,
//! Seed/User CoW `Overlay`, reproducible `Audit` bundles, `TrustedCore` orchestration, and
//! optional (`feature = "rewrite"`) `SelfRewritingLoop`.
//!
//! # Resolved Design Decisions (Phase A Locked)
//! - `[QN1]` `ExecutableMemoryPort` exposes a uniform `alloc_rw -> write -> seal_rx -> free`
//!   `W^X` lifecycle; `macos-hardened-jit` (`MAP_JIT`/`pthread_jit_write_protect_np`) is
//!   feature-gated inside `kervex-native`.
//! - `[QN2]` `TrapDispatcherPort::trap_run` stays `unsafe` (native non-unwinding guest
//!   contract; F8 `pthread_getspecific` async-signal-safety precondition; R10a
//!   return/disarm window). `isolated_call` stays safe with mandatory nonzero timeout.
//! - `[QN3]` `TwinError::Os(CoreOsError)` stays platform-agnostic; `kervex-native` maps
//!   to/from `PalError` via `PalError::CoreOs`.
//! - `[QN4]` `crates/kervex-mukoz-api` re-targets `kervex_native_spec::gate::MukozDriver`
//!   directly (`timeout_ms == 0`, `Consistency::Undecided` when unsupported);
//!   `VerificationGatePort` and `MukozDriver` remain object-safe (`&dyn`).
//! - `[QN5]` `GateRequest` carries optional `expected_link_digest` and
//!   `expected_entry_symbol` (and `ScopeInfo` carries optional `link_digest`) for linked
//!   verification TOCTOU hardening while retaining post-check `parse_suite_metadata` fallback.
//! - `[QN6]` `SlotRegistryPort` separates the `staging` lock from `history -> generations`,
//!   persists durable `SlotRegistered`/`SlotActivated`/`SlotRolledBack` intent before
//!   publication, and publishes faults before journal I/O.
//! - `[QN7]` Verified generations (`io_bound.is_some()`) ALWAYS receive a null `HostCtx`
//!   on both `SlotRegistryPort::dispatch` and `LinkedAssemblyPort::call_slot_entry`.
//! - `[QN8]` `AuditJournalPort` inspection (`validate_inspection_path`, `reload_readonly`)
//!   is strictly read-only: never creates `audit.lock` or directories, never repairs or
//!   truncates `UnterminatedTail`.
//! - `[QN9]` `OverlayPort` mandates atomic exchange (`renamex_np(RENAME_SWAP)` /
//!   `renameat2(RENAME_EXCHANGE)`, no backup tree), and
//!   `UpgradeAssetHook::validate_targets(..., dry_run = true)` performs write-root checks too.
//! - `[QN10]` `OverlayAssetHook` stores `host_pal_id` on the native adapter struct
//!   (omitted from the platform-agnostic `kervex_evolve_spec::UpgradeAssetHook` trait).
//! - `[QN11]` `RegressionStorePort::capture_trap_regression` avoids CoW-materializing a
//!   Seed slot when the formatted triggering input is already present in the Seed suite.
//! - `[QN12]` `LinkedAssemblyPort` enforces single-active-set mapping
//!   (`unmap`/`ensure_mapped` over shared fixed bases) and permanently disables the
//!   assembly after a destructive `hot_swap_module` remap failure.
//! - `[QN13]` `kervex-native` keeps `default = ["rewrite"]` with
//!   `rewrite = ["kervex-native-spec/rewrite", "dep:kervex-evolve-spec"]` so
//!   `--no-default-features` remains strictly zero-LLM.
//! - `[QN14]` `kervex-native-spec` enforces `#![deny(unsafe_op_in_unsafe_fn)]` with zero
//!   `unsafe` blocks in non-test spec modules (`unsafe fn` signatures only).
//!
//! Strictly `std`-only plus workspace `*-spec` crates.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod audit;
pub mod conformance;
pub mod core;
pub mod gate;
pub mod hostcall;
pub mod journal;
pub mod linked;
pub mod overlay;
pub mod pal;
pub mod regression;
#[cfg(feature = "rewrite")]
pub mod rewrite;
pub mod slot;

pub use audit::{
    AuditError, AuditFinding, AuditReport, AuditSeverity, AuditToolPort, BundleExportRequest,
    BundleFileEntry, BundleImportReport, BundleImportRequest, BundleImportVerify, BundleManifest,
    BundleVerifyReport, BUNDLE_SCHEMA,
};
pub use core::{CoreError, PromotionResult, TrustedCorePort};
pub use gate::{
    Admission, AttestationReport, AttestationRequirement, AttestationScope, Consistency,
    Contradiction, CoreClaim, CounterexampleDiagnostic, DriverCheckOutput, DriverCheckRequest,
    FindingSummary, GateError, GateReport, GateRequest, ModuleScopeInfo, MukozDriver,
    OptimizeReport, QualificationReport, ReplayReport, ScopeInfo, SfiReport, SuiteMetadata,
    VerificationGatePort,
};
pub use hostcall::{
    HostcallContextSnapshot, HostcallLimits, HostcallLogEntry, HostcallMetric, HostcallPort,
    HostcallTable, DEFAULT_MAX_LOGS, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_METRICS,
    HOSTCALL_ABI_VERSION,
};
pub use journal::{
    AuditJournalPort, JournalError, JournalEvent, JournalRecord, SlotManifestEntry,
    SlotManifestSnapshot, AUDIT_JOURNAL_FILENAME, SLOT_MANIFEST_FILENAME,
};
pub use linked::{
    LinkManifest, LinkModuleSpec, LinkedAssemblyPort, LinkedError, DEFAULT_IMPORT_TABLE_ADDR,
    MAX_LINK_MODULES, MAX_MODULE_BYTES, MODULE_STRIDE,
};
pub use overlay::{
    OverlayError, OverlayPort, SlotOrigin, SlotOriginMetadata, SlotSyncStatus, ORIGIN_FILENAME,
    ORIGIN_SCHEMA_VERSION,
};
pub use pal::{
    AbiTrampolinePort, CodeRegionPort, DataRegionPort, ExecutableMemoryPort, HostCtx,
    IsolatedCallConfig, IsolatedCallOutcome, IsolationStatus, PalError, PalTargetInfo,
    RawModeGuardPort, SlotEntryFn, TrapDispatcherPort, TrapInfo, TrapKind, TtyPort,
};
pub use regression::{
    RegressionAppendOutcome, RegressionError, RegressionStorePort, RegressionValue,
    TrapRegressionTarget,
};
#[cfg(feature = "rewrite")]
pub use rewrite::{
    ModuleRewriteOutcome, RewriteConfig, RewriteError, RewriteIterationOutcome,
    RewriteIterationRecord, RewriteOutcome, SelfRewritingLoopPort, DEFAULT_MAX_ITERATIONS,
    DEFAULT_PER_TURN_TIMEOUT_MS, DEFAULT_TOTAL_TIMEOUT_MS,
};
pub use slot::{
    DispatchError, GenerationId, InputOverBound, SlotError, SlotGenerationInfo, SlotRegistryPort,
    SlotStatus,
};
