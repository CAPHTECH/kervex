//! Phase A empty stub implementation crate for `kervex-evolve-spec`.
//!
//! ZERO implementation logic is permitted here in Phase A. Every method body is
//! an explicit `todo!("ASSUMPTION_NEEDED: Phase B implementation")` placeholder
//! awaiting Phase B regeneration against the frozen `kervex-evolve-spec` boundary.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kervex_core_spec::{CoreSlotRecord, TwinCoreEngine};
use kervex_evolve_spec::{
    Absorption, AdmittedLedgerState, AgentBackend, AgentError, BackendDescriptor, BackendFactory,
    BackendKind, BackendRegistryPort, BoundaryGuard, BoundaryPolicy, BuildTarget,
    CargoBuildRequest, CoreEvolutionEngine, CoreEvolveConfig, CoreEvolveOutcome, CorePatch,
    CoreUpgradeEngine, EvolutionEntry, EvolutionLedger, EvolutionLedgerPort, EvolutionStatus,
    EvolveError, LedgerError, NewEvolutionRecord, PatchCodec, SynthesisResponse, UpgradeAssetHook,
    UpgradeConfig, UpgradeError, UpgradeOutcome, WorkspaceBuilder, WorkspaceFileEntry,
};

/// Default registry for built-in (`codex-app-server`, `claude-code`, `agy`) and custom backends.
pub struct DefaultBackendRegistry;

impl BackendRegistryPort for DefaultBackendRegistry {
    fn default_kind(&self) -> BackendKind {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn create_default(&self) -> Box<dyn AgentBackend> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn register_custom(&mut self, _name: &str, _factory: BackendFactory) {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn create(&self, _kind: &BackendKind) -> Result<Box<dyn AgentBackend>, AgentError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn create_by_name(&self, _name: &str) -> Result<Box<dyn AgentBackend>, AgentError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn list(&self) -> Vec<BackendDescriptor> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default fail-closed [`BoundaryGuard`] parameterized by [`BoundaryPolicy`].
pub struct DefaultBoundaryGuard {
    policy: BoundaryPolicy,
}

impl DefaultBoundaryGuard {
    pub fn new(policy: BoundaryPolicy) -> Self {
        Self { policy }
    }
}

impl BoundaryGuard for DefaultBoundaryGuard {
    fn policy(&self) -> &BoundaryPolicy {
        &self.policy
    }

    fn validate_editable_path(&self, _rel_path: &str) -> Result<PathBuf, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn resolve_workspace_member(
        &self,
        _workspace_root: &Path,
        _rel_path: &Path,
    ) -> Result<PathBuf, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn snapshot_scratch_manifest(
        &self,
        _scratch_dir: &Path,
        _excluded_root_entry: Option<&str>,
    ) -> Result<BTreeMap<PathBuf, String>, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn verify_scratch_unchanged(
        &self,
        _before: &BTreeMap<PathBuf, String>,
        _after: &BTreeMap<PathBuf, String>,
    ) -> Result<(), EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default strict JSON [`PatchCodec`] for structured search-and-replace hunks.
pub struct DefaultPatchCodec;

impl PatchCodec for DefaultPatchCodec {
    fn marker(&self) -> &str {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn max_json_depth(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn try_parse(
        &self,
        _raw: &str,
        _guard: &dyn BoundaryGuard,
    ) -> Result<Option<CorePatch>, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn parse(&self, _raw: &str, _guard: &dyn BoundaryGuard) -> Result<CorePatch, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn parse_from_response(
        &self,
        _resp: &SynthesisResponse,
        _guard: &dyn BoundaryGuard,
    ) -> Result<CorePatch, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default isolated Cargo [`WorkspaceBuilder`].
pub struct DefaultWorkspaceBuilder;

impl WorkspaceBuilder for DefaultWorkspaceBuilder {
    fn read_package_version(
        &self,
        _target: &BuildTarget,
        _source_dir: &Path,
        _timeout_ms: u64,
    ) -> Result<String, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn snapshot_source_tree(
        &self,
        _target: &BuildTarget,
        _source_dir: &Path,
        _scratch_dir: &Path,
    ) -> Result<(), EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn apply_patch(
        &self,
        _scratch_dir: &Path,
        _patch: &CorePatch,
        _backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        _guard: &dyn BoundaryGuard,
    ) -> Result<Vec<PathBuf>, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn restore_backups(
        &self,
        _scratch_dir: &Path,
        _backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        _guard: &dyn BoundaryGuard,
    ) -> Result<(), EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn run_cargo(&self, _req: &CargoBuildRequest) -> Result<(), String> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn list_editable_files(
        &self,
        _scratch_dir: &Path,
        _guard: &dyn BoundaryGuard,
    ) -> Vec<WorkspaceFileEntry> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn has_nonempty_source(&self, _source_dir: &Path) -> bool {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn compute_source_fingerprint(&self, _source_dir: &Path) -> Result<String, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default crash-safe generation-bound Evolution Ledger store (schema v4).
pub struct DefaultLedgerStore {
    root: PathBuf,
}

impl DefaultLedgerStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl EvolutionLedgerPort for DefaultLedgerStore {
    fn root(&self) -> &Path {
        &self.root
    }

    fn validate_write_path(&self, _seed_dir: Option<&Path>) -> Result<(), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn load_ledger(&self) -> Result<EvolutionLedger, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn list_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn load_entry(&self, _id: &str) -> Result<EvolutionEntry, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn active_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn admit(
        &self,
        _twin: Option<&dyn TwinCoreEngine>,
        _guard: &dyn BoundaryGuard,
    ) -> Result<AdmittedLedgerState, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn select_entries(
        &self,
        _admitted: &AdmittedLedgerState,
        _upgrade: bool,
    ) -> Result<(Vec<EvolutionEntry>, Vec<EvolutionEntry>), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn validate_evolve_baseline(
        &self,
        _admitted: &AdmittedLedgerState,
        _version: &str,
        _fingerprint: &str,
    ) -> Result<(), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn check_before_ready(&self, _admitted: &AdmittedLedgerState) -> Result<(), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn require_current(
        &self,
        _admitted: &AdmittedLedgerState,
        _twin: Option<&dyn TwinCoreEngine>,
        _guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn prepare_stage(
        &self,
        _admitted: &mut AdmittedLedgerState,
        _twin: &dyn TwinCoreEngine,
        _guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn stage_snapshot(
        &self,
        _admitted: &mut AdmittedLedgerState,
        _twin: &dyn TwinCoreEngine,
        _record: &CoreSlotRecord,
        _version: &str,
        _fingerprint: &str,
        _entries: Vec<EvolutionEntry>,
        _new_entries: Vec<NewEvolutionRecord>,
        _guard: &dyn BoundaryGuard,
    ) -> Result<Vec<EvolutionEntry>, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn set_status(
        &self,
        _id: &str,
        _status: EvolutionStatus,
        _guard: &dyn BoundaryGuard,
    ) -> Result<EvolutionEntry, LedgerError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default Core Self-Evolution Loop orchestrator.
pub struct DefaultCoreEvolver;

impl CoreEvolutionEngine for DefaultCoreEvolver {
    fn evolve_with_ready(
        &self,
        _backend: &dyn AgentBackend,
        _twin: &mut dyn TwinCoreEngine,
        _ledger: Option<&dyn EvolutionLedgerPort>,
        _builder: &dyn WorkspaceBuilder,
        _guard: &dyn BoundaryGuard,
        _codec: &dyn PatchCodec,
        _target: &BuildTarget,
        _cfg: &CoreEvolveConfig,
        _ready: &mut dyn FnMut(),
    ) -> Result<CoreEvolveOutcome, EvolveError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

/// Default intent-based upstream Core Upgrader.
pub struct DefaultCoreUpgrader;

impl CoreUpgradeEngine for DefaultCoreUpgrader {
    fn classify_absorption(
        &self,
        _scratch_dir: &Path,
        _entry: &EvolutionEntry,
        _guard: &dyn BoundaryGuard,
    ) -> Absorption {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn upgrade_with_ready(
        &self,
        _backend: Option<&dyn AgentBackend>,
        _twin: Option<&mut dyn TwinCoreEngine>,
        _ledger: &dyn EvolutionLedgerPort,
        _builder: &dyn WorkspaceBuilder,
        _guard: &dyn BoundaryGuard,
        _assets: &dyn UpgradeAssetHook,
        _target: &BuildTarget,
        _cfg: &UpgradeConfig,
        _ready: &mut dyn FnMut(bool) -> Result<(), UpgradeError>,
    ) -> Result<UpgradeOutcome, UpgradeError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}
