mod mukoz;

use kervex::pal::TestCommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[allow(dead_code)]
pub fn find_live_mukoz_bin() -> Option<PathBuf> {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mukoz/target/release/mukoz");
    mukoz::resolve_live_mukoz_bin([fixture])
}

/// A `Command` for a program that runs Kervex code (`kervex`, `kervex-supervisor`, a slot
/// copy, or this test binary re-executed) without the caller's `KERVEX_*` variables, so
/// its outcome depends only on the ones the test sets. Ambient ones, such as the
/// uninitialized `KERVEX_TWIN_STATE` a candidate verification supplies, are dropped.
#[allow(dead_code)]
pub fn kervex_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"KERVEX_") {
            cmd.env_remove(key);
        }
    }
    cmd
}

/// Build the `kervex` binary of the synthetic Cargo project at `dir` and return its path.
/// The target dir is pinned under `dir`, so an inherited `CARGO_TARGET_DIR` can neither
/// relocate the binary nor overwrite the suite's own `CARGO_BIN_EXE_kervex`.
#[allow(dead_code)]
pub fn build_synthetic_kervex(dir: &Path) -> PathBuf {
    let target = dir.join("target");
    let mut cmd = Command::new("cargo");
    cmd.args(["build", "--offline", "--bin", "kervex", "--target-dir"]).arg(&target).current_dir(dir);
    #[cfg(target_os = "macos")]
    if Path::new("/Library/Developer/CommandLineTools").is_dir() {
        cmd.env("DEVELOPER_DIR", "/Library/Developer/CommandLineTools");
    }
    let st = cmd.status_guarded().expect("cargo build synthetic");
    assert!(st.success(), "cargo build failed for {}", dir.display());
    target.join("debug/kervex")
}

/// The scope a `mukoz check` of a `mukoz.link/1` suite reports for its module set with
/// `overrides` applied: entry-module artifact, composite digest and `modules[]` JSON.
#[allow(dead_code)]
pub struct LinkedScope {
    pub artifact_path: PathBuf,
    pub artifact_bytes: usize,
    pub composite: String,
    pub modules_json: String,
}

/// What an accepted check of a linked slot's suite reports beyond the module set: the
/// binding's entry symbol and the bounds of `scope.input_summary`, as `mukoz` gives them.
#[allow(dead_code)]
pub struct LinkedSlotScope {
    pub entry: &'static str,
    pub io_bound: usize,
    pub scalar_range: Option<std::ops::RangeInclusive<u64>>,
}

/// `input.n` over `0x0..=0xffff`.
#[allow(dead_code)]
pub const LINKED_PIPELINE: LinkedSlotScope = LinkedSlotScope { entry: "main.run", io_bound: 0, scalar_range: Some(0..=0xffff) };
/// `input.cp` over `0x0..=0x10ffff`.
#[allow(dead_code)]
pub const TTY_CHAR_WIDTH: LinkedSlotScope = LinkedSlotScope { entry: "main.width", io_bound: 0, scalar_range: Some(0..=0x10ffff) };
/// `input.src` up to 4104 bytes and `before.dst` up to 4108: no lone scalar.
#[allow(dead_code)]
pub const TTY_LINE_EDITOR: LinkedSlotScope = LinkedSlotScope { entry: "main.step", io_bound: 4104, scalar_range: None };

/// The report an accepted check of `manifest`'s set (on-disk modules, or `overrides`)
/// through `slot`'s suite gives on this host.
#[allow(dead_code)]
pub fn accepted_linked_report(
    manifest: &kervex::linked::LinkManifest,
    overrides: &std::collections::BTreeMap<String, Vec<u8>>,
    slot: &LinkedSlotScope,
) -> kervex::gate::GateReport {
    let shas: Vec<String> = manifest.modules.iter()
        .map(|m| kervex::journal::sha256_hex(&overrides.get(&m.name).cloned().unwrap_or_else(|| std::fs::read(&m.path).unwrap())))
        .collect();
    let names = manifest.modules.iter().map(|m| m.name.as_str());
    kervex::gate::GateReport {
        run_id: String::new(),
        admission: kervex::gate::Admission::AcceptWithinScope,
        release_authorized: false,
        scope: kervex::gate::ScopeInfo {
            target: kervex::pal::target_info().mukoz_routine_target.to_string(),
            contract_digest: kervex::journal::sha256_hex(b"contract"),
            binding_digest: kervex::journal::sha256_hex(b"binding"),
            artifact_digest: kervex::linked::composite_digest(names.zip(shas.iter().map(String::as_str)), manifest.import_table_addr),
            modules: manifest.modules.iter().zip(&shas).enumerate().map(|(i, (m, sha))| kervex::gate::ModuleScopeInfo {
                name: m.name.clone(),
                base: module_base(i),
                bytes: 0,
                digest: sha.clone(),
            }).collect(),
            io_bound: slot.io_bound,
            scalar_range: slot.scalar_range.clone(),
            entry_symbol: Some(slot.entry.to_string()),
            ..Default::default()
        },
        limitations: Vec::new(),
        reasons: Vec::new(),
        counterexample_ids: Vec::new(),
        findings: Vec::new(),
        disk_artifact_sha256: None,
        attestation: None,
        raw_data_json: String::new(),
        raw_output: String::new(),
    }
}

/// Load `manifest`'s on-disk modules under the report an accepted check of them through
/// `slot`'s suite gives.
#[allow(dead_code)]
pub fn load_accepted_linked(manifest: &kervex::linked::LinkManifest, slot: &LinkedSlotScope) -> kervex::linked::LinkedAssembly {
    kervex::linked::LinkedAssembly::load_verified(
        manifest, &Default::default(), &accepted_linked_report(manifest, &Default::default(), slot),
    ).expect("load accepted linked assembly")
}

/// The `scope.modules[].base` mukoz reports for link-order module `i` on this host.
#[allow(dead_code)]
pub fn module_base(i: usize) -> String {
    format!("0x{:x}", kervex::pal::target_info().default_code_base + i * kervex::linked::MODULE_STRIDE)
}

#[allow(dead_code)]
pub fn linked_scope(suite: &std::path::Path, overrides: &[(String, PathBuf)]) -> Option<LinkedScope> {
    let meta = kervex::gate::parse_suite_metadata(suite).ok()?;
    let manifest = kervex::linked::parse_link_manifest(meta.link_path.as_deref()?).ok()?;
    let entry = meta.entry_symbol.as_deref()?.split_once('.')?.0.to_string();
    let mut set = Vec::new();
    for spec in &manifest.modules {
        let path = overrides
            .iter()
            .find(|(name, _)| *name == spec.name)
            .map_or(spec.path.clone(), |(_, path)| path.clone());
        let bytes = std::fs::read(&path).ok()?;
        set.push((spec.name.clone(), path, kervex::journal::sha256_hex(&bytes), bytes.len()));
    }
    let (_, artifact_path, _, artifact_bytes) = set.iter().find(|m| m.0 == entry)?.clone();
    let composite = kervex::linked::composite_digest(
        set.iter().map(|(name, _, sha, _)| (name.as_str(), sha.as_str())),
        manifest.import_table_addr,
    );
    let modules_json = set
        .iter()
        .enumerate()
        .map(|(i, (name, _, sha, len))| {
            format!(r#"{{"name":"{name}","base":"{}","bytes":{len},"digest":"{sha}"}}"#, module_base(i))
        })
        .collect::<Vec<_>>()
        .join(",");
    Some(LinkedScope { artifact_path, artifact_bytes, composite, modules_json })
}
