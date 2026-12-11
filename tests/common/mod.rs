mod mukoz;

use std::path::PathBuf;

#[allow(dead_code)]
pub fn find_live_mukoz_bin() -> Option<PathBuf> {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mukoz/target/release/mukoz");
    mukoz::resolve_live_mukoz_bin([fixture])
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

/// The report an accepted check of `manifest`'s set (on-disk modules, or `overrides`) gives on this host.
#[allow(dead_code)]
pub fn accepted_linked_report(
    manifest: &kervex::linked::LinkManifest,
    overrides: &std::collections::BTreeMap<String, Vec<u8>>,
    entry: &str,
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
            // As mukoz reports for tty.line_editor (input.src len_max) and for
            // tty.char_width (input.cp 0x0..=0x10ffff, which covers linked_pipeline's 0x0..=0xffff).
            io_bound: 4104,
            scalar_range: Some(0..=0x10ffff),
            entry_symbol: Some(entry.to_string()),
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

/// Load `manifest`'s on-disk modules under the report an accepted check of them,
/// entered through the binding's `entry`, gives.
#[allow(dead_code)]
pub fn load_accepted_linked(manifest: &kervex::linked::LinkManifest, entry: &str) -> kervex::linked::LinkedAssembly {
    kervex::linked::LinkedAssembly::load_verified(
        manifest, &Default::default(), &accepted_linked_report(manifest, &Default::default(), entry),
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
