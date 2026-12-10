mod mukoz;

use std::path::PathBuf;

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
        .map(|(name, _, sha, len)| {
            format!(r#"{{"name":"{name}","base":"0x0","bytes":{len},"digest":"{sha}"}}"#)
        })
        .collect::<Vec<_>>()
        .join(",");
    Some(LinkedScope { artifact_path, artifact_bytes, composite, modules_json })
}
