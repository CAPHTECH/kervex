//! Runtime `mukoz.link/1` Multi-Module Loader & Per-Module Hot-Swap.
//!
//! Maps up to 16 separately compiled/emitted raw machine-code modules into fixed
//! `W^X` `CodeRegion`s at the addresses `mukoz` verified them at (module `i` at the
//! host's `default_code_base + i * 0x10_0000`) connected through a fixed-address
//! read-only (`PROT_READ`) `DataRegion` import table (the link file's `import_table_addr`,
//! else `mukoz`'s default `0x000f_0000`), supporting live per-module hot-swapping without
//! disturbing sibling modules and hardware fault containment via `pal::trap::trap_run`.
//! Every linked set is verified at the same module bases, so a host maps at most one
//! set at a time ([`LinkedAssembly::unmap`] / [`LinkedAssembly::ensure_mapped`]).

use crate::toml::{inline_items, linked_string as parse_toml_string, strip_comment as strip_toml_comment, unsigned_token};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use crate::gate::{Admission, GateReport};
use crate::journal::sha256_hex;
use crate::pal::mem::{CodeRegion, DataRegion};
use crate::pal::{self, PalError, SlotEntryFn, TrapInfo};
use crate::slot::{verified_out_cap, InputOverBound};

/// Maximum number of modules permitted in a `mukoz.link/1` assembly.
pub const MAX_LINK_MODULES: usize = 16;
/// Fixed virtual address stride between adjacent module code slots (1 MiB).
pub const MODULE_STRIDE: usize = 0x10_0000;
/// Maximum raw code size per module (1 MiB).
pub const MAX_MODULE_BYTES: usize = 0x10_0000;

/// The import table address `mukoz` verifies a link file without `import_table_addr` at,
/// on every ISA. It is below macOS's 4 GiB `__PAGEZERO`, so such a set cannot be mapped
/// natively there; macOS link files set `import_table_addr` (e.g. `0x80_000f_0000`).
pub const DEFAULT_IMPORT_TABLE_ADDR: usize = 0x000f_0000;

/// Module entry declared under `[[modules]]` in a `mukoz.link/1` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkModuleSpec {
    pub name: String,
    pub path: PathBuf,
    pub exports: BTreeMap<String, usize>,
}

/// Parsed `mukoz.link/1` manifest (zero external deps; relative paths resolved
/// against the manifest's parent directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkManifest {
    pub schema: String,
    pub import_table_addr: Option<u64>,
    pub modules: Vec<LinkModuleSpec>,
    pub imports: BTreeMap<u16, String>,
    pub monitors: BTreeMap<String, PathBuf>,
}

/// Errors returned by `parse_link_manifest` and [`LinkedAssembly`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkedError {
    Io(String),
    Parse(String),
    InvalidManifest(String),
    ImportTableUnmappable {
        addr: usize,
        min_addr: usize,
    },
    ModuleNotFound(String),
    SymbolNotFound(String),
    ModuleTooLarge {
        module: String,
        len: usize,
        max: usize,
    },
    Pal(PalError),
    Trapped(TrapInfo),
    /// The module set does not hash to the digest of an accepted verification report.
    Unverified { expected: String, actual: String },
    /// The report did not accept the module set for this host.
    Unadmitted(String),
    /// Refused before execution: see [`crate::slot::verified_out_cap`].
    InputOverBound(InputOverBound),
    /// Refused before execution: the scalar argument lies outside
    /// [`crate::gate::ScopeInfo::scalar_range`] of the admitting report.
    ScalarOutOfRange { arg: u64, range: Option<RangeInclusive<u64>> },
}

impl fmt::Display for LinkedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkedError::Io(msg) => write!(f, "linked loader I/O error: {msg}"),
            LinkedError::Parse(msg) => write!(f, "link manifest parse error: {msg}"),
            LinkedError::InvalidManifest(msg) => write!(f, "invalid link manifest: {msg}"),
            LinkedError::ImportTableUnmappable { addr, min_addr } => write!(
                f,
                "import table address {addr:#x} cannot be mapped natively on this host (minimum {min_addr:#x})"
            ),
            LinkedError::ModuleNotFound(name) => write!(f, "linked module not found: `{name}`"),
            LinkedError::SymbolNotFound(sym) => write!(f, "linked symbol not found: `{sym}`"),
            LinkedError::ModuleTooLarge { module, len, max } => write!(
                f,
                "module `{module}` size {len} bytes exceeds maximum {max} bytes"
            ),
            LinkedError::Pal(err) => write!(f, "PAL error: {err}"),
            LinkedError::Trapped(info) => write!(f, "linked module trapped: {info}"),
            LinkedError::Unverified { expected, actual } => write!(
                f,
                "linked module set digest {actual} does not match verified digest {expected}"
            ),
            LinkedError::Unadmitted(msg) => write!(f, "linked module set not admitted on this host: {msg}"),
            LinkedError::InputOverBound(err) => write!(f, "linked dispatch refused: {err}"),
            LinkedError::ScalarOutOfRange { arg, range: Some(range) } => write!(
                f,
                "linked dispatch refused: argument {arg:#x} is outside {:#x}..={:#x}, the range its verification exercised",
                range.start(),
                range.end()
            ),
            LinkedError::ScalarOutOfRange { arg, range: None } => write!(
                f,
                "linked dispatch refused: argument {arg:#x}, but its verification exercised no lone bit-vector operand"
            ),
        }
    }
}

impl std::error::Error for LinkedError {}

impl From<PalError> for LinkedError {
    fn from(err: PalError) -> Self {
        match err { PalError::Trap(info) => Self::Trapped(info), other => Self::Pal(other) }
    }
}

/// `mukoz`'s linked `scope.artifact.digest`: SHA-256 over one `name=sha256\n` line per
/// module in link order, then `import_table=0x..\n` when the link file sets it.
pub fn composite_digest<'a>(
    modules: impl IntoIterator<Item = (&'a str, &'a str)>,
    import_table_addr: Option<u64>,
) -> String {
    let mut input: String = modules.into_iter().map(|(name, sha)| format!("{name}={sha}\n")).collect();
    if let Some(addr) = import_table_addr {
        input.push_str(&format!("import_table=0x{addr:x}\n"));
    }
    sha256_hex(input.as_bytes())
}

/// The `[monitors]` suite guarding an export of `module`, if any.
pub fn module_monitor_suite(manifest: &LinkManifest, module: &str) -> Option<PathBuf> {
    let prefix = format!("{module}.");
    manifest
        .monitors
        .iter()
        .find(|(sym, _)| sym.starts_with(&prefix))
        .map(|(_, path)| path.clone())
}

/// Refuse to map `set` (module names, SHA-256 digests and base addresses in link order)
/// unless `report` is an ACCEPT_WITHIN_SCOPE of exactly that set for this host's mukoz
/// target, with every module verified at the base it is mapped at, entered through a
/// named entry symbol, which is returned.
fn check_verified<'a, 'r>(
    report: &'r GateReport,
    set: impl Iterator<Item = (&'a str, &'a str, usize)> + Clone,
    import_table_addr: Option<u64>,
) -> Result<&'r str, LinkedError> {
    let host = pal::target_info().mukoz_routine_target;
    if report.admission != Admission::AcceptWithinScope || report.scope.target != host {
        return Err(LinkedError::Unadmitted(format!(
            "report is {} for target `{}`, not ACCEPT_WITHIN_SCOPE for `{host}`",
            report.admission, report.scope.target
        )));
    }
    let verified = report.scope.modules.iter().map(|m| (m.name.as_str(), parse_toml_u64(&m.base).ok()));
    if !verified.eq(set.clone().map(|(name, _, base)| (name, Some(base as u64)))) {
        let bases = |it: Vec<(&str, String)>| it.iter().map(|(n, b)| format!("{n}@{b}")).collect::<Vec<_>>().join(", ");
        return Err(LinkedError::Unadmitted(format!(
            "modules would be mapped at [{}], but were verified at [{}]",
            bases(set.map(|(n, _, b)| (n, format!("{b:#x}"))).collect()),
            bases(report.scope.modules.iter().map(|m| (m.name.as_str(), m.base.clone())).collect()),
        )));
    }
    let expected = &report.scope.artifact_digest;
    let actual = composite_digest(set.map(|(name, sha, _)| (name, sha)), import_table_addr);
    if crate::gate::sha256_matches(expected, &actual) {
        report.scope.entry_symbol.as_deref().ok_or_else(|| {
            LinkedError::Unadmitted("report names no entry symbol the check entered through".into())
        })
    } else {
        Err(LinkedError::Unverified { expected: expected.clone(), actual })
    }
}

/// Parse a `mukoz.link/1` TOML manifest file using pure `std` (zero external deps).
///
/// Resolves relative `modules[].path` and `monitors[...]` paths against `path.parent()`.
pub fn parse_link_manifest(path: &Path) -> Result<LinkManifest, LinkedError> {
    let text = crate::gate::read_regular_text(path).map_err(|e| {
        LinkedError::Io(format!("failed to read link manifest {}: {e}", path.display()))
    })?;
    let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());

    let mut schema = String::new();
    let mut import_table_addr: Option<u64> = None;
    let mut modules: Vec<LinkModuleSpec> = Vec::new();
    let mut imports: BTreeMap<u16, String> = BTreeMap::new();
    let mut monitors: BTreeMap<String, PathBuf> = BTreeMap::new();

    #[derive(PartialEq, Eq)]
    enum Section {
        Top,
        Module,
        ModuleExports,
        Imports,
        Monitors,
        Other,
    }
    let mut section = Section::Top;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("[[") && line.ends_with("]]") {
            let hdr = line[2..line.len() - 2].trim();
            if hdr == "modules" {
                modules.push(LinkModuleSpec {
                    name: String::new(),
                    path: PathBuf::new(),
                    exports: BTreeMap::new(),
                });
                section = Section::Module;
            } else {
                section = Section::Other;
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line[1..line.len() - 1].trim();
            section = match hdr {
                "imports" => Section::Imports,
                "monitors" => Section::Monitors,
                "modules.exports" => Section::ModuleExports,
                _ => Section::Other,
            };
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(LinkedError::Parse(format!(
                "{}:{line_no}: expected `key = value`",
                path.display()
            )));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match section {
            Section::Top => match key {
                "schema" => {
                    schema = parse_toml_string(val).map_err(|e| {
                        LinkedError::Parse(format!("{}:{line_no}: invalid schema: {e}", path.display()))
                    })?;
                }
                "import_table_addr" => {
                    import_table_addr = Some(parse_toml_u64(val).map_err(|e| {
                        LinkedError::Parse(format!(
                            "{}:{line_no}: invalid import_table_addr: {e}",
                            path.display()
                        ))
                    })?);
                }
                _ => {}
            },
            Section::Module => {
                let current = modules.last_mut().ok_or_else(|| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: module field outside [[modules]]",
                        path.display()
                    ))
                })?;
                match key {
                    "name" => {
                        current.name = parse_toml_string(val).map_err(|e| {
                            LinkedError::Parse(format!(
                                "{}:{line_no}: invalid module name: {e}",
                                path.display()
                            ))
                        })?;
                    }
                    "path" => {
                        let p = parse_toml_string(val).map_err(|e| {
                            LinkedError::Parse(format!(
                                "{}:{line_no}: invalid module path: {e}",
                                path.display()
                            ))
                        })?;
                        current.path = crate::paths::resolve_relative_path(base_dir, &p);
                    }
                    "exports" => {
                        current.exports = parse_exports_inline_table(val).map_err(|e| {
                            LinkedError::Parse(format!(
                                "{}:{line_no}: invalid exports table: {e}",
                                path.display()
                            ))
                        })?;
                    }
                    _ => {}
                }
            }
            Section::ModuleExports => {
                let current = modules.last_mut().ok_or_else(|| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: [modules.exports] without preceding [[modules]]",
                        path.display()
                    ))
                })?;
                let sym = parse_toml_key(key);
                let off = parse_toml_usize(val).map_err(|e| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: invalid export offset for `{sym}`: {e}",
                        path.display()
                    ))
                })?;
                current.exports.insert(sym, off);
            }
            Section::Imports => {
                let key_str = parse_toml_key(key);
                let slot_idx = key_str.parse::<u16>().map_err(|_| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: invalid import slot key `{key_str}`",
                        path.display()
                    ))
                })?;
                let target = parse_toml_string(val).map_err(|e| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: invalid import target: {e}",
                        path.display()
                    ))
                })?;
                imports.insert(slot_idx, target);
            }
            Section::Monitors => {
                let sym = parse_toml_key(key);
                let suite = parse_toml_string(val).map_err(|e| {
                    LinkedError::Parse(format!(
                        "{}:{line_no}: invalid monitor path for `{sym}`: {e}",
                        path.display()
                    ))
                })?;
                monitors.insert(sym, crate::paths::resolve_relative_path(base_dir, &suite));
            }
            Section::Other => {}
        }
    }

    if schema != "mukoz.link/1" {
        return Err(LinkedError::InvalidManifest(format!(
            "unsupported link schema `{schema}` (expected `mukoz.link/1`)"
        )));
    }

    Ok(LinkManifest {
        schema,
        import_table_addr,
        modules,
        imports,
        monitors,
    })
}

struct LoadedModule {
    name: String,
    base_addr: usize,
    exports: BTreeMap<String, usize>,
    sha256: String,
    bytes: Vec<u8>,
    region: CodeRegion,
}

/// Live natively mapped `mukoz.link/1` multi-module assembly with a read-only
/// fixed-address import table and live per-module `W^X` hot-swap support.
pub struct LinkedAssembly {
    import_table: DataRegion,
    import_table_addr: Option<u64>,
    /// Where the import table is mapped and the `(offset, address)` entries it holds.
    import_table_base: usize,
    imports: Vec<(usize, usize)>,
    modules: Vec<LoadedModule>,
    /// Unmapped by [`Self::unmap`]: remappable from its retained, verified bytes.
    parked: bool,
    /// `scope.{contract,binding}_digest` of the report that admitted the set: a hot-swap
    /// must be verified against the same contract and binding.
    spec_digests: (String, String),
    /// `scope.io_bound` of the report that admitted the live set (see [`Self::call_slot_entry`]).
    io_bound: usize,
    /// `scope.scalar_range` of the report that admitted the live set (see [`Self::call_u64_1`]).
    scalar_range: Option<RangeInclusive<u64>>,
    /// `scope.entry_symbol` of the report that admitted the live set: the only symbol
    /// [`Self::entry_addr`] resolves, so every call enters where the check entered.
    entry: String,
}

/// Map `bytes` at the fixed `base` as sealed `W^X` code.
fn map_code(base: usize, bytes: &[u8]) -> Result<CodeRegion, LinkedError> {
    let mut region = CodeRegion::alloc_rw(base, bytes.len())?;
    region.write(0, bytes)?;
    region.seal_rx()?;
    Ok(region)
}

/// Map the read-only (`PROT_READ`) import table page at `base` holding `entries`.
fn map_import_table(base: usize, entries: &[(usize, usize)]) -> Result<DataRegion, LinkedError> {
    let mut table = DataRegion::alloc_rw(base, pal::page_size())?;
    for &(byte_off, target_addr) in entries {
        table.write(byte_off, &(target_addr as u64).to_le_bytes())?;
    }
    table.seal_ro()?;
    Ok(table)
}

impl LinkedAssembly {
    /// Load `manifest` (with in-memory `module_overrides`) into fixed `W^X` `CodeRegion`s
    /// (module `i` at the host's `default_code_base + i * MODULE_STRIDE`, the layout
    /// `mukoz` verifies at) plus a sealed read-only (`PROT_READ`) `DataRegion` import
    /// table, mapping executable only if `report` accepted, for this host's target, the
    /// exact bytes to be mapped at those bases (their names, order and import table hash
    /// to its `scope.artifact.digest`; its `scope.modules[].base` equal the mapped bases).
    pub fn load_verified(
        manifest: &LinkManifest,
        module_overrides: &BTreeMap<String, Vec<u8>>,
        report: &GateReport,
    ) -> Result<Self, LinkedError> {
        if manifest.schema != "mukoz.link/1" {
            return Err(LinkedError::InvalidManifest(format!(
                "unsupported schema `{}`",
                manifest.schema
            )));
        }
        if manifest.modules.is_empty() {
            return Err(LinkedError::InvalidManifest(
                "link manifest declares zero modules".to_string(),
            ));
        }
        if manifest.modules.len() > MAX_LINK_MODULES {
            return Err(LinkedError::InvalidManifest(format!(
                "link manifest has {} modules (maximum {MAX_LINK_MODULES})",
                manifest.modules.len()
            )));
        }

        let target = pal::target_info();
        let page_size = target.page_size;
        let code_base = target.default_code_base;

        let raw = manifest.import_table_addr.unwrap_or(DEFAULT_IMPORT_TABLE_ADDR as u64);
        let import_table_addr = usize::try_from(raw).map_err(|_| {
            LinkedError::InvalidManifest(format!("import_table_addr {raw:#x} overflows usize"))
        })?;
        if import_table_addr < target.min_fixed_addr {
            return Err(LinkedError::ImportTableUnmappable {
                addr: import_table_addr,
                min_addr: target.min_fixed_addr,
            });
        }
        if !import_table_addr.is_multiple_of(page_size) {
            return Err(LinkedError::InvalidManifest(format!(
                "import_table_addr {import_table_addr:#x} is not aligned to host page size {page_size:#x}"
            )));
        }

        let modules_end = code_base
            .checked_add(manifest.modules.len() * MODULE_STRIDE)
            .ok_or_else(|| LinkedError::InvalidManifest("module layout address overflow".into()))?;
        let import_end = import_table_addr
            .checked_add(page_size)
            .ok_or_else(|| LinkedError::InvalidManifest("import table address overflow".into()))?;
        if import_table_addr < modules_end && import_end > code_base {
            return Err(LinkedError::InvalidManifest(format!(
                "import_table_addr {import_table_addr:#x} overlaps module code range [{code_base:#x}, {modules_end:#x})"
            )));
        }

        // Validate unique module names, read bytes, and validate export offsets BEFORE mapping.
        let mut seen_names = Vec::with_capacity(manifest.modules.len());
        let mut staged_inputs: Vec<(&LinkModuleSpec, usize, Vec<u8>)> =
            Vec::with_capacity(manifest.modules.len());

        for (idx, spec) in manifest.modules.iter().enumerate() {
            if spec.name.is_empty() {
                return Err(LinkedError::InvalidManifest(format!(
                    "module #{idx} has empty name"
                )));
            }
            if seen_names.contains(&spec.name) {
                return Err(LinkedError::InvalidManifest(format!(
                    "duplicate module name `{}`",
                    spec.name
                )));
            }
            seen_names.push(spec.name.clone());

            let bytes = if let Some(ov) = module_overrides.get(&spec.name) {
                ov.clone()
            } else {
                crate::gate::read_regular_file(&spec.path).map_err(|e| {
                    LinkedError::Io(format!(
                        "failed to read module `{}` at {}: {e}",
                        spec.name,
                        spec.path.display()
                    ))
                })?
            };

            if bytes.is_empty() {
                return Err(LinkedError::InvalidManifest(format!(
                    "module `{}` binary is empty",
                    spec.name
                )));
            }
            if bytes.len() > MAX_MODULE_BYTES {
                return Err(LinkedError::ModuleTooLarge {
                    module: spec.name.clone(),
                    len: bytes.len(),
                    max: MAX_MODULE_BYTES,
                });
            }
            for (sym, &offset) in &spec.exports {
                if offset >= bytes.len() {
                    return Err(LinkedError::InvalidManifest(format!(
                        "export `{}.{sym}` offset {offset:#x} exceeds module size {}",
                        spec.name,
                        bytes.len()
                    )));
                }
            }

            let base_addr = code_base + idx * MODULE_STRIDE;
            staged_inputs.push((spec, base_addr, bytes));
        }

        // Validate all import slots resolve to real `module.symbol` exports and fit in one page.
        let mut resolved_imports: Vec<(usize, usize)> = Vec::with_capacity(manifest.imports.len());
        for (&slot_idx, target_sym) in &manifest.imports {
            let byte_off = (slot_idx as usize) * 8;
            if byte_off + 8 > page_size {
                return Err(LinkedError::InvalidManifest(format!(
                    "import slot {slot_idx} offset {byte_off:#x} exceeds page size {page_size:#x}"
                )));
            }
            let (mod_name, sym_name) = split_qualified_symbol(target_sym)?;
            let Some((spec, base_addr, _)) =
                staged_inputs.iter().find(|(s, _, _)| s.name == mod_name)
            else {
                return Err(LinkedError::SymbolNotFound(target_sym.clone()));
            };
            let Some(&exp_off) = spec.exports.get(sym_name) else {
                return Err(LinkedError::SymbolNotFound(target_sym.clone()));
            };
            resolved_imports.push((byte_off, base_addr + exp_off));
        }

        let digests: Vec<String> = staged_inputs.iter().map(|(_, _, bytes)| sha256_hex(bytes)).collect();
        let set = staged_inputs.iter().zip(&digests).map(|((spec, base, _), sha)| (spec.name.as_str(), sha.as_str(), *base));
        let entry = check_verified(report, set, manifest.import_table_addr)?.to_owned();

        // Map & seal every module into fixed W^X CodeRegions.
        let mut loaded_modules = Vec::with_capacity(staged_inputs.len());
        for ((spec, base_addr, bytes), sha256) in staged_inputs.into_iter().zip(digests) {
            loaded_modules.push(LoadedModule {
                name: spec.name.clone(),
                base_addr,
                exports: spec.exports.clone(),
                sha256,
                region: map_code(base_addr, &bytes)?,
                bytes,
            });
        }

        Ok(Self {
            import_table: map_import_table(import_table_addr, &resolved_imports)?,
            import_table_addr: manifest.import_table_addr,
            import_table_base: import_table_addr,
            imports: resolved_imports,
            modules: loaded_modules,
            parked: false,
            spec_digests: (report.scope.contract_digest.clone(), report.scope.binding_digest.clone()),
            io_bound: report.scope.io_bound,
            scalar_range: report.scope.scalar_range.clone(),
            entry,
        })
    }

    /// Unmap every module and the import table, keeping the verified bytes so that
    /// [`Self::ensure_mapped`] can map the same set at the same addresses again.
    pub fn unmap(&mut self) -> Result<(), LinkedError> {
        self.ensure_executable()?;
        self.parked = true;
        for module in &mut self.modules {
            module.region.free()?;
        }
        Ok(self.import_table.free()?)
    }

    /// Whether [`Self::unmap`] unmapped this set and [`Self::ensure_mapped`] has not yet
    /// mapped it again.
    pub fn is_unmapped(&self) -> bool {
        self.parked
    }

    /// Map an [`Self::unmap`]ped set again (no-op while mapped). On error the assembly is
    /// unusable and must be dropped.
    pub fn ensure_mapped(&mut self) -> Result<(), LinkedError> {
        if self.parked {
            for module in &mut self.modules {
                module.region = map_code(module.base_addr, &module.bytes)?;
            }
            self.import_table = map_import_table(self.import_table_base, &self.imports)?;
            self.parked = false;
        }
        self.ensure_executable()
    }

    /// Replace ONLY `module_name`'s `W^X` region at its fixed address. Import addresses
    /// remain unchanged. `report` must accept the resulting module set (live siblings
    /// plus `new_bytes`) as [`Self::load_verified`] requires, against the contract and
    /// binding of the report that loaded the set.
    /// A destructive mapping failure permanently disables the assembly.
    ///
    /// Returns the new module's lowercase SHA-256 hex digest.
    pub fn hot_swap_module(
        &mut self,
        module_name: &str,
        new_bytes: &[u8],
        report: &GateReport,
    ) -> Result<String, LinkedError> {
        self.ensure_executable()?;
        let mod_idx = self
            .modules
            .iter()
            .position(|m| m.name == module_name)
            .ok_or_else(|| LinkedError::ModuleNotFound(module_name.to_string()))?;

        if new_bytes.is_empty() {
            return Err(LinkedError::InvalidManifest(format!(
                "replacement binary for `{module_name}` is empty"
            )));
        }
        if new_bytes.len() > MAX_MODULE_BYTES {
            return Err(LinkedError::ModuleTooLarge {
                module: module_name.to_string(),
                len: new_bytes.len(),
                max: MAX_MODULE_BYTES,
            });
        }
        for (sym, &offset) in &self.modules[mod_idx].exports {
            if offset >= new_bytes.len() {
                return Err(LinkedError::InvalidManifest(format!(
                    "export `{module_name}.{sym}` offset {offset:#x} exceeds replacement size {}",
                    new_bytes.len()
                )));
            }
        }

        let (contract, binding) = &self.spec_digests;
        if !crate::gate::sha256_matches(&report.scope.contract_digest, contract)
            || !crate::gate::sha256_matches(&report.scope.binding_digest, binding)
        {
            return Err(LinkedError::Unadmitted(format!(
                "report verified contract {} / binding {}, but this set was admitted under contract {contract} / binding {binding}",
                report.scope.contract_digest, report.scope.binding_digest
            )));
        }
        let sha = sha256_hex(new_bytes);
        let live = self.modules.iter().enumerate().map(|(idx, m)| {
            (m.name.as_str(), if idx == mod_idx { sha.as_str() } else { m.sha256.as_str() }, m.base_addr)
        });
        let entry = check_verified(report, live, self.import_table_addr)?.to_owned();

        let base_addr = self.modules[mod_idx].base_addr;

        // Free old mapping at `base_addr` before re-mapping at the same fixed address.
        self.modules[mod_idx].region.free()?;
        self.modules[mod_idx].region = map_code(base_addr, new_bytes)?;
        self.modules[mod_idx].sha256 = sha.clone();
        self.modules[mod_idx].bytes = new_bytes.to_vec();
        self.io_bound = report.scope.io_bound;
        self.scalar_range = report.scope.scalar_range.clone();
        self.entry = entry;
        Ok(sha)
    }

    fn ensure_executable(&self) -> Result<(), LinkedError> {
        if !self.parked && self.modules.iter().all(|m| m.region.is_executable()) {
            Ok(())
        } else {
            Err(LinkedError::Pal(PalError::NotExecutable))
        }
    }

    /// Invoke a `bv64 -> bv64` entry symbol (`unsafe extern "C" fn(u64) -> u64`) under
    /// `pal::trap::trap_run` hardware fault & timeout containment, only with an `arg0`
    /// inside the range the admitting check exercised (`scope.scalar_range`).
    ///
    /// # Safety
    /// The symbol and any imported code must implement the specified scalar ABI
    /// and obey the memory and non-unwinding requirements of [`pal::trap::trap_run`].
    /// A sealed mapping alone does not establish the symbol's signature or behavior.
    /// ```compile_fail,E0133
    /// # use kervex::linked::LinkedAssembly;
    /// fn invoke(assembly: &LinkedAssembly) { let _ = assembly.call_u64_1("main.run", 1, 100); }
    /// ```
    pub unsafe fn call_u64_1(
        &self,
        entry_symbol: &str,
        arg0: u64,
        timeout_ms: u64,
    ) -> Result<u64, LinkedError> {
        if !self.scalar_range.as_ref().is_some_and(|range| range.contains(&arg0)) {
            return Err(LinkedError::ScalarOutOfRange { arg: arg0, range: self.scalar_range.clone() });
        }
        let addr = self.entry_addr(entry_symbol)?;
        let entry: unsafe extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(u64) -> u64>(addr) };
        unsafe { pal::trap::trap_run(timeout_ms, || {
            let ret = entry(arg0);
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            core::arch::asm!("cld", options(nomem, nostack));
            ret
        }) }
        .map_err(LinkedError::from)
    }

    /// Invoke a `SlotEntryFn`-shaped entry symbol through `pal::abi::abi_call` under
    /// `pal::trap::trap_run` hardware fault & timeout containment, inside what the
    /// admitting check exercised: a null `HostCtx` and byte operands of at most its
    /// `io_bound` bytes ([`verified_out_cap`]).
    ///
    /// # Safety
    /// The entry and imports must conform to the [`SlotEntryFn`] C ABI and guest
    /// memory/non-unwinding contract.
    pub unsafe fn call_slot_entry(
        &self,
        entry_symbol: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, LinkedError> {
        let addr = self.entry_addr(entry_symbol)?;
        let entry: SlotEntryFn = std::mem::transmute::<usize, SlotEntryFn>(addr);
        let in_ptr = input.as_ptr();
        let in_len = input.len();
        let out_ptr = out_buf.as_mut_ptr();
        let out_cap = verified_out_cap(Some(self.io_bound), in_len, out_buf.len())
            .map_err(LinkedError::InputOverBound)?;

        let trapped = pal::trap::trap_run(timeout_ms, || {
            pal::abi::abi_call(entry, std::ptr::null_mut(), in_ptr, in_len, out_ptr, out_cap)
        })
        .map_err(LinkedError::from)?;
        trapped.map_err(LinkedError::Pal)
    }

    /// The live modules (in link order) and their mapped bytes.
    pub fn module_bytes(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.modules.iter().map(|m| (m.name.as_str(), m.bytes.as_slice()))
    }

    pub fn module_sha256(&self, name: &str) -> Option<&str> {
        self.modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.sha256.as_str())
    }

    pub fn module_base_addr(&self, name: &str) -> Option<usize> {
        self.modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.base_addr)
    }

    pub fn import_table_addr(&self) -> usize {
        self.import_table_base
    }

    /// Resolve a `"module.symbol"` qualified name to its sealed executable address, only
    /// for the entry the admitting check entered the set through.
    pub fn entry_addr(&self, symbol: &str) -> Result<usize, LinkedError> {
        self.ensure_executable()?;
        if symbol != self.entry {
            return Err(LinkedError::Unadmitted(format!(
                "entry `{symbol}` was not exercised; the check entered the set through `{}`",
                self.entry
            )));
        }
        let (mod_name, sym_name) = split_qualified_symbol(symbol)?;
        let module = self
            .modules
            .iter()
            .find(|m| m.name == mod_name)
            .ok_or_else(|| LinkedError::SymbolNotFound(symbol.to_string()))?;
        let offset = module
            .exports
            .get(sym_name)
            .copied()
            .ok_or_else(|| LinkedError::SymbolNotFound(symbol.to_string()))?;
        Ok(module.base_addr + offset)
    }
}

fn split_qualified_symbol(symbol: &str) -> Result<(&str, &str), LinkedError> {
    let Some((m, s)) = symbol.split_once('.') else {
        return Err(LinkedError::SymbolNotFound(format!(
            "`{symbol}` (expected `module.symbol`)"
        )));
    };
    if m.is_empty() || s.is_empty() {
        return Err(LinkedError::SymbolNotFound(symbol.to_string()));
    }
    Ok((m, s))
}

fn parse_toml_key(raw: &str) -> String {
    let key = raw.trim();
    crate::toml::quoted_edges(key).map_or(key, |(_, key)| key).to_owned()
}

fn parse_toml_u64(raw: &str) -> Result<u64, String> {
    let (cleaned, hex) = unsigned_token(raw);
    if hex {
        u64::from_str_radix(&cleaned, 16).map_err(|e| format!("invalid hex `{raw}`: {e}"))
    } else {
        cleaned
            .parse::<u64>()
            .map_err(|e| format!("invalid integer `{raw}`: {e}"))
    }
}

fn parse_toml_usize(raw: &str) -> Result<usize, String> {
    let v = parse_toml_u64(raw)?;
    usize::try_from(v).map_err(|_| format!("integer `{raw}` overflows usize"))
}

fn parse_exports_inline_table(raw: &str) -> Result<BTreeMap<String, usize>, String> {
    let s = raw.trim();
    let items = inline_items(s, '{', '}')
        .ok_or_else(|| format!("expected inline table `{{ ... }}`, got `{s}`"))?;
    let mut map = BTreeMap::new();
    for entry in items {
        let (k, v) = entry
            .split_once('=')
            .ok_or_else(|| format!("expected `symbol = offset`, got `{entry}`"))?;
        map.insert(parse_toml_key(k), parse_toml_usize(v)?);
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consolidation_characterizes_link_manifest_strings() {
        assert_eq!(strip_toml_comment(r##"path = "a\"#b" # comment"##), r##"path = "a\"#b" "##);
        assert_eq!(parse_toml_string(r##""a\"#b\n""##).unwrap(), "a\"#b\n");
        assert_eq!(parse_toml_string(r#"'a\b'"#).unwrap(), r#"a\b"#);
        assert!(parse_toml_string(r#""\u0041""#).is_err());
    }
    use crate::pal::TrapKind;
    use std::sync::Mutex;

    // Serialize fixed-address tests so parallel test threads do not collide on fixed VAs.
    static LINKED_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// A report accepting, for this host, the module set `set` (names and digests in link order).
    fn accepted(set: &[(String, String)], import_table_addr: Option<u64>) -> GateReport {
        GateReport {
            run_id: String::new(),
            admission: Admission::AcceptWithinScope,
            release_authorized: false,
            scope: crate::gate::ScopeInfo {
                target: pal::target_info().mukoz_routine_target.to_string(),
                contract_digest: sha256_hex(b"contract"),
                binding_digest: sha256_hex(b"binding"),
                artifact_digest: composite_digest(set.iter().map(|(n, s)| (n.as_str(), s.as_str())), import_table_addr),
                modules: set.iter().enumerate().map(|(i, (name, digest))| crate::gate::ModuleScopeInfo {
                    name: name.clone(),
                    base: format!("0x{:x}", pal::target_info().default_code_base + i * MODULE_STRIDE),
                    bytes: 0,
                    digest: digest.clone(),
                }).collect(),
                io_bound: 64,
                scalar_range: Some(0..=0xffff),
                entry_symbol: Some("main.run".into()),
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

    /// The report an accepted check of the set `manifest` describes (with `overrides`) gives.
    fn report_for(manifest: &LinkManifest, overrides: &BTreeMap<String, Vec<u8>>) -> GateReport {
        let set: Vec<(String, String)> = manifest.modules.iter().map(|m| (m.name.clone(), match overrides.get(&m.name) {
            Some(bytes) => sha256_hex(bytes),
            None => sha256_hex(&std::fs::read(&m.path).unwrap()),
        })).collect();
        accepted(&set, manifest.import_table_addr)
    }

    fn load_accepted(manifest: &LinkManifest, overrides: &BTreeMap<String, Vec<u8>>) -> Result<LinkedAssembly, LinkedError> {
        LinkedAssembly::load_verified(manifest, overrides, &report_for(manifest, overrides))
    }

    /// The report an accepted check gives for the live set with `module` replaced.
    fn report_with(assembly: &LinkedAssembly, module: &str, bytes: &[u8]) -> GateReport {
        let set: Vec<(String, String)> = assembly.modules.iter().map(|m| {
            (m.name.clone(), if m.name == module { sha256_hex(bytes) } else { m.sha256.clone() })
        }).collect();
        accepted(&set, assembly.import_table_addr)
    }

    /// The import table address `native_main_double_inc` calls through.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    const NATIVE_FIXTURE_IMPORT_TABLE: usize = 0x80_000f_0000;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const NATIVE_FIXTURE_IMPORT_TABLE: usize = 0x000f_0000;

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn native_main_double_inc() -> Vec<u8> {
        // stp x29, x30, [sp, #-16]! ; mov x29, sp
        // movz x16, #0x80, lsl #32  ; movk x16, #0x000f, lsl #16
        // ldr x16, [x16]            ; blr x16
        // add x0, x0, #1            ; ldp x29, x30, [sp], #16 ; ret
        [
            0xa9bf_7bfd_u32,
            0x9100_03fd,
            0xd2c0_1010,
            0xf2a0_01f0,
            0xf940_0210,
            0xd63f_0200,
            0x9100_0400,
            0xa8c1_7bfd,
            0xd65f_03c0,
        ]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn native_transform_x2() -> Vec<u8> {
        // lsl x0, x0, #1 ; ret
        [0xd37f_f800_u32, 0xd65f_03c0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn native_transform_x3() -> Vec<u8> {
        // add x0, x0, x0, lsl #1 ; ret
        [0x8b00_0400_u32, 0xd65f_03c0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn native_transform_ill() -> Vec<u8> {
        // udf #0
        vec![0x00, 0x00, 0x00, 0x00]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn native_main_double_inc() -> Vec<u8> {
        // sub rsp, 8 ; mov eax, 0xf0000 ; call qword ptr [rax] ; add rax, 1 ; add rsp, 8 ; ret
        vec![
            0x48, 0x83, 0xec, 0x08, 0xb8, 0x00, 0x00, 0x0f, 0x00, 0xff, 0x10, 0x48, 0x83, 0xc0,
            0x01, 0x48, 0x83, 0xc4, 0x08, 0xc3,
        ]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn native_transform_x2() -> Vec<u8> {
        // lea rax, [rdi + rdi] ; ret
        vec![0x48, 0x8d, 0x04, 0x3f, 0xc3]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn native_transform_x3() -> Vec<u8> {
        // lea rax, [rdi + rdi*2] ; ret
        vec![0x48, 0x8d, 0x04, 0x7f, 0xc3]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn native_transform_ill() -> Vec<u8> {
        // ud2
        vec![0x0f, 0x0b]
    }

    #[test]
    fn test_parse_link_manifest_reference_linked_pipeline() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let link_path = root.join("slots/linked_pipeline/link.aarch64.toml");
        let manifest = parse_link_manifest(&link_path).expect("parse link.aarch64.toml");

        assert_eq!(manifest.schema, "mukoz.link/1");
        assert_eq!(manifest.modules.len(), 2);
        assert_eq!(manifest.modules[0].name, "main");
        assert_eq!(manifest.modules[0].exports.get("run"), Some(&0));
        assert_eq!(manifest.modules[1].name, "transform");
        assert_eq!(manifest.modules[1].exports.get("apply"), Some(&0));
        assert_eq!(
            manifest.imports.get(&0).map(String::as_str),
            Some("transform.apply")
        );
        assert_eq!(
            manifest.monitors.get("transform.apply"),
            Some(&root.join("slots/linked_pipeline/transform/suite.aarch64.toml"))
        );
    }

    #[test]
    fn load_verified_maps_only_the_module_set_mukoz_accepted() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
        let none = BTreeMap::new();
        let accepted_set = report_for(&manifest, &none);

        // Any other set (a different module, order, or import table) maps nothing.
        let set: Vec<(String, String)> = manifest.modules.iter()
            .map(|m| (m.name.clone(), sha256_hex(&std::fs::read(&m.path).unwrap()))).collect();
        let reversed: Vec<_> = set.iter().map(|(n, _)| n.clone()).zip(set.iter().rev().map(|(_, s)| s.clone())).collect();
        // Another import table on every ISA: the declaration toggled, and another address.
        let toggled = manifest.import_table_addr.xor(Some(DEFAULT_IMPORT_TABLE_ADDR as u64));
        let moved = manifest.import_table_addr.unwrap_or(DEFAULT_IMPORT_TABLE_ADDR as u64) + pal::target_info().page_size as u64;
        for wrong in [accepted(&reversed, manifest.import_table_addr), accepted(&set, toggled), accepted(&set, Some(moved))] {
            assert!(matches!(
                LinkedAssembly::load_verified(&manifest, &none, &wrong),
                Err(LinkedError::Unverified { .. })
            ));
        }
        let assembly = LinkedAssembly::load_verified(&manifest, &none, &accepted_set)
            .expect("accepted set loads");
        assert_eq!(unsafe { assembly.call_u64_1("main.run", 21, 500) }.unwrap(), 43);
        drop(assembly);

        // An in-memory override maps only under the report for the set containing it.
        let overrides = BTreeMap::from([("transform".to_string(), native_transform_x3())]);
        assert!(matches!(
            LinkedAssembly::load_verified(&manifest, &overrides, &accepted_set),
            Err(LinkedError::Unverified { .. })
        ));
        let assembly = LinkedAssembly::load_verified(&manifest, &overrides, &report_for(&manifest, &overrides))
            .expect("verified override loads");
        assert_eq!(unsafe { assembly.call_u64_1("main.run", 21, 500) }.unwrap(), 64);
    }

    #[test]
    fn only_an_accept_for_the_host_target_and_admitted_contract_admits_a_module_set() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
        let none = BTreeMap::new();
        let mut other_target = report_for(&manifest, &none);
        other_target.scope.target = "riscv64/raw/none/none".into();
        let mut hold = report_for(&manifest, &none);
        hold.admission = Admission::Hold;
        for wrong in [&other_target, &hold] {
            assert!(matches!(
                LinkedAssembly::load_verified(&manifest, &none, wrong),
                Err(LinkedError::Unadmitted(_))
            ));
        }

        let mut assembly = load_accepted(&manifest, &none).unwrap();
        let mut swap = report_with(&assembly, "transform", &native_transform_x3());
        swap.scope.target = other_target.scope.target.clone();
        assert!(matches!(
            assembly.hot_swap_module("transform", &native_transform_x3(), &swap),
            Err(LinkedError::Unadmitted(_))
        ));
        let mut other_contract = report_with(&assembly, "transform", &native_transform_x3());
        other_contract.scope.contract_digest = sha256_hex(b"another contract");
        let mut other_binding = report_with(&assembly, "transform", &native_transform_x3());
        other_binding.scope.binding_digest = sha256_hex(b"another binding");
        for wrong in [&other_contract, &other_binding] {
            assert!(matches!(
                assembly.hot_swap_module("transform", &native_transform_x3(), wrong),
                Err(LinkedError::Unadmitted(_))
            ));
        }
        assert_eq!(unsafe { assembly.call_u64_1("main.run", 21, 500) }.unwrap(), 43, "the old set stays mapped");
    }

    #[test]
    fn modules_map_only_at_the_bases_mukoz_verified() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
        let none = BTreeMap::new();
        let mut moved = report_for(&manifest, &none);
        moved.scope.modules[1].base = format!("0x{:x}", pal::target_info().default_code_base + 2 * MODULE_STRIDE);
        let mut missing = report_for(&manifest, &none);
        missing.scope.modules.pop();
        for wrong in [&moved, &missing] {
            assert!(matches!(LinkedAssembly::load_verified(&manifest, &none, wrong), Err(LinkedError::Unadmitted(_))));
        }
        let mut assembly = load_accepted(&manifest, &none).unwrap();
        let mut swap = report_with(&assembly, "transform", &native_transform_x3());
        swap.scope.modules[1].base = moved.scope.modules[1].base.clone();
        assert!(matches!(assembly.hot_swap_module("transform", &native_transform_x3(), &swap), Err(LinkedError::Unadmitted(_))));
        for (i, m) in manifest.modules.iter().enumerate() {
            assert_eq!(assembly.module_base_addr(&m.name), Some(pal::target_info().default_code_base + i * MODULE_STRIDE));
        }
    }

    #[test]
    fn an_unmapped_set_frees_its_addresses_and_maps_again_unchanged() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
        let none = BTreeMap::new();
        let mut first = load_accepted(&manifest, &none).unwrap();
        assert!(matches!(load_accepted(&manifest, &none), Err(LinkedError::Pal(PalError::FixedPlacementFailed { .. }))));
        first.unmap().unwrap();
        assert!(first.is_unmapped());
        assert!(matches!(unsafe { first.call_u64_1("main.run", 21, 100) }, Err(LinkedError::Pal(PalError::NotExecutable))));
        let mut swap_while_unmapped = report_with(&first, "transform", &native_transform_x3());
        assert!(first.hot_swap_module("transform", &native_transform_x3(), &swap_while_unmapped).is_err());

        // Another set verified at the same bases can be mapped meanwhile; the first cannot.
        let overrides = BTreeMap::from([("transform".to_string(), native_transform_x3())]);
        let second = load_accepted(&manifest, &overrides).unwrap();
        assert_eq!(unsafe { second.call_u64_1("main.run", 21, 500) }.unwrap(), 64);
        assert!(first.ensure_mapped().is_err());
        drop(second);
        drop(first);

        let mut first = load_accepted(&manifest, &none).unwrap();
        first.unmap().unwrap();
        first.ensure_mapped().unwrap();
        assert!(!first.is_unmapped());
        assert_eq!(unsafe { first.call_u64_1("main.run", 21, 500) }.unwrap(), 43);
        swap_while_unmapped = report_with(&first, "transform", &native_transform_x3());
        first.hot_swap_module("transform", &native_transform_x3(), &swap_while_unmapped).unwrap();
        assert_eq!(unsafe { first.call_u64_1("main.run", 21, 500) }.unwrap(), 64);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn a_link_file_without_import_table_addr_is_refused_where_mukoz_default_is_unmappable() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("slots/linked_pipeline/link.aarch64.toml")).unwrap();
        manifest.import_table_addr = None;
        assert!(matches!(
            load_accepted(&manifest, &BTreeMap::new()),
            Err(LinkedError::ImportTableUnmappable { addr: DEFAULT_IMPORT_TABLE_ADDR, .. })
        ));
    }

    #[test]
    fn failed_destructive_remap_permanently_rejects_every_entry_path() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = parse_link_manifest(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
        let mut assembly = load_accepted(&manifest, &BTreeMap::new()).unwrap();
        let base = assembly.module_base_addr("transform").unwrap();
        // Occupy the second page: old single-page mapping fits, replacement cannot.
        let _obstacle = CodeRegion::alloc_rw(base + pal::page_size(), pal::page_size()).unwrap();
        let bytes = vec![0; pal::page_size() + 1];
        let digest = report_with(&assembly, "transform", &bytes);
        assert!(assembly.hot_swap_module("transform", &bytes, &digest).is_err());
        assert!(matches!(assembly.entry_addr("main.run"), Err(LinkedError::Pal(PalError::NotExecutable))));
        assert!(matches!(unsafe { assembly.call_u64_1("main.run", 1, 100) }, Err(LinkedError::Pal(PalError::NotExecutable))));
        assert!(matches!(unsafe { assembly.call_slot_entry("main.run", &[], &mut [], 100) }, Err(LinkedError::Pal(PalError::NotExecutable))));
        let digest = report_with(&assembly, "transform", &native_transform_x2());
        assert!(assembly.hot_swap_module("transform", &native_transform_x2(), &digest).is_err(), "unusable assembly cannot be revived");
        assert!(assembly.ensure_mapped().is_err() && assembly.unmap().is_err(), "nor remapped");
    }

    /// `main.ctx` returns its HostCtx argument, `main.cap` its out_cap argument.
    #[cfg(target_arch = "aarch64")]
    fn native_probe() -> Vec<u8> {
        [0xD65F_03C0u32, 0xAA04_03E0, 0xD65F_03C0].iter().flat_map(|w| w.to_le_bytes()).collect()
    }
    #[cfg(target_arch = "x86_64")]
    fn native_probe() -> Vec<u8> {
        vec![0x48, 0x89, 0xF8, 0xC3, 0x4C, 0x89, 0xC0, 0xC3]
    }

    #[test]
    fn slot_entries_run_only_inside_the_operands_the_check_exercised() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = LinkManifest {
            schema: "mukoz.link/1".to_string(),
            import_table_addr: Some(NATIVE_FIXTURE_IMPORT_TABLE as u64),
            modules: vec![LinkModuleSpec {
                name: "main".to_string(),
                path: PathBuf::from("main.bin"),
                exports: BTreeMap::from([("ctx".to_string(), 0), ("cap".to_string(), 4)]),
            }],
            imports: BTreeMap::new(),
            monitors: BTreeMap::new(),
        };
        let overrides = BTreeMap::from([("main".to_string(), native_probe())]);
        let mut report = report_for(&manifest, &overrides);
        report.scope.entry_symbol = Some("main.ctx".into());
        let mut assembly = LinkedAssembly::load_verified(&manifest, &overrides, &report).expect("load");
        let mut out = vec![0u8; 4096];
        // The fixture report exercised byte operands of at most 64 bytes, with x0 = bv64(0).
        assert_eq!(unsafe { assembly.call_slot_entry("main.ctx", &[], &mut out, 500) }.unwrap(), 0);
        // Only the entry a check entered through is callable; a report for another entry
        // moves the binding with it.
        let unexercised = |assembly: &LinkedAssembly, entry: &str| {
            matches!(unsafe { assembly.call_slot_entry(entry, &[], &mut [0u8; 8], 500) }, Err(LinkedError::Unadmitted(_)))
        };
        assert!(unexercised(&assembly, "main.cap"));
        report.scope.entry_symbol = Some("main.cap".into());
        assembly.hot_swap_module("main", &native_probe(), &report).expect("same set, other entry");
        assert!(unexercised(&assembly, "main.ctx"));
        assert_eq!(unsafe { assembly.call_slot_entry("main.cap", &[0; 64], &mut out, 500) }.unwrap(), 64);
        assert!(matches!(
            unsafe { assembly.call_slot_entry("main.cap", &[0; 65], &mut out, 500) },
            Err(LinkedError::InputOverBound(InputOverBound { len: 65, bound: 64 }))
        ));
    }

    #[test]
    fn test_linked_assembly_native_exec_hot_swap_and_trap() {
        let _guard = LINKED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut main_exports = BTreeMap::new();
        main_exports.insert("run".to_string(), 0);
        let mut transform_exports = BTreeMap::new();
        transform_exports.insert("apply".to_string(), 0);

        let mut imports = BTreeMap::new();
        imports.insert(0, "transform.apply".to_string());

        let manifest = LinkManifest {
            schema: "mukoz.link/1".to_string(),
            import_table_addr: Some(NATIVE_FIXTURE_IMPORT_TABLE as u64),
            modules: vec![
                LinkModuleSpec {
                    name: "main".to_string(),
                    path: PathBuf::from("main.bin"),
                    exports: main_exports,
                },
                LinkModuleSpec {
                    name: "transform".to_string(),
                    path: PathBuf::from("transform.bin"),
                    exports: transform_exports,
                },
            ],
            imports,
            monitors: BTreeMap::new(),
        };

        let mut overrides = BTreeMap::new();
        overrides.insert("main".to_string(), native_main_double_inc());
        overrides.insert("transform".to_string(), native_transform_x2());

        let mut assembly =
            load_accepted(&manifest, &overrides).expect("load linked assembly");
        assert_eq!(assembly.import_table_addr(), NATIVE_FIXTURE_IMPORT_TABLE);
        let imports_before = assembly.import_table.as_slice().to_vec();
        assert!(matches!(load_accepted(&manifest, &overrides), Err(LinkedError::Pal(PalError::FixedPlacementFailed { .. }))));

        let main_sha_before = assembly.module_sha256("main").unwrap().to_string();
        let xform_sha_v1 = assembly.module_sha256("transform").unwrap().to_string();

        // 1. Native two-module execution through read-only import table: 2 * 20 + 1 = 41
        let r1 = unsafe { assembly.call_u64_1("main.run", 20, 500) }
            .expect("call main.run v1");
        assert_eq!(r1, 41);

        // 2. A replacement whose resulting set was not verified is refused before any remap.
        let unverified = report_with(&assembly, "transform", &native_transform_x2());
        assert!(matches!(
            assembly.hot_swap_module("transform", &native_transform_x3(), &unverified),
            Err(LinkedError::Unverified { .. })
        ));
        assert_eq!(assembly.module_sha256("transform"), Some(xform_sha_v1.as_str()));
        assert_eq!(unsafe { assembly.call_u64_1("main.run", 20, 500) }.unwrap(), 41);

        // 3. Live per-module hot-swap ONLY `transform` (2*n -> 3*n), leaving `main` untouched!
        let digest = report_with(&assembly, "transform", &native_transform_x3());
        let xform_sha_v2 = assembly
            .hot_swap_module("transform", &native_transform_x3(), &digest)
            .expect("hot_swap_module transform v2");
        assert_ne!(xform_sha_v2, xform_sha_v1);
        assert_eq!(assembly.module_sha256("main"), Some(main_sha_before.as_str()));
        assert_eq!(assembly.import_table.as_slice(), imports_before);
        assert!(!assembly.import_table.is_writable());

        // Now `main.run(20)` computes 3 * 20 + 1 = 61!
        let r2 = unsafe { assembly.call_u64_1("main.run", 20, 500) }
            .expect("call main.run v2");
        assert_eq!(r2, 61);

        // Only the entry the admitting check entered the set through is callable.
        assert!(matches!(
            unsafe { assembly.call_u64_1("transform.apply", 20, 500) },
            Err(LinkedError::Unadmitted(msg)) if msg.contains("main.run")
        ));
        assert!(assembly.entry_addr("transform.apply").is_err());

        // A scalar outside the range the admitting check exercised is refused unrun, and a
        // hot-swap adopts its own report's range (here: none exercised, so nothing runs).
        assert!(matches!(
            unsafe { assembly.call_u64_1("main.run", 0x1_0000, 500) },
            Err(LinkedError::ScalarOutOfRange { arg: 0x1_0000, range: Some(r) }) if r == (0..=0xffff)
        ));
        let mut unexercised = report_with(&assembly, "transform", &native_transform_x3());
        unexercised.scope.scalar_range = None;
        assembly.hot_swap_module("transform", &native_transform_x3(), &unexercised).unwrap();
        assert!(matches!(
            unsafe { assembly.call_u64_1("main.run", 20, 500) },
            Err(LinkedError::ScalarOutOfRange { arg: 20, range: None })
        ));

        // 4. Hot-swap a faulting `transform` (`udf #0` / `ud2`) -> contained cleanly via pal_trap!
        let digest = report_with(&assembly, "transform", &native_transform_ill());
        assembly
            .hot_swap_module("transform", &native_transform_ill(), &digest)
            .expect("hot_swap_module fault");
        let trap_err = unsafe { assembly.call_u64_1("main.run", 20, 500) }
            .expect_err("faulting callee must be trapped");
        assert!(matches!(
            trap_err,
            LinkedError::Trapped(TrapInfo {
                kind: TrapKind::Ill,
                ..
            })
        ));

        // 5. Recover by hot-swapping back to valid v2 -> executes cleanly again!
        let digest = report_with(&assembly, "transform", &native_transform_x3());
        assembly
            .hot_swap_module("transform", &native_transform_x3(), &digest)
            .expect("hot_swap_module recover");
        assert_eq!(unsafe { assembly.call_u64_1("main.run", 10, 500) }.unwrap(), 31);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn test_linked_assembly_rejects_low_import_table_on_macos() {
        let mut exports = BTreeMap::new();
        exports.insert("run".to_string(), 0);
        let manifest = LinkManifest {
            schema: "mukoz.link/1".to_string(),
            import_table_addr: Some(0x000f_0000), // below macOS 4 GiB __PAGEZERO
            modules: vec![LinkModuleSpec {
                name: "main".to_string(),
                path: PathBuf::from("main.bin"),
                exports,
            }],
            imports: BTreeMap::new(),
            monitors: BTreeMap::new(),
        };
        let mut overrides = BTreeMap::new();
        overrides.insert("main".to_string(), native_transform_x2());

        let err = match load_accepted(&manifest, &overrides) {
            Ok(_) => panic!("low import table address must fail on macOS"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            LinkedError::ImportTableUnmappable {
                addr: 0x000f_0000,
                min_addr: 0x80_0000_0000
            }
        ));
    }
}
