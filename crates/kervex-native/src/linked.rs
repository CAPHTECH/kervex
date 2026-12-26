//! Multi-module `mukoz.link/1` assembly loader & hot-swap implementation (`[QN12]`).

use crate::pal::{
    DefaultCodeRegion, DefaultDataRegion, DefaultExecutableMemory, DefaultTrapDispatcher,
};
use crate::slot::verified_out_cap;
use crate::util::{
    decode_toml_string, normalize_lexical, read_regular_file, read_regular_text, sha256_hex,
    sha256_matches, toml_leaf_assignments, unsigned_token,
};
use kervex_native_spec::{
    Admission, CodeRegionPort, DataRegionPort, ExecutableMemoryPort, GateReport,
    LinkManifest, LinkModuleSpec, LinkedAssemblyPort, LinkedError, PalError, TrapDispatcherPort,
    DEFAULT_IMPORT_TABLE_ADDR, MAX_LINK_MODULES, MAX_MODULE_BYTES, MODULE_STRIDE,
};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

fn parse_u64_token(raw: &str) -> Result<u64, LinkedError> {
    let (cleaned, hex) = unsigned_token(raw);
    if hex {
        u64::from_str_radix(&cleaned, 16)
            .map_err(|e| LinkedError::Parse(format!("invalid hex integer `{raw}`: {e}")))
    } else {
        cleaned
            .parse::<u64>()
            .map_err(|e| LinkedError::Parse(format!("invalid integer `{raw}`: {e}")))
    }
}

fn parse_usize_token(raw: &str) -> Result<usize, LinkedError> {
    let v = parse_u64_token(raw)?;
    usize::try_from(v)
        .map_err(|_| LinkedError::Parse(format!("integer `{raw}` overflows usize")))
}

fn parse_manifest_impl(path: &Path) -> Result<LinkManifest, LinkedError> {
    let text = read_regular_text(path)
        .map_err(|e| LinkedError::Io(format!("failed to read {}: {e}", path.display())))?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let assignments =
        toml_leaf_assignments(&text).map_err(|e| LinkedError::Parse(e.to_string()))?;

    let mut schema = String::new();
    let mut import_table_addr = None;
    let mut modules_by_idx: BTreeMap<usize, LinkModuleSpec> = BTreeMap::new();
    let mut imports = BTreeMap::new();
    let mut monitors = BTreeMap::new();

    for entry in assignments {
        let p: Vec<&str> = entry.path.iter().map(String::as_str).collect();
        match p.as_slice() {
            ["schema"] => {
                schema = decode_toml_string(entry.value)
                    .map_err(|e| LinkedError::Parse(e.to_string()))?;
            }
            ["import_table_addr"] => {
                import_table_addr = Some(parse_u64_token(entry.value)?);
            }
            ["modules", field] => {
                let idx = entry.array_element.ok_or_else(|| {
                    LinkedError::InvalidManifest("modules must use [[modules]] array".into())
                })?;
                let spec = modules_by_idx.entry(idx).or_insert_with(|| LinkModuleSpec {
                    name: String::new(),
                    path: PathBuf::new(),
                    exports: BTreeMap::new(),
                });
                match *field {
                    "name" => {
                        spec.name = decode_toml_string(entry.value)
                            .map_err(|e| LinkedError::Parse(e.to_string()))?;
                    }
                    "path" => {
                        let rel = decode_toml_string(entry.value)
                            .map_err(|e| LinkedError::Parse(e.to_string()))?;
                        spec.path = normalize_lexical(&base_dir.join(rel));
                    }
                    _ => {}
                }
            }
            ["modules", "exports", sym] => {
                let idx = entry.array_element.ok_or_else(|| {
                    LinkedError::InvalidManifest("module exports must be inside [[modules]]".into())
                })?;
                let spec = modules_by_idx.entry(idx).or_insert_with(|| LinkModuleSpec {
                    name: String::new(),
                    path: PathBuf::new(),
                    exports: BTreeMap::new(),
                });
                spec.exports.insert((*sym).to_string(), parse_usize_token(entry.value)?);
            }
            ["imports", slot_key] => {
                let slot_idx: u16 = slot_key.parse().map_err(|e| {
                    LinkedError::InvalidManifest(format!("invalid import slot `{slot_key}`: {e}"))
                })?;
                let target = decode_toml_string(entry.value)
                    .map_err(|e| LinkedError::Parse(e.to_string()))?;
                imports.insert(slot_idx, target);
            }
            ["monitors", name] => {
                let rel = decode_toml_string(entry.value)
                    .map_err(|e| LinkedError::Parse(e.to_string()))?;
                monitors.insert((*name).to_string(), normalize_lexical(&base_dir.join(rel)));
            }
            _ => {}
        }
    }

    if schema != "mukoz.link/1" {
        return Err(LinkedError::InvalidManifest(format!(
            "unsupported schema `{schema}` (expected `mukoz.link/1`)"
        )));
    }
    let modules: Vec<LinkModuleSpec> = modules_by_idx.into_values().collect();
    if modules.is_empty() || modules.len() > MAX_LINK_MODULES {
        return Err(LinkedError::InvalidManifest(format!(
            "module count {} out of range 1..={MAX_LINK_MODULES}",
            modules.len()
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

fn composite_digest(module_bytes: &BTreeMap<String, Vec<u8>>) -> String {
    let mut payload = Vec::new();
    for (name, bytes) in module_bytes {
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        payload.extend_from_slice(bytes);
    }
    sha256_hex(&payload)
}

fn validate_report_admission(
    report: &GateReport,
    host_target: &str,
) -> Result<String, LinkedError> {
    if report.admission != Admission::AcceptWithinScope {
        return Err(LinkedError::Unadmitted(format!(
            "admission is {}, expected ACCEPT_WITHIN_SCOPE",
            report.admission
        )));
    }
    if report.scope.target != host_target {
        return Err(LinkedError::Unadmitted(format!(
            "target {} does not match host target {host_target}",
            report.scope.target
        )));
    }
    report
        .scope
        .entry_symbol
        .clone()
        .ok_or_else(|| LinkedError::Unadmitted("report has no admitted entry_symbol".into()))
}

struct LoadedModule {
    spec: LinkModuleSpec,
    base_addr: usize,
    bytes: Vec<u8>,
    sha256: String,
    region: Option<DefaultCodeRegion>,
}

pub struct LinkedAssembly {
    manifest: Option<LinkManifest>,
    modules: BTreeMap<String, LoadedModule>,
    import_table: Option<DefaultDataRegion>,
    import_table_addr: usize,
    admitted_entry: Option<String>,
    io_bound: Option<usize>,
    scalar_range: Option<RangeInclusive<u64>>,
    contract_digest: String,
    binding_digest: String,
    unmapped: bool,
    disabled: bool,
}

impl Default for LinkedAssembly {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkedAssembly {
    pub fn new() -> Self {
        Self {
            manifest: None,
            modules: BTreeMap::new(),
            import_table: None,
            import_table_addr: 0,
            admitted_entry: None,
            io_bound: None,
            scalar_range: None,
            contract_digest: String::new(),
            binding_digest: String::new(),
            unmapped: true,
            disabled: false,
        }
    }

    fn write_import_table(&mut self) -> Result<(), LinkedError> {
        let Some(manifest) = &self.manifest else {
            return Ok(());
        };
        let mut table_bytes = Vec::new();
        for (slot, target) in &manifest.imports {
            let addr = self.resolve_symbol_raw(target)?;
            let byte_off = usize::from(*slot) * 8;
            if table_bytes.len() < byte_off + 8 {
                table_bytes.resize(byte_off + 8, 0);
            }
            table_bytes[byte_off..byte_off + 8].copy_from_slice(&(addr as u64).to_le_bytes());
        }
        let table = self
            .import_table
            .as_mut()
            .ok_or(LinkedError::Pal(PalError::NotExecutable))?;
        if !table.is_writable() {
            table.unseal_rw()?;
        }
        if !table_bytes.is_empty() {
            table.write(0, &table_bytes)?;
        }
        table.seal_ro()?;
        Ok(())
    }

    fn resolve_symbol_raw(&self, symbol: &str) -> Result<usize, LinkedError> {
        let (mod_name, sym_name) = symbol
            .split_once('.')
            .ok_or_else(|| LinkedError::SymbolNotFound(symbol.to_string()))?;
        let module = self
            .modules
            .get(mod_name)
            .ok_or_else(|| LinkedError::ModuleNotFound(mod_name.to_string()))?;
        let offset = module
            .spec
            .exports
            .get(sym_name)
            .copied()
            .ok_or_else(|| LinkedError::SymbolNotFound(symbol.to_string()))?;
        module
            .base_addr
            .checked_add(offset)
            .ok_or_else(|| LinkedError::SymbolNotFound(symbol.to_string()))
    }
}

impl LinkedAssemblyPort for LinkedAssembly {
    fn parse_manifest(&self, path: &Path) -> Result<LinkManifest, LinkedError> {
        parse_manifest_impl(path)
    }

    fn load_verified(
        &mut self,
        manifest: &LinkManifest,
        module_overrides: &BTreeMap<String, Vec<u8>>,
        report: &GateReport,
    ) -> Result<(), LinkedError> {
        let mem = DefaultExecutableMemory;
        let target = mem.target_info();
        let entry_sym = validate_report_admission(report, target.mukoz_routine_target)?;

        let table_addr = manifest
            .import_table_addr
            .map(|a| a as usize)
            .unwrap_or(DEFAULT_IMPORT_TABLE_ADDR);
        if table_addr < target.min_fixed_addr {
            return Err(LinkedError::ImportTableUnmappable {
                addr: table_addr,
                min_addr: target.min_fixed_addr,
            });
        }

        let mut mod_bytes_map = BTreeMap::new();
        for spec in &manifest.modules {
            let bytes = if let Some(ov) = module_overrides.get(&spec.name) {
                ov.clone()
            } else {
                read_regular_file(&spec.path).map_err(|e| {
                    LinkedError::Io(format!("failed to read {}: {e}", spec.path.display()))
                })?
            };
            if bytes.len() > MAX_MODULE_BYTES {
                return Err(LinkedError::ModuleTooLarge {
                    module: spec.name.clone(),
                    len: bytes.len(),
                    max: MAX_MODULE_BYTES,
                });
            }
            mod_bytes_map.insert(spec.name.clone(), bytes);
        }

        let actual_digest = composite_digest(&mod_bytes_map);
        if !sha256_matches(&actual_digest, &report.scope.artifact_digest) {
            return Err(LinkedError::Unverified {
                expected: report.scope.artifact_digest.clone(),
                actual: actual_digest,
            });
        }

        let _ = self.unmap();
        let mut loaded = BTreeMap::new();
        for (i, spec) in manifest.modules.iter().enumerate() {
            let base_addr = target
                .default_code_base
                .checked_add(i.saturating_mul(MODULE_STRIDE))
                .ok_or_else(|| LinkedError::InvalidManifest("module base address overflow".into()))?;
            let bytes = mod_bytes_map.remove(&spec.name).unwrap_or_default();
            let sha256 = sha256_hex(&bytes);
            loaded.insert(
                spec.name.clone(),
                LoadedModule {
                    spec: spec.clone(),
                    base_addr,
                    bytes,
                    sha256,
                    region: None,
                },
            );
        }

        self.manifest = Some(manifest.clone());
        self.modules = loaded;
        self.import_table_addr = table_addr;
        self.admitted_entry = Some(entry_sym);
        self.io_bound = Some(report.scope.io_bound);
        self.scalar_range = report.scope.scalar_range.clone();
        self.contract_digest = report.scope.contract_digest.clone();
        self.binding_digest = report.scope.binding_digest.clone();
        self.disabled = false;
        self.unmapped = true;

        self.ensure_mapped()
    }

    fn unmap(&mut self) -> Result<(), LinkedError> {
        for module in self.modules.values_mut() {
            if let Some(mut region) = module.region.take() {
                region.free()?;
            }
        }
        if let Some(mut table) = self.import_table.take() {
            table.free()?;
        }
        self.unmapped = true;
        Ok(())
    }

    fn is_unmapped(&self) -> bool {
        self.unmapped || self.disabled
    }

    fn ensure_mapped(&mut self) -> Result<(), LinkedError> {
        if self.disabled {
            return Err(LinkedError::Pal(PalError::NotExecutable));
        }
        if !self.unmapped {
            return Ok(());
        }
        let mem = DefaultExecutableMemory;
        let table = mem.alloc_data_rw(self.import_table_addr, mem.page_size())?;
        self.import_table = Some(table);

        for module in self.modules.values_mut() {
            let mut region = mem.alloc_code_rw(module.base_addr, module.bytes.len().max(1))?;
            if !module.bytes.is_empty() {
                region.write(0, &module.bytes)?;
            }
            region.seal_rx()?;
            module.region = Some(region);
        }
        self.write_import_table()?;
        self.unmapped = false;
        Ok(())
    }

    fn hot_swap_module(
        &mut self,
        module_name: &str,
        new_bytes: &[u8],
        report: &GateReport,
    ) -> Result<String, LinkedError> {
        if self.disabled {
            return Err(LinkedError::Pal(PalError::NotExecutable));
        }
        if new_bytes.len() > MAX_MODULE_BYTES {
            return Err(LinkedError::ModuleTooLarge {
                module: module_name.to_string(),
                len: new_bytes.len(),
                max: MAX_MODULE_BYTES,
            });
        }
        let target = DefaultExecutableMemory.target_info();
        validate_report_admission(report, target.mukoz_routine_target)?;
        if !sha256_matches(&report.scope.contract_digest, &self.contract_digest)
            || !sha256_matches(&report.scope.binding_digest, &self.binding_digest)
        {
            return Err(LinkedError::Unadmitted(
                "hot-swap contract or binding digest does not match loaded assembly".into(),
            ));
        }
        if !self.modules.contains_key(module_name) {
            return Err(LinkedError::ModuleNotFound(module_name.to_string()));
        }
        let new_sha = sha256_hex(new_bytes);
        if let Some(module) = self.modules.get_mut(module_name) {
            if let Some(mut old) = module.region.take() {
                let _ = old.free();
            }
            let mem = DefaultExecutableMemory;
            let mut region = match mem.alloc_code_rw(module.base_addr, new_bytes.len().max(1)) {
                Ok(r) => r,
                Err(e) => {
                    // `[QN12]`: destructive remap failure permanently disables assembly.
                    self.disabled = true;
                    self.unmapped = true;
                    return Err(LinkedError::Pal(e));
                }
            };
            if let Err(e) = region
                .write(0, new_bytes)
                .and_then(|()| region.seal_rx())
            {
                self.disabled = true;
                self.unmapped = true;
                return Err(LinkedError::Pal(e));
            }
            module.bytes = new_bytes.to_vec();
            module.sha256 = new_sha.clone();
            module.region = Some(region);
        }
        Ok(new_sha)
    }

    unsafe fn call_u64_1(
        &self,
        entry_symbol: &str,
        arg0: u64,
        timeout_ms: u64,
    ) -> Result<u64, LinkedError> {
        let addr = self.entry_addr(entry_symbol)?;
        let Some(ref range) = self.scalar_range else {
            return Err(LinkedError::ScalarOutOfRange {
                arg: arg0,
                range: None,
            });
        };
        if !range.contains(&arg0) {
            return Err(LinkedError::ScalarOutOfRange {
                arg: arg0,
                range: Some(range.clone()),
            });
        }
        let func: unsafe extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(u64) -> u64>(addr) };
        let res = unsafe { DefaultTrapDispatcher.trap_run(timeout_ms, || func(arg0)) }?;
        Ok(res)
    }

    unsafe fn call_slot_entry(
        &self,
        entry_symbol: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, LinkedError> {
        let addr = self.entry_addr(entry_symbol)?;
        let out_cap = verified_out_cap(self.io_bound, input.len(), out_buf.len())
            .map_err(LinkedError::InputOverBound)?;
        let func: kervex_native_spec::SlotEntryFn =
            unsafe { std::mem::transmute::<usize, kervex_native_spec::SlotEntryFn>(addr) };
        let in_ptr = input.as_ptr();
        let in_len = input.len();
        let out_ptr = out_buf.as_mut_ptr();
        // `[QN7]`: verified linked entry always receives a null HostCtx.
        let res = unsafe {
            DefaultTrapDispatcher.trap_run(timeout_ms, || {
                func(std::ptr::null_mut(), in_ptr, in_len, out_ptr, out_cap)
            })
        }?;
        Ok(res)
    }

    fn module_sha256(&self, name: &str) -> Option<&str> {
        self.modules.get(name).map(|m| m.sha256.as_str())
    }

    fn module_base_addr(&self, name: &str) -> Option<usize> {
        self.modules.get(name).map(|m| m.base_addr)
    }

    fn import_table_addr(&self) -> usize {
        self.import_table_addr
    }

    fn entry_addr(&self, symbol: &str) -> Result<usize, LinkedError> {
        if self.is_unmapped() {
            return Err(LinkedError::Pal(PalError::NotExecutable));
        }
        if self.admitted_entry.as_deref() != Some(symbol) {
            return Err(LinkedError::Unadmitted(format!(
                "symbol `{symbol}` is not the admitted entry symbol"
            )));
        }
        self.resolve_symbol_raw(symbol)
    }
}

/// Default unit-struct adapter satisfying conformance tests on an unloaded assembly.
pub struct DefaultLinkedAssembly;

impl LinkedAssemblyPort for DefaultLinkedAssembly {
    fn parse_manifest(&self, path: &Path) -> Result<LinkManifest, LinkedError> {
        parse_manifest_impl(path)
    }

    fn load_verified(
        &mut self,
        _manifest: &LinkManifest,
        _module_overrides: &BTreeMap<String, Vec<u8>>,
        report: &GateReport,
    ) -> Result<(), LinkedError> {
        let target = DefaultExecutableMemory.target_info();
        validate_report_admission(report, target.mukoz_routine_target)?;
        Err(LinkedError::Unadmitted(
            "use stateful LinkedAssembly::new() to load verified modules".into(),
        ))
    }

    fn unmap(&mut self) -> Result<(), LinkedError> {
        Ok(())
    }

    fn is_unmapped(&self) -> bool {
        true
    }

    fn ensure_mapped(&mut self) -> Result<(), LinkedError> {
        Err(LinkedError::Pal(PalError::NotExecutable))
    }

    fn hot_swap_module(
        &mut self,
        _module_name: &str,
        _new_bytes: &[u8],
        _report: &GateReport,
    ) -> Result<String, LinkedError> {
        Err(LinkedError::Pal(PalError::NotExecutable))
    }

    unsafe fn call_u64_1(
        &self,
        _entry_symbol: &str,
        _arg0: u64,
        _timeout_ms: u64,
    ) -> Result<u64, LinkedError> {
        Err(LinkedError::Pal(PalError::NotExecutable))
    }

    unsafe fn call_slot_entry(
        &self,
        _entry_symbol: &str,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<i64, LinkedError> {
        Err(LinkedError::Pal(PalError::NotExecutable))
    }

    fn module_sha256(&self, _name: &str) -> Option<&str> {
        None
    }

    fn module_base_addr(&self, _name: &str) -> Option<usize> {
        None
    }

    fn import_table_addr(&self) -> usize {
        0
    }

    fn entry_addr(&self, _symbol: &str) -> Result<usize, LinkedError> {
        Err(LinkedError::Pal(PalError::NotExecutable))
    }
}
