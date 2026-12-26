//! Shared pure-`std` utilities for `kervex-native` (SHA-256, JSON, TOML subset,
//! symlink-safe regular file I/O, advisory locks, and overlay layer guards).
//!
//! Zero external crate dependencies.

use kervex_native_spec::PalError;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "macos")]
pub(crate) const NOFOLLOW: i32 = 0x100;
#[cfg(target_os = "linux")]
pub(crate) const NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "macos")]
pub(crate) const NONBLOCK: i32 = 0x4;
#[cfg(target_os = "linux")]
pub(crate) const NONBLOCK: i32 = 0x800;

pub(crate) const GATE_DEPTH: usize = 128;

// ---------------------------------------------------------------------------
// Pure-Rust SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress_block(&mut state, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 9 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    let (tail_blocks, _) = tail[..total_tail].as_chunks::<64>();
    for block in tail_blocks {
        compress_block(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (word, &chunk) in w.iter_mut().zip(word_chunks.iter()) {
        *word = u32::from_be_bytes(chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub(crate) fn normalize_sha256_hex(s: &str) -> &str {
    s.strip_prefix("sha256:").unwrap_or(s)
}

pub(crate) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn sha256_matches(left: &str, right: &str) -> bool {
    let left = normalize_sha256_hex(left);
    left == normalize_sha256_hex(right) && is_valid_sha256_hex(left)
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Symlink-safe regular file I/O, locking, and atomic writes
// ---------------------------------------------------------------------------

pub(crate) fn regular_metadata(file: &File) -> io::Result<std::fs::Metadata> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    Ok(meta)
}

pub(crate) fn open_regular(path: &Path, writable: bool, create: bool) -> io::Result<File> {
    open_regular_options(path, writable, create, false)
}

pub(crate) fn open_append(path: &Path) -> io::Result<File> {
    open_regular_options(path, true, true, true)
}

fn open_regular_options(
    path: &Path,
    writable: bool,
    create: bool,
    append: bool,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .append(append)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)?;
    let metadata = regular_metadata(&file)?;
    if metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} must be a singly linked regular file", path.display()),
        ));
    }
    Ok(file)
}

pub(crate) fn open_regular_read(path: &Path) -> io::Result<(File, std::fs::Metadata)> {
    let file = File::options()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)?;
    let meta = regular_metadata(&file)?;
    Ok((file, meta))
}

pub(crate) fn read_regular_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular_read(path)?.0.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn read_regular_text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    open_regular_read(path)?.0.read_to_string(&mut text)?;
    Ok(text)
}

pub(crate) fn create_new_file(path: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub(crate) fn copy_regular_file(src: &Path, dst: &Path) -> io::Result<u64> {
    let (mut input, metadata) = open_regular_read(src)?;
    let mut output = create_new_file(dst)?;
    let result = io::copy(&mut input, &mut output).and_then(|copied| {
        output.set_permissions(metadata.permissions())?;
        Ok(copied)
    });
    if let Err(err) = result {
        drop(output);
        if let Err(cleanup) = std::fs::remove_file(dst) {
            return Err(io::Error::other(format!(
                "{err}; failed to remove partial copy {}: {cleanup}",
                dst.display()
            )));
        }
        return Err(err);
    }
    result
}

pub(crate) fn random_hex(bytes_len: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes_len];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(hex_encode(&buf))
}

pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()
}

pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<(), PalError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| PalError::Io(e.to_string()))?;
    let name = path
        .file_name()
        .ok_or(PalError::InvalidArgument("atomic_write path has no file name"))?;
    let nonce = random_hex(16).map_err(|e| PalError::Io(e.to_string()))?;
    let tmp = parent.join(format!(".{}.tmp.{nonce}", name.to_string_lossy()));

    let mut file = create_new_file(&tmp).map_err(|e| PalError::Io(e.to_string()))?;
    let write_res = file
        .write_all(data)
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(PalError::Io(err.to_string()));
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PalError::Io(err.to_string()));
    }
    sync_parent_dir(path).map_err(|e| PalError::Io(e.to_string()))?;
    Ok(())
}

pub(crate) fn append_sync_file(file: &mut File, path: &Path, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_parent_dir(path)?;
    Ok(())
}

pub(crate) fn complete_lines_end(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
}

pub(crate) fn read_journal_bytes(file: &mut File) -> io::Result<(Vec<u8>, usize)> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let end = complete_lines_end(&bytes);
    Ok((bytes, end))
}

pub(crate) fn truncate_torn_tail(file: &File, end: usize) -> io::Result<()> {
    file.set_len(end as u64)?;
    file.sync_all()
}

pub(crate) struct FileLock {
    file: File,
    owner_pid: u32,
}

impl FileLock {
    pub(crate) fn acquire(path: &Path, wait: bool) -> io::Result<Self> {
        let file = open_regular(path, true, true)?;
        if wait {
            file.lock()?;
        } else {
            file.try_lock().map_err(|err| match err {
                std::fs::TryLockError::WouldBlock => io::Error::from(io::ErrorKind::WouldBlock),
                std::fs::TryLockError::Error(err) => err,
            })?;
        }
        Ok(Self {
            file,
            owner_pid: std::process::id(),
        })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if std::process::id() == self.owner_pid {
            let _ = self.file.unlock();
        }
    }
}

// ---------------------------------------------------------------------------
// Path resolution and overlay layer validation
// ---------------------------------------------------------------------------

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn resolved_path(path: &Path) -> Result<PathBuf, String> {
    fn resolve(path: &Path) -> Result<PathBuf, String> {
        match path.canonicalize() {
            Ok(real) => Ok(real),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    && path
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                let parent = path.parent().ok_or_else(|| err.to_string())?;
                let name = path
                    .file_name()
                    .ok_or_else(|| format!("non-normalized path: {}", path.display()))?;
                Ok(resolve(parent)?.join(name))
            }
            Err(err) => Err(format!("cannot resolve '{}': {err}", path.display())),
        }
    }
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    resolve(&abs)
}

pub(crate) fn mutation_parent_and_referent(path: &Path) -> Result<[PathBuf; 2], String> {
    let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
    let parent = absolute.parent().unwrap_or(&absolute);
    Ok([resolved_path(parent)?, resolved_path(&absolute)?])
}

pub(crate) fn reject_seed_write(
    seed: &Path,
    target: &Path,
    [parent, referent]: &[PathBuf; 2],
) -> Result<(), String> {
    let [seed_parent, seed_referent] = mutation_parent_and_referent(seed)?;
    let seed_entry = seed.file_name().map(|name| seed_parent.join(name));
    let target_entry = target.file_name().map(|name| parent.join(name));
    for protected in std::iter::once(&seed_referent).chain(seed_entry.as_ref()) {
        let overlaps = |p: &Path| p.starts_with(protected) || protected.starts_with(p);
        if parent.starts_with(protected)
            || overlaps(referent)
            || target_entry.as_deref().is_some_and(overlaps)
        {
            return Err(format!(
                "write target '{}' or its parent overlaps seed '{}'",
                target.display(),
                seed.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn is_twin_state_dir(dir: &Path) -> Result<bool, String> {
    match dir.join("twin_state.json").symlink_metadata() {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(format!(
            "cannot inspect Twin state at '{}': {err}",
            dir.display()
        )),
    }
}

pub(crate) fn reject_twin_write(target: &Path, [parent, referent]: &[PathBuf; 2]) -> Result<(), String> {
    let absolute = std::path::absolute(target).map_err(|e| e.to_string())?;
    for ancestor in absolute
        .ancestors()
        .chain(parent.ancestors())
        .chain(referent.ancestors())
    {
        if is_twin_state_dir(ancestor)? {
            return Err(format!(
                "write target '{}' is inside Twin state directory '{}'",
                target.display(),
                ancestor.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_slot_layers(seed: Option<&Path>, user: &Path) -> Result<(), String> {
    let location = mutation_parent_and_referent(user)?;
    reject_twin_write(user, &location)?;
    let referent = &location[1];
    if referent.exists() && !referent.is_dir() {
        return Err("writable slot layer is not a directory".to_string());
    }
    if let Some(seed) = seed {
        if seed.exists() && !seed.is_dir() {
            return Err("seed slot layer is not a directory".to_string());
        }
        reject_seed_write(seed, user, &location)?;
    }
    Ok(())
}

pub(crate) fn validate_slot_write(
    seed: Option<&Path>,
    user: &Path,
    target: &Path,
) -> Result<(), String> {
    validate_slot_layers(seed, user)?;
    let location = mutation_parent_and_referent(target)?;
    reject_twin_write(target, &location)?;
    let [parent, referent] = &location;
    let user_real = resolved_path(user)?;
    if !referent.starts_with(&user_real) || !parent.starts_with(&user_real) {
        return Err(format!(
            "slot write target or its parent escapes the user layer: {}",
            target.display()
        ));
    }
    if let Some(seed) = seed {
        reject_seed_write(seed, target, &location)?;
    }
    Ok(())
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if !path
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    {
        return false;
    }
    extern "C" {
        fn access(path: *const std::ffi::c_char, mode: i32) -> i32;
    }
    std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .is_ok_and(|name| unsafe { access(name.as_ptr(), 1) == 0 })
}

pub(crate) fn executable_path(candidate: &Path) -> Option<PathBuf> {
    let path = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(candidate)
    };
    is_executable_file(&path).then_some(())?;
    std::path::absolute(path).ok()
}

pub(crate) fn resolve_executable(binary: &Path) -> Option<PathBuf> {
    if binary.as_os_str().as_encoded_bytes().contains(&b'/') {
        executable_path(binary)
    } else {
        let path_env = std::env::var_os("PATH")?;
        std::env::split_paths(&path_env).find_map(|dir| executable_path(&dir.join(binary)))
    }
}

pub(crate) fn discover_binary(name: &str) -> Option<PathBuf> {
    if let Some(found) = resolve_executable(Path::new(name)) {
        return Some(found);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join("bin").join(name);
        if let Some(found) = executable_path(&candidate) {
            return Some(found);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(name);
            if let Some(found) = executable_path(&candidate) {
                return Some(found);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal JSON codec
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_number(&self) -> Option<&str> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        self.as_number()?.parse().ok()
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub(crate) fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Number(n) => out.push_str(n),
            JsonValue::String(s) => write_json_str(s, out),
            JsonValue::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

pub(crate) fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn parse_json(input: &str, max_depth: usize) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
        max_depth,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing byte at offset {}", parser.pos));
    }
    Ok(val)
}

pub(crate) fn parse_json_unsigned(input: &str, max_depth: usize) -> Result<JsonValue, String> {
    let val = parse_json(input, max_depth)?;
    fn check(v: &JsonValue) -> Result<(), &'static str> {
        match v {
            JsonValue::Number(raw) => {
                if raw.starts_with('-') || raw.contains(['.', 'e', 'E']) || raw.parse::<u64>().is_err() {
                    return Err("expected an unsigned integer");
                }
                Ok(())
            }
            JsonValue::Array(items) => {
                for item in items {
                    check(item)?;
                }
                Ok(())
            }
            JsonValue::Object(map) => {
                for item in map.values() {
                    check(item)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    if let Some(obj) = val.as_object() {
        for key in ["seq", "timestamp_ms", "generation", "size_bytes", "fault_addr", "fault_pc", "from_generation", "to_generation"] {
            if let Some(v) = obj.get(key) {
                check(v)?;
            }
        }
        if let Some(v) = obj.get("previous_generation") {
            if !matches!(v, JsonValue::Null) {
                check(v)?;
            }
        }
    }
    Ok(val)
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > self.max_depth {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!(
                "unexpected byte '{}' at offset {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated string escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("missing low surrogate escape".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate value".to_string());
                            }
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode escape".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!("invalid escape '\\{}'", other as char));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} at offset {}",
                    self.pos
                ));
            } else {
                let ch = self.input[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated JSON string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex in \\u{slice}"));
        }
        u16::from_str_radix(slice, 16)
            .inspect(|_| {
                self.pos += 4;
            })
            .map_err(|_| format!("invalid hex in \\u{slice}"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("invalid fraction at offset {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("invalid exponent at offset {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let s = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| "invalid UTF-8 number slice".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal TOML scanner (subset used by mukoz.suite/1, binding, link)
// ---------------------------------------------------------------------------

pub(crate) fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

pub(crate) type Scan<T> = Result<T, &'static str>;

pub(crate) struct TomlAssignment<'a> {
    pub path: Vec<String>,
    pub array_element: Option<usize>,
    pub value: &'a str,
}

pub(crate) fn toml_assignments(text: &str) -> Scan<Vec<TomlAssignment<'_>>> {
    let mut scan = Scanner { text, pos: 0 };
    let (mut table, mut array_element) = (Vec::new(), None);
    let mut active_arrays: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut entries = Vec::new();
    loop {
        scan.trivia();
        if scan.peek().is_none() {
            return Ok(entries);
        }
        if scan.eat(b'[') {
            let array_table = scan.eat(b'[');
            table = scan.key()?;
            scan.require(b']')?;
            if array_table {
                scan.require(b']')?;
                active_arrays.retain(|path, _| !path.starts_with(&table));
                active_arrays.insert(table.clone(), scan.pos);
            }
            array_element = (1..=table.len())
                .rev()
                .find_map(|len| active_arrays.get(&table[..len]).copied());
        } else {
            let mut path = table.clone();
            path.extend(scan.key()?);
            if !keys.insert((array_element, path.clone())) {
                return Err("duplicate key");
            }
            scan.require(b'=')?;
            scan.horizontal();
            let start = scan.pos;
            scan.skip_value()?;
            entries.push(TomlAssignment {
                path,
                array_element,
                value: text[start..scan.pos].trim_end(),
            });
        }
        scan.line_end()?;
    }
}

pub(crate) fn toml_leaf_assignments(text: &str) -> Scan<Vec<TomlAssignment<'_>>> {
    let mut out = Vec::new();
    let mut pending = toml_assignments(text)?;
    pending.reverse();
    while let Some(entry) = pending.pop() {
        if !entry.value.starts_with('{') {
            out.push(entry);
            continue;
        }
        let mut scan = Scanner {
            text: entry.value,
            pos: 1,
        };
        let mut members = Vec::new();
        loop {
            scan.horizontal();
            if members.is_empty() && scan.eat(b'}') {
                break;
            }
            let mut path = entry.path.clone();
            path.extend(scan.key()?);
            scan.require(b'=')?;
            scan.horizontal();
            let start = scan.pos;
            scan.skip_value()?;
            members.push(TomlAssignment {
                path,
                array_element: entry.array_element,
                value: entry.value[start..scan.pos].trim_end(),
            });
            scan.horizontal();
            if !scan.eat(b',') {
                scan.require(b'}')?;
                break;
            }
        }
        if scan.pos != entry.value.len() {
            return Err("unexpected text after TOML inline table");
        }
        pending.extend(members.into_iter().rev());
    }
    Ok(out)
}

pub(crate) fn decode_toml_string(text: &str) -> Scan<String> {
    let mut scan = Scanner { text, pos: 0 };
    let value = scan.string()?;
    if scan.peek().is_some() {
        return Err("trailing tokens after TOML string");
    }
    Ok(value)
}

pub(crate) fn unsigned_token(raw: &str) -> (String, bool) {
    let s = raw.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (hex.to_string(), true)
    } else {
        (s, false)
    }
}

pub(crate) fn inline_items(s: &str, open: char, close: char) -> Option<Vec<&str>> {
    let inner = s.strip_prefix(open)?.strip_suffix(close)?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let mut escape = false;
    let bytes = inner.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if b == b'\\' && q == b'"' {
                escape = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b',' => {
                let item = inner[start..i].trim();
                if !item.is_empty() {
                    items.push(item);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return None;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    Some(items)
}

pub(crate) struct Scanner<'a> {
    pub(crate) text: &'a str,
    pub(crate) pos: usize,
}

impl Scanner<'_> {
    pub(crate) fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    pub(crate) fn eat(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.pos += 1;
        true
    }

    pub(crate) fn require(&mut self, byte: u8) -> Scan<()> {
        self.eat(byte).then_some(()).ok_or("unexpected TOML token")
    }

    pub(crate) fn horizontal(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn comment(&mut self) {
        if self.eat(b'#') {
            while !matches!(self.peek(), None | Some(b'\n')) {
                self.pos += 1;
            }
        }
    }

    pub(crate) fn trivia(&mut self) {
        loop {
            self.horizontal();
            self.comment();
            self.eat(b'\r');
            if !self.eat(b'\n') {
                break;
            }
        }
    }

    pub(crate) fn line_end(&mut self) -> Scan<()> {
        self.horizontal();
        self.comment();
        self.eat(b'\r');
        if self.peek().is_none() || self.eat(b'\n') {
            Ok(())
        } else {
            Err("unexpected text after TOML statement")
        }
    }

    pub(crate) fn key(&mut self) -> Scan<Vec<String>> {
        let mut keys = Vec::new();
        loop {
            self.horizontal();
            let key = if matches!(self.peek(), Some(b'\'' | b'"')) {
                self.string()?
            } else {
                let start = self.pos;
                while self.peek().is_some_and(is_key_byte) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err("expected TOML key");
                }
                self.text[start..self.pos].into()
            };
            keys.push(key);
            self.horizontal();
            if !self.eat(b'.') {
                return Ok(keys);
            }
        }
    }

    pub(crate) fn string(&mut self) -> Scan<String> {
        let quote = self
            .peek()
            .filter(|q| matches!(q, b'\'' | b'"'))
            .ok_or("expected TOML string")?;
        self.pos += 1;
        if self.text.as_bytes()[self.pos..].starts_with(&[quote, quote]) {
            return Err("unsupported multiline TOML string");
        }
        let mut out = String::new();
        let escapes = quote == b'"';
        loop {
            if self.eat(quote) {
                return Ok(out);
            }
            let ch = self
                .text
                .get(self.pos..)
                .and_then(|s| s.chars().next())
                .ok_or("unterminated TOML string")?;
            self.pos += ch.len_utf8();
            if ch == '\\' && escapes {
                let esc = self
                    .text
                    .get(self.pos..)
                    .and_then(|s| s.chars().next())
                    .ok_or("unterminated TOML escape")?;
                self.pos += esc.len_utf8();
                match esc {
                    '"' | '\\' => out.push(esc),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' | 'U' => {
                        let width = if esc == 'u' { 4 } else { 8 };
                        let end = self.pos + width;
                        let hex = self
                            .text
                            .get(self.pos..end)
                            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                            .ok_or("invalid Unicode escape")?;
                        self.pos = end;
                        let decoded = u32::from_str_radix(hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or("invalid Unicode scalar")?;
                        out.push(decoded);
                    }
                    _ => return Err("invalid TOML escape"),
                }
            } else {
                if ch < ' ' && ch != '\t' || ch == '\u{7f}' {
                    return Err("control character in TOML string");
                }
                out.push(ch);
            }
        }
    }

    pub(crate) fn skip_value(&mut self) -> Scan<()> {
        let start = self.pos;
        let mut closing = Vec::new();
        while let Some(byte) = self.peek() {
            match byte {
                b'\'' | b'"' => {
                    self.string()?;
                }
                b'[' | b'{' => {
                    closing.push(if byte == b'[' { b']' } else { b'}' });
                    self.pos += 1;
                }
                b']' | b'}' if !closing.is_empty() => {
                    if closing.pop() != Some(byte) {
                        return Err("unbalanced TOML value");
                    }
                    self.pos += 1;
                }
                b'\n' | b'\r' | b',' | b'}' | b'#' if closing.is_empty() => break,
                b'#' => self.comment(),
                _ => self.pos += 1,
            }
        }
        if self.pos == start || !closing.is_empty() {
            return Err("missing or incomplete TOML value");
        }
        Ok(())
    }
}

pub(crate) fn is_single_path_component(name: &str) -> bool {
    let mut comps = Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(c)), None) if c == OsStr::new(name)
    )
}
