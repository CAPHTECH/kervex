//! Crash-safe append-only Audit & Rollback Journal for Kervex.
//!
//! Responsibilities:
//! - Pure-Rust FIPS 180-4 SHA-256 hashing and hex formatting (zero external deps).
//! - Structured JSONL records for slot staging, activation, hardware traps,
//!   deterministic rollbacks, and `mukoz` verification verdicts.
//! - Confined descriptor-based durable append and atomic slot
//!   manifest snapshots via `pal::fs::atomic_write`.
//! - Startup reload and integrity validation (schema, monotonic sequence numbers,
//!   and SHA-256 hex digest formatting).

use crate::pal::{self, PalError};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const JOURNAL_FILENAME: &str = "audit_journal.jsonl";
const MANIFEST_FILENAME: &str = "slot_manifest.json";

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_APPEND_SYNC: pal::TestHook = pal::TestHook::default();
    pub(crate) static FAIL_APPEND_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "macos")]
pub(crate) const NOFOLLOW: i32 = 0x100;
#[cfg(target_os = "linux")]
pub(crate) const NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "macos")]
pub(crate) const NONBLOCK: i32 = 0x4;
#[cfg(target_os = "linux")]
pub(crate) const NONBLOCK: i32 = 0x800;

/// Open the object once, without following a final link or blocking on a FIFO.
/// Shared mutable state must be a singly linked regular file, not an alias elsewhere.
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
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} must be a singly linked regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Sync an admitted O_APPEND descriptor without reopening the validated pathname.
pub(crate) fn append_sync_file(file: &mut File, path: &Path, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    #[cfg(test)]
    BEFORE_APPEND_SYNC.with(|hook| hook.run());
    #[cfg(test)]
    if FAIL_APPEND_SYNC.with(|flag| flag.replace(false)) {
        return Err(io::Error::other("injected append sync failure after write"));
    }
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Advisory process lock. Keep the file descriptor alive for the entire transaction.
/// Lock files are never unlinked: doing so would create independent lock domains.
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
        Ok(Self { file, owner_pid: std::process::id() })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // CLOEXEC does not prevent fork inheritance. Release the lease when
        // this guard ends even if a child temporarily holds the description.
        if std::process::id() == self.owner_pid {
            let _ = self.file.unlock();
        }
    }
}

pub(crate) fn random_hex() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex_encode(&bytes))
}

/// Private, unpredictable temporary storage, shared by boot and verification paths.
pub(crate) struct PrivateDir(pub(crate) PathBuf);
impl PrivateDir {
    pub(crate) fn new(parent: &Path, prefix: &str) -> io::Result<Self> {
        let path = parent.join(format!(".{prefix}-{}", random_hex()?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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

/// Compute the 32-byte SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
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

/// Encode raw bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute the 64-character lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Strip an optional `"sha256:"` prefix from a hex digest string.
pub fn normalize_sha256_hex(s: &str) -> &str {
    s.strip_prefix("sha256:").unwrap_or(s)
}

/// Return `true` iff `s` is a valid 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Current Unix timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Journal Data Model & Errors
// ---------------------------------------------------------------------------

/// Errors returned while opening, validating, or appending to the Audit Journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Pal(PalError),
    Io(String),
    UnterminatedTail {
        line: usize,
    },
    InvalidFormat {
        line: usize,
        detail: String,
    },
    SequenceMismatch {
        line: usize,
        expected: u64,
        found: u64,
    },
    InvalidDigest {
        line: usize,
        field: &'static str,
        value: String,
    },
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::Pal(err) => write!(f, "PAL error: {err}"),
            JournalError::Io(msg) => write!(f, "journal I/O error: {msg}"),
            JournalError::UnterminatedTail { line } => write!(f, "unterminated journal tail at line {line}; read-only inspection did not repair it"),
            JournalError::InvalidFormat { line, detail } => {
                write!(f, "corrupt complete journal record at line {line} (possible tampering): {detail}")
            }
            JournalError::SequenceMismatch {
                line,
                expected,
                found,
            } => write!(
                f,
                "corrupt complete journal sequence at line {line} (possible tampering): expected {expected}, found {found}"
            ),
            JournalError::InvalidDigest { line, field, value } => write!(
                f,
                "corrupt complete journal digest for '{field}' at line {line} (possible tampering): '{value}'"
            ),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<PalError> for JournalError {
    fn from(err: PalError) -> Self {
        JournalError::Pal(err)
    }
}

impl From<std::io::Error> for JournalError {
    fn from(err: std::io::Error) -> Self {
        JournalError::Io(err.to_string())
    }
}

/// Structured lifecycle events persisted in the append-only Audit & Rollback Journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEvent {
    /// Start a new in-memory lifetime for this slot name at baseline generation 0.
    SlotRegistered { slot_id: String },
    SlotStaged {
        slot_id: String,
        generation: u64,
        artifact_sha256: String,
        size_bytes: usize,
        description: String,
    },
    SlotActivated {
        slot_id: String,
        generation: u64,
        previous_generation: Option<u64>,
        artifact_sha256: String,
    },
    SlotTrapFault {
        slot_id: String,
        generation: u64,
        trap_kind: String,
        fault_addr: u64,
        fault_pc: u64,
    },
    SlotRolledBack {
        slot_id: String,
        from_generation: u64,
        to_generation: u64,
        reason: String,
    },
    VerificationRecorded {
        slot_id: String,
        artifact_sha256: String,
        contract_digest: Option<String>,
        binding_digest: Option<String>,
        suite_digest: Option<String>,
        target: Option<String>,
        admission: String,
        run_id: String,
        limitations: Vec<String>,
        notes: String,
    },
}

impl JournalEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            JournalEvent::SlotRegistered { .. } => "SlotRegistered",
            JournalEvent::SlotStaged { .. } => "SlotStaged",
            JournalEvent::SlotActivated { .. } => "SlotActivated",
            JournalEvent::SlotTrapFault { .. } => "SlotTrapFault",
            JournalEvent::SlotRolledBack { .. } => "SlotRolledBack",
            JournalEvent::VerificationRecorded { .. } => "VerificationRecorded",
        }
    }

    pub fn slot_id(&self) -> &str {
        match self {
            JournalEvent::SlotRegistered { slot_id }
            | JournalEvent::SlotStaged { slot_id, .. }
            | JournalEvent::SlotActivated { slot_id, .. }
            | JournalEvent::SlotTrapFault { slot_id, .. }
            | JournalEvent::SlotRolledBack { slot_id, .. }
            | JournalEvent::VerificationRecorded { slot_id, .. } => slot_id.as_str(),
        }
    }

    fn validate_digests(&self, line: usize) -> Result<(), JournalError> {
        match self {
            JournalEvent::SlotStaged {
                artifact_sha256, ..
            }
            | JournalEvent::SlotActivated {
                artifact_sha256, ..
            }
            | JournalEvent::VerificationRecorded {
                artifact_sha256, ..
            } => {
                if !is_valid_sha256_hex(artifact_sha256) {
                    return Err(JournalError::InvalidDigest {
                        line,
                        field: "artifact_sha256",
                        value: artifact_sha256.clone(),
                    });
                }
            }
            JournalEvent::SlotRegistered { .. }
            | JournalEvent::SlotTrapFault { .. }
            | JournalEvent::SlotRolledBack { .. } => {}
        }
        Ok(())
    }
}

/// Single numbered, timestamped Audit Journal entry stored as one JSONL line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: JournalEvent,
}

impl JournalRecord {
    /// Serialize into a compact single-line JSON representation (no trailing newline).
    pub fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"seq\":");
        out.push_str(&self.seq.to_string());
        out.push_str(",\"timestamp_ms\":");
        out.push_str(&self.timestamp_ms.to_string());
        out.push_str(",\"kind\":");
        write_json_str(self.event.kind(), &mut out);

        match &self.event {
            JournalEvent::SlotRegistered { slot_id } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
            }
            JournalEvent::SlotStaged {
                slot_id,
                generation,
                artifact_sha256,
                size_bytes,
                description,
            } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"artifact_sha256\":");
                write_json_str(artifact_sha256, &mut out);
                out.push_str(",\"size_bytes\":");
                out.push_str(&size_bytes.to_string());
                out.push_str(",\"description\":");
                write_json_str(description, &mut out);
            }
            JournalEvent::SlotActivated {
                slot_id,
                generation,
                previous_generation,
                artifact_sha256,
            } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"previous_generation\":");
                match previous_generation {
                    Some(prev) => out.push_str(&prev.to_string()),
                    None => out.push_str("null"),
                }
                out.push_str(",\"artifact_sha256\":");
                write_json_str(artifact_sha256, &mut out);
            }
            JournalEvent::SlotTrapFault {
                slot_id,
                generation,
                trap_kind,
                fault_addr,
                fault_pc,
            } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"trap_kind\":");
                write_json_str(trap_kind, &mut out);
                out.push_str(",\"fault_addr\":");
                out.push_str(&fault_addr.to_string());
                out.push_str(",\"fault_pc\":");
                out.push_str(&fault_pc.to_string());
            }
            JournalEvent::SlotRolledBack {
                slot_id,
                from_generation,
                to_generation,
                reason,
            } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
                out.push_str(",\"from_generation\":");
                out.push_str(&from_generation.to_string());
                out.push_str(",\"to_generation\":");
                out.push_str(&to_generation.to_string());
                out.push_str(",\"reason\":");
                write_json_str(reason, &mut out);
            }
            JournalEvent::VerificationRecorded {
                slot_id,
                artifact_sha256,
                contract_digest,
                binding_digest,
                suite_digest,
                target,
                admission,
                run_id,
                limitations,
                notes,
            } => {
                out.push_str(",\"slot_id\":");
                write_json_str(slot_id, &mut out);
                out.push_str(",\"artifact_sha256\":");
                write_json_str(artifact_sha256, &mut out);
                out.push_str(",\"contract_digest\":");
                write_opt_json_str(contract_digest.as_deref(), &mut out);
                out.push_str(",\"binding_digest\":");
                write_opt_json_str(binding_digest.as_deref(), &mut out);
                out.push_str(",\"suite_digest\":");
                write_opt_json_str(suite_digest.as_deref(), &mut out);
                out.push_str(",\"target\":");
                write_opt_json_str(target.as_deref(), &mut out);
                out.push_str(",\"admission\":");
                write_json_str(admission, &mut out);
                out.push_str(",\"run_id\":");
                write_json_str(run_id, &mut out);
                out.push_str(",\"limitations\":[");
                for (i, lim) in limitations.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(lim, &mut out);
                }
                out.push(']');
                out.push_str(",\"notes\":");
                write_json_str(notes, &mut out);
            }
        }

        out.push('}');
        out
    }

    /// Parse and validate a single JSONL record line.
    pub fn from_json_line(line_no: usize, line: &str) -> Result<Self, JournalError> {
        let value = parse_json(line).map_err(|detail| JournalError::InvalidFormat {
            line: line_no,
            detail,
        })?;
        let obj = value
            .as_object()
            .ok_or_else(|| JournalError::InvalidFormat {
                line: line_no,
                detail: "record must be a JSON object".to_string(),
            })?;

        let seq = req_u64(obj, "seq", line_no)?;
        let timestamp_ms = req_u64(obj, "timestamp_ms", line_no)?;
        let kind = req_str(obj, "kind", line_no)?;

        let event = match kind {
            "SlotRegistered" => JournalEvent::SlotRegistered {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
            },
            "SlotStaged" => JournalEvent::SlotStaged {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                generation: req_u64(obj, "generation", line_no)?,
                artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
                size_bytes: req_usize(obj, "size_bytes", line_no)?,
                description: req_str(obj, "description", line_no)?.to_string(),
            },
            "SlotActivated" => JournalEvent::SlotActivated {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                generation: req_u64(obj, "generation", line_no)?,
                previous_generation: opt_u64(obj, "previous_generation", line_no)?,
                artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
            },
            "SlotTrapFault" => JournalEvent::SlotTrapFault {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                generation: req_u64(obj, "generation", line_no)?,
                trap_kind: req_str(obj, "trap_kind", line_no)?.to_string(),
                fault_addr: req_u64(obj, "fault_addr", line_no)?,
                fault_pc: req_u64(obj, "fault_pc", line_no)?,
            },
            "SlotRolledBack" => JournalEvent::SlotRolledBack {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                from_generation: req_u64(obj, "from_generation", line_no)?,
                to_generation: req_u64(obj, "to_generation", line_no)?,
                reason: req_str(obj, "reason", line_no)?.to_string(),
            },
            "VerificationRecorded" => {
                let admission = match obj.get("admission").and_then(JsonValue::as_str) {
                    Some(s) => s.to_string(),
                    None => req_str(obj, "verdict", line_no)?.to_string(),
                };
                JournalEvent::VerificationRecorded {
                    slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                    artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
                    contract_digest: opt_str(obj, "contract_digest", line_no)?,
                    binding_digest: opt_str(obj, "binding_digest", line_no)?,
                    suite_digest: opt_str(obj, "suite_digest", line_no)?,
                    target: opt_str(obj, "target", line_no)?,
                    admission,
                    run_id: req_str(obj, "run_id", line_no)?.to_string(),
                    limitations: opt_str_vec(obj, "limitations", line_no)?,
                    notes: req_str(obj, "notes", line_no)?.to_string(),
                }
            }
            other => {
                return Err(JournalError::InvalidFormat {
                    line: line_no,
                    detail: format!("unknown journal event kind '{other}'"),
                });
            }
        };

        event.validate_digests(line_no)?;

        Ok(JournalRecord {
            seq,
            timestamp_ms,
            event,
        })
    }
}

/// Snapshot of a single peripheral slot persisted atomically via `pal::fs::atomic_write`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotManifestEntry {
    pub slot_id: String,
    pub dispatchable: bool,
    pub active_generation: u64,
    pub fallback_generation: u64,
    pub active_sha256: String,
    pub generation_count: usize,
}

/// Crash-safe manifest snapshot of active and fallback generations for all slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotManifestSnapshot {
    pub updated_at_ms: u64,
    pub target: String,
    pub slots: Vec<SlotManifestEntry>,
}

impl SlotManifestSnapshot {
    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"updated_at_ms\":");
        out.push_str(&self.updated_at_ms.to_string());
        out.push_str(",\"target\":");
        write_json_str(&self.target, &mut out);
        out.push_str(",\"slots\":[");
        for (i, slot) in self.slots.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"slot_id\":");
            write_json_str(&slot.slot_id, &mut out);
            out.push_str(",\"dispatchable\":");
            out.push_str(if slot.dispatchable { "true" } else { "false" });
            out.push_str(",\"active_generation\":");
            out.push_str(&slot.active_generation.to_string());
            out.push_str(",\"fallback_generation\":");
            out.push_str(&slot.fallback_generation.to_string());
            out.push_str(",\"active_sha256\":");
            write_json_str(&slot.active_sha256, &mut out);
            out.push_str(",\"generation_count\":");
            out.push_str(&slot.generation_count.to_string());
            out.push('}');
        }
        out.push_str("]}\n");
        out
    }

    pub fn from_json_str(input: &str) -> Result<Self, JournalError> {
        let val =
            parse_json(input).map_err(|detail| JournalError::InvalidFormat { line: 1, detail })?;
        let obj = val.as_object().ok_or_else(|| JournalError::InvalidFormat {
            line: 1,
            detail: "manifest must be a JSON object".to_string(),
        })?;

        let updated_at_ms = req_u64(obj, "updated_at_ms", 1)?;
        let target = req_str(obj, "target", 1)?.to_string();
        let slots_arr = obj
            .get("slots")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| JournalError::InvalidFormat {
                line: 1,
                detail: "manifest missing 'slots' array".to_string(),
            })?;

        let mut slots = Vec::with_capacity(slots_arr.len());
        for (idx, item) in slots_arr.iter().enumerate() {
            let line = idx + 1;
            let entry = item
                .as_object()
                .ok_or_else(|| JournalError::InvalidFormat {
                    line,
                    detail: "slot manifest entry must be a JSON object".to_string(),
                })?;
            let active_sha256 = req_str(entry, "active_sha256", line)?.to_string();
            if !is_valid_sha256_hex(&active_sha256) {
                return Err(JournalError::InvalidDigest {
                    line,
                    field: "active_sha256",
                    value: active_sha256,
                });
            }
            slots.push(SlotManifestEntry {
                slot_id: req_str(entry, "slot_id", line)?.to_string(),
                dispatchable: match entry.get("dispatchable") {
                    Some(JsonValue::Bool(value)) => *value,
                    _ => {
                        return Err(JournalError::InvalidFormat {
                            line,
                            detail: "slot manifest requires boolean 'dispatchable'".into(),
                        });
                    }
                },
                active_generation: req_u64(entry, "active_generation", line)?,
                fallback_generation: req_u64(entry, "fallback_generation", line)?,
                active_sha256,
                generation_count: req_usize(entry, "generation_count", line)?,
            });
        }

        Ok(SlotManifestSnapshot {
            updated_at_ms,
            target,
            slots,
        })
    }
}

// ---------------------------------------------------------------------------
// AuditJournal
// ---------------------------------------------------------------------------

struct JournalState {
    records: Vec<JournalRecord>,
    next_seq: u64,
}

fn journal_directory(path: &Path, create: bool) -> io::Result<()> {
    if create {
        std::fs::create_dir_all(path)?;
    }
    let spelling: PathBuf = path.components().collect();
    if !std::fs::symlink_metadata(spelling)?.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal directory must not be redirected through a symlink",
        ));
    }
    Ok(())
}

/// Runtime caller holds audit.lock; inspection validates a read-only snapshot without repair.
fn load_journal(file: &mut File, path: &Path, repair: bool) -> Result<JournalState, JournalError> {
    let mut records = Vec::new();
    let mut next_seq = 1;
    {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let end = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let content =
            std::str::from_utf8(&bytes[..end]).map_err(|e| JournalError::InvalidFormat {
                line: 1,
                detail: e.to_string(),
            })?;
        for (idx, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record = JournalRecord::from_json_line(idx + 1, line.trim())?;
            if record.seq != next_seq {
                return Err(JournalError::SequenceMismatch {
                    line: idx + 1,
                    expected: next_seq,
                    found: record.seq,
                });
            }
            next_seq = next_seq.saturating_add(1);
            records.push(record);
        }
        if end != bytes.len() {
            if !repair {
                return Err(JournalError::UnterminatedTail {
                    line: content.lines().count() + 1,
                });
            }
            file.set_len(end as u64)?;
            file.sync_all()?;
            eprintln!("[kervex-journal] recovered torn final line in {}: truncated at byte {end}, discarded {} bytes", path.display(), bytes.len() - end);
        }
    }
    Ok(JournalState { records, next_seq })
}

/// Crash-safe, thread-safe append-only Audit & Rollback Journal.
pub struct AuditJournal {
    state_dir: PathBuf,
    journal_path: PathBuf,
    manifest_path: PathBuf,
    state: Mutex<JournalState>,
}

impl AuditJournal {
    /// Validate the required read-only journal input without reading or repairing records.
    pub fn validate_inspection_path(state_dir: &Path) -> Result<(), JournalError> {
        journal_directory(state_dir, false)?;
        open_regular(&state_dir.join(JOURNAL_FILENAME), false, false)?;
        Ok(())
    }

    /// Open or create an Audit Journal inside `state_dir`, loading and validating
    /// any existing JSONL records from disk.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, JournalError> {
        let state_dir = state_dir.as_ref().to_path_buf();
        journal_directory(&state_dir, true)?;

        let journal_path = state_dir.join(JOURNAL_FILENAME);
        let manifest_path = state_dir.join(MANIFEST_FILENAME);

        let _lock = FileLock::acquire(&state_dir.join("audit.lock"), true)?;
        let mut file = open_append(&journal_path)?;
        let state = load_journal(&mut file, &journal_path, true)?;
        File::open(&state_dir)?.sync_all()?;

        Ok(Self {
            state_dir,
            journal_path,
            manifest_path,
            state: Mutex::new(state),
        })
    }

    /// Read-only evidence snapshot: no lock creation, directory creation or repair.
    pub fn reload(state_dir: impl AsRef<Path>) -> Result<Self, JournalError> {
        let state_dir = state_dir.as_ref().to_path_buf();
        journal_directory(&state_dir, false)?;
        let journal_path = state_dir.join(JOURNAL_FILENAME);
        let mut file = open_regular(&journal_path, false, false)?;
        let state = load_journal(&mut file, &journal_path, false)?;
        Ok(Self {
            manifest_path: state_dir.join(MANIFEST_FILENAME),
            state_dir,
            journal_path,
            state: Mutex::new(state),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Validate, repair and append through the same locked, confined descriptor.
    pub fn append(&self, event: JournalEvent) -> Result<JournalRecord, JournalError> {
        self.append_at_allocation(event, |_| {})
    }

    fn append_at_allocation(
        &self,
        event: JournalEvent,
        allocated: impl FnOnce(u64),
    ) -> Result<JournalRecord, JournalError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        journal_directory(&self.state_dir, false)?;
        let _lock = FileLock::acquire(&self.state_dir.join("audit.lock"), true)?;
        let mut file = open_append(&self.journal_path)?;
        *guard = load_journal(&mut file, &self.journal_path, true)?;
        let seq = guard.next_seq;
        event.validate_digests(seq as usize)?;
        allocated(seq);

        let record = JournalRecord {
            seq,
            timestamp_ms: now_unix_ms(),
            event,
        };
        let mut line = record.to_json_line();
        line.push('\n');

        append_sync_file(&mut file, &self.journal_path, line.as_bytes())?;

        guard.next_seq = seq.saturating_add(1);
        guard.records.push(record.clone());
        Ok(record)
    }

    /// Return a snapshot of all validated journal records in sequence order.
    pub fn records(&self) -> Vec<JournalRecord> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.records.clone()
    }

    /// Return all journal records targeting `slot_id`.
    pub fn records_for_slot(&self, slot_id: &str) -> Vec<JournalRecord> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .records
            .iter()
            .filter(|rec| rec.event.slot_id() == slot_id)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn last_seq(&self) -> u64 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.next_seq.saturating_sub(1)
    }

    /// Atomically persist a manifest snapshot via `pal::fs::atomic_write`.
    pub fn save_manifest(&self, snapshot: &SlotManifestSnapshot) -> Result<(), JournalError> {
        journal_directory(&self.state_dir, false)?;
        for slot in &snapshot.slots {
            if !is_valid_sha256_hex(&slot.active_sha256) {
                return Err(JournalError::InvalidDigest {
                    line: 1,
                    field: "active_sha256",
                    value: slot.active_sha256.clone(),
                });
            }
        }
        let encoded = snapshot.to_json_string();
        pal::fs::atomic_write(&self.manifest_path, encoded.as_bytes())?;
        Ok(())
    }

    /// Load and validate the persisted manifest snapshot, if present.
    pub fn load_manifest(&self) -> Result<Option<SlotManifestSnapshot>, JournalError> {
        journal_directory(&self.state_dir, false)?;
        if !self.manifest_path.exists() {
            return Ok(None);
        }
        let mut content = String::new();
        open_regular(&self.manifest_path, false, false)?.read_to_string(&mut content)?;
        SlotManifestSnapshot::from_json_str(&content).map(Some)
    }
}

// ---------------------------------------------------------------------------
// Minimal Self-Contained RFC 8259 JSON Codec (Zero External Crates)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    Int(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::UInt(u) => Some(*u),
            JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<&'a str, JournalError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| JournalError::InvalidFormat {
            line,
            detail: format!("missing or non-string field '{key}'"),
        })
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str, line: usize) -> Result<u64, JournalError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| JournalError::InvalidFormat {
            line,
            detail: format!("missing or non-u64 field '{key}'"),
        })
}

fn opt_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<u64>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| JournalError::InvalidFormat {
                line,
                detail: format!("field '{key}' must be u64 or null"),
            }),
    }
}

fn opt_str(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<String>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            v.as_str()
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| JournalError::InvalidFormat {
                    line,
                    detail: format!("field '{key}' must be string or null"),
                })
        }
    }
}

fn opt_str_vec(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Vec<String>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| JournalError::InvalidFormat {
                    line,
                    detail: format!("field '{key}' must contain only strings"),
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(JournalError::InvalidFormat {
            line,
            detail: format!("field '{key}' must be an array of strings"),
        }),
    }
}

fn write_opt_json_str(s: Option<&str>, out: &mut String) {
    match s {
        Some(val) => write_json_str(val, out),
        None => out.push_str("null"),
    }
}

fn req_usize(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<usize, JournalError> {
    let v = req_u64(obj, key, line)?;
    usize::try_from(v).map_err(|_| JournalError::InvalidFormat {
        line,
        detail: format!("field '{key}' overflows usize"),
    })
}

fn write_json_str(s: &str, out: &mut String) {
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

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(val)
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at offset {}, found '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!(
                "unexpected EOF while expecting '{}'",
                expected as char
            )),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!(
                "unexpected byte '{}' at offset {}",
                b as char, self.pos
            )),
            None => Err("unexpected EOF".to_string()),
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(format!("expected ',' or '}}' at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(format!("expected ',' or ']' at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("invalid number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        if negative {
            raw.parse::<i64>()
                .map(JsonValue::Int)
                .map_err(|e| format!("invalid signed integer '{raw}': {e}"))
        } else {
            raw.parse::<u64>()
                .map(JsonValue::UInt)
                .map_err(|e| format!("invalid unsigned integer '{raw}': {e}"))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated escape sequence".to_string())?;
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
                                // UTF-16 surrogate pair
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("missing low surrogate in \\u escape".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in \\u escape".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid Unicode scalar".to_string())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid Unicode scalar".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("unknown escape '\\{}'", other as char));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} in string"));
                }
                _ => {
                    // Decode full UTF-8 character safely from remaining slice
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in string".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected EOF in string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\u escape".to_string())?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("invalid hex escape '\\u{hex}'"))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-journal-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block input (> 64 bytes)
        let repeated = vec![b'a'; 1000];
        assert_eq!(
            sha256_hex(&repeated),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn test_journal_append_reload_and_manifest() {
        let dir = temp_dir("roundtrip");
        let journal = AuditJournal::open(&dir).expect("open journal");
        assert!(journal.is_empty());

        let d1 = sha256_hex(b"gen-1-bytes");
        let d2 = sha256_hex(b"gen-2-bytes");

        journal
            .append(JournalEvent::VerificationRecorded {
                slot_id: "slot.demo".to_string(),
                artifact_sha256: d1.clone(),
                contract_digest: Some(sha256_hex(b"contract")),
                binding_digest: Some(sha256_hex(b"binding")),
                suite_digest: Some(sha256_hex(b"suite")),
                target: Some(pal::target_info().mukoz_routine_target.to_string()),
                admission: "ACCEPT_WITHIN_SCOPE".to_string(),
                run_id: "run-001".to_string(),
                limitations: vec!["enumerated_cases_only".to_string()],
                notes: "emulated check passed\n\"quoted\" ok".to_string(),
            })
            .expect("append verification");
        journal
            .append(JournalEvent::SlotStaged {
                slot_id: "slot.demo".to_string(),
                generation: 1,
                artifact_sha256: d1.clone(),
                size_bytes: 32,
                description: "gen 1".to_string(),
            })
            .expect("append staged");
        journal
            .append(JournalEvent::SlotActivated {
                slot_id: "slot.demo".to_string(),
                generation: 1,
                previous_generation: Some(0),
                artifact_sha256: d1.clone(),
            })
            .expect("append activated");
        journal
            .append(JournalEvent::SlotTrapFault {
                slot_id: "slot.demo".to_string(),
                generation: 2,
                trap_kind: "SIGILL".to_string(),
                fault_addr: 0xdead_beef,
                fault_pc: 0x80_0010_0000,
            })
            .expect("append fault");
        journal
            .append(JournalEvent::SlotRolledBack {
                slot_id: "slot.demo".to_string(),
                from_generation: 2,
                to_generation: 1,
                reason: "caught SIGILL".to_string(),
            })
            .expect("append rollback");

        let manifest = SlotManifestSnapshot {
            updated_at_ms: now_unix_ms(),
            target: pal::target_info().pal_id.to_string(),
            slots: vec![SlotManifestEntry {
                dispatchable: true,
                slot_id: "slot.demo".to_string(),
                active_generation: 1,
                fallback_generation: 0,
                active_sha256: d2.clone(),
                generation_count: 3,
            }],
        };
        journal.save_manifest(&manifest).expect("save manifest");

        // Reload from disk and verify exact equality
        let reloaded = AuditJournal::reload(&dir).expect("reload journal");
        assert_eq!(reloaded.len(), 5);
        assert_eq!(reloaded.last_seq(), 5);
        assert_eq!(reloaded.records(), journal.records());
        assert_eq!(reloaded.records_for_slot("slot.demo").len(), 5);

        let loaded_manifest = reloaded
            .load_manifest()
            .expect("load manifest")
            .expect("manifest exists");
        assert_eq!(loaded_manifest, manifest);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_journal_rejects_corrupt_sequence_and_digest() {
        let dir = temp_dir("corrupt");
        let path = dir.join(JOURNAL_FILENAME);

        // Bad sequence number
        let bad_seq = "{\"seq\":2,\"timestamp_ms\":1,\"kind\":\"SlotRolledBack\",\"slot_id\":\"s\",\"from_generation\":2,\"to_generation\":1,\"reason\":\"x\"}\n";
        std::fs::write(&path, bad_seq).expect("write bad seq");
        assert!(matches!(
            AuditJournal::open(&dir),
            Err(JournalError::SequenceMismatch {
                line: 1,
                expected: 1,
                found: 2
            })
        ));

        // Bad SHA-256 digest
        let bad_digest = "{\"seq\":1,\"timestamp_ms\":1,\"kind\":\"SlotStaged\",\"slot_id\":\"s\",\"generation\":1,\"artifact_sha256\":\"not-a-sha256\",\"size_bytes\":4,\"description\":\"bad\"}\n";
        std::fs::write(&path, bad_digest).expect("write bad digest");
        assert!(matches!(
            AuditJournal::open(&dir),
            Err(JournalError::InvalidDigest { line: 1, .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn tail_repair_uses_validated_descriptor_after_path_replacement() {
        let dir = temp_dir("descriptor-repair");
        let path = dir.join(JOURNAL_FILENAME);
        let moved = dir.join("original");
        let sentinel = dir.join("sentinel");
        let journal = AuditJournal::open(&dir).unwrap();
        journal
            .append(JournalEvent::SlotRolledBack {
                slot_id: "s".into(),
                from_generation: 2,
                to_generation: 1,
                reason: "test".into(),
            })
            .unwrap();
        let prefix = std::fs::read(&path).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"torn")
            .unwrap();
        let mut file = open_regular(&path, true, false).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&sentinel, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&sentinel, &path).unwrap();
        load_journal(&mut file, &path, true).unwrap();
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated");
        assert_eq!(std::fs::read(&moved).unwrap(), prefix);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sequence_allocation_holds_the_process_lock() {
        let dir = temp_dir("allocation-lock");
        let journal = AuditJournal::open(&dir).unwrap();
        journal.append_at_allocation(JournalEvent::SlotRolledBack { slot_id: "s".into(), from_generation: 2, to_generation: 1, reason: "test".into() }, |seq| {
            assert_eq!(seq, 1);
            assert!(matches!(FileLock::acquire(&dir.join("audit.lock"), false), Err(err) if err.kind() == io::ErrorKind::WouldBlock), "allocation must exclude an independent appender");
        }).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lock_guard_releases_lease_while_fork_child_holds_cloexec_copy() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        if !pal::probe_child("journal::tests::lock_guard_releases_lease_while_fork_child_holds_cloexec_copy", |_| None) {
            return;
        }
        unsafe extern "C" {
            fn fcntl(fd: i32, operation: i32, ...) -> i32;
            fn fork() -> i32;
            fn read(fd: i32, buf: *mut std::ffi::c_void, len: usize) -> isize;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }
        let dir = temp_dir("fork-lock-lease");
        let path = dir.join("supervisor.lock");
        let owner = FileLock::acquire(&path, false).unwrap();
        let fd_flags = unsafe { fcntl(owner.file.as_raw_fd(), 1) }; // F_GETFD
        assert!(fd_flags >= 0 && fd_flags & 1 != 0, "lease must be CLOEXEC");
        let (mut parent, child) = UnixStream::pair().unwrap();
        let child_fd = child.as_raw_fd();
        let pid = unsafe { fork() };
        if pid == 0 {
            // Hold the inherited file description until the parent tries reacquisition.
            // The child uses only async-signal-safe calls and does not run Rust drops.
            let mut release = 0u8;
            unsafe { _exit(if read(child_fd, (&mut release as *mut u8).cast(), 1) == 1 && release == 1 { 0 } else { 1 }) }
        }
        assert!(pid > 0);
        drop(child);
        let held = FileLock::acquire(&path, false);
        drop(owner);
        let acquired = FileLock::acquire(&path, false);
        let released = parent.write_all(&[1]);
        let mut status = 0;
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        released.unwrap();
        assert_eq!(status, 0);
        assert!(matches!(held, Err(ref err) if err.kind() == io::ErrorKind::WouldBlock));
        assert!(acquired.is_ok(), "the inherited copy outlived the lease's owner");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fork_child_dropping_inherited_guard_cannot_release_parent_lease() {
        if !pal::probe_child("journal::tests::fork_child_dropping_inherited_guard_cannot_release_parent_lease", |_| None) {
            return;
        }
        unsafe extern "C" {
            fn fork() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }
        let dir = temp_dir("fork-lock-owner");
        let path = dir.join("supervisor.lock");
        let owner = FileLock::acquire(&path, false).unwrap();
        let pid = unsafe { fork() };
        if pid == 0 {
            // Exercise the actual Rust destructor, then exit without unwinding other state.
            drop(owner);
            unsafe { _exit(0) }
        }
        assert!(pid > 0);
        let mut status = 0;
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        assert!(matches!(FileLock::acquire(&path, false), Err(ref err) if err.kind() == io::ErrorKind::WouldBlock),
            "child drop unlocked the parent's live guard");
        drop(owner);
        assert!(FileLock::acquire(&path, false).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
