//! POSIX filesystem, advisory locking, clock, randomness, and environment adapters.

use std::ffi::OsString;
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kervex_core_spec::{Clock, CoreOsError, EnvSource, FileMeta, OsErrorKind, RandomSource, SafeFs};

use crate::sys;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Clock, RandomSource, EnvSource
// ---------------------------------------------------------------------------

/// Default wall-clock and monotonic clock adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct PosixClock;

impl Clock for PosixClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let start = START.get_or_init(Instant::now);
        start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    fn sleep_ms(&self, ms: u64) {
        thread::sleep(Duration::from_millis(ms));
    }
}

/// Default cryptographic randomness adapter reading `/dev/urandom`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandomSource;

impl RandomSource for OsRandomSource {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CoreOsError> {
        let mut file = File::open("/dev/urandom")
            .map_err(|e| sys::io_error_to_core_os("open(/dev/urandom)", e))?;
        file.read_exact(out)
            .map_err(|e| sys::io_error_to_core_os("read(/dev/urandom)", e))
    }
}

/// Default process environment adapter backed by `std::env` / `std::process`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdEnvSource;

impl EnvSource for StdEnvSource {
    fn get_var_os(&self, key: &str) -> Option<OsString> {
        std::env::var_os(key)
    }

    fn current_dir(&self) -> Result<PathBuf, CoreOsError> {
        std::env::current_dir().map_err(|e| sys::io_error_to_core_os("current_dir", e))
    }

    fn current_exe(&self) -> Result<PathBuf, CoreOsError> {
        std::env::current_exe().map_err(|e| sys::io_error_to_core_os("current_exe", e))
    }

    fn current_pid(&self) -> u32 {
        std::process::id()
    }
}

// ---------------------------------------------------------------------------
// PosixLockGuard & PosixPrivateDir
// ---------------------------------------------------------------------------

/// Fork-safe advisory file lock guard (never unlinks lock files on drop).
pub struct PosixLockGuard {
    file: File,
    owner_pid: u32,
}

impl Drop for PosixLockGuard {
    fn drop(&mut self) {
        // Release only if the dropping PID matches the acquiring PID so fork
        // children never release a parent's live lease.
        if std::process::id() == self.owner_pid {
            let _ = self.file.unlock();
        }
    }
}

/// Unpredictable `0o700` temporary directory removed on drop.
pub struct PosixPrivateDir(PathBuf);

impl AsRef<Path> for PosixPrivateDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for PosixPrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// PosixSafeFs
// ---------------------------------------------------------------------------

/// Default crash-safe, descriptor-confined POSIX filesystem adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct PosixSafeFs;

fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn open_regular_options(
    path: &Path,
    writable: bool,
    create: bool,
    append: bool,
) -> Result<File, CoreOsError> {
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .append(append)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(sys::NOFOLLOW | sys::NONBLOCK)
        .open(path)
        .map_err(|e| sys::io_error_to_core_os("open_regular", e))?;
    let meta = file
        .metadata()
        .map_err(|e| sys::io_error_to_core_os("fstat", e))?;
    if !meta.is_file() {
        return Err(CoreOsError::new(
            "open_regular",
            OsErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if meta.nlink() != 1 {
        return Err(CoreOsError::new(
            "open_regular",
            OsErrorKind::InvalidData,
            format!("{} must be a singly linked regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Read an external source binary (matching `src/gate/mod.rs::read_regular_file`).
///
/// Opens with `O_NONBLOCK` and verifies `is_file()` without requiring `nlink == 1`,
/// so Cargo-hardlinked executables (`target/debug/kervex`) and symlinked binaries
/// can be installed into Twin slots. Internal Twin state/slot/journal reads always
/// go through `PosixSafeFs::read_regular_file` (`O_NOFOLLOW | O_NONBLOCK | nlink == 1`).
pub fn read_source_binary(path: &Path) -> Result<Vec<u8>, CoreOsError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(sys::NONBLOCK)
        .open(path)
        .map_err(|e| sys::io_error_to_core_os("open_source_binary", e))?;
    let meta = file
        .metadata()
        .map_err(|e| sys::io_error_to_core_os("fstat", e))?;
    if !meta.is_file() {
        return Err(CoreOsError::new(
            "open_source_binary",
            OsErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| sys::io_error_to_core_os("read_source_binary", e))?;
    Ok(bytes)
}

/// Length of the prefix made of complete (newline-terminated) lines.
pub fn complete_lines_end(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
}

impl SafeFs for PosixSafeFs {
    type LockGuard = PosixLockGuard;
    type PrivateDirGuard = PosixPrivateDir;

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, CoreOsError> {
        std::fs::canonicalize(path).map_err(|e| sys::io_error_to_core_os("canonicalize", e))
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn symlink_metadata(&self, path: &Path) -> Result<FileMeta, CoreOsError> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| sys::io_error_to_core_os("symlink_metadata", e))?;
        let ft = meta.file_type();
        Ok(FileMeta {
            is_file: ft.is_file(),
            is_dir: ft.is_dir(),
            is_symlink: ft.is_symlink(),
            len: meta.len(),
            nlink: meta.nlink(),
            mode: meta.mode(),
        })
    }

    fn create_dir_all(&self, path: &Path) -> Result<(), CoreOsError> {
        std::fs::create_dir_all(path).map_err(|e| sys::io_error_to_core_os("create_dir_all", e))
    }

    fn sync_dir(&self, path: &Path) -> Result<(), CoreOsError> {
        sys::sync_dir(path)
    }

    fn read_regular_file(&self, path: &Path) -> Result<Vec<u8>, CoreOsError> {
        let mut file = open_regular_options(path, false, false, false)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| sys::io_error_to_core_os("read_regular_file", e))?;
        Ok(bytes)
    }

    fn read_regular_file_capped(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CoreOsError> {
        let file = open_regular_options(path, false, false, false)?;
        let mut bytes = Vec::new();
        file.take(max_bytes as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| sys::io_error_to_core_os("read_regular_file_capped", e))?;
        Ok(bytes)
    }

    fn write_new_executable(
        &self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), CoreOsError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .map_err(|e| sys::io_error_to_core_os("write_new_executable(open)", e))?;
        file.write_all(bytes)
            .map_err(|e| sys::io_error_to_core_os("write_new_executable(write)", e))?;
        file.set_permissions(Permissions::from_mode(mode))
            .map_err(|e| sys::io_error_to_core_os("write_new_executable(chmod)", e))?;
        sys::sync_fd(file.as_raw_fd())
    }

    fn atomic_write(&self, path: &Path, data: &[u8]) -> Result<(), CoreOsError> {
        let dir = parent_dir(path);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let pid = std::process::id();

        let mut opened = None;
        for _ in 0..64 {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(".kervex-tmp-{pid}-{seq}-{file_name}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(f) => {
                    opened = Some((candidate, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(sys::io_error_to_core_os("atomic_write(open_tmp)", e)),
            }
        }

        let Some((tmp_path, mut tmp_file)) = opened else {
            return Err(CoreOsError::new(
                "atomic_write",
                OsErrorKind::AlreadyExists,
                "failed to allocate unique temp file",
            ));
        };

        let write_res = tmp_file
            .write_all(data)
            .map_err(|e| sys::io_error_to_core_os("atomic_write(write)", e))
            .and_then(|()| sys::sync_fd(tmp_file.as_raw_fd()));
        drop(tmp_file);

        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(sys::io_error_to_core_os("atomic_write(rename)", err));
        }

        sys::sync_dir(&dir)
    }

    fn set_permissions(&self, path: &Path, mode: u32) -> Result<(), CoreOsError> {
        let perms = Permissions::from_mode(mode);
        std::fs::set_permissions(path, perms)
            .map_err(|e| sys::io_error_to_core_os("set_permissions", e))?;
        let file = File::open(path).map_err(|e| sys::io_error_to_core_os("open(sync)", e))?;
        sys::sync_fd(file.as_raw_fd())
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), CoreOsError> {
        std::fs::rename(from, to).map_err(|e| sys::io_error_to_core_os("rename", e))
    }

    fn remove_file(&self, path: &Path) -> Result<(), CoreOsError> {
        std::fs::remove_file(path).map_err(|e| sys::io_error_to_core_os("remove_file", e))
    }

    fn append_line_repairing_tail(
        &self,
        path: &Path,
        line_with_newline: &[u8],
    ) -> Result<Option<usize>, CoreOsError> {
        let mut file = open_regular_options(path, true, true, true)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| sys::io_error_to_core_os("seek", e))?;
        let mut existing = Vec::new();
        file.read_to_end(&mut existing)
            .map_err(|e| sys::io_error_to_core_os("read(journal)", e))?;
        let end = complete_lines_end(&existing);
        let discarded = if end != existing.len() {
            file.set_len(end as u64)
                .map_err(|e| sys::io_error_to_core_os("set_len(repair_tail)", e))?;
            sys::sync_fd(file.as_raw_fd())?;
            Some(existing.len() - end)
        } else {
            None
        };
        file.write_all(line_with_newline)
            .map_err(|e| sys::io_error_to_core_os("write(append)", e))?;
        sys::sync_fd(file.as_raw_fd())?;
        sys::sync_dir(&parent_dir(path))?;
        Ok(discarded)
    }

    fn acquire_lock(&self, path: &Path, wait: bool) -> Result<Self::LockGuard, CoreOsError> {
        let file = open_regular_options(path, true, true, false)?;
        if wait {
            file.lock()
                .map_err(|e| sys::io_error_to_core_os("flock(lock)", e))?;
        } else {
            file.try_lock().map_err(|err| match err {
                TryLockError::WouldBlock => {
                    CoreOsError::new("flock(try_lock)", OsErrorKind::WouldBlock, "lock busy")
                }
                TryLockError::Error(e) => sys::io_error_to_core_os("flock(try_lock)", e),
            })?;
        }
        Ok(PosixLockGuard {
            file,
            owner_pid: std::process::id(),
        })
    }

    fn create_private_dir(
        &self,
        parent: &Path,
        prefix: &str,
    ) -> Result<Self::PrivateDirGuard, CoreOsError> {
        let rng = OsRandomSource;
        let suffix = rng.random_hex_32()?;
        let path = parent.join(format!(".{prefix}-{suffix}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| sys::io_error_to_core_os("create_private_dir", e))?;
        Ok(PosixPrivateDir(path))
    }

    fn is_executable_file(&self, path: &Path) -> bool {
        if !path
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        {
            return false;
        }
        sys::access_x_ok(path)
    }
}
