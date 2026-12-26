//! Bounded C-ABI Hostcall Table boundary contract for `kervex-native`.
//!
//! Grounded in `src/hostcall.rs`. Default callbacks disarm trap recovery before
//! entering Rust, validate `user_data` against the live scoped invocation, restrict
//! log reads to registered input/output slices, and escape control bytes for
//! prompt-injection hygiene.

use crate::pal::HostCtx;
use std::ffi::c_void;

/// Current C-ABI version of [`HostcallTable`].
pub const HOSTCALL_ABI_VERSION: u32 = 1;
/// Default maximum number of log entries captured per peripheral invocation.
pub const DEFAULT_MAX_LOGS: usize = 64;
/// Default maximum raw byte length accepted per log entry.
pub const DEFAULT_MAX_LOG_BYTES: usize = 256;
/// Default maximum number of metric samples captured per peripheral invocation.
pub const DEFAULT_MAX_METRICS: usize = 64;

/// Fixed 32-byte C-ABI hostcall dispatch table on 64-bit targets.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HostcallTable {
    pub abi_version: u32,
    pub table_size: u32,
    pub log_bytes:
        extern "C" fn(user_data: *mut c_void, level: u32, ptr: *const u8, len: usize) -> i64,
    pub record_metric: extern "C" fn(user_data: *mut c_void, metric_id: u32, value: i64) -> i64,
    pub get_generation: extern "C" fn(user_data: *mut c_void) -> u64,
}

/// Single sanitized log record emitted by a peripheral via `HostcallTable::log_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostcallLogEntry {
    pub level: u32,
    pub message: String,
}

/// Single metric sample emitted by a peripheral via `HostcallTable::record_metric`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostcallMetric {
    pub metric_id: u32,
    pub value: i64,
}

/// Captured per-invocation hostcall telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostcallContextSnapshot {
    pub generation_id: u64,
    pub max_logs: usize,
    pub max_log_bytes: usize,
    pub max_metrics: usize,
    pub logs: Vec<HostcallLogEntry>,
    pub metrics: Vec<HostcallMetric>,
    pub dropped_logs: usize,
    pub dropped_metrics: usize,
}

/// Per-invocation caps enforced by [`HostcallPort::with_invocation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostcallLimits {
    pub max_logs: usize,
    pub max_log_bytes: usize,
    pub max_metrics: usize,
}

impl Default for HostcallLimits {
    fn default() -> Self {
        Self {
            max_logs: DEFAULT_MAX_LOGS,
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            max_metrics: DEFAULT_MAX_METRICS,
        }
    }
}

/// Boundary contract for scoped, bounded, prompt-injection-sanitized hostcalls (`[QN7]`).
///
/// # Invariants
/// - Null or unregistered `user_data` returns `-1` (`log_bytes`/`record_metric`) or `0`
///   (`get_generation`).
/// - Log pointers outside the registered input/output slices return `-3`.
/// - Logs/metrics beyond per-invocation caps increment `dropped_*` and return `-2`.
/// - Control characters (`\n`, `\r`, `\t`, `\x1b`, NUL, etc.) and `\` are escaped.
/// - `mukoz`-verified generations (`io_bound.is_some()`) MUST be invoked with null `HostCtx`.
pub trait HostcallPort: Send + Sync {
    fn default_table(&self) -> &'static HostcallTable;

    fn sanitize_untrusted_bytes(&self, bytes: &[u8], max_bytes: usize) -> String;

    /// Run `f` with a live scoped hostcall registration covering `input` and `output`.
    fn with_invocation<R>(
        &self,
        generation_id: u64,
        limits: HostcallLimits,
        input: &[u8],
        output: &mut [u8],
        f: impl FnOnce(&mut HostCtx, *mut [u8]) -> R,
    ) -> (R, HostcallContextSnapshot);
}
