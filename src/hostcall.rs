//! Controlled, bounded C-ABI Hostcall Table for Kervex peripherals.
//!
//! Per `docs/ARCHITECTURE.md` and `docs/ROADMAP.md` (Phase 3), verified peripheral slots
//! receive a [`crate::pal::HostCtx`] as their first argument (`x0` on `apple-arm64`,
//! `rdi` on `sysv-x86_64`) whose fields have fixed C-ABI offsets on 64-bit targets:
//!
//! - `HostCtx`:
//!   - `user_data`      at offset `0`  (`*mut c_void`, points to [`HostcallContext`])
//!   - `hostcall_table` at offset `8`  (`*const c_void`, points to [`HostcallTable`])
//!   - `flags`          at offset `16` (`u64`, carries `HOSTCALL_ABI_VERSION`)
//!
//! - `HostcallTable`:
//!   - `abi_version`    at offset `0`  (`u32` = [`HOSTCALL_ABI_VERSION`])
//!   - `table_size`     at offset `4`  (`u32` = `32` bytes on 64-bit targets)
//!   - `log_bytes`      at offset `8`  (`extern "C" fn(*mut c_void, u32, *const u8, usize) -> i64`)
//!   - `record_metric`  at offset `16` (`extern "C" fn(*mut c_void, u32, i64) -> i64`)
//!   - `get_generation` at offset `24` (`extern "C" fn(*mut c_void) -> u64`)
//!
//! All callbacks are panic-free across the FFI boundary (`catch_unwind`), enforce hard
//! per-call caps on log count, log byte length, and metric count, and escape control
//! characters in logged bytes for prompt-injection hygiene (`mukoz` docs/08 §8.6).

use std::ffi::c_void;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::pal::HostCtx;

/// Current C-ABI version of [`HostcallTable`].
pub const HOSTCALL_ABI_VERSION: u32 = 1;

/// Default maximum number of log entries captured per peripheral invocation.
pub const DEFAULT_MAX_LOGS: usize = 64;
/// Default maximum raw byte length accepted per log entry (excess bytes are truncated).
pub const DEFAULT_MAX_LOG_BYTES: usize = 256;
/// Default maximum number of metric samples captured per peripheral invocation.
pub const DEFAULT_MAX_METRICS: usize = 64;

/// C-ABI hostcall dispatch table exposed to peripheral routines via [`HostCtx::hostcall_table`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HostcallTable {
    pub abi_version: u32,
    pub table_size: u32,
    pub log_bytes: extern "C" fn(
        user_data: *mut c_void,
        level: u32,
        ptr: *const u8,
        len: usize,
    ) -> i64,
    pub record_metric: extern "C" fn(user_data: *mut c_void, metric_id: u32, value: i64) -> i64,
    pub get_generation: extern "C" fn(user_data: *mut c_void) -> u64,
}

/// Static immutable hostcall table referenced by [`HostcallContext::as_host_ctx`].
pub static DEFAULT_HOSTCALL_TABLE: HostcallTable = HostcallTable {
    abi_version: HOSTCALL_ABI_VERSION,
    table_size: std::mem::size_of::<HostcallTable>() as u32,
    log_bytes: hostcall_log_bytes,
    record_metric: hostcall_record_metric,
    get_generation: hostcall_get_generation,
};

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

/// Per-invocation bounded hostcall state passed through [`HostCtx::user_data`].
#[derive(Debug, Clone)]
pub struct HostcallContext {
    generation_id: u64,
    max_logs: usize,
    max_log_bytes: usize,
    max_metrics: usize,
    logs: Vec<HostcallLogEntry>,
    metrics: Vec<HostcallMetric>,
    dropped_logs: usize,
    dropped_metrics: usize,
}

impl HostcallContext {
    /// Create a bounded hostcall context for `generation_id` using default limits.
    pub fn new(generation_id: u64) -> Self {
        Self::with_limits(
            generation_id,
            DEFAULT_MAX_LOGS,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_METRICS,
        )
    }

    /// Create a bounded hostcall context with explicit per-call caps.
    pub fn with_limits(
        generation_id: u64,
        max_logs: usize,
        max_log_bytes: usize,
        max_metrics: usize,
    ) -> Self {
        Self {
            generation_id,
            max_logs,
            max_log_bytes,
            max_metrics,
            logs: Vec::new(),
            metrics: Vec::new(),
            dropped_logs: 0,
            dropped_metrics: 0,
        }
    }

    /// Build a [`HostCtx`] referencing this [`HostcallContext`] and [`DEFAULT_HOSTCALL_TABLE`].
    ///
    /// The returned `HostCtx` is valid for as long as `self` remains pinned in place and
    /// alive for the duration of the peripheral call.
    pub fn as_host_ctx(&mut self) -> HostCtx {
        HostCtx {
            user_data: (self as *mut HostcallContext) as *mut c_void,
            hostcall_table: (&DEFAULT_HOSTCALL_TABLE as *const HostcallTable) as *const c_void,
            flags: u64::from(HOSTCALL_ABI_VERSION),
        }
    }

    pub fn generation_id(&self) -> u64 {
        self.generation_id
    }

    pub fn max_logs(&self) -> usize {
        self.max_logs
    }

    pub fn max_log_bytes(&self) -> usize {
        self.max_log_bytes
    }

    pub fn max_metrics(&self) -> usize {
        self.max_metrics
    }

    pub fn logs(&self) -> &[HostcallLogEntry] {
        &self.logs
    }

    pub fn metrics(&self) -> &[HostcallMetric] {
        &self.metrics
    }

    pub fn dropped_logs(&self) -> usize {
        self.dropped_logs
    }

    pub fn dropped_metrics(&self) -> usize {
        self.dropped_metrics
    }
}

/// Sanitize untrusted peripheral bytes into a single-line escaped UTF-8 string,
/// truncating to at most `max_bytes` input bytes first.
///
/// Escapes ASCII/Unicode control characters (`\n`, `\r`, `\t`, ANSI ESC `0x1b`, NUL, etc.)
/// so peripheral output cannot forge multi-line logs or inject prompt directives.
pub fn sanitize_untrusted_bytes(bytes: &[u8], max_bytes: usize) -> String {
    let bounded = &bytes[..bytes.len().min(max_bytes)];
    let lossy = String::from_utf8_lossy(bounded);
    let mut out = String::with_capacity(lossy.len());
    for ch in lossy.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xff {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{{{code:x}}}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

extern "C" fn hostcall_log_bytes(
    user_data: *mut c_void,
    level: u32,
    ptr: *const u8,
    len: usize,
) -> i64 {
    if user_data.is_null() {
        return -1;
    }
    if len > 0 && ptr.is_null() {
        return -1;
    }

    run_callback(-1, || {
        let ctx = unsafe { &mut *(user_data as *mut HostcallContext) };
        if ctx.logs.len() >= ctx.max_logs {
            ctx.dropped_logs = ctx.dropped_logs.saturating_add(1);
            return -2;
        }
        let copy_len = len.min(ctx.max_log_bytes);
        let slice = if copy_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, copy_len) }
        };
        let message = sanitize_untrusted_bytes(slice, ctx.max_log_bytes);
        ctx.logs.push(HostcallLogEntry { level, message });
        copy_len as i64
    })
}

extern "C" fn hostcall_record_metric(user_data: *mut c_void, metric_id: u32, value: i64) -> i64 {
    if user_data.is_null() {
        return -1;
    }

    run_callback(-1, || {
        let ctx = unsafe { &mut *(user_data as *mut HostcallContext) };
        if ctx.metrics.len() >= ctx.max_metrics {
            ctx.dropped_metrics = ctx.dropped_metrics.saturating_add(1);
            return -2;
        }
        ctx.metrics.push(HostcallMetric { metric_id, value });
        0
    })
}

extern "C" fn hostcall_get_generation(user_data: *mut c_void) -> u64 {
    if user_data.is_null() {
        return 0;
    }

    run_callback(0, || {
        let ctx = unsafe { &*(user_data as *const HostcallContext) };
        ctx.generation_id
    })
}

fn run_callback<T: Copy>(default: T, f: impl FnOnce() -> T) -> T {
    crate::pal::run_hostcall(|| catch_unwind(AssertUnwindSafe(f)).unwrap_or(default))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn hostcall_scope_defers_signals_until_host_return() {
        extern "C" { fn raise(sig: i32) -> i32; }
        #[cfg(target_os = "macos")]
        const SIGUSR2: i32 = 31;
        #[cfg(target_os = "linux")]
        const SIGUSR2: i32 = 12;
        let completed = std::sync::atomic::AtomicBool::new(false);
        let result = crate::pal::trap::trap_run(0, || run_callback(-1, || {
            unsafe { raise(SIGUSR2); }
            completed.store(true, std::sync::atomic::Ordering::SeqCst);
            7
        }));
        assert_eq!(result, Ok(7), "host Rust must not be abandoned by SIGUSR2");
        assert!(completed.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn expired_hostcall_finishes_destructors_before_timeout() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Completed<'a>(&'a AtomicBool);
        impl Drop for Completed<'_> {
            fn drop(&mut self) { self.0.store(true, Ordering::SeqCst); }
        }
        let dropped = AtomicBool::new(false);
        let guest_resumed = AtomicBool::new(false);
        let result = crate::pal::trap::trap_run(5, || {
            run_callback(-1, || {
                let _completed = Completed(&dropped);
                std::thread::sleep(std::time::Duration::from_millis(30));
                7
            });
            guest_resumed.store(true, Ordering::SeqCst);
        });
        assert_eq!(result.unwrap_err().kind, crate::pal::TrapKind::Timeout);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!guest_resumed.load(Ordering::SeqCst));
    }

    #[test]
    fn test_hostcall_table_layout_and_callbacks() {
        assert_eq!(DEFAULT_HOSTCALL_TABLE.abi_version, HOSTCALL_ABI_VERSION);
        assert_eq!(
            DEFAULT_HOSTCALL_TABLE.table_size as usize,
            std::mem::size_of::<HostcallTable>()
        );
        assert_eq!(std::mem::size_of::<HostcallTable>(), 32);

        let mut hctx = HostcallContext::new(42);
        let raw_ctx = hctx.as_host_ctx();
        assert_eq!(raw_ctx.flags, u64::from(HOSTCALL_ABI_VERSION));
        assert!(!raw_ctx.user_data.is_null());
        assert!(!raw_ctx.hostcall_table.is_null());

        let table = unsafe { &*(raw_ctx.hostcall_table as *const HostcallTable) };
        assert_eq!((table.get_generation)(raw_ctx.user_data), 42);

        let msg = b"hello\n\x1b[31minject\r\t\\ok";
        let rc = (table.log_bytes)(raw_ctx.user_data, 1, msg.as_ptr(), msg.len());
        assert_eq!(rc, msg.len() as i64);
        assert_eq!(
            (table.record_metric)(raw_ctx.user_data, 7, -12345),
            0
        );

        assert_eq!(hctx.logs().len(), 1);
        assert_eq!(hctx.logs()[0].level, 1);
        assert_eq!(hctx.logs()[0].message, "hello\\n\\x1b[31minject\\r\\t\\\\ok");
        assert_eq!(hctx.metrics().len(), 1);
        assert_eq!(
            hctx.metrics()[0],
            HostcallMetric {
                metric_id: 7,
                value: -12345
            }
        );
        assert_eq!(hctx.dropped_logs(), 0);
        assert_eq!(hctx.dropped_metrics(), 0);
    }

    #[test]
    fn test_hostcall_null_safety_and_bounds() {
        let table = &DEFAULT_HOSTCALL_TABLE;

        // Null user_data must fail safely without panicking or UB.
        assert_eq!((table.log_bytes)(ptr::null_mut(), 0, b"a".as_ptr(), 1), -1);
        assert_eq!((table.record_metric)(ptr::null_mut(), 1, 99), -1);
        assert_eq!((table.get_generation)(ptr::null_mut()), 0);

        let mut hctx = HostcallContext::with_limits(9, 2, 4, 2);
        let raw_ctx = hctx.as_host_ctx();

        // Null ptr with non-zero len fails safely.
        assert_eq!((table.log_bytes)(raw_ctx.user_data, 0, ptr::null(), 8), -1);
        // Null ptr with zero len is accepted cleanly as empty log.
        assert_eq!((table.log_bytes)(raw_ctx.user_data, 0, ptr::null(), 0), 0);

        // Oversized message is truncated to max_log_bytes (4).
        let long_msg = b"abcdefghij";
        assert_eq!(
            (table.log_bytes)(raw_ctx.user_data, 2, long_msg.as_ptr(), long_msg.len()),
            4
        );
        // Third log exceeds max_logs (2) -> dropped safely with -2.
        assert_eq!(
            (table.log_bytes)(raw_ctx.user_data, 2, b"z".as_ptr(), 1),
            -2
        );

        // Metric cap enforcement.
        assert_eq!((table.record_metric)(raw_ctx.user_data, 1, 10), 0);
        assert_eq!((table.record_metric)(raw_ctx.user_data, 2, 20), 0);
        assert_eq!((table.record_metric)(raw_ctx.user_data, 3, 30), -2);

        assert_eq!(hctx.logs().len(), 2);
        assert_eq!(hctx.logs()[0].message, "");
        assert_eq!(hctx.logs()[1].message, "abcd");
        assert_eq!(hctx.dropped_logs(), 1);
        assert_eq!(hctx.metrics().len(), 2);
        assert_eq!(hctx.dropped_metrics(), 1);
    }
}
