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
//! Default callbacks resolve `user_data` only against the live invocation that
//! `TrustedCore::dispatch_with_hostcalls` registered. Log reads are limited to
//! that invocation's Rust-owned input/output slices; arbitrary guest pointers
//! return -3, mismatched/unregistered contexts return -1 (generation query: 0).
//! Context identity matches the current registration's address; it is not a
//! token that distinguishes two invocations reusing that address.
//! These checks do not make native code that can overwrite Core memory a sandbox.

use std::ffi::c_void;
use std::cell::Cell;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::pal::HostCtx;

struct Invocation {
    context: *mut HostcallContext,
    readable: [*const [u8]; 2],
    busy: Cell<bool>,
}

thread_local! { static CURRENT: Cell<*const Invocation> = const { Cell::new(std::ptr::null()) }; }

struct InvocationGuard(*const Invocation);
impl Drop for InvocationGuard {
    fn drop(&mut self) { CURRENT.with(|current| current.set(self.0)); }
}

/// Registers only live Rust-owned input/output slices. No guest pointer supplies
/// a context or authorizes a readable allocation. The registration outlives guest
/// recovery and is removed before the context/buffers can move or be dropped.
pub(crate) fn with_invocation<T>(
    context: &mut HostcallContext,
    input: &[u8],
    output: &mut [u8],
    f: impl FnOnce(&mut HostCtx, *mut [u8]) -> T,
) -> T {
    let mut raw = context.as_host_ctx();
    // Share the exact raw output borrow with the guest. Do not reborrow the
    // output as &mut [u8] after registration or keep an &[u8] across guest writes.
    let output = std::ptr::slice_from_raw_parts_mut(output.as_mut_ptr(), output.len());
    let invocation = Invocation {
        context,
        readable: [input, output],
        busy: Cell::new(false),
    };
    let _guard = InvocationGuard(CURRENT.with(|current| current.replace(&invocation)));
    f(&mut raw, output)
}

impl Invocation {
    fn resolve(&self, address: usize, len: usize) -> Option<*const [u8]> {
        self.readable.iter().find_map(|&region| {
            let base = region.cast::<u8>();
            let offset = address.checked_sub(base.addr())?;
            if offset.checked_add(len)? > region.len() {
                return None;
            }
            Some(std::ptr::slice_from_raw_parts(base.wrapping_add(offset), len))
        })
    }
}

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
    /// The raw handle requires `self` to stay in place/alive. Supplied default
    /// callbacks additionally require the Core's scoped invocation registration;
    /// this handle alone does not authorize dereferencing `user_data` or log bytes.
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

    run_callback(-1, user_data, |ctx, invocation| {
        if ctx.logs.len() >= ctx.max_logs {
            ctx.dropped_logs = ctx.dropped_logs.saturating_add(1);
            return -2;
        }
        let copy_len = len.min(ctx.max_log_bytes);
        let slice = if copy_len == 0 {
            &[][..]
        } else {
            let Some(view) = invocation.resolve(ptr.addr(), copy_len) else { return -3; };
            // SAFETY: the scoped registration owns the live, initialized borrows;
            // resolve derives provenance from a registered base, not guest input.
            unsafe { &*view }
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

    run_callback(-1, user_data, |ctx, _| {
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

    run_callback(0, user_data, |ctx, _| {
        ctx.generation_id
    })
}

fn run_callback<T: Copy>(default: T, data: *mut c_void, f: impl FnOnce(&mut HostcallContext, &Invocation) -> T) -> T {
    crate::pal::run_hostcall(|| CURRENT.with(|current| {
        let invocation = current.get();
        if invocation.is_null() { return default; }
        let invocation = unsafe { &*invocation };
        if invocation.context.cast::<c_void>() != data || invocation.busy.replace(true) {
            return default;
        }
        struct Busy<'a>(&'a Cell<bool>);
        impl Drop for Busy<'_> { fn drop(&mut self) { self.0.set(false); } }
        let _busy = Busy(&invocation.busy);
        catch_unwind(AssertUnwindSafe(|| {
            #[cfg(test)]
            CALLBACK_HOOK.with(|hook| hook.run());
            f(unsafe { &mut *invocation.context }, invocation)
        })).unwrap_or(default)
    }))
}

#[cfg(test)]
thread_local! { static CALLBACK_HOOK: crate::pal::TestHook = crate::pal::TestHook::default(); }

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn hostcall_scope_defers_signals_until_host_return() {
        for entry in 0..3 {
            let completed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = completed.clone();
            CALLBACK_HOOK.with(|hook| hook.set(move || {
                // The watchdog signals the expired guest every 5 ms meanwhile.
                std::thread::sleep(std::time::Duration::from_millis(300));
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
            let mut context = HostcallContext::new(7);
            let input = b"ok".as_slice();
            let result = with_invocation(&mut context, input, &mut [], |raw, _| unsafe {
                crate::pal::trap::trap_run(100, || call_entry(entry, raw, input))
            });
            assert!(completed.load(std::sync::atomic::Ordering::SeqCst), "actual callback {entry} must suspend recovery");
            assert!(matches!(result, Err(crate::pal::PalError::Trap(crate::pal::TrapInfo { kind: crate::pal::TrapKind::Timeout, .. }))),
                "the expired deadline is delivered on host return: {result:?}");
        }
    }

    fn call_entry(entry: usize, raw: &HostCtx, bytes: &[u8]) -> i64 {
        let table = &DEFAULT_HOSTCALL_TABLE;
        match entry {
            0 => (table.log_bytes)(raw.user_data, 0, bytes.as_ptr(), bytes.len()),
            1 => (table.record_metric)(raw.user_data, 1, 9),
            2 => (table.get_generation)(raw.user_data) as i64,
            _ => unreachable!(),
        }
    }

    #[test]
    fn expired_hostcall_finishes_destructors_before_timeout() {
        if !crate::pal::probe_child("hostcall::tests::expired_hostcall_finishes_destructors_before_timeout", |_| None) { return; }
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        struct Completed(Arc<AtomicBool>);
        impl Drop for Completed { fn drop(&mut self) { self.0.store(true, Ordering::SeqCst); } }
        // Deliberately overlap watchdog expiry with both the panic hook and unwind.
        std::panic::set_hook(Box::new(|_| std::thread::sleep(std::time::Duration::from_millis(30))));
        for entry in 0..3 {
            let dropped = Arc::new(AtomicBool::new(false));
            let flag = dropped.clone();
            CALLBACK_HOOK.with(|hook| hook.set(move || {
                let _completed = Completed(flag);
                panic!("caught host callback panic");
            }));
            let guest_resumed = AtomicBool::new(false);
            let mut context = HostcallContext::new(7);
            let result = with_invocation(&mut context, b"ok", &mut [], |raw, _| unsafe {
                crate::pal::trap::trap_run(5, || {
                    let _ = call_entry(entry, raw, b"ok");
                    guest_resumed.store(true, Ordering::SeqCst);
                })
            });
            assert!(matches!(result, Err(crate::pal::PalError::Trap(crate::pal::TrapInfo { kind: crate::pal::TrapKind::Timeout, .. }))));
            assert!(dropped.load(Ordering::SeqCst));
            assert!(!guest_resumed.load(Ordering::SeqCst));
        }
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
        let msg = b"hello\n\x1b[31minject\r\t\\ok";
        with_invocation(&mut hctx, msg, &mut [], |raw_ctx, _| {
        assert_eq!((table.get_generation)(raw_ctx.user_data), 42);
        let rc = (table.log_bytes)(raw_ctx.user_data, 1, msg.as_ptr(), msg.len());
        assert_eq!(rc, msg.len() as i64);
        assert_eq!(
            (table.record_metric)(raw_ctx.user_data, 7, -12345),
            0
        );
        });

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
        let long_msg = b"abcdefghij";
        with_invocation(&mut hctx, long_msg, &mut [], |raw_ctx, _| {
        // Null ptr with non-zero len fails safely.
        assert_eq!((table.log_bytes)(raw_ctx.user_data, 0, ptr::null(), 8), -1);
        // Null ptr with zero len is accepted cleanly as empty log.
        assert_eq!((table.log_bytes)(raw_ctx.user_data, 0, ptr::null(), 0), 0);

        // Oversized message is truncated to max_log_bytes (4).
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
        });

        assert_eq!(hctx.logs().len(), 2);
        assert_eq!(hctx.logs()[0].message, "");
        assert_eq!(hctx.logs()[1].message, "abcd");
        assert_eq!(hctx.dropped_logs(), 1);
        assert_eq!(hctx.metrics().len(), 2);
        assert_eq!(hctx.dropped_metrics(), 1);
    }

    #[test]
    fn default_table_rejects_invalid_context_and_unregistered_ranges() {
        let table = &DEFAULT_HOSTCALL_TABLE;
        let invalid = std::ptr::dangling_mut::<c_void>();
        assert_eq!((table.log_bytes)(invalid, 0, std::ptr::dangling::<u8>(), 4), -1);
        assert_eq!((table.record_metric)(invalid, 1, 3), -1);
        assert_eq!((table.get_generation)(invalid), 0);
        let mut context = HostcallContext::new(8);
        let stale = context.as_host_ctx();
        assert_eq!((table.get_generation)(stale.user_data), 0, "unregistered context is rejected");
        with_invocation(&mut context, b"safe", &mut [], |raw, _| {
            assert_eq!((table.log_bytes)(raw.user_data, 0, std::ptr::dangling::<u8>(), 4), -3);
            assert_eq!((table.log_bytes)(raw.user_data, 0, usize::MAX as *const u8, 4), -3);
            assert_eq!((table.log_bytes)(invalid, 0, b"safe".as_ptr(), 4), -1);
            assert_eq!((table.record_metric)(invalid, 1, 3), -1);
            assert_eq!((table.get_generation)(invalid), 0);
        });
        assert!(context.logs().is_empty());
        assert!(context.metrics().is_empty());
    }

    #[test]
    fn log_resolves_address_only_arguments_from_registered_borrows() {
        let mut context = HostcallContext::new(1);
        let input = *b"input";
        let mut output = *b"-----";
        with_invocation(&mut context, &input, &mut output, |raw, out| {
            let out = out.cast::<u8>();
            // This is the exact witness pointer supplied to native dispatch.
            unsafe { out.add(2).write(b'X') };
            for (base, expected) in [(input.as_ptr(), b'n'), (out.cast_const(), b'-')] {
                let address = base.addr() + 1;
                let incoming = ptr::without_provenance::<u8>(address);
                let view = CURRENT.with(|current| {
                    unsafe { &*current.get() }.resolve(incoming.addr(), 1).unwrap()
                });
                // Interpret the derived view rather than dereferencing incoming.
                assert_eq!(unsafe { &*view }, &[expected]);
                assert_eq!((DEFAULT_HOSTCALL_TABLE.log_bytes)(raw.user_data, 0, incoming, 1), 1);
            }
            let incoming = ptr::without_provenance::<u8>(out.addr() + 2);
            assert_eq!((DEFAULT_HOSTCALL_TABLE.log_bytes)(raw.user_data, 0, incoming, 1), 1);
            assert_eq!((DEFAULT_HOSTCALL_TABLE.log_bytes)(raw.user_data, 0, out.wrapping_add(4), 2), -3);
        });
        assert_eq!(context.logs().iter().map(|entry| entry.message.as_str()).collect::<Vec<_>>(), ["n", "-", "X"]);
        assert_eq!(output, *b"--X--");
    }

    #[test]
    fn genuine_host_fault_is_not_recovered_as_a_guest_fault() {
        if !crate::pal::probe_child_exit("hostcall::tests::genuine_host_fault_is_not_recovered_as_a_guest_fault", 120) { return; }
        // Test-only witness: a fault while the frame is disarmed (hostcall Rust) is not a
        // guest fault, so Kervex's handler does not longjmp. Where it would chain to the
        // replaced disposition, it ends the whole process with status 120 (no OS crash report).
        crate::pal::HOST_FAULT_EXIT.store(true, std::sync::atomic::Ordering::SeqCst);
        CALLBACK_HOOK.with(|hook| hook.set(|| unsafe {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mov x9, #0", "ldr x9, [x9]", out("x9") _);
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("xor rax, rax", "mov rax, [rax]", out("rax") _);
        }));
        let mut context = HostcallContext::new(7);
        let result = with_invocation(&mut context, &[], &mut [], |raw, _| unsafe {
            crate::pal::trap::trap_run(100, || call_entry(2, raw, &[]))
        });
        panic!("host fault incorrectly recovered: {result:?}");
    }
}
