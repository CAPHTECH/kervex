//! Bounded, scoped, prompt-injection-sanitized C-ABI Hostcall Table implementation.

use kervex_native_spec::{
    HostCtx, HostcallContextSnapshot, HostcallLimits, HostcallLogEntry, HostcallMetric,
    HostcallPort, HostcallTable, HOSTCALL_ABI_VERSION,
};
use std::cell::Cell;
use std::ffi::c_void;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Invocation {
    context: *mut HostcallContextSnapshot,
    readable: [*const [u8]; 2],
    busy: Cell<bool>,
}

thread_local! {
    static CURRENT: Cell<*const Invocation> = const { Cell::new(std::ptr::null()) };
}

struct InvocationGuard(*const Invocation);

impl Drop for InvocationGuard {
    fn drop(&mut self) {
        CURRENT.with(|current| current.set(self.0));
    }
}

impl Invocation {
    fn resolve(&self, address: usize, len: usize) -> Option<*const [u8]> {
        self.readable.iter().find_map(|&region| {
            let base = region.cast::<u8>();
            let offset = address.checked_sub(base.addr())?;
            if offset.checked_add(len)? > region.len() {
                return None;
            }
            Some(std::ptr::slice_from_raw_parts(
                base.wrapping_add(offset),
                len,
            ))
        })
    }
}

pub static DEFAULT_HOSTCALL_TABLE: HostcallTable = HostcallTable {
    abi_version: HOSTCALL_ABI_VERSION,
    table_size: std::mem::size_of::<HostcallTable>() as u32,
    log_bytes: hostcall_log_bytes,
    record_metric: hostcall_record_metric,
    get_generation: hostcall_get_generation,
};

pub(crate) fn sanitize_untrusted_bytes_impl(bytes: &[u8], max_bytes: usize) -> String {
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
            let Some(view) = invocation.resolve(ptr.addr(), copy_len) else {
                return -3;
            };
            unsafe { &*view }
        };
        let message = sanitize_untrusted_bytes_impl(slice, ctx.max_log_bytes);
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
    run_callback(0, user_data, |ctx, _| ctx.generation_id)
}

fn run_callback<T: Copy>(
    default: T,
    data: *mut c_void,
    f: impl FnOnce(&mut HostcallContextSnapshot, &Invocation) -> T,
) -> T {
    crate::pal::run_in_hostcall(|| {
        CURRENT.with(|current| {
            let invocation = current.get();
            if invocation.is_null() {
                return default;
            }
            let invocation = unsafe { &*invocation };
            if invocation.context.cast::<c_void>() != data || invocation.busy.replace(true) {
                return default;
            }
            struct Busy<'a>(&'a Cell<bool>);
            impl Drop for Busy<'_> {
                fn drop(&mut self) {
                    self.0.set(false);
                }
            }
            let _busy = Busy(&invocation.busy);
            catch_unwind(AssertUnwindSafe(|| {
                let ctx = unsafe { &mut *invocation.context };
                f(ctx, invocation)
            }))
            .unwrap_or(default)
        })
    })
}

pub struct DefaultHostcall;

impl HostcallPort for DefaultHostcall {
    fn default_table(&self) -> &'static HostcallTable {
        &DEFAULT_HOSTCALL_TABLE
    }

    fn sanitize_untrusted_bytes(&self, bytes: &[u8], max_bytes: usize) -> String {
        sanitize_untrusted_bytes_impl(bytes, max_bytes)
    }

    fn with_invocation<R>(
        &self,
        generation_id: u64,
        limits: HostcallLimits,
        input: &[u8],
        output: &mut [u8],
        f: impl FnOnce(&mut HostCtx, *mut [u8]) -> R,
    ) -> (R, HostcallContextSnapshot) {
        let mut snapshot = HostcallContextSnapshot {
            generation_id,
            max_logs: limits.max_logs,
            max_log_bytes: limits.max_log_bytes,
            max_metrics: limits.max_metrics,
            logs: Vec::new(),
            metrics: Vec::new(),
            dropped_logs: 0,
            dropped_metrics: 0,
        };
        let mut raw_ctx = HostCtx {
            user_data: (&mut snapshot as *mut HostcallContextSnapshot).cast(),
            hostcall_table: (&DEFAULT_HOSTCALL_TABLE as *const HostcallTable).cast(),
            flags: u64::from(HOSTCALL_ABI_VERSION),
        };
        let output_ptr = std::ptr::slice_from_raw_parts_mut(output.as_mut_ptr(), output.len());
        let invocation = Invocation {
            context: &mut snapshot,
            readable: [input, output_ptr],
            busy: Cell::new(false),
        };
        let _guard = InvocationGuard(CURRENT.with(|current| current.replace(&invocation)));
        let res = f(&mut raw_ctx, output_ptr);
        (res, snapshot)
    }
}
