//! Implementation crate for `kervex-native-spec` (zero external dependencies).
//!
//! Keeps `#![deny(unsafe_op_in_unsafe_fn)]`; `unsafe` is confined strictly to
//! OS/ISA W^X memory protection, C-ABI trampolines, `SA_ONSTACK` trap recovery,
//! and `unsafe fn` contract fulfillment.

#![deny(unsafe_op_in_unsafe_fn)]

mod audit;
mod core;
mod gate;
mod hostcall;
mod journal;
mod linked;
mod overlay;
mod pal;
mod regression;
#[cfg(feature = "rewrite")]
mod rewrite;
mod slot;
mod util;

pub use audit::DefaultAuditTool;
pub use core::{DefaultTrustedCore, TrustedCore};
pub use gate::{CliMukozDriver, DefaultVerificationGate};
pub use hostcall::{DefaultHostcall, DEFAULT_HOSTCALL_TABLE};
pub use journal::DefaultAuditJournal;
pub use linked::{DefaultLinkedAssembly, LinkedAssembly};
pub use overlay::DefaultOverlay;
pub use pal::{
    DefaultAbiTrampoline, DefaultCodeRegion, DefaultDataRegion, DefaultExecutableMemory,
    DefaultRawModeGuard, DefaultTrapDispatcher, DefaultTty,
};
pub use regression::DefaultRegressionStore;
#[cfg(feature = "rewrite")]
pub use rewrite::{DefaultSelfRewritingLoop, OverlayAssetHook};
pub use slot::DefaultSlotRegistry;

use kervex_core_spec::TwinError;
use kervex_native_spec::AuditError;

/// Maps a platform-agnostic `TwinError` into `AuditError` (`[QN3]`).
pub fn map_twin_error_placeholder(err: TwinError) -> AuditError {
    AuditError::Twin(err)
}
