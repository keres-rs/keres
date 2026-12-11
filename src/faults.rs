//! Crash-point instrumentation for the crash-safety test harness.
//!
//! Every durable step in the write paths calls [`hit`]. The counter and the
//! abort hook compile into all builds but are inert unless the
//! `fault-injection` feature is enabled: production builds pay only an empty
//! inlined function call.
//!
//! The harness in `tests/crash.rs` runs a mutation in a child process, lets it
//! abort at the *N*-th checkpoint, and then verifies that reopening the vault
//! still yields a consistent index and authenticates every referenced blob.
//! That is a real process death (no unwinding, no cleanup) rather than an
//! injected `Err`, so it exercises exactly the states a power loss can leave
//! behind.
//!
//! This is test-only machinery. Do not enable `fault-injection` in a shipped
//! binary: reaching the configured checkpoint aborts the process.

#[cfg(feature = "fault-injection")]
use std::sync::atomic::{AtomicU64, Ordering};

/// Number of checkpoints passed in this process.
#[cfg(feature = "fault-injection")]
static STEPS: AtomicU64 = AtomicU64::new(0);

/// Checkpoint at which to abort. `u64::MAX` means "never".
#[cfg(feature = "fault-injection")]
static LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);

/// Marks a durable checkpoint in a write path.
///
/// With `fault-injection` enabled, the process aborts abruptly when this is the
/// configured checkpoint, simulating a crash at that exact instruction.
#[inline]
pub(crate) fn hit() {
    #[cfg(feature = "fault-injection")]
    {
        let step = STEPS.fetch_add(1, Ordering::SeqCst) + 1;
        if step == LIMIT.load(Ordering::SeqCst) {
            // Deliberately bypass unwinding and destructors: a real crash does
            // not run cleanup code.
            std::process::abort();
        }
    }
}

/// Test-only controls for the crash-safety harness.
///
/// Enabled by the `fault-injection` feature. Each process counts checkpoints
/// independently, so a harness can first measure the total for an operation
/// and then replay it with an abort at every checkpoint.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub mod fault_injection {
    use super::{LIMIT, STEPS};
    use std::sync::atomic::Ordering;

    /// Resets the checkpoint counter and disables the abort hook.
    pub fn reset() {
        STEPS.store(0, Ordering::SeqCst);
        LIMIT.store(u64::MAX, Ordering::SeqCst);
    }

    /// Aborts the process at the `n`-th checkpoint from now.
    ///
    /// `None` disables the hook for the rest of the process.
    pub fn set_limit(limit: Option<u64>) {
        LIMIT.store(limit.unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// Returns the number of checkpoints passed since the last [`reset`].
    pub fn steps() -> u64 {
        STEPS.load(Ordering::SeqCst)
    }

    /// Seeds a legacy (manifest v2) vault for the crash-safety harness.
    ///
    /// Test-only: this writer exists solely so the migration path can be
    /// replayed through the same abort matrix as ordinary mutations.
    pub fn seed_legacy_vault(
        dir: &std::path::Path,
        password: &str,
        entries: &[(&str, Option<&[u8]>)],
        kdf: crate::kdf::KdfParams,
    ) -> crate::Result<()> {
        crate::vault::migrate::seed_legacy_vault(dir, password, entries, kdf)
    }
}
