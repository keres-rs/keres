//! Small, self-contained memory locking for fixed-size secrets.
//!
//! This crate is the intentional `unsafe` boundary for Keres's optional
//! memory-locking feature. The rest of Keres keeps `#![forbid(unsafe_code)]`.
//! It reserves a page-aligned, zero-initialized region, locks it into physical
//! memory so it cannot be written to swap or a pagefile, asks the operating
//! system to leave it out of core dumps where the platform supports that, and
//! wipes the complete region before unlocking and unmapping it on drop.
//!
//! It deliberately does **not** implement sealing (`PROT_NONE`), pointer
//! guards, or abort-on-failure behaviour. Those features solve a different
//! threat model and would impose process-abort semantics on long-running
//! consumers such as a desktop application.
//!
//! # Platform behaviour
//!
//! | Platform | Locking | Core-dump exclusion |
//! |---|---|---|
//! | Linux, Android | `mmap` + `mlock` | `madvise(MADV_DONTDUMP)` |
//! | FreeBSD, DragonFly BSD | `mmap` + `mlock` | `madvise(MADV_NOCORE)` |
//! | Other Unix (including macOS) | `mmap` + `mlock` | Not provided per page |
//! | Windows | `VirtualAlloc` + `VirtualLock` | Not provided per page |
//!
//! Locking failure is always reported as an [`Error`] by [`LockedBytes::new`]
//! and [`LockedBytes::new_with`]. There is no silent fallback to ordinary
//! memory. A caller that enables memory locking should decide whether to fail
//! the operation or degrade explicitly.
//!
//! # What this does not protect against
//!
//! - **Copies outside the locked region.** If a caller copies the bytes out,
//!   those copies are ordinary memory. In Keres, only the vault master key is
//!   held in `LockedBytes`; per-operation key copies, derived subkeys, and
//!   cipher key schedules are not locked.
//! - **Other processes with equal or greater privilege.** `ptrace`, a
//!   debugger, root, or a compromised kernel can read the page.
//! - **Hibernation / suspend-to-disk.** A hibernation image contains all of
//!   RAM, including locked pages. Use encrypted swap or disable hibernation
//!   if that matters.
//! - **Forked children.** On Unix a forked child receives a copy of the
//!   process memory; this crate does not protect that copy.
//! - **Core-dump exclusion where the platform lacks it.** See the platform
//!   table above. Process-wide settings such as `ulimit -c 0` are the
//!   caller's responsibility.
//! - **Memory exhaustion or lock-quota pressure.** `mlock` on Unix and
//!   `VirtualLock` on Windows can fail when the process's lock quota is
//!   exhausted. That surfaces as [`Error::Lock`].
//!
//! This crate has not had an independent security audit. The implementation is
//! intentionally small enough to review alongside Keres's eventual audit.
//!
//! # Example
//!
//! ```
//! use keres_memlock::LockedBytes;
//!
//! let secret = LockedBytes::new([0x42; 32])?;
//! assert_eq!(secret.expose()[0], 0x42);
//! # Ok::<(), keres_memlock::Error>(())
//! ```
//!
//! Initialization can also write directly into the locked page, avoiding a
//! temporary copy of the secret:
//!
//! ```
//! use keres_memlock::LockedBytes;
//!
//! let secret = LockedBytes::<32>::new_with(|buf| {
//!     buf[..5].copy_from_slice(b"hello");
//! })?;
//! assert_eq!(&secret.expose()[..5], b"hello");
//! # Ok::<(), keres_memlock::Error>(())
//! ```

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use core::fmt;
use std::io;
use std::ptr::NonNull;

mod platform;

/// A fixed-size value stored in a locked memory region.
///
/// The region is page-aligned, zero-initialized by the operating system, and
/// remains readable through [`expose`](Self::expose) for the value's entire
/// lifetime. On drop, every byte in the reserved region is overwritten with
/// volatile zero writes, then the region is unlocked and unmapped.
///
/// The type intentionally does not implement [`fmt::Debug`] or
/// [`fmt::Display`], so secrets cannot be logged accidentally through
/// formatting.
///
/// # Thread safety
///
/// `LockedBytes` is `Send` and `Sync`: moving the owning value between threads
/// is sound, and shared references only expose immutable bytes. Mutation is
/// restricted to construction through [`new_with`](Self::new_with).
pub struct LockedBytes<const N: usize> {
    region: platform::Region,
}

impl<const N: usize> LockedBytes<N> {
    /// Allocates locked memory and copies `value` into it.
    ///
    /// Prefer [`new_with`](Self::new_with) when the secret is being created and
    /// should never exist in ordinary memory first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroLength`] when `N == 0`, or an allocation/locking
    /// error if the operating system cannot reserve or lock a page for this
    /// process.
    pub fn new(value: [u8; N]) -> Result<Self, Error> {
        Self::new_with(|buffer| *buffer = value)
    }

    /// Allocates locked memory, zeroes it, and calls `init` with a mutable
    /// view into the protected region.
    ///
    /// The closure runs after the region has been mapped and locked, and
    /// before a [`LockedBytes`] value is returned. If `init` panics, the
    /// region is still wiped, unlocked, and unmapped during unwinding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroLength`] when `N == 0`, or an allocation/locking
    /// error if the operating system cannot reserve or lock a page for this
    /// process. A failure to apply core-dump exclusion is reported as
    /// [`Error::DumpExclusion`] on platforms that support it.
    pub fn new_with(init: impl FnOnce(&mut [u8; N])) -> Result<Self, Error> {
        if N == 0 {
            return Err(Error::ZeroLength);
        }

        let region = platform::Region::allocate(N)?;
        // The mapping is returned as a raw pointer. Volatile zero writes make
        // every byte initialized before we create a Rust reference to it.
        wipe(region.ptr(), N);

        let mut storage = Self { region };
        let buffer = storage.buffer_mut();
        init(buffer);
        Ok(storage)
    }

    /// Borrows the protected bytes.
    ///
    /// The returned reference is tied to `self`; it remains valid only while
    /// this `LockedBytes` value is alive.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        // SAFETY: `region` reserves at least `N` bytes with suitable alignment
        // for `u8`, and `new_with` initializes the first `N` bytes before
        // returning.
        unsafe { &*self.region.ptr().as_ptr().cast::<[u8; N]>() }
    }

    fn buffer_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: `self` uniquely owns the region; `new_with` has zeroed the
        // first `N` bytes and no other reference to the region exists.
        unsafe { &mut *self.region.ptr().as_ptr().cast::<[u8; N]>() }
    }
}

// SAFETY: `LockedBytes` owns a unique mapping. Moving ownership between
// threads is sound because the allocation APIs and cleanup are not tied to a
// particular thread; shared access only exposes immutable bytes and mutation
// is restricted to construction before sharing.
unsafe impl<const N: usize> Send for LockedBytes<N> {}
// SAFETY: `LockedBytes` uniquely owns its mapping and only exposes immutable
// bytes through `&self`; the mapping is freed when the owner is dropped, which
// cannot race with shared borrows under Rust's aliasing rules.
unsafe impl<const N: usize> Sync for LockedBytes<N> {}

/// Errors returned when constructing locked memory.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A zero-length region was requested.
    ZeroLength,
    /// The operating system could not reserve address space.
    Allocate(io::Error),
    /// The operating system could not lock the region into physical memory.
    Lock(io::Error),
    /// The operating system could not apply core-dump exclusion.
    DumpExclusion(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLength => f.write_str("cannot lock an empty memory region"),
            Self::Allocate(err) => write!(f, "memory allocation failed: {err}"),
            Self::Lock(err) => write!(f, "memory locking failed: {err}"),
            Self::DumpExclusion(err) => write!(f, "core-dump exclusion failed: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroLength => None,
            Self::Allocate(err) | Self::Lock(err) | Self::DumpExclusion(err) => Some(err),
        }
    }
}

/// Overwrites `len` bytes at `ptr` with volatile zero writes.
///
/// Used both to initialize a freshly mapped region and to wipe it before
/// unlocking and unmapping. The compiler fence prevents the writes from being
/// reordered past the following syscall.
fn wipe(ptr: NonNull<u8>, len: usize) {
    // SAFETY: callers guarantee `ptr` is a valid writable allocation of at
    // least `len` bytes that is not aliased by any Rust reference.
    unsafe {
        for offset in 0..len {
            ptr.as_ptr().add(offset).write_volatile(0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Wipes and releases a region when it is dropped.
pub(crate) fn wipe_region(ptr: NonNull<u8>, len: usize) {
    wipe(ptr, len);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn new_round_trips_bytes() {
        let mut expected = [0u8; 32];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let secret = LockedBytes::new(expected).unwrap();
        assert_eq!(secret.expose(), &expected);
    }

    #[test]
    fn new_with_writes_directly_into_locked_memory() {
        let secret = LockedBytes::<16>::new_with(|buf| {
            buf[..5].copy_from_slice(b"hello");
        })
        .unwrap();
        assert_eq!(&secret.expose()[..5], b"hello");
        assert_eq!(&secret.expose()[5..], &[0u8; 11]);
    }

    #[test]
    fn zero_length_is_rejected() {
        assert!(matches!(LockedBytes::<0>::new([]), Err(Error::ZeroLength)));
        assert!(matches!(
            LockedBytes::<0>::new_with(|_| {}),
            Err(Error::ZeroLength)
        ));
    }

    #[test]
    fn repeated_create_and_drop_does_not_leak_regions() {
        for iteration in 0..64u8 {
            let secret = LockedBytes::new([iteration; 32]).unwrap();
            assert_eq!(secret.expose()[0], iteration);
        }
    }

    #[test]
    fn locked_bytes_is_send_and_sync() {
        assert_send_sync::<LockedBytes<32>>();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_mapping_is_locked_and_excluded_from_dumps() {
        let secret = LockedBytes::new([0x5a; 32]).unwrap();
        let address = secret.expose().as_ptr() as usize;
        let Ok(smaps) = std::fs::read_to_string("/proc/self/smaps") else {
            return;
        };

        let mut in_region = false;
        let mut flags: Option<Vec<&str>> = None;
        for line in smaps.lines() {
            if let Some((start, end)) = parse_smaps_range(line) {
                in_region = address >= start && address < end;
            } else if in_region {
                if let Some(rest) = line.strip_prefix("VmFlags:") {
                    flags = Some(rest.split_whitespace().collect());
                    break;
                }
            }
        }

        let flags = flags.expect("mapping containing the locked region was not found in smaps");
        assert!(flags.contains(&"lo"), "mapping is not locked: {flags:?}");
        assert!(
            flags.contains(&"dd"),
            "mapping is not excluded from core dumps: {flags:?}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn parse_smaps_range(line: &str) -> Option<(usize, usize)> {
        let (range, _) = line.split_once(' ')?;
        let (start, end) = range.split_once('-')?;
        Some((
            usize::from_str_radix(start, 16).ok()?,
            usize::from_str_radix(end, 16).ok()?,
        ))
    }
}
