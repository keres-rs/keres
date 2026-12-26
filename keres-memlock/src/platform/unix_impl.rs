use core::ptr::{self, NonNull};
use std::io;

use crate::Error;

/// An anonymous mapping that is locked in RAM and excluded from core dumps
/// where the platform supports per-page exclusion.
pub(crate) struct Region {
    ptr: NonNull<u8>,
    len: usize,
}

impl Region {
    /// Maps `len` bytes of private zeroed memory and locks it.
    ///
    /// `len` is already rounded up to a page multiple by the caller.
    pub(crate) fn allocate(len: usize) -> Result<Self, Error> {
        let page_size = page_size()?;
        let len = if len == 0 {
            0
        } else {
            len.checked_add(page_size - 1)
                .map(|value| (value / page_size) * page_size)
                .ok_or_else(|| {
                    Error::Allocate(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "requested size overflows the page-aligned allocation",
                    ))
                })?
        };
        if len == 0 {
            return Err(Error::ZeroLength);
        }

        // SAFETY: mmap is called with a fresh anonymous private mapping; the
        // result is checked against MAP_FAILED before being wrapped in
        // NonNull. The mapping is not aliased until `Region` is returned.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(Error::Allocate(io::Error::last_os_error()));
        }
        let Some(ptr) = NonNull::new(raw.cast::<u8>()) else {
            // mmap returned NULL (treated as failure because NonNull cannot
            // represent it). Preserve errno before unmapping the address.
            let err = io::Error::last_os_error();
            // SAFETY: raw is the address returned by the successful mmap
            // above and len is its size.
            unsafe {
                let _ = libc::munmap(raw, len);
            }
            return Err(Error::Allocate(err));
        };

        // Construct the guard before the fallible locking calls so every
        // early return runs the same wipe/unlock/unmap cleanup.
        let region = Self { ptr, len };

        // SAFETY: ptr/len describe the mapping created above.
        if unsafe { libc::mlock(ptr.as_ptr().cast(), len) } != 0 {
            return Err(Error::Lock(io::Error::last_os_error()));
        }

        exclude_from_dumps(ptr, len)?;
        Ok(region)
    }

    pub(crate) fn ptr(&self) -> NonNull<u8> {
        self.ptr
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        crate::wipe_region(self.ptr, self.len);
        // SAFETY: ptr/len describe the mapping allocated and locked in
        // `allocate`; unlocking is best effort because Drop cannot report
        // errors. The following munmap releases the mapping regardless.
        unsafe {
            let _ = libc::munlock(self.ptr.as_ptr().cast(), self.len);
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

/// Returns the operating system page size.
fn page_size() -> Result<usize, Error> {
    // SAFETY: sysconf is a thread-safe query with no pointer arguments.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 {
        return Err(Error::Allocate(io::Error::new(
            io::ErrorKind::InvalidInput,
            "operating system returned an invalid page size",
        )));
    }
    usize::try_from(size).map_err(|_| {
        Error::Allocate(io::Error::new(
            io::ErrorKind::InvalidInput,
            "operating system page size does not fit in usize",
        ))
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn exclude_from_dumps(ptr: NonNull<u8>, len: usize) -> Result<(), Error> {
    // SAFETY: ptr/len describe the private anonymous mapping created above.
    if unsafe { libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_DONTDUMP) } != 0 {
        return Err(Error::DumpExclusion(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
fn exclude_from_dumps(ptr: NonNull<u8>, len: usize) -> Result<(), Error> {
    // SAFETY: ptr/len describe the private anonymous mapping created above.
    if unsafe { libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_NOCORE) } != 0 {
        return Err(Error::DumpExclusion(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
fn exclude_from_dumps(_ptr: NonNull<u8>, _len: usize) -> Result<(), Error> {
    // Other Unix platforms, including macOS, do not expose a per-page
    // core-dump exclusion primitive. The crate documents this limitation.
    Ok(())
}
