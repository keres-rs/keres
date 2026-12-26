use core::ptr;
use core::ptr::NonNull;
use std::io;

use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_READWRITE,
};

use crate::Error;

/// A VirtualAlloc region locked with VirtualLock.
pub(crate) struct Region {
    ptr: NonNull<u8>,
    len: usize,
}

impl Region {
    pub(crate) fn allocate(len: usize) -> Result<Self, Error> {
        if len == 0 {
            return Err(Error::ZeroLength);
        }

        // SAFETY: VirtualAlloc reserves and commits a fresh private region of
        // `len` bytes. The returned pointer is null on failure.
        let raw =
            unsafe { VirtualAlloc(ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        let Some(ptr) = NonNull::new(raw.cast::<u8>()) else {
            return Err(Error::Allocate(io::Error::last_os_error()));
        };

        // Construct the guard before VirtualLock so failure runs cleanup.
        let region = Self { ptr, len };

        // SAFETY: ptr/len describe the committed region allocated above.
        if unsafe { VirtualLock(ptr.as_ptr().cast(), len) } == 0 {
            return Err(Error::Lock(io::Error::last_os_error()));
        }

        // Windows does not provide a per-page core-dump exclusion primitive
        // for VirtualAlloc pages; VirtualLock only prevents paging to the
        // pagefile. This limitation is documented on the crate.
        Ok(region)
    }

    pub(crate) fn ptr(&self) -> NonNull<u8> {
        self.ptr
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        crate::wipe_region(self.ptr, self.len);
        // SAFETY: ptr/len describe the region allocated and locked in
        // `allocate`. Unlock is best effort; VirtualFree with dwSize = 0 and
        // MEM_RELEASE releases the entire allocation.
        unsafe {
            let _ = VirtualUnlock(self.ptr.as_ptr().cast(), self.len);
            let _ = VirtualFree(self.ptr.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}
