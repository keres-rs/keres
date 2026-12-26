#[cfg(unix)]
mod unix_impl;
#[cfg(unix)]
pub(crate) use unix_impl::Region;

#[cfg(windows)]
mod windows_impl;
#[cfg(windows)]
pub(crate) use windows_impl::Region;

#[cfg(not(any(unix, windows)))]
compile_error!("keres-memlock supports Unix and Windows targets");
