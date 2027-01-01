//! Filesystem helpers: atomic writes, durability and permission hardening.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::faults;
use crate::{crypto, error::Error};

/// Builds a unique temp path next to `target` (same directory, so `rename`
/// stays atomic on all platforms).
pub(crate) fn sibling_temp_path(target: &Path) -> PathBuf {
    let dir = target.parent().map(Path::to_path_buf).unwrap_or_default();
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "keres-out".into());
    let rnd = crypto::random_nonce();
    dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        hex_prefix(&rnd)
    ))
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Captures the portable subset of an entry's metadata: Unix permission bits
/// and the modification time.
///
/// Only the low nine permission bits (`0o777`) are returned. Setuid, setgid
/// and sticky bits are intentionally dropped: restoring them on extraction
/// would let a vault entry elevate privileges on the host.
///
/// A missing or unreadable source yields `(None, None)`; callers store that as
/// "no recorded metadata" and extraction keeps the private defaults.
pub(crate) fn capture_metadata(path: &Path) -> (Option<u32>, Option<std::time::SystemTime>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (None, None);
    };
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = None;
    (mode, meta.modified().ok())
}

/// Applies recorded mode and modification time to an extracted entry.
///
/// Mode is applied first so the final mtime is not disturbed. Non-Unix
/// platforms ignore `mode` (Windows has no equivalent permission model);
/// `modified` is honored everywhere through `filetime`.
pub(crate) fn restore_metadata(
    path: &Path,
    mode: Option<u32>,
    modified: Option<std::time::SystemTime>,
) -> Result<()> {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))?;
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Some(time) = modified {
        // `std::fs::set_times` is newer than the crate MSRV, so use `filetime`
        // for this one operation. The crate deprecates it in favor of the
        // newer std API we cannot adopt yet.
        #[allow(deprecated)]
        filetime::set_file_mtime(path, filetime::FileTime::from_system_time(time))?;
    }
    Ok(())
}

/// Reads a file, refusing anything longer than `max_len` bytes.
///
/// Returns `Ok(None)` when the file does not exist. The size is enforced both
/// from metadata and while reading, so a hostile file cannot force an
/// unbounded allocation.
pub(crate) fn read_bounded(path: &Path, max_len: u64) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if file
        .metadata()
        .map(|meta| meta.is_file() && meta.len() > max_len)
        .unwrap_or(false)
    {
        return Err(Error::InvalidVault);
    }
    let mut bytes = Vec::new();
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_len {
        return Err(Error::InvalidVault);
    }
    Ok(Some(bytes))
}

/// Reads a UTF-8 text file, refusing anything longer than `max_len` bytes.
///
/// Returns `Ok(None)` when the file does not exist. The size is enforced while
/// reading, so a hostile file cannot force an unbounded allocation.
pub(crate) fn read_to_string_bounded(path: &Path, max_len: u64) -> Result<Option<String>> {
    let Some(bytes) = read_bounded(path, max_len)? else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| Error::InvalidVault)
}

/// Creates a new file that only the owner can read or write.
///
/// `create_new` maps to `O_CREAT | O_EXCL`, so the call fails if anything —
/// including a symlink — already occupies `path`. Combined with the random
/// temp suffix this closes the classic shared-directory attack where an
/// attacker plants a link under the expected temp name and has plaintext
/// written through it. On Unix the file is created with mode `0600` from the
/// start, so there is no window in which it is group- or world-readable.
pub(crate) fn create_private_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

/// Writes `bytes` to `path` atomically.
///
/// The data is written to a temporary file in the same directory, flushed to
/// disk, and then renamed over the target path. A crash mid-write therefore
/// leaves either the old or the new file intact — never a truncated mix. This
/// is critical for the vault config and manifest: losing them bricks the
/// entire vault.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.parent().is_none() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target has no parent directory",
        )));
    }

    let tmp = sibling_temp_path(path);

    let write_result = (|| -> Result<()> {
        faults::hit();
        let mut f = create_private_file(&tmp)?;
        faults::hit();
        f.write_all(bytes)?;
        faults::hit();
        f.sync_all()?;
        faults::hit();
        drop(f);
        // `rename` replaces an existing destination on Unix and Windows
        // (Windows uses MoveFileEx with MOVEFILE_REPLACE_EXISTING), so the
        // old file is never deleted ahead of the new one.
        fs::rename(&tmp, path)?;
        faults::hit();
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
        faults::hit();
        write_result
    } else {
        let sync_result = sync_dir(path.parent().expect("checked above"));
        faults::hit();
        sync_result
    }
}

/// Flushes a directory entry change to disk so renames are durable across
/// power loss.
///
/// On Unix this opens the directory and calls `sync_all`. Filesystems that
/// report directory fsync as unsupported are treated as best-effort, matching
/// platforms without an exposed directory-fsync primitive; other errors are
/// returned so callers can report that durability was not confirmed.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    // `Path::parent` for a relative file name yields `Some("")`; treat that
    // as the current directory rather than trying to open an empty path.
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    #[cfg(unix)]
    {
        let d = File::open(dir)?;
        match d.sync_all() {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Restricts permissions of an existing file to owner-only on Unix.
///
/// No-op on other platforms. Best-effort: failures are ignored because the
/// caller may legitimately be writing into a filesystem that does not support
/// POSIX permissions. New files should use [`create_private_file`] instead,
/// which never creates the file with looser permissions in the first place.
pub(crate) fn restrict_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Creates a directory (and parents) with hardened permissions on Unix.
///
/// Newly created directories get mode `0700` at creation time, so there is no
/// window where a vault directory is traversable by other users.
pub(crate) fn create_private_dir(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            // Refuse to follow a planted symlink or to treat a non-directory
            // as a directory: extraction must stay inside the destination tree.
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Error::Operation(format!(
                    "not a real directory: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(path)?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Removes a file if it exists; missing files are not an error here.
pub(crate) fn remove_file_if_exists(path: &Path) -> Result<()> {
    faults::hit();
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_read_enforces_limit_and_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        assert_eq!(read_to_string_bounded(&path, 8).unwrap(), None);

        std::fs::write(&path, b"short").unwrap();
        assert_eq!(
            read_to_string_bounded(&path, 8).unwrap().as_deref(),
            Some("short")
        );

        std::fs::write(&path, b"too long").unwrap();
        assert!(matches!(
            read_to_string_bounded(&path, 4),
            Err(Error::InvalidVault)
        ));

        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            read_to_string_bounded(&path, 4),
            Err(Error::InvalidVault)
        ));
    }

    #[test]
    fn private_file_refuses_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exists");
        std::fs::write(&path, b"original").unwrap();

        assert!(create_private_file(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_owner_only_from_creation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        drop(create_private_file(&path).unwrap());

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn sync_dir_surfaces_errors_for_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(sync_dir(&missing).is_err());
        assert!(sync_dir(dir.path()).is_ok());
        assert!(sync_dir(Path::new("")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn private_file_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"do not touch").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(create_private_file(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
    }
}
