//! Small ordered directory walker.
//!
//! Replaces the `walkdir` dependency with a `std::fs::read_dir` traversal that
//! preserves the properties the vault relied on:
//!
//! * depth-first, parents before children (a child's parent manifest record is
//!   always inserted first);
//! * siblings sorted by file name, so the stored order is stable;
//! * symlinks are reported as symlinks and never followed, so a tree cannot
//!   escape through a planted link;
//! * special files (FIFOs, sockets, devices) are reported and skipped by the
//!   caller.
//!
//! It walks the whole tree eagerly, matching the previous behaviour: the vault
//! pre-flights every destination before writing any blob.

use std::path::{Path, PathBuf};

/// One entry yielded by [`walk`].
pub(crate) struct WalkEntry {
    /// Absolute or caller-relative path.
    pub path: PathBuf,
    /// Whether this is a regular file (symlinks are not files here).
    pub is_file: bool,
    /// Whether this is a directory (symlinks are not directories here).
    pub is_dir: bool,
    /// Whether this is a symbolic link. Never followed.
    pub is_symlink: bool,
}

/// Walks `root` depth-first, including `root` itself as the first entry.
pub(crate) fn walk(root: &Path) -> std::io::Result<Vec<WalkEntry>> {
    let metadata = std::fs::symlink_metadata(root)?;
    let file_type = metadata.file_type();
    let mut out = vec![WalkEntry {
        path: root.to_path_buf(),
        is_file: file_type.is_file(),
        is_dir: file_type.is_dir(),
        is_symlink: file_type.is_symlink(),
    }];
    if file_type.is_dir() {
        walk_dir(root, &mut out)?;
    }
    Ok(out)
}

fn walk_dir(dir: &Path, out: &mut Vec<WalkEntry>) -> std::io::Result<()> {
    let mut children = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    // `DirEntry::file_name` compares as `OsStr`, which orders the same way as
    // `walkdir`'s `sort_by_file_name`.
    children.sort_by_key(|entry| entry.file_name());

    for child in children {
        let path = child.path();
        // `DirEntry::file_type` is an `lstat`: symlinks are not followed.
        let file_type = child.file_type()?;
        out.push(WalkEntry {
            path: path.clone(),
            is_file: file_type.is_file(),
            is_dir: file_type.is_dir(),
            is_symlink: file_type.is_symlink(),
        });
        if file_type.is_dir() {
            walk_dir(&path, out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents_precede_children_and_siblings_are_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("b/nested")).unwrap();
        std::fs::create_dir_all(tmp.path().join("a")).unwrap();
        std::fs::write(tmp.path().join("b/z.txt"), b"z").unwrap();
        std::fs::write(tmp.path().join("b/a.txt"), b"a").unwrap();

        let names: Vec<String> = walk(tmp.path())
            .unwrap()
            .into_iter()
            .map(|e| {
                e.path
                    .strip_prefix(tmp.path())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(names, vec!["", "a", "b", "b/a.txt", "b/nested", "b/z.txt",]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_reported_and_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("link")).unwrap();

        let entries = walk(tmp.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].is_symlink);
        assert!(!entries[1].is_dir);
        assert!(!entries[1].is_file);
    }
}
