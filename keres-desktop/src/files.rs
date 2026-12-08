use keres::{Error, Result};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub(crate) fn write_new_file<T>(
    output: &Path,
    write: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let already_exists = || {
        Error::Operation(format!(
            "{} already exists; choose a new output path",
            output.display()
        ))
    };
    match output.symlink_metadata() {
        Ok(_) => return Err(already_exists()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged = tempfile::NamedTempFile::new_in(parent)?.into_temp_path();
    let result = write(&staged)?;
    staged.persist_noclobber(output).map_err(|error| {
        if error.error.kind() == ErrorKind::AlreadyExists {
            already_exists()
        } else {
            error.error.into()
        }
    })?;
    // `persist_noclobber` renames the staged file into place. The library's own
    // atomic writes sync the parent directory; do the same here so the new
    // name is durable after a crash. Best-effort: some filesystems reject
    // fsync on a directory.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(result)
}

pub fn encrypt_file(
    password: &str,
    input: &Path,
    output: Option<&Path>,
) -> Result<(PathBuf, String)> {
    crate::passwords::require_new_passphrase(password)?;
    if !input.is_file() {
        return Err(Error::Operation("input file does not exist".into()));
    }
    let note = if output.is_none() {
        " (auto-generated container name; original filename stays hidden)"
    } else {
        ""
    };
    let out = output.map_or_else(random_container_path, Path::to_path_buf);
    write_new_file(&out, |staged| {
        keres::encrypt_file(password, input, Some(staged))
    })?;
    Ok((
        out.clone(),
        format!("Encrypted {} -> {}{note}", input.display(), out.display()),
    ))
}

fn random_container_path() -> PathBuf {
    let mut first = [0u8; 16];
    let mut second = [0u8; 16];
    keres::crypto::fill_random(&mut first);
    keres::crypto::fill_random(&mut second);
    PathBuf::from(format!(
        "{:032x}{:032x}.krs",
        u128::from_be_bytes(first),
        u128::from_be_bytes(second)
    ))
}

pub fn decrypt_file(
    password: &str,
    input: &Path,
    output: &Path,
) -> Result<(String, PathBuf, String)> {
    if !input.is_file() {
        return Err(Error::Operation("input file does not exist".into()));
    }
    let original = write_new_file(output, |staged| {
        keres::decrypt_file(password, input, staged)
    })?;
    Ok((
        original.clone(),
        output.to_path_buf(),
        format!(
            "Decrypted {} -> {}\nRecovered original filename: {}",
            input.display(),
            output.display(),
            original
        ),
    ))
}

/// Derives a default output path for decryption when the user leaves the field blank.
pub fn default_decrypt_output(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());
    input.with_file_name(format!("{stem}.decrypted"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_outputs_preserve_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input.txt");
        let container = dir.path().join("file.krs");
        let output = dir.path().join("output.txt");
        std::fs::write(&input, b"original").unwrap();
        std::fs::write(&output, b"existing output").unwrap();

        assert!(encrypt_file("test", &input, Some(&input)).is_err());
        assert_eq!(std::fs::read(&input).unwrap(), b"original");
        encrypt_file("test", &input, Some(&container)).unwrap();
        assert!(decrypt_file("test", &container, &output).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing output");
    }

    #[test]
    fn file_commit_preserves_a_destination_created_during_staging() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("output.txt");
        let result = write_new_file(&output, |staged| {
            std::fs::write(staged, b"staged output")?;
            std::fs::write(&output, b"other writer")?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"other writer");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
