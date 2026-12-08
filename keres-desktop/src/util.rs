use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Path to the small UI preferences file (zoom level, ...).
pub fn prefs_path() -> PathBuf {
    data_dir().join("ui.toml")
}

/// Load the saved zoom level, falling back to the default (115%).
pub fn load_zoom() -> u16 {
    let path = prefs_path();
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return 115;
    };
    for line in contents.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("zoom") {
            let rest = rest.trim_start_matches([' ', '=', '\t']);
            if let Ok(n) = rest.trim().parse::<u16>() {
                return n.clamp(80, 300);
            }
        }
    }
    115
}

/// Persist the zoom level to disk (best-effort).
pub fn save_zoom(percent: u16) {
    let path = prefs_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, format!("zoom = {percent}\n"));
}

/// Base directory for all Keres state. Override with `KERES_HOME`.
///
/// When `HOME` is unavailable, use `USERPROFILE` on Windows.
/// Existing Krypton users are transparently pointed at `~/.krypton` when
/// `~/.keres` does not exist yet, so their old vaults remain reachable for
/// migration. [`using_legacy_dir`] lets the UI warn about that case.
pub fn data_dir() -> PathBuf {
    data_dir_settings().0.clone()
}

/// Whether [`data_dir`] fell back to the pre-rename Krypton directory.
pub fn using_legacy_dir() -> bool {
    data_dir_settings().1
}

fn data_dir_settings() -> &'static (PathBuf, bool) {
    static SETTINGS: OnceLock<(PathBuf, bool)> = OnceLock::new();
    SETTINGS.get_or_init(|| {
        resolve_data_dir(
            std::env::var_os("KERES_HOME"),
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            Path::exists,
            || cfg!(windows) && working_dir_has_vaults(),
        )
    })
}

fn resolve_data_dir(
    override_dir: Option<OsString>,
    home: Option<OsString>,
    user_profile: Option<OsString>,
    exists: impl Fn(&Path) -> bool,
    keep_working_dir: impl FnOnce() -> bool,
) -> (PathBuf, bool) {
    if let Some(dir) = override_dir.filter(|dir| !dir.is_empty()) {
        return (PathBuf::from(dir), false);
    }
    let home = home.filter(|dir| !dir.is_empty());
    let was_missing_home = home.is_none();
    let Some(home) = home.or_else(|| user_profile.filter(|dir| !dir.is_empty())) else {
        return (PathBuf::from("."), false);
    };

    let home = PathBuf::from(home);
    let modern = home.join(".keres");
    let legacy = home.join(".krypton");
    if exists(&modern) {
        return (modern, false);
    }
    if exists(&legacy) {
        return (legacy, true);
    }
    // Older Windows builds used the working directory when only USERPROFILE
    // was set. Keep existing vaults reachable without moving them.
    if was_missing_home && keep_working_dir() {
        return (PathBuf::from("."), false);
    }
    (modern, false)
}

fn working_dir_has_vaults() -> bool {
    let has_vault = |path| {
        let vault = keres::Vault::new(path);
        vault.exists() || vault.has_recovery_kit()
    };
    has_vault(PathBuf::from("passwords"))
        || std::fs::read_dir("vaults")
            .is_ok_and(|entries| entries.flatten().any(|entry| has_vault(entry.path())))
}

pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_data_dir_takes_priority() {
        let settings = resolve_data_dir(
            Some("override".into()),
            Some("home".into()),
            Some("profile".into()),
            |_| true,
            || true,
        );
        assert_eq!(settings, ("override".into(), false));
    }

    #[test]
    fn uses_windows_profile_when_home_is_absent_or_empty() {
        for home in [None, Some(OsString::new())] {
            let settings =
                resolve_data_dir(None, home, Some("profile".into()), |_| false, || false);
            assert_eq!(settings, (Path::new("profile").join(".keres"), false));
        }
    }

    #[test]
    fn home_takes_priority_and_legacy_requires_no_modern_dir() {
        let home = Path::new("home");
        for modern_exists in [false, true] {
            let settings = resolve_data_dir(
                None,
                Some(home.as_os_str().to_owned()),
                Some("profile".into()),
                |path| {
                    path == home.join(".krypton") || modern_exists && path == home.join(".keres")
                },
                || false,
            );
            let expected_dir = home.join(if modern_exists { ".keres" } else { ".krypton" });
            assert_eq!(settings, (expected_dir, !modern_exists));
        }
    }

    #[test]
    fn keeps_existing_windows_working_directory_vaults() {
        let settings = resolve_data_dir(None, None, Some("profile".into()), |_| false, || true);
        assert_eq!(settings, (".".into(), false));
    }
}
