use std::path::PathBuf;

use keres::{Error, Result, Vault};
use zeroize::Zeroizing;

pub(crate) fn require_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.trim().is_empty() {
        return Err(Error::Operation("new passphrase must not be blank".into()));
    }
    Ok(())
}

pub struct PasswordsStore {
    pub path: PathBuf,
    pub vault: Option<Vault>,
}

impl Default for PasswordsStore {
    fn default() -> Self {
        Self {
            path: crate::util::data_dir().join("passwords"),
            vault: None,
        }
    }
}

fn sanitize_name(name: &str) -> String {
    let trimmed = name.trim();
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == ':' || c == '\0' {
                '-'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        "entry".to_string()
    } else {
        cleaned
    }
}

pub fn create(session: &mut PasswordsStore, password: &str) -> Result<String> {
    require_new_passphrase(password)?;
    let mut vault = Vault::new(session.path.clone());
    vault.init(password)?;
    session.vault = Some(vault);
    Ok(format!(
        "Password vault created at {}",
        session.path.display()
    ))
}

pub fn unlock(session: &mut PasswordsStore, password: &str) -> Result<String> {
    if session.vault.is_some() {
        return Err(keres::Error::VaultUnlocked);
    }
    if !Vault::new(session.path.clone()).exists() {
        return Err(keres::Error::VaultNotFound);
    }
    let mut vault = Vault::new(session.path.clone());
    vault.unlock(password)?;
    session.vault = Some(vault);
    Ok("Password vault unlocked".to_string())
}

pub fn lock(session: &mut PasswordsStore) -> Result<String> {
    match session.vault.take() {
        Some(mut v) => {
            v.lock();
            Ok("Password vault locked".to_string())
        }
        None => Err(keres::Error::VaultLocked),
    }
}

/// Returns (entry name, display name, username) for each stored entry.
pub fn list_entries(session: &PasswordsStore) -> Result<Vec<(String, String, String)>> {
    let vault = session.vault.as_ref().ok_or(keres::Error::VaultLocked)?;
    let mut out = Vec::new();
    for e in vault.list()? {
        if let Some(display) = e.name.strip_suffix(".txt") {
            let username = read_entry(session, &e.name)
                .map(|(_, u)| u)
                .unwrap_or_default();
            out.push((e.name.clone(), display.to_string(), username));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

fn read_entry(session: &PasswordsStore, entry_name: &str) -> Result<(Zeroizing<String>, String)> {
    let vault = session.vault.as_ref().ok_or(keres::Error::VaultLocked)?;
    let mut content = Zeroizing::new(Vec::new());
    vault.extract_to_writer(entry_name, &mut *content)?;
    let text = std::str::from_utf8(&content).map_err(|_| keres::Error::MalformedPayload)?;
    let mut lines = text.lines();
    let password = Zeroizing::new(lines.next().unwrap_or_default().to_string());
    let username = lines.next().unwrap_or_default().to_string();
    Ok((password, username))
}

/// Stores an entry. The secret may be empty: this is an entry payload, not a
/// vault passphrase, so the blank-passphrase policy does not apply.
pub fn save_entry(
    session: &mut PasswordsStore,
    name: &str,
    username: &str,
    password: &str,
) -> Result<String> {
    let vault = session.vault.as_mut().ok_or(keres::Error::VaultLocked)?;
    let clean = sanitize_name(name);
    let entry_name = format!("{clean}.txt");
    let content = Zeroizing::new(format!("{password}\n{username}\n"));

    // Keep the plaintext in memory. The reader/writer API avoids the
    // temporary file the previous implementation needed, so secrets never
    // reach the filesystem unencrypted.
    vault.add_from_reader(&entry_name, content.as_bytes(), Some(content.len() as u64))?;
    Ok(format!("Saved entry '{name}'"))
}

pub fn entry_password(session: &PasswordsStore, entry_name: &str) -> Result<Zeroizing<String>> {
    let (password, _) = read_entry(session, entry_name)?;
    Ok(password)
}

pub fn remove_entry(session: &mut PasswordsStore, entry_name: &str) -> Result<String> {
    let vault = session.vault.as_mut().ok_or(keres::Error::VaultLocked)?;
    vault.remove(entry_name)?;
    Ok(format!("Removed entry '{entry_name}'"))
}

fn unbiased_index(byte: u8, len: usize) -> Option<usize> {
    // Reject bytes in the incomplete final block so every charset position
    // has exactly the same probability.
    let limit = 256 - (256 % len);
    (usize::from(byte) < limit).then(|| usize::from(byte) % len)
}

pub fn generate(length: usize, symbols: bool) -> Result<Zeroizing<String>> {
    let mut charset: Vec<u8> =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".to_vec();
    if symbols {
        charset.extend_from_slice(b"!@#$%^&*-_=+?");
    }
    let mut random = Zeroizing::new(vec![0u8; length.max(1)]);
    let mut out = Zeroizing::new(String::with_capacity(length));
    while out.len() < length {
        keres::crypto::fill_random(random.as_mut_slice());
        for &byte in random.as_slice() {
            if let Some(index) = unbiased_index(byte, charset.len()) {
                out.push(charset[index] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_passphrases_must_contain_a_non_whitespace_character() {
        assert!(require_new_passphrase("").is_err());
        assert!(require_new_passphrase(" \t").is_err());
        assert!(require_new_passphrase(" phrase with spaces ").is_ok());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwords");
        let mut store = PasswordsStore {
            path: path.clone(),
            vault: None,
        };
        assert!(create(&mut store, " ").is_err());
        assert!(!path.exists());
        assert!(store.vault.is_none());
    }

    #[test]
    fn stored_entry_secrets_may_be_blank() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PasswordsStore {
            path: dir.path().join("passwords"),
            vault: None,
        };
        create(&mut store, "pw").unwrap();
        save_entry(&mut store, "note", "me", "").unwrap();
        assert_eq!(entry_password(&store, "note.txt").unwrap().as_str(), "");
    }

    #[test]
    fn rejection_sampling_is_unbiased_for_both_charsets() {
        for len in [62usize, 78] {
            let limit = 256 - (256 % len);
            let mut counts = vec![0usize; len];
            for byte in 0..=u8::MAX {
                match unbiased_index(byte, len) {
                    Some(index) => {
                        assert!(usize::from(byte) < limit);
                        counts[index] += 1;
                    }
                    None => assert!(usize::from(byte) >= limit),
                }
            }
            assert!(counts.iter().all(|&count| count == 256 / len));
        }
    }
}
