//! Opt-in deep rotation: re-encrypt every entry under a fresh master key.
//!
//! This is distinct from [`crate::Vault::change_password`], which only
//! re-wraps the existing master key. Rotation generates a new master, streams
//! every blob through re-encryption, and rewrites the index under the new key.
//! It is slow by design and is the only operation that changes the data key.
//!
//! # Crash safety
//!
//! Rotation follows the same rule as every other mutation: new data first,
//! commit last. It additionally writes a small `vault.rotate` journal before
//! switching `vault.config`. The journal records the new (wrapped) config,
//! the SHA-256 of the staged manifest, and the old blob paths — never a
//! plaintext key. The journal is authenticated with a key derived from the
//! new master, so [`recover`] only completes the swap and performs cleanup
//! after the new password unlocks the installed config and the journal MAC
//! verifies. A crash before the config switch is rolled back safely on the
//! next unlock; staged blobs remain ordinary orphans for `prune_orphans`.
//!
//! # Credentials
//!
//! Rotation produces a fresh single-slot config under the caller's new
//! password. Extra keyslots and any existing recovery kit wrap the old master
//! key and cannot survive, so they are invalidated (the kit file is removed).

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, Key};
use crate::error::{Error, Result};
use crate::faults;
use crate::fsutil;
use crate::padding::Padding;
use crate::vault::index_log;
use crate::vault::keystore::VaultConfig;
use crate::vault::manifest::{self, EntryMetadata, ManifestMap};
use crate::vault::recovery;

use super::file_ops as blobs;

/// Journal file written before the manifest swap.
const JOURNAL_FILE: &str = "vault.rotate";
/// Journal schema version.
const JOURNAL_VERSION: u32 = 2;
/// Upper bound on accepted `vault.rotate` JSON.
const MAX_JOURNAL_LEN: u64 = 64 * 1024 * 1024;
/// Domain separation for the journal MAC key.
const JOURNAL_MAC_SALT: &[u8] = b"keres-vault-rotation-journal-salt-v2";
/// Domain separation for the journal MAC payload.
const JOURNAL_MAC_INFO: &[u8] = b"keres-vault-rotation-journal-v2";

/// Outcome of a successful deep rotation.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct RotationReport {
    /// Entries rewritten under the new master key.
    pub entries: usize,
    /// Plaintext bytes re-encrypted for file entries.
    pub bytes: u64,
    /// Keyslots dropped because they wrapped the old master key.
    pub discarded_keyslots: usize,
    /// X25519 recipients dropped because they wrapped the old master key.
    pub discarded_recipients: usize,
    /// Whether a recovery kit wrapping the old master key was removed.
    pub recovery_kit_removed: bool,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: u32,
    manifest_sha256: [u8; 32],
    config: String,
    /// Vault-relative paths of blobs encrypted under the old master. Recovery
    /// deletes them after the swap so an interrupted rotation cannot leave
    /// old-key ciphertext behind.
    #[serde(default)]
    old_blobs: Vec<String>,
    /// HMAC-SHA256 over the journal fields under the new master key. Recovery
    /// requires the key that matches the installed config before it trusts any
    /// journal-controlled path or performs destructive cleanup.
    mac: [u8; 32],
}

#[derive(Serialize)]
struct JournalMacInput<'a> {
    version: u32,
    manifest_sha256: &'a [u8; 32],
    config: &'a str,
    old_blobs: &'a [String],
}

fn journal_mac(
    master: &Key,
    version: u32,
    manifest_sha256: &[u8; 32],
    config: &str,
    old_blobs: &[String],
) -> Result<[u8; 32]> {
    let payload = serde_json::to_vec(&JournalMacInput {
        version,
        manifest_sha256,
        config,
        old_blobs,
    })
    .map_err(|_| Error::InvalidVault)?;
    let key = crypto::derive_subkey(master, JOURNAL_MAC_SALT, JOURNAL_MAC_INFO);
    Ok(crypto::hmac_sha256(key.expose(), &payload))
}

/// Whether an interrupted rotation left a journal behind.
pub(crate) fn pending(vault_dir: &Path) -> bool {
    journal_path(vault_dir).is_file()
}

/// Re-encrypts every manifest entry from `old_master` to `new_master`.
///
/// The caller holds the exclusive vault lock and has already unwrapped
/// `old_master` and built a single-slot `new_config` around `new_master`.
/// `discarded_keyslots` is the number of old slots that cannot survive.
/// `discarded_recipients` is the number of old X25519 wrappings that cannot
/// survive.
/// Names in `removed` are omitted from the new index (used by
/// [`crate::Vault::erase`] to make removal and rotation a single commit).
pub(crate) fn run(
    vault_dir: &Path,
    old_master: &Key,
    new_master: &Key,
    new_config: &VaultConfig,
    discarded_keyslots: usize,
    discarded_recipients: usize,
    removed: &HashSet<String>,
) -> Result<RotationReport> {
    let (old_files, padding, old_vault_id) = manifest::load_with_vault_id(vault_dir, old_master)?;
    let vault_id = old_vault_id.unwrap_or_else(manifest::new_vault_id);

    let mut new_files = ManifestMap::new();
    let mut report = RotationReport {
        discarded_keyslots,
        discarded_recipients,
        ..RotationReport::default()
    };

    for (vault_path, old) in &old_files {
        if removed.contains(vault_path) {
            continue;
        }
        let mut meta = old.clone();
        if old.is_directory {
            // Authenticate the placeholder before replacing it.
            blobs::read_entry_checked(vault_dir, old_master, old, |_| Ok(()))?;
            let (_, hash, _) = blobs::write_entry_from_reader(
                vault_dir,
                new_master,
                &old.id,
                &meta,
                None,
                Padding::None,
                None,
            )?;
            meta.original_size = 0;
            meta.content_hash = Some(hash);
        } else {
            let (size, hash) =
                copy_file(vault_dir, old_master, new_master, &old.id, &meta, padding)?;
            meta.original_size = size;
            meta.content_hash = Some(hash);
            report.bytes += size;
        }
        report.entries += 1;
        new_files.insert(vault_path.clone(), meta);
    }

    let manifest_blob =
        manifest::encode_with_vault_id(&new_files, new_master, 1, padding, vault_id)?;
    let digest = sha256_bytes(&manifest_blob);
    fsutil::atomic_write(&next_manifest_path(vault_dir), &manifest_blob)?;

    let config_json = super::encode_config(new_config)?;
    let old_blobs: Vec<String> = old_files
        .values()
        .map(|old| {
            let path = blobs::blob_path(vault_dir, old_master, &old.id);
            path.strip_prefix(vault_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string()
        })
        .collect();
    let mac = journal_mac(
        new_master,
        JOURNAL_VERSION,
        &digest,
        &config_json,
        &old_blobs,
    )?;
    let journal = Journal {
        version: JOURNAL_VERSION,
        manifest_sha256: digest,
        config: config_json.clone(),
        old_blobs,
        mac,
    };
    let journal_json = serde_json::to_vec(&journal).map_err(|_| Error::InvalidVault)?;
    if journal_json.len() as u64 > MAX_JOURNAL_LEN {
        return Err(Error::Operation(
            "rotation journal exceeds the size limit".into(),
        ));
    }

    // Commit point: the journal is durable, then the config is switched to
    // the new master. Recovery only trusts the journal when the installed
    // config matches it and the MAC verifies under the new master.
    fsutil::atomic_write(&journal_path(vault_dir), &journal_json)?;
    faults::hit();

    fsutil::atomic_write(&vault_dir.join("vault.config"), config_json.as_bytes())?;
    faults::hit();

    std::fs::rename(next_manifest_path(vault_dir), manifest::path(vault_dir))?;
    faults::hit();
    fsutil::sync_dir(&vault_dir.join("d"))?;

    report.recovery_kit_removed = recovery::exists(vault_dir);
    recovery::remove(vault_dir)?;
    faults::hit();

    // The index log was encrypted under the old master and extends the old
    // snapshot; the new snapshot replaces both. Make any record a writer is
    // still waiting on durable first: the new snapshot contains it, but the
    // writer must not return before one of the two is on disk.
    index_log::flush_pending(vault_dir)?;
    index_log::remove_all(vault_dir)?;
    index_log::write_anchor(
        vault_dir,
        new_master,
        &index_log::AnchorTarget {
            vault_id,
            generation: 1,
            records: 0,
            log_id: None,
        },
    )?;
    faults::hit();

    // Old blobs are unreachable under the new master. Best-effort cleanup; the
    // journal still lists them, so recovery retries after a crash. Anything
    // left behind is also reclaimed by `prune_orphans`.
    for old in old_files.values() {
        let _ = blobs::remove_blob(vault_dir, old_master, &old.id);
    }
    fsutil::remove_file_if_exists(&journal_path(vault_dir))?;

    Ok(report)
}

/// Drops any staged manifest when no rotation journal exists.
///
/// Safe to call before authentication: only a staging file is removed, never
/// canonical state.
pub(crate) fn cleanup_orphans(vault_dir: &Path) {
    if !pending(vault_dir) {
        let _ = fs::remove_file(next_manifest_path(vault_dir));
    }
}

/// Completes or rolls back an interrupted rotation.
///
/// The caller must supply the master key that authenticated the current
/// `vault.config` and hold the exclusive lock. A journal is only trusted for
/// cleanup when the installed config matches it and its MAC verifies under
/// `master`; otherwise only the staged manifest and journal are discarded.
pub(crate) fn recover(vault_dir: &Path, master: &Key) -> Result<()> {
    let journal_path = journal_path(vault_dir);
    let json = match fsutil::read_to_string_bounded(&journal_path, MAX_JOURNAL_LEN)? {
        Some(json) => json,
        None => {
            let _ = fs::remove_file(next_manifest_path(vault_dir));
            return Ok(());
        }
    };

    let journal: Journal = serde_json::from_str(&json).map_err(|_| Error::InvalidVault)?;
    if journal.version != JOURNAL_VERSION {
        return Err(Error::UnsupportedVersion(journal.version));
    }
    let config = VaultConfig::parse(&journal.config)?;
    if !matches!(config, VaultConfig::Slots(_)) || config.slot_ids().len() != 1 {
        return Err(Error::InvalidVault);
    }

    let installed =
        fsutil::read_to_string_bounded(&vault_dir.join("vault.config"), super::MAX_CONFIG_LEN)?;
    if installed.as_deref() != Some(journal.config.as_str()) {
        // The credential switch never happened (or the config does not match
        // the journal). The old vault is authoritative: discard only the
        // staged manifest and journal, never canonical data, kits or blobs.
        let _ = fs::remove_file(next_manifest_path(vault_dir));
        fsutil::remove_file_if_exists(&journal_path)?;
        return Ok(());
    }

    let expected_mac = journal_mac(
        master,
        journal.version,
        &journal.manifest_sha256,
        &journal.config,
        &journal.old_blobs,
    )?;
    if !crypto::secure_compare(&expected_mac, &journal.mac) {
        return Err(Error::Authentication);
    }

    let canonical = manifest::path(vault_dir);
    let next = next_manifest_path(vault_dir);
    let canonical_matches =
        manifest::authentic_snapshot_hash(&canonical, master) == Some(journal.manifest_sha256);
    let next_matches =
        manifest::authentic_snapshot_hash(&next, master) == Some(journal.manifest_sha256);

    if next_matches && !canonical_matches {
        fs::rename(&next, &canonical)?;
        fsutil::sync_dir(&vault_dir.join("d"))?;
    } else if !canonical_matches && !next_matches {
        // The staged manifest is gone or damaged. Leave the journal and all
        // other evidence in place rather than deleting anything unreviewed.
        return Err(Error::InvalidVault);
    }

    // The snapshot is authenticated under the new master before any cleanup.
    fsutil::remove_file_if_exists(&next)?;
    recovery::remove(vault_dir)?;
    // The old log belonged to the pre-rotation snapshot/master.
    index_log::remove_all(vault_dir)?;
    if let Some((vault_id, snapshot_generation)) =
        manifest::snapshot_file_identity(&canonical, master)?
    {
        index_log::write_anchor(
            vault_dir,
            master,
            &index_log::AnchorTarget {
                vault_id,
                generation: snapshot_generation,
                records: 0,
                log_id: None,
            },
        )?;
        faults::hit();
    }
    // The old master is no longer available here, but the authenticated
    // journal records the old blob paths so recovery can still remove
    // old-key ciphertext.
    remove_journal_blobs(vault_dir, &journal.old_blobs);
    fsutil::remove_file_if_exists(&journal_path)?;
    Ok(())
}

/// Deletes old-key blobs listed in an authenticated rotation journal.
///
/// Even though callers verify the journal MAC first, only paths that look like
/// vault blobs under `d/` are accepted; anything else is ignored.
fn remove_journal_blobs(vault_dir: &Path, rels: &[String]) {
    for rel in rels {
        let path = Path::new(rel);
        let mut components = path.components();
        let under_data_dir =
            components.next().map(|c| c.as_os_str()) == Some(std::ffi::OsStr::new("d"));
        let all_normal = components.all(|c| matches!(c, std::path::Component::Normal(_)));
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !path.is_absolute()
            && under_data_dir
            && all_normal
            && name.ends_with(".enc")
            && name != ".manifest.enc"
        {
            let _ = fs::remove_file(vault_dir.join(path));
        }
    }
}

fn journal_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(JOURNAL_FILE)
}

fn next_manifest_path(vault_dir: &Path) -> PathBuf {
    manifest::next_path(vault_dir)
}

/// Streams one old file blob into a new-master blob.
///
/// The bounded channel keeps plaintext in memory only (no temp files) while
/// letting the reader and writer run concurrently.
fn copy_file(
    vault_dir: &Path,
    old_master: &Key,
    new_master: &Key,
    entry_id: &str,
    meta: &EntryMetadata,
    padding: Padding,
) -> Result<(u64, String)> {
    let (tx, rx) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(4);
    let expected_size = meta.original_size;

    std::thread::scope(|scope| -> Result<(u64, String)> {
        // `move` is essential: the sender must be dropped when the producer
        // finishes so the reader sees end-of-stream.
        let producer = scope.spawn(move || -> Result<u64> {
            // Verify the old blob's size and content hash before re-encrypting
            // it; a substituted older blob aborts the rotation.
            blobs::read_entry_checked(vault_dir, old_master, meta, |chunk| {
                tx.send(Zeroizing::new(chunk.to_vec()))
                    .map_err(|_| Error::Operation("rotation stream cancelled".into()))
            })
        });

        let mut reader = ChannelReader::new(rx);
        let write = blobs::write_entry_from_reader(
            vault_dir,
            new_master,
            entry_id,
            meta,
            Some(&mut reader),
            padding,
            Some(expected_size),
        );
        drop(reader);

        let read = producer
            .join()
            .map_err(|_| Error::Operation("rotation worker panicked".into()))?;

        let (_, hash, written) = write?;
        let read = read?;
        if written != read {
            return Err(Error::Authentication);
        }
        Ok((read, hash))
    })
}

/// Adapts the rotation's bounded plaintext channel to [`std::io::Read`].
struct ChannelReader {
    rx: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    chunk: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            rx,
            chunk: Zeroizing::new(Vec::new()),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.chunk.len() {
            match self.rx.recv() {
                Ok(next) => {
                    self.chunk = next;
                    self.pos = 0;
                }
                // The producer drops its sender when it finishes (success or
                // failure); the failure path is detected by joining it.
                Err(_) => return Ok(0),
            }
        }

        let n = out.len().min(self.chunk.len() - self.pos);
        out[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::kdf::KdfParams;
    use crate::vault::{encode_config, Vault};

    fn make_vault(tag: &str) -> (tempfile::TempDir, Vault) {
        let dir = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
        let mut vault = Vault::new(dir.path().join("vault"));
        vault.init("old-password").unwrap();
        (dir, vault)
    }

    fn blobs_under(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(blobs_under(&path));
            } else {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".enc") && name != ".manifest.enc" {
                    out.push(path);
                }
            }
        }
        out
    }

    #[test]
    fn rotates_contents_and_collapses_credentials() {
        let (tmp, mut vault) = make_vault("rotate");
        let big: Vec<u8> = (0..140_000u32).map(|i| (i % 253) as u8).collect();
        let src = tmp.path().join("big.bin");
        std::fs::write(&src, &big).unwrap();
        vault.add(&src, None).unwrap();
        vault.add_keyslot("old-password", "second").unwrap();
        let _kit = vault.create_recovery_kit("old-password").unwrap();

        let old_blobs = blobs_under(&vault.path().join("d"));
        assert_eq!(old_blobs.len(), 1);

        let report = vault.rotate("old-password", "rotated").unwrap();
        assert_eq!(report.entries, 1);
        assert_eq!(report.bytes, big.len() as u64);
        assert_eq!(report.discarded_keyslots, 1);
        assert!(report.recovery_kit_removed);
        assert!(!vault.is_unlocked());

        let dir = vault.path().to_path_buf();
        for blob in &old_blobs {
            assert!(!blob.exists(), "old blob left behind: {}", blob.display());
        }
        let new_blobs = blobs_under(&dir.join("d"));
        assert_eq!(new_blobs.len(), 1);
        assert_ne!(new_blobs, old_blobs);

        assert!(!dir.join("vault.recovery").exists());
        assert!(!dir.join(JOURNAL_FILE).exists());
        assert_eq!(Vault::new(dir.clone()).keyslots().unwrap().len(), 1);
        assert!(Vault::new(dir.clone()).unlock("old-password").is_err());
        assert!(Vault::new(dir.clone()).unlock("second").is_err());
        assert!(Vault::new(dir.clone()).unlock("rotated").is_ok());

        let mut opened = Vault::new(dir);
        opened.unlock("rotated").unwrap();
        let out = tmp.path().join("out.bin");
        opened.extract("big.bin", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), big);
    }

    #[test]
    fn wrong_password_changes_nothing() {
        let (tmp, mut vault) = make_vault("rotatewrong");
        let src = tmp.path().join("a.txt");
        std::fs::write(&src, b"a").unwrap();
        vault.add(&src, None).unwrap();
        let before = blobs_under(&vault.path().join("d"));

        assert!(matches!(
            vault.rotate("WRONG", "new"),
            Err(Error::Authentication)
        ));
        assert_eq!(vault.keyslots().unwrap().len(), 1);
        // A failed rotation leaves the old vault fully usable.
        vault.lock();
        vault.unlock("old-password").unwrap();
        assert_eq!(blobs_under(&vault.path().join("d")), before);
        assert!(!vault.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn interrupted_rotation_is_completed_on_unlock() {
        let (tmp, mut vault) = make_vault("rotatecrash");
        let src = tmp.path().join("a.txt");
        std::fs::write(&src, b"payload").unwrap();
        vault.add(&src, None).unwrap();
        let dir = vault.path().to_path_buf();

        // Reproduce a crash after the config switch but before the manifest
        // swap and cleanup: build the journal, write the new config, and leave
        // the staged manifest in place.
        let config =
            VaultConfig::parse(&std::fs::read_to_string(dir.join("vault.config")).unwrap())
                .unwrap();
        let old_master = config.unwrap_master_key("old-password").unwrap();
        let new_master = Key::generate();
        let new_config = VaultConfig::new(&new_master, "rotated", KdfParams::new()).unwrap();

        let old_files = manifest::load(&dir, &old_master).unwrap();
        let mut new_files = ManifestMap::new();
        for (path, old) in &old_files {
            let mut meta = old.clone();
            let (size, hash) = copy_file(
                &dir,
                &old_master,
                &new_master,
                &old.id,
                &meta,
                Padding::None,
            )
            .unwrap();
            meta.original_size = size;
            meta.content_hash = Some(hash);
            new_files.insert(path.clone(), meta);
        }
        let blob = manifest::encode(&new_files, &new_master, 1, Padding::None).unwrap();
        let digest = sha256_bytes(&blob);
        let config_json = encode_config(&new_config).unwrap();
        let mac = journal_mac(&new_master, JOURNAL_VERSION, &digest, &config_json, &[]).unwrap();
        fsutil::atomic_write(&next_manifest_path(&dir), &blob).unwrap();
        let journal = Journal {
            version: JOURNAL_VERSION,
            manifest_sha256: digest,
            config: config_json.clone(),
            old_blobs: Vec::new(),
            mac,
        };
        fsutil::atomic_write(&journal_path(&dir), &serde_json::to_vec(&journal).unwrap()).unwrap();
        fsutil::atomic_write(&dir.join("vault.config"), config_json.as_bytes()).unwrap();

        // The next unlock authenticates the journal with the new master and
        // completes the manifest swap before reading the index.
        let mut recovered = Vault::new(dir.clone());
        recovered.unlock("rotated").unwrap();
        assert!(!pending(&dir));

        let out = tmp.path().join("out.txt");
        recovered.extract("a.txt", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"payload");
        assert!(Vault::new(dir).unlock("old-password").is_err());
    }

    #[test]
    fn forged_journal_with_old_config_cannot_replace_config_or_delete_data() {
        let (tmp, mut vault) = make_vault("rotateforged");
        let src = tmp.path().join("a.txt");
        std::fs::write(&src, b"keep me").unwrap();
        vault.add(&src, None).unwrap();
        let _kit = vault.create_recovery_kit("old-password").unwrap();
        let dir = vault.path().to_path_buf();
        let old_master = vault.require_unlocked().unwrap();

        let old_files = manifest::load(&dir, &old_master).unwrap();
        let old_entry = old_files.values().next().unwrap();
        let old_blob = blobs::blob_path(&dir, &old_master, &old_entry.id);
        let old_blob_rel = old_blob
            .strip_prefix(&dir)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let manifest_digest = sha256_bytes(&std::fs::read(manifest::path(&dir)).unwrap());

        let attacker_master = Key::generate();
        let attacker_config =
            VaultConfig::new(&attacker_master, "attacker", KdfParams::new()).unwrap();
        let attacker_json = encode_config(&attacker_config).unwrap();
        let journal = Journal {
            version: JOURNAL_VERSION,
            manifest_sha256: manifest_digest,
            config: attacker_json,
            old_blobs: vec![old_blob_rel],
            mac: [0u8; 32],
        };
        fsutil::atomic_write(&journal_path(&dir), &serde_json::to_vec(&journal).unwrap()).unwrap();
        fsutil::atomic_write(&next_manifest_path(&dir), b"staged").unwrap();

        vault.lock();
        let mut reopened = Vault::new(dir.clone());
        reopened.unlock("old-password").unwrap();

        // Only the staged manifest and journal are dropped; config, recovery
        // kit, canonical manifest and old blobs stay intact.
        assert!(!pending(&dir));
        assert!(!next_manifest_path(&dir).exists());
        assert!(dir.join("vault.recovery").is_file());
        assert!(old_blob.is_file());
        assert!(Vault::new(dir.clone()).unlock("attacker").is_err());

        let out = tmp.path().join("out.txt");
        reopened.extract("a.txt", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
    }

    #[test]
    fn committed_journal_with_bad_mac_fails_without_cleanup() {
        let (_tmp, mut vault) = make_vault("rotatebadmac");
        let dir = vault.path().to_path_buf();
        let old_master = vault.require_unlocked().unwrap();
        let old_files = manifest::load(&dir, &old_master).unwrap();
        let old_entry = old_files.values().next();
        let _kit = vault.create_recovery_kit("old-password").unwrap();

        let new_master = Key::generate();
        let new_config = VaultConfig::new(&new_master, "rotated", KdfParams::new()).unwrap();
        let config_json = encode_config(&new_config).unwrap();
        let manifest_digest = sha256_bytes(&std::fs::read(manifest::path(&dir)).unwrap());
        let mut old_blobs = Vec::new();
        if let Some(entry) = old_entry {
            let path = blobs::blob_path(&dir, &old_master, &entry.id);
            old_blobs.push(
                path.strip_prefix(&dir)
                    .unwrap()
                    .to_string_lossy()
                    .to_string(),
            );
        }
        let journal = Journal {
            version: JOURNAL_VERSION,
            manifest_sha256: manifest_digest,
            config: config_json.clone(),
            old_blobs,
            mac: [0x42u8; 32],
        };
        fsutil::atomic_write(&journal_path(&dir), &serde_json::to_vec(&journal).unwrap()).unwrap();
        fsutil::atomic_write(&dir.join("vault.config"), config_json.as_bytes()).unwrap();

        vault.lock();
        let err = Vault::new(dir.clone()).unlock("rotated").unwrap_err();
        assert!(matches!(err, Error::Authentication));
        assert!(pending(&dir));
        assert!(dir.join("vault.recovery").is_file());
        if let Some(entry) = old_entry {
            assert!(blobs::blob_path(&dir, &old_master, &entry.id).is_file());
        }
    }

    #[test]
    fn oversized_rotation_journal_is_rejected_without_cleanup() {
        let (_tmp, mut vault) = make_vault("rotateoversize");
        let dir = vault.path().to_path_buf();
        let _kit = vault.create_recovery_kit("old-password").unwrap();
        let config_before = std::fs::read(dir.join("vault.config")).unwrap();
        let manifest_before = std::fs::read(manifest::path(&dir)).unwrap();
        vault.lock();

        let marker = std::fs::File::create(journal_path(&dir)).unwrap();
        marker.set_len(MAX_JOURNAL_LEN + 1).unwrap();

        let err = Vault::new(dir.clone()).unlock("old-password").unwrap_err();
        assert!(matches!(err, Error::InvalidVault));
        assert!(pending(&dir));
        assert!(dir.join("vault.recovery").is_file());
        assert_eq!(
            std::fs::read(dir.join("vault.config")).unwrap(),
            config_before
        );
        assert_eq!(
            std::fs::read(manifest::path(&dir)).unwrap(),
            manifest_before
        );
    }

    #[test]
    fn committed_journal_with_mismatched_snapshot_fails_without_cleanup() {
        let (_tmp, mut vault) = make_vault("rotatesnapmismatch");
        let src = _tmp.path().join("a.txt");
        std::fs::write(&src, b"payload").unwrap();
        vault.add(&src, None).unwrap();
        let dir = vault.path().to_path_buf();
        let old_master = vault.require_unlocked().unwrap();
        let old_files = manifest::load(&dir, &old_master).unwrap();
        let old_entry = old_files.values().next().unwrap();
        let old_blob = blobs::blob_path(&dir, &old_master, &old_entry.id);
        let _kit = vault.create_recovery_kit("old-password").unwrap();

        let new_master = Key::generate();
        let new_config = VaultConfig::new(&new_master, "rotated", KdfParams::new()).unwrap();
        let config_json = encode_config(&new_config).unwrap();
        let wrong_digest = [0x11u8; 32];
        let old_blob_rel = old_blob
            .strip_prefix(&dir)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let mac = journal_mac(
            &new_master,
            JOURNAL_VERSION,
            &wrong_digest,
            &config_json,
            std::slice::from_ref(&old_blob_rel),
        )
        .unwrap();
        let journal = Journal {
            version: JOURNAL_VERSION,
            manifest_sha256: wrong_digest,
            config: config_json.clone(),
            old_blobs: vec![old_blob_rel],
            mac,
        };
        fsutil::atomic_write(&journal_path(&dir), &serde_json::to_vec(&journal).unwrap()).unwrap();
        fsutil::atomic_write(&dir.join("vault.config"), config_json.as_bytes()).unwrap();

        vault.lock();
        let err = Vault::new(dir.clone()).unlock("rotated").unwrap_err();
        assert!(matches!(err, Error::InvalidVault));
        assert!(pending(&dir));
        assert!(dir.join("vault.recovery").is_file());
        assert!(old_blob.is_file());
    }
}
