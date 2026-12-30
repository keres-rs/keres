//! Vault manifest: the encrypted index of every entry in the vault.
//!
//! The manifest maps each entry's full vault-relative path to its metadata,
//! including the child lists that make recursive removal possible.
//!
//! The index is stored in two parts:
//!
//! * `d/.manifest.enc` — a complete snapshot, written as a universal keres
//!   container (see [`crate::container`]) with HKDF-from-master key
//!   derivation and payload type `manifest`. The index JSON is carried in the
//!   chunk section, with a size limit on the complete encrypted snapshot.
//! * `d/.index.log` — an append-only log of encrypted mutation batches that
//!   extend the snapshot (see [`super::index_log`]).
//!
//! [`load`] decodes the snapshot and replays the log; [`save`] computes a diff
//! against the current index, appends one authenticated batch, and compacts
//! into a fresh snapshot when the log grows large.

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::container::{self, KeyDerivation, PayloadType};
use crate::crypto::{self, Key};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::padding::Padding;
use crate::vault::index_log::{self, LogOp};
use crate::vault::lock::VaultLock;

/// SHA-256 length used to bind a log to its snapshot.
const HASH_LEN: usize = 32;

/// Upper bound on the complete encrypted snapshot, including its framing.
const MAX_MANIFEST_LEN: u64 = 64 * 1024 * 1024;

/// Current manifest schema version (inside the authenticated payload).
pub(crate) const MANIFEST_VERSION: u32 = 4;

/// Manifest version written before entry mode/mtime existed.
const MANIFEST_VERSION_PRE_METADATA: u32 = 3;

/// A filesystem modification time stored as Unix seconds plus nanoseconds.
///
/// The pair is normalized so `secs + nanos / 1e9` is the actual time even for
/// timestamps before the Unix epoch (`secs` is negative and `nanos` is still
/// in `0..1_000_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileTimestamp {
    /// Whole seconds since the Unix epoch, floored.
    pub secs: i64,
    /// Nanoseconds within `secs`.
    pub nanos: u32,
}

impl FileTimestamp {
    /// Converts a [`std::time::SystemTime`] into the on-disk representation.
    pub(crate) fn from_system_time(time: std::time::SystemTime) -> Option<Self> {
        use std::time::UNIX_EPOCH;

        match time.duration_since(UNIX_EPOCH) {
            Ok(after) => Some(Self {
                secs: i64::try_from(after.as_secs()).ok()?,
                nanos: after.subsec_nanos(),
            }),
            Err(before) => {
                let before = before.duration();
                let secs = i64::try_from(before.as_secs()).ok()?;
                if before.subsec_nanos() == 0 {
                    Some(Self {
                        secs: -secs,
                        nanos: 0,
                    })
                } else {
                    Some(Self {
                        secs: secs.checked_neg()?.checked_sub(1)?,
                        nanos: 1_000_000_000 - before.subsec_nanos(),
                    })
                }
            }
        }
    }

    /// Reconstructs a [`std::time::SystemTime`], or `None` for an invalid pair.
    pub(crate) fn to_system_time(self) -> Option<std::time::SystemTime> {
        use std::time::{Duration, UNIX_EPOCH};

        if self.nanos >= 1_000_000_000 {
            return None;
        }
        if self.secs >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(self.secs as u64, self.nanos))
        } else {
            let whole = Duration::from_secs(self.secs.unsigned_abs());
            UNIX_EPOCH
                .checked_sub(whole)?
                .checked_add(Duration::from_nanos(u64::from(self.nanos)))
        }
    }

    fn is_valid(self) -> bool {
        self.nanos < 1_000_000_000
    }
}

/// Metadata for one vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMetadata {
    /// Stable random identifier. Blob location and container AAD are derived
    /// from it, so entries can be renamed without re-encrypting.
    #[serde(default)]
    pub id: String,
    /// Original filesystem name of the entry.
    #[serde(default)]
    pub original_name: String,
    /// Original size in bytes.
    #[serde(default)]
    pub original_size: u64,
    /// Whether this entry is a directory placeholder.
    #[serde(default)]
    pub is_directory: bool,
    /// Full paths of direct children (directories only).
    #[serde(default)]
    pub children: Option<Vec<String>>,
    /// SHA-256 of the entry's plaintext, hex-encoded.
    ///
    /// Stored in the authenticated index so a storage attacker cannot swap in
    /// an older valid blob for the same entry ID. `None` on entries written by
    /// releases before this field existed; those can only be size-checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// Unix permission bits (`0o777`) captured from the source.
    ///
    /// Special bits (setuid, setgid, sticky) are deliberately not stored or
    /// restored. `None` means the entry has no recorded mode (for example, an
    /// entry added from an in-memory reader) and extraction keeps the private
    /// `0600` default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Source modification time. `None` when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<FileTimestamp>,
}

/// The full vault index.
pub(crate) type ManifestMap = BTreeMap<String, EntryMetadata>;

#[derive(Serialize, Deserialize)]
struct ManifestFile<Files> {
    version: u32,
    /// Monotonic index generation, authenticated inside the snapshot.
    ///
    /// Pre-generation v3 snapshots deserialize as `0`; the first compaction
    /// advances them normally.
    #[serde(default)]
    generation: u64,
    /// Size-padding policy applied to newly written file blobs.
    ///
    /// Stored inside the authenticated snapshot so an attacker with storage
    /// access cannot silently disable padding. Absent on older snapshots,
    /// which means [`Padding::None`].
    #[serde(default, skip_serializing_if = "Padding::is_none")]
    padding: Padding,
    files: Files,
}

pub(crate) fn path(vault_dir: &Path) -> std::path::PathBuf {
    vault_dir.join("d").join(".manifest.enc")
}

/// Staging path used by deep rotation.
pub(crate) fn next_path(vault_dir: &Path) -> std::path::PathBuf {
    vault_dir.join("d").join(".manifest.enc.next")
}

/// A decoded snapshot plus its authenticated generation.
pub(crate) struct Snapshot {
    files: ManifestMap,
    generation: u64,
    padding: Padding,
    /// Snapshot schema version, used to force an upgrade on the next write.
    version: u32,
}

/// A decoded manifest, tagged by its on-disk schema version.
pub(crate) enum ManifestContents {
    /// Legacy 0.4/0.5 index: blobs are addressed by entry path and entries
    /// carry no stable ID.
    V2(ManifestMap),
    /// Current index: every entry carries a stable random ID; v4 adds optional
    /// mode/mtime fields.
    Current {
        /// Full index.
        files: ManifestMap,
        /// Authenticated generation.
        generation: u64,
        /// Authenticated size-padding policy.
        padding: Padding,
        /// Schema version found in the authenticated payload.
        version: u32,
    },
}

/// Loads the manifest, fully authenticating its snapshot and log.
///
/// A missing snapshot is an error, not an empty index: treating it as "no
/// entries" would let the next save drop every existing record, make `verify`
/// report a healthy empty vault, and let a foreign recovery kit validate
/// against an empty index. Use [`init`] to create the first snapshot.
pub(crate) fn load(vault_dir: &Path, master: &Key) -> Result<ManifestMap> {
    Ok(load_with_padding(vault_dir, master)?.0)
}

/// Loads the manifest together with its authenticated size-padding policy.
pub(crate) fn load_with_padding(vault_dir: &Path, master: &Key) -> Result<(ManifestMap, Padding)> {
    let (mut snapshot, snapshot_sha256) = load_snapshot(vault_dir, master)?;
    index_log::replay(
        vault_dir,
        master,
        &mut snapshot.files,
        Some(&snapshot_sha256),
        snapshot.generation,
    )?;
    Ok((snapshot.files, snapshot.padding))
}

/// Returns the current authenticated index version (generation + record count).
pub(crate) fn current_version(vault_dir: &Path, master: &Key) -> Result<(u64, u64)> {
    let (mut snapshot, snapshot_sha256) = load_snapshot(vault_dir, master)?;
    let log = index_log::replay(
        vault_dir,
        master,
        &mut snapshot.files,
        Some(&snapshot_sha256),
        snapshot.generation,
    )?;
    let records = log.map(|info| info.next_index).unwrap_or(0);
    Ok((snapshot.generation, records))
}

/// Returns the bounded SHA-256 digest of a snapshot file without
/// authenticating it.
///
/// Used only to recognize an interrupted `init`'s newly-created snapshot;
/// callers must not treat this digest as authenticity.
pub(crate) fn snapshot_file_digest(path: &Path) -> Result<Option<[u8; HASH_LEN]>> {
    let Some(bytes) = fsutil::read_bounded(path, MAX_MANIFEST_LEN)? else {
        return Ok(None);
    };
    Ok(Some(index_log::digest(&bytes)))
}

/// Writes the initial empty snapshot for manifest unit tests.
#[cfg(test)]
pub(crate) fn init(vault_dir: &Path, master: &Key, padding: Padding) -> Result<()> {
    padding.validate()?;
    index_log::remove_all(vault_dir)?;
    let blob = encode(&ManifestMap::new(), master, 1, padding)?;
    fsutil::atomic_write(&path(vault_dir), &blob)
}

/// Reads and decodes the snapshot, returning its hash for log binding.
///
/// A missing snapshot is an error; vault initialization is the only way to
/// create one.
fn load_snapshot(vault_dir: &Path, master: &Key) -> Result<(Snapshot, [u8; HASH_LEN])> {
    let path = path(vault_dir);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::InvalidVault),
        Err(e) => return Err(e.into()),
    };

    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::InvalidVault)?;

    let snapshot = decode_snapshot(&bytes, master)?;
    let snapshot_sha256 = index_log::digest(&bytes);
    Ok((snapshot, snapshot_sha256))
}

/// Decodes and authenticates manifest bytes. Shared by [`load`] and the
/// hidden fuzz entry point.
pub(crate) fn decode(bytes: &[u8], master: &Key) -> Result<ManifestMap> {
    match decode_contents(bytes, master)? {
        ManifestContents::V2(_) => Err(Error::MigrationRequired),
        ManifestContents::Current { files, .. } => Ok(files),
    }
}

/// Decodes a snapshot, rejecting legacy formats that cannot carry a log.
fn decode_snapshot(bytes: &[u8], master: &Key) -> Result<Snapshot> {
    match decode_contents(bytes, master)? {
        ManifestContents::V2(_) => Err(Error::MigrationRequired),
        ManifestContents::Current {
            files,
            generation,
            padding,
            version,
        } => Ok(Snapshot {
            files,
            generation,
            padding,
            version,
        }),
    }
}

/// Reads the snapshot at `path`, authenticates it under `master`, and returns
/// its SHA-256 digest. Returns `None` if the file is missing, oversized, or
/// cannot be authenticated.
pub(crate) fn authentic_snapshot_hash(path: &Path, master: &Key) -> Option<[u8; HASH_LEN]> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_LEN + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_MANIFEST_LEN {
        return None;
    }
    decode_snapshot(&bytes, master).ok()?;
    Some(index_log::digest(&bytes))
}

/// Loads a legacy manifest for the one-way upgrade path.
///
/// Unlike [`load`], a missing manifest is an error: migration must never
/// mistake an empty data directory for a complete legacy index.
pub(crate) fn load_legacy_v2(vault_dir: &Path, master: &Key) -> Result<ManifestMap> {
    let path = path(vault_dir);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::InvalidVault),
        Err(e) => return Err(e.into()),
    };

    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::InvalidVault)?;

    match decode_contents(&bytes, master)? {
        ManifestContents::V2(files) => Ok(files),
        ManifestContents::Current { .. } => Err(Error::Operation(
            "vault already uses the current format".into(),
        )),
    }
}

/// Decodes the authenticated JSON without enforcing a particular version.
fn decode_contents(bytes: &[u8], master: &Key) -> Result<ManifestContents> {
    if bytes.len() as u64 > MAX_MANIFEST_LEN {
        return Err(Error::InvalidVault);
    }

    let mut json = Zeroizing::new(Vec::new());
    container::read_container(
        Cursor::new(bytes),
        None,
        Some(master),
        PayloadType::Manifest,
        b"vault-manifest",
        |c| {
            json.extend_from_slice(c);
            Ok(())
        },
    )?;

    let manifest: ManifestFile<ManifestMap> =
        serde_json::from_slice(json.as_slice()).map_err(|_| Error::MalformedPayload)?;
    match manifest.version {
        // Legacy entries deserialize with an empty `id`; migration allocates
        // fresh IDs rather than trusting anything on disk.
        2 => Ok(ManifestContents::V2(manifest.files)),
        version if version == MANIFEST_VERSION_PRE_METADATA || version == MANIFEST_VERSION => {
            if manifest.files.values().any(|entry| entry.id.is_empty()) {
                return Err(Error::InvalidVault);
            }
            if manifest.files.values().any(|entry| {
                entry.content_hash.as_ref().is_some_and(|hash| {
                    hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                })
            }) {
                return Err(Error::InvalidVault);
            }
            if manifest.files.values().any(|entry| {
                entry.mode.is_some_and(|mode| mode > 0o777)
                    || entry.modified.is_some_and(|time| !time.is_valid())
            }) {
                return Err(Error::InvalidVault);
            }
            Ok(ManifestContents::Current {
                files: manifest.files,
                generation: manifest.generation,
                padding: manifest.padding,
                version,
            })
        }
        other => Err(Error::UnsupportedVersion(other)),
    }
}

/// Commits `files` to the index.
///
/// Existing state is loaded once, the difference is appended as a single
/// authenticated log batch, and a fresh snapshot is written when the log has
/// accumulated enough records. The snapshot must already exist ([`init`]
/// creates it); a legacy snapshot is replaced wholesale during migration.
///
/// The caller passes its exclusive lock in: the append happens under it, but
/// the durability barrier runs after the lock is released so concurrent
/// writers can share one `sync_data`. Returns the generation and record count
/// of the committed state.
pub(crate) fn save(
    vault_dir: &Path,
    files: &ManifestMap,
    master: &Key,
    padding: Padding,
    lock: VaultLock,
) -> Result<(u64, u64)> {
    save_with_limit(vault_dir, files, master, padding, MAX_MANIFEST_LEN, lock)
}

fn save_with_limit(
    vault_dir: &Path,
    files: &ManifestMap,
    master: &Key,
    padding: Padding,
    max_len: u64,
    lock: VaultLock,
) -> Result<(u64, u64)> {
    padding.validate()?;
    let (mut snapshot, snapshot_sha256) = match load_snapshot(vault_dir, master) {
        Ok(state) => state,
        Err(Error::MigrationRequired) => {
            // The legacy index is replaced wholesale; never try to merge with
            // records that belong to another schema.
            let blob = encode_with_limit(files, master, 1, padding, max_len)?;
            index_log::flush_pending(vault_dir)?;
            index_log::remove_all(vault_dir)?;
            fsutil::atomic_write(&path(vault_dir), &blob)?;
            return Ok((1, 0));
        }
        Err(e) => return Err(e),
    };

    let log = index_log::replay(
        vault_dir,
        master,
        &mut snapshot.files,
        Some(&snapshot_sha256),
        snapshot.generation,
    )?;

    let records = log.as_ref().map_or(0, |info| info.next_index);
    // A snapshot from an older schema is rewritten on the first write, even if
    // the logical contents are unchanged. Otherwise the vault would keep
    // advertising the old version, and a binary that predates the new fields
    // could append records that silently drop them.
    let schema_outdated = snapshot.version < MANIFEST_VERSION;
    if snapshot.files == *files && snapshot.padding == padding && !schema_outdated {
        return Ok((snapshot.generation, records));
    }

    // `replay` guarantees this matches the snapshot; prefer the log's copy so
    // the field stays the single source for the mutation phase.
    let generation = log
        .as_ref()
        .map_or(snapshot.generation, |info| info.generation);

    // A policy or schema change cannot ride the mutation log: both live only
    // in the snapshot, so force a fresh snapshot. Routine log growth compacts
    // too.
    let policy_changed = snapshot.padding != padding;
    if policy_changed || schema_outdated || log.as_ref().is_some_and(|info| info.should_compact()) {
        let generation = generation.saturating_add(1);
        let blob = encode_with_limit(files, master, generation, padding, max_len)?;
        index_log::compact(vault_dir, master, &blob, generation)?;
        return Ok((generation, 0));
    }

    let ops = diff(&snapshot.files, files);
    if ops.is_empty() {
        return Ok((generation, records));
    }
    // A batch can fit in the log while the complete catalog no longer fits
    // in a snapshot. Check the projected size before appending so future
    // compaction can always materialize this state.
    let projected_len = snapshot_encoded_len(files, generation.saturating_add(1), padding)?;
    ensure_snapshot_fits(projected_len, max_len)?;
    let (info, ticket) = index_log::append(
        vault_dir,
        master,
        &snapshot_sha256,
        generation,
        log.as_ref(),
        &ops,
    )?;
    let version = (info.generation, info.next_index);
    // The record is written; release the lock so other writers can join the
    // same durability barrier, then wait for the shared fsync.
    drop(lock);
    ticket.wait()?;
    Ok(version)
}

/// Replaces the authenticated size-padding policy.
///
/// The policy lives inside the snapshot, so a change rewrites it atomically
/// and advances the generation (the append-only log cannot carry it). Callers
/// must hold the exclusive vault lock.
pub(crate) fn set_padding(vault_dir: &Path, master: &Key, padding: Padding) -> Result<()> {
    padding.validate()?;
    let (mut snapshot, snapshot_sha256) = load_snapshot(vault_dir, master)?;
    index_log::replay(
        vault_dir,
        master,
        &mut snapshot.files,
        Some(&snapshot_sha256),
        snapshot.generation,
    )?;

    if snapshot.padding == padding {
        return Ok(());
    }

    let generation = snapshot.generation.saturating_add(1);
    let blob = encode(&snapshot.files, master, generation, padding)?;
    index_log::compact(vault_dir, master, &blob, generation)
}

/// Computes the mutation batch that turns `old` into `new`.
fn diff(old: &ManifestMap, new: &ManifestMap) -> Vec<LogOp> {
    let mut ops = Vec::new();
    for (path, entry) in new {
        if old.get(path) != Some(entry) {
            ops.push(LogOp::Put {
                path: path.clone(),
                entry: entry.clone(),
            });
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            ops.push(LogOp::Delete { path: path.clone() });
        }
    }
    ops
}

/// Encodes the manifest as a fresh container under `master`.
///
/// Deep rotation writes the encoded bytes to a staging path before swapping
/// them in, so the same encoder is shared with [`save`]. `generation` is
/// stored inside the authenticated JSON.
pub(crate) fn encode(
    files: &ManifestMap,
    master: &Key,
    generation: u64,
    padding: Padding,
) -> Result<Vec<u8>> {
    encode_with_limit(files, master, generation, padding, MAX_MANIFEST_LEN)
}

fn snapshot_file(
    files: &ManifestMap,
    generation: u64,
    padding: Padding,
) -> ManifestFile<&ManifestMap> {
    ManifestFile {
        version: MANIFEST_VERSION,
        generation,
        padding,
        files,
    }
}

#[derive(Default)]
struct CountBytes(u64);

impl Write for CountBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Counts the unpadded, HKDF-based manifest envelope without encrypting or
/// allocating a second copy of the index.
fn snapshot_encoded_len(files: &ManifestMap, generation: u64, padding: Padding) -> Result<u64> {
    let mut json = CountBytes::default();
    serde_json::to_writer(&mut json, &snapshot_file(files, generation, padding))
        .map_err(|_| Error::Encryption)?;
    let chunk_count = json.0.div_ceil(crate::stream::CHUNK_SIZE as u64);
    let mut trailer = CountBytes::default();
    serde_json::to_writer(
        &mut trailer,
        &container::Trailer {
            typ: PayloadType::Manifest,
            name: None,
            size: json.0,
            chunk_count: u32::try_from(chunk_count).map_err(|_| Error::Encryption)?,
        },
    )
    .map_err(|_| Error::Encryption)?;

    let kd = KeyDerivation::Hkdf {
        object_salt: [0; container::SALT_LEN],
    };
    let mut header = CountBytes::default();
    kd.write_header(&mut header, container::ENVELOPE_VERSION)?;
    let record_overhead = (std::mem::size_of::<u32>() + crypto::TAG_LEN) as u64;
    Ok(header.0
        + json.0
        + crate::stream::CHUNKS_END_MARKER.len() as u64
        + trailer.0
        + (chunk_count + 1) * record_overhead)
}

fn ensure_snapshot_fits(len: u64, max_len: u64) -> Result<()> {
    if len > max_len {
        return Err(Error::Operation(
            "vault snapshot exceeds the size limit".into(),
        ));
    }
    Ok(())
}

fn encode_with_limit(
    files: &ManifestMap,
    master: &Key,
    generation: u64,
    padding: Padding,
    max_len: u64,
) -> Result<Vec<u8>> {
    let manifest = snapshot_file(files, generation, padding);
    let json = Zeroizing::new(serde_json::to_vec(&manifest).map_err(|_| Error::Encryption)?);
    ensure_snapshot_fits(json.len() as u64, max_len)?;

    let mut object_salt = [0u8; container::SALT_LEN];
    crypto::fill_random(&mut object_salt);
    let kd = KeyDerivation::Hkdf { object_salt };

    let mut blob = Vec::new();
    let mut src = Cursor::new(json.as_slice());
    container::write_container(
        &mut blob,
        &kd,
        None,
        Some(master),
        PayloadType::Manifest,
        b"vault-manifest",
        Some(&mut src),
        None,
        Padding::None,
        None,
    )?;
    ensure_snapshot_fits(blob.len() as u64, max_len)?;

    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::index_log;

    fn temp_vault() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("d")).unwrap();
        tmp
    }

    fn meta(name: &str) -> EntryMetadata {
        EntryMetadata {
            id: format!("id-{name}"),
            original_name: name.into(),
            original_size: 1,
            is_directory: false,
            children: None,
            content_hash: None,
            mode: None,
            modified: None,
        }
    }

    fn log_len(vault_dir: &Path) -> u64 {
        std::fs::metadata(vault_dir.join("d").join(index_log::LOG_FILE))
            .unwrap()
            .len()
    }

    #[test]
    fn encoded_snapshot_limit_includes_encryption_overhead() {
        let master = Key::generate();
        let files = ManifestMap::from([("a".into(), meta("a"))]);
        let full_size = encode(&files, &master, 1, Padding::None).unwrap().len() as u64;

        let exact = encode_with_limit(&files, &master, 1, Padding::None, full_size).unwrap();
        assert_eq!(decode(&exact, &master).unwrap(), files);
        assert!(matches!(
            encode_with_limit(&files, &master, 1, Padding::None, full_size - 1),
            Err(Error::Operation(_))
        ));
    }

    #[test]
    fn oversized_catalog_is_rejected_before_appending() {
        let tmp = temp_vault();
        let dir = tmp.path();
        let master = Key::generate();
        init(dir, &master, Padding::None).unwrap();
        let original = ManifestMap::from([("a".into(), meta("a"))]);
        save(
            dir,
            &original,
            &master,
            Padding::None,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();
        let log_path = dir.join("d").join(index_log::LOG_FILE);
        let original_log = std::fs::read(&log_path).unwrap();

        let mut files = original.clone();
        let mut entry = meta("larger");
        entry.original_name = "🦀\"".repeat(crate::stream::CHUNK_SIZE / 5);
        files.insert("larger".into(), entry);
        let full_size = encode(&files, &master, 2, Padding::None).unwrap().len() as u64;

        assert_eq!(
            snapshot_encoded_len(&files, 2, Padding::None).unwrap(),
            full_size
        );
        assert!(matches!(
            save_with_limit(
                dir,
                &files,
                &master,
                Padding::None,
                full_size - 1,
                VaultLock::exclusive(dir).unwrap(),
            ),
            Err(Error::Operation(_))
        ));
        assert_eq!(std::fs::read(&log_path).unwrap(), original_log);
        assert_eq!(load(dir, &master).unwrap(), original);

        save_with_limit(
            dir,
            &files,
            &master,
            Padding::None,
            full_size,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();
        assert_eq!(load(dir, &master).unwrap(), files);
    }

    #[test]
    fn saves_append_to_the_log_without_rewriting_the_snapshot() {
        let tmp = temp_vault();
        let dir = tmp.path();
        let master = Key::generate();

        let mut files = ManifestMap::new();
        init(dir, &master, Padding::None).unwrap();
        let snapshot = std::fs::read(path(dir)).unwrap();
        assert!(!index_log::exists(dir));
        assert_eq!(decode_snapshot(&snapshot, &master).unwrap().generation, 1);

        files.insert("a".into(), meta("a"));
        files.insert("b".into(), meta("b"));
        save(
            dir,
            &files,
            &master,
            Padding::None,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();

        // The snapshot bytes are untouched; mutations live in the log.
        assert_eq!(std::fs::read(path(dir)).unwrap(), snapshot);
        assert!(index_log::exists(dir));
        assert_eq!(load(dir, &master).unwrap(), files);

        // Deletes are recorded too.
        files.remove("a");
        save(
            dir,
            &files,
            &master,
            Padding::None,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();
        assert_eq!(std::fs::read(path(dir)).unwrap(), snapshot);
        assert_eq!(load(dir, &master).unwrap(), files);
    }

    #[test]
    fn a_large_log_is_compacted_into_a_fresh_snapshot() {
        let tmp = temp_vault();
        let dir = tmp.path();
        let master = Key::generate();

        let mut files = ManifestMap::new();
        init(dir, &master, Padding::None).unwrap();
        let original = std::fs::read(path(dir)).unwrap();

        for i in 0..512 {
            files.insert(format!("e{i}"), meta(&format!("e{i}")));
            save(
                dir,
                &files,
                &master,
                Padding::None,
                VaultLock::exclusive(dir).unwrap(),
            )
            .unwrap();
        }
        assert!(log_len(dir) > 200, "expected a populated log");
        assert_eq!(std::fs::read(path(dir)).unwrap(), original);

        // The next save reaches the record threshold and compacts.
        files.insert("after".into(), meta("after"));
        save(
            dir,
            &files,
            &master,
            Padding::None,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();

        assert!(std::fs::read(path(dir)).unwrap() != original);
        assert!(log_len(dir) < 200, "log should restart after compaction");
        assert_eq!(load(dir, &master).unwrap(), files);

        // The snapshot's authenticated generation advances on compaction.
        let compacted = std::fs::read(path(dir)).unwrap();
        assert_eq!(decode_snapshot(&compacted, &master).unwrap().generation, 2);
    }

    fn encode_at_version(
        files: &ManifestMap,
        master: &Key,
        generation: u64,
        padding: Padding,
        version: u32,
    ) -> Vec<u8> {
        let manifest = ManifestFile {
            version,
            generation,
            padding,
            files,
        };
        let json = Zeroizing::new(serde_json::to_vec(&manifest).unwrap());
        let mut object_salt = [0u8; container::SALT_LEN];
        crypto::fill_random(&mut object_salt);
        let kd = KeyDerivation::Hkdf { object_salt };
        let mut blob = Vec::new();
        let mut src = Cursor::new(json.as_slice());
        container::write_container(
            &mut blob,
            &kd,
            None,
            Some(master),
            PayloadType::Manifest,
            b"vault-manifest",
            Some(&mut src),
            None,
            Padding::None,
            None,
        )
        .unwrap();
        blob
    }

    #[test]
    fn first_write_upgrades_a_v3_snapshot_even_without_logical_changes() {
        let tmp = temp_vault();
        let dir = tmp.path();
        let master = Key::generate();
        init(dir, &master, Padding::None).unwrap();

        // Replace the fresh v4 snapshot with an otherwise-equivalent v3 one.
        let files = ManifestMap::new();
        let legacy = encode_at_version(&files, &master, 1, Padding::None, 3);
        fsutil::atomic_write(&path(dir), &legacy).unwrap();
        assert_eq!(
            decode_snapshot(&legacy, &master).unwrap().version,
            MANIFEST_VERSION_PRE_METADATA
        );

        // A no-op save still rewrites the snapshot so the vault advertises v4
        // before any binary writes; this is what stops an older build from
        // appending entries that silently drop mode/mtime.
        save(
            dir,
            &files,
            &master,
            Padding::None,
            VaultLock::exclusive(dir).unwrap(),
        )
        .unwrap();

        let upgraded = std::fs::read(path(dir)).unwrap();
        let snapshot = decode_snapshot(&upgraded, &master).unwrap();
        assert_eq!(snapshot.version, MANIFEST_VERSION);
        assert_eq!(snapshot.generation, 2);
    }
}
