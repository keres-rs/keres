//! # keres
//!
//! Encrypted vaults and single-file encryption with strong, opt-in metadata
//! protection, built on AES-256-GCM and Argon2id.
//!
//! ## Highlights
//!
//! * **Authenticated encryption** — every byte of ciphertext is covered by a
//!   GCM tag; headers are bound through key derivation and AAD.
//! * **Memory-hard key derivation** — Argon2id (64 MiB, t=4) with parameters
//!   stored inside each container so they can evolve without breaking old
//!   files.
//! * **Per-object subkeys** — HKDF-SHA256 derives an independent content key
//!   per file; deterministic counter nonces eliminate random-nonce collision
//!   risk on large files.
//! * **Streaming** — 64 KiB chunks with constant memory use for files of any
//!   size.
//! * **Metadata privacy** — original filenames and directory structure never
//!   appear unencrypted, neither in `.krs` containers nor inside vaults.
//!   Opt-in size padding ([`padding::Padding`]) hides exact file sizes behind
//!   buckets; by default sizes remain observable.
//! * **Crash safety** — configs, manifests and outputs are staged and
//!   committed atomically. The vault index is an authenticated snapshot plus
//!   an append-only log, with journaled compaction and rotation.
//! * **Hardened memory** — by default keys live in [`zeroize::Zeroizing`]
//!   buffers and are scrubbed on drop. An optional, off-by-default `memlock`
//!   Cargo feature moves the long-lived vault master key into locked memory
//!   and excludes it from core dumps where supported.
//!
//! ## Quick start
//!
//! ```no_run
//! use std::path::Path;
//!
//! // Single file round trip.
//! let out = keres::encrypt_file("correct horse", Path::new("document.pdf"), None).unwrap();
//! let name = keres::decrypt_file("correct horse", &out, Path::new("restored.pdf")).unwrap();
//! assert_eq!(name, "document.pdf");
//!
//! // Multi-file vault. `init` leaves the new vault unlocked.
//! let mut vault = keres::Vault::new("myvault".into());
//! vault.init("correct horse").unwrap();
//! vault.add(Path::new("secret.pdf"), None).unwrap();
//! for e in vault.list().unwrap() {
//!     println!("{} ({} bytes)", e.name, e.size);
//! }
//! vault.lock();
//! ```
//!
//! Both APIs also accept in-memory data. Use [`streaming`] for standalone
//! `.krs` containers, and [`Vault::add_from_reader`] /
//! [`Vault::extract_to_writer`] for vault entries:
//!
//! ```
//! let payload = b"stored without a temporary file";
//! let dir = tempfile::tempdir()?;
//! let mut vault = keres::Vault::new(dir.path().join("vault"));
//! vault.init("correct horse")?;
//! vault.add_from_reader("note.txt", &payload[..], Some(payload.len() as u64))?;
//!
//! let mut restored = Vec::new();
//! vault.extract_to_writer("note.txt", &mut restored)?;
//! assert_eq!(restored, payload);
//! # Ok::<(), keres::Error>(())
//! ```
//!
//! ## Choosing an API
//!
//! * **One file in, one file out?** Use [`encrypt_file`] / [`decrypt_file`].
//!   The container is self-contained: it carries the KDF parameters and the
//!   original filename inside the encryption boundary.
//! * **Many files with one password?** Use [`Vault`]. Entries keep their
//!   names encrypted, whole directory trees can be stored and restored, and
//!   the password can be changed later without re-encrypting data.
//! * **Building blocks only?** The [`crypto`] module exposes the AEAD, key
//!   type and derivation functions used internally.
//!
//! ## Error handling
//!
//! All fallible operations return [`Result`] with a small [`Error`] enum.
//! Wrong passwords and tampered ciphertext deliberately map to the same
//! [`Error::Authentication`] variant so error messages never leak which one
//! occurred:
//!
//!
//! ```
//! use keres::{decrypt_file, Error};
//! use std::path::Path;
//!
//! match decrypt_file("pw", Path::new("backup.krs"), Path::new("out.bin")) {
//!     Ok(original_name) => println!("restored {original_name}"),
//!     Err(Error::Authentication) => eprintln!("wrong password or corrupted data"),
//!     Err(e) => eprintln!("failed: {e}"),
//! }
//! ```
//!
//! ## Security model
//!
//! See `SECURITY.md` in the repository for the full write-up including
//! threat model and known limitations. In short: confidentiality and
//! integrity against attackers with read/write access to the stored files,
//! as long as the password remains secret.
//!
//! The default (L1) hides names and directory structure but leaves entry
//! counts and exact sizes observable. Opt-in size padding raises this to
//! L2+ by bucketing file sizes; it does not hide access patterns or timing,
//! and Keres does not claim full metadata protection. It provides no
//! plausible deniability, and — as with all password-based encryption —
//! security ultimately rests on password strength.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

/// Universal encrypted container format shared by all objects.
pub(crate) mod container;
/// Cryptographic primitives: keys, AEAD, KDF.
pub mod crypto;
/// Error types.
pub mod error;
/// Crash-point instrumentation (inert unless `fault-injection` is enabled).
mod faults;
/// Test-only controls for the crash-safety harness.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub use faults::fault_injection;
mod fsutil;
/// Hidden entrance points for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub mod fuzz_support;
/// Argon2id parameter types.
pub mod kdf;
/// Opt-in size padding policies.
pub mod padding;
/// Entry-name validation helpers.
pub mod sanitize;
/// Single-file `.krs` containers.
mod single_file;
/// Chunked streaming encryption engine.
mod stream;
/// Public `Read`/`Write` streaming adapters.
pub mod streaming;
/// Deterministic containers that pin the wire format.
#[doc(hidden)]
pub mod test_vectors;
/// Multi-file encrypted vaults.
pub mod vault;

/// Convenience re-exports covering everyday use.
pub mod prelude {
    pub use crate::crypto::Key;
    pub use crate::error::{Error, Result};
    pub use crate::kdf::KdfParams;
    pub use crate::padding::Padding;
    pub use crate::single_file::{
        decrypt_file, encrypt_file, encrypt_file_with_options, encrypt_file_with_padding,
        EncryptOptions,
    };
    pub use crate::streaming::{
        decrypt_stream, encrypt_stream, DecryptReader, EncryptWriter, StreamInfo, StreamOptions,
    };
    pub use crate::vault::{
        BatchOp, EntryInfo, EntryReader, IndexVersion, IntegrityReport, KeyslotInfo,
        MigrationReport, RecipientInfo, RecipientKey, RecipientPublicKey, RecoveryCode,
        RotationReport, Vault, VaultOptions, WriteOutcome,
    };
}

pub use error::{Error, Result};
pub use kdf::KdfParams;
pub use padding::Padding;
pub use single_file::{
    decrypt_file, encrypt_file, encrypt_file_with_options, encrypt_file_with_padding,
    EncryptOptions,
};
pub use streaming::{
    decrypt_stream, encrypt_stream, DecryptReader, EncryptWriter, StreamInfo, StreamOptions,
};
pub use vault::{
    BatchOp, EntryInfo, EntryReader, IndexVersion, IntegrityReport, KeyslotInfo, MigrationReport,
    RecipientInfo, RecipientKey, RecipientPublicKey, RecoveryCode, RotationReport, Vault,
    VaultOptions, WriteOutcome,
};

/// Crate version, handy for CLI `--version` output.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
