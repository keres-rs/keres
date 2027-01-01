use core::fmt;

/// Errors returned by keres operations.
///
/// Variants are deliberately coarse-grained: cryptographic failures never
/// reveal whether the password was wrong or the data was tampered with, and
/// internal details (key material, paths inside the vault) are never included
/// in error text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying filesystem I/O failed.
    #[error("io error")]
    Io(#[from] std::io::Error),

    /// The container header is malformed or truncated.
    #[error("invalid or corrupted container header")]
    InvalidHeader,

    /// The container format version is not supported by this build.
    #[error("unsupported container version: {0}")]
    UnsupportedVersion(u32),

    /// The vault was written by an older format that this build can upgrade
    /// but will not read in place. Run `keres migrate <vault>` (or
    /// [`crate::Vault::migrate`]) before using it.
    #[error("vault uses a legacy format; run `keres migrate` to upgrade it")]
    MigrationRequired,

    /// The file is not a current Keres container. This covers every other
    /// format, including pre-rename Krypton releases and pre-0.4 formats.
    /// Extract the data with the release that wrote it.
    #[error("incompatible container format")]
    IncompatibleFormat,

    /// AEAD authentication failed — wrong password, corrupted data, or
    /// deliberate tampering.
    #[error("authentication failed: wrong password or corrupted data")]
    Authentication,

    /// The vault index is older than the authenticated rollback anchor, or
    /// its log/snapshot was replaced or truncated without a matching update.
    #[error("vault index rollback or truncation detected")]
    RollbackDetected,

    /// Symmetric encryption failed.
    #[error("encryption failed")]
    Encryption,

    /// Argon2id key derivation failed.
    #[error("key derivation failed")]
    KeyDerivation,

    /// KDF parameters are outside the accepted safety bounds.
    #[error("invalid KDF parameters")]
    InvalidKdfParams,

    /// A vault-level structure could not be parsed.
    #[error("invalid vault structure")]
    InvalidVault,

    /// The vault has already been initialized.
    #[error("vault already initialized")]
    VaultExists,

    /// The vault does not exist or is missing required structures.
    #[error("vault not found")]
    VaultNotFound,

    /// The operation requires an unlocked vault.
    #[error("vault is locked")]
    VaultLocked,

    /// Another process holds the vault's on-disk lock.
    #[error("vault is busy: another process is using it")]
    VaultBusy,

    /// The vault is already unlocked.
    #[error("vault already unlocked")]
    VaultUnlocked,

    /// An entry name violates naming rules (empty, too long, path separators,
    /// `..` components).
    #[error("invalid entry name: {0}")]
    InvalidEntryName(String),

    /// The requested entry does not exist in the vault.
    #[error("entry not found: {0}")]
    EntryNotFound(String),

    /// An entry with this name already exists.
    #[error("entry already exists: {0}")]
    EntryExists(String),

    /// A conditional write's precondition did not hold (if-match/if-none-match
    /// failed). The vault was not modified.
    #[error("precondition failed: vault state changed")]
    Conflict,

    /// Serialization/deserialization of an encrypted structure failed after
    /// successful decryption.
    #[error("malformed decrypted payload")]
    MalformedPayload,

    /// A user-level operation could not be performed (e.g. password
    /// confirmation mismatch).
    #[error("{0}")]
    Operation(String),

    /// The vault master key could not be placed in locked memory. Only
    /// produced when the `memlock` feature is enabled.
    #[error("could not lock master key in memory: {0}")]
    MemoryLock(String),

    /// A streaming operation was cancelled through
    /// [`crate::streaming::StreamOptions`].
    #[error("operation cancelled")]
    Cancelled,
}

impl Error {
    /// Convenience constructor for [`Error::InvalidEntryName`].
    pub(crate) fn invalid_name(name: impl fmt::Display) -> Self {
        // Only report a redacted preview; never echo arbitrary attacker
        // controlled bytes at full length.
        let s = name.to_string();
        let preview: String = s.chars().take(32).collect();
        Error::InvalidEntryName(preview)
    }
}

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
