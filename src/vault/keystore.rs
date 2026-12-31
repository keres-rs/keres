//! Vault key management: a slot table of password-derived KEKs wrapping one
//! random master key.
//!
//! The master key is generated once at `init` and never changes; changing a
//! password only re-wraps that slot. Adding a keyslot wraps the same master
//! key under an independent KEK, so several passphrases can open one vault and
//! individual slots can be revoked. The unwrapped master key is wiped on drop
//! and, with the optional `memlock` feature, locked in memory for its
//! lifetime. It is handed out by reference and cloned only into short-lived
//! zeroizing copies.
//!
//! The on-disk config is a small JSON document (not a container): it must be
//! readable before any key exists — the bootstrap of the whole hierarchy.
//! Version 2 configs (one implicit slot) and version 3 configs (a slot table)
//! are still read and are upgraded to version 4 the next time a key operation
//! rewrites the config. Version 4 adds X25519 recipient wrappings alongside
//! the password slots; at least one password slot always remains.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::recipient::{RecipientInfo, RecipientKey, RecipientPublicKey};
use crate::crypto::{self, Key};
use crate::error::{Error, Result};
use crate::kdf::KdfParams;

/// Current config schema version.
pub(crate) const CONFIG_VERSION: u32 = 4;

/// Previous slot-table config: password slots only.
const SLOT_CONFIG_VERSION: u32 = 3;

/// Legacy config schema: one password-derived wrapping and no slot table.
const LEGACY_CONFIG_VERSION: u32 = 2;

/// AAD for the legacy config wrapping.
const LEGACY_CONFIG_AAD: &[u8] = b"keres-vault-config-v2";

/// Prefix for the per-slot AAD; the slot id is appended. Binding the id
/// prevents a wrapped key from being moved between slots undetected.
const SLOT_AAD_PREFIX: &str = "keres-vault-config-v3/";

/// HKDF info and AAD prefix for recipient wrappings.
const RECIPIENT_INFO: &[u8] = b"keres-vault-recipient-v1";
const RECIPIENT_AAD_PREFIX: &[u8] = b"keres-vault-recipient-v1/";

/// Upper bound on a plaintext recipient label.
const MAX_LABEL_LEN: usize = 128;

/// Reported id for the single implicit slot in a legacy config.
pub(crate) const LEGACY_SLOT_ID: &str = "legacy";

/// Public description of one keyslot. Contains no secret material: slot ids
/// are stored in plaintext in `vault.config`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyslotInfo {
    /// Stable random slot id, used to revoke the slot later.
    pub id: String,
}

/// Legacy v2 config: KDF parameters plus one wrapped master key.
#[derive(Serialize, Deserialize)]
pub(crate) struct LegacyConfig {
    version: u32,
    kdf: KdfParams,
    salt: Vec<u8>,
    wrapped_master_key: Vec<u8>,
}

/// One independent passphrase wrapping the master key.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct KeySlot {
    pub id: String,
    pub kdf: KdfParams,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub wrapped_master_key: Vec<u8>,
}

/// Current slot-table config: non-empty password slots plus optional X25519
/// recipient wrappings.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct SlotConfig {
    version: u32,
    slots: Vec<KeySlot>,
    #[serde(default)]
    recipients: Vec<RecipientSlot>,
}

/// One X25519 recipient wrapping the master key.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct RecipientSlot {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub public_key: Vec<u8>,
    pub ephemeral_public: Vec<u8>,
    pub nonce: Vec<u8>,
    pub wrapped_master_key: Vec<u8>,
}

/// On-disk vault config, tagged by its schema version.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum VaultConfig {
    /// 0.5.x single-password bootstrap.
    Legacy(LegacyConfig),
    /// Current slot table.
    Slots(SlotConfig),
}

impl VaultConfig {
    /// Parses and validates a config document.
    ///
    /// Versions 2 and 3 are accepted for upgrades; every newer unknown version
    /// fails with [`Error::UnsupportedVersion`]. Individual credentials are
    /// validated before any key derivation so a hostile config cannot request
    /// absurd KDF work or huge allocations.
    pub(crate) fn parse(json: &str) -> Result<Self> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|_| Error::InvalidVault)?;
        let version = value
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .ok_or(Error::InvalidVault)?;
        let version = u32::try_from(version).map_err(|_| Error::InvalidVault)?;

        match version {
            LEGACY_CONFIG_VERSION => {
                let config: LegacyConfig =
                    serde_json::from_value(value).map_err(|_| Error::InvalidVault)?;
                validate_legacy(&config)?;
                Ok(Self::Legacy(config))
            }
            SLOT_CONFIG_VERSION | CONFIG_VERSION => {
                let config: SlotConfig =
                    serde_json::from_value(value).map_err(|_| Error::InvalidVault)?;
                if version == SLOT_CONFIG_VERSION && !config.recipients.is_empty() {
                    // A v3 document cannot legitimately carry recipient
                    // wrappings; refuse rather than guess which version wins.
                    return Err(Error::InvalidVault);
                }
                validate_slots(&config)?;
                Ok(Self::Slots(config))
            }
            other => Err(Error::UnsupportedVersion(other)),
        }
    }

    /// Builds a new single-slot config around `master`.
    pub(crate) fn new(master: &Key, password: &str, kdf: KdfParams) -> Result<Self> {
        Ok(Self::Slots(SlotConfig {
            version: CONFIG_VERSION,
            slots: vec![KeySlot::wrap(master, password, kdf)?],
            recipients: Vec::new(),
        }))
    }

    /// KDF parameters of the vault's first keyslot.
    ///
    /// New keyslots and re-wrapped passwords inherit these so a vault keeps
    /// the cost chosen when it was created. Falls back to the library
    /// defaults for a malformed empty slot table.
    pub(crate) fn kdf_params(&self) -> KdfParams {
        match self {
            Self::Legacy(config) => config.kdf,
            Self::Slots(config) => config
                .slots
                .first()
                .map(|slot| slot.kdf)
                .unwrap_or_default(),
        }
    }

    /// Slot descriptions in on-disk order.
    pub(crate) fn slot_ids(&self) -> Vec<KeyslotInfo> {
        match self {
            Self::Legacy(_) => vec![KeyslotInfo {
                id: LEGACY_SLOT_ID.to_string(),
            }],
            Self::Slots(config) => config
                .slots
                .iter()
                .map(|slot| KeyslotInfo {
                    id: slot.id.clone(),
                })
                .collect(),
        }
    }

    /// Finds a slot by id.
    pub(crate) fn slot_index(&self, id: &str) -> Option<usize> {
        match self {
            Self::Legacy(_) => (id == LEGACY_SLOT_ID).then_some(0),
            Self::Slots(config) => config.slots.iter().position(|slot| slot.id == id),
        }
    }

    /// Recipient descriptions in on-disk order.
    pub(crate) fn recipient_infos(&self) -> Vec<RecipientInfo> {
        match self {
            Self::Legacy(_) => Vec::new(),
            Self::Slots(config) => config
                .recipients
                .iter()
                .filter_map(|slot| {
                    let public_key =
                        RecipientPublicKey::from_config_bytes(&slot.public_key).ok()?;
                    Some(RecipientInfo {
                        id: slot.id.clone(),
                        label: slot.label.clone(),
                        public_key,
                    })
                })
                .collect(),
        }
    }

    /// Number of recipient wrappings.
    pub(crate) fn recipient_count(&self) -> usize {
        match self {
            Self::Legacy(_) => 0,
            Self::Slots(config) => config.recipients.len(),
        }
    }

    /// Finds a recipient by id.
    pub(crate) fn recipient_index(&self, id: &str) -> Option<usize> {
        match self {
            Self::Legacy(_) => None,
            Self::Slots(config) => config.recipients.iter().position(|slot| slot.id == id),
        }
    }

    /// Unwraps the master key with `password`, returning the slot that
    /// matched.
    ///
    /// Authentication failure reports [`Error::Authentication`] without
    /// distinguishing a wrong password from a tampered wrapping. A malformed
    /// slot is [`Error::InvalidVault`] and aborts immediately: that is
    /// tampering, not a wrong passphrase.
    pub(crate) fn unlock(&self, password: &str) -> Result<(Key, usize)> {
        match self {
            Self::Legacy(config) => Ok((open_legacy(config, password)?, 0)),
            Self::Slots(config) => {
                for (index, slot) in config.slots.iter().enumerate() {
                    match slot.open(password) {
                        Ok(master) => return Ok((master, index)),
                        Err(Error::Authentication) => continue,
                        Err(e) => return Err(e),
                    }
                }
                Err(Error::Authentication)
            }
        }
    }

    /// Unwraps the master key, discarding the matching slot index.
    pub(crate) fn unwrap_master_key(&self, password: &str) -> Result<Key> {
        self.unlock(password).map(|(master, _)| master)
    }

    /// Unwraps the master key with an X25519 private key.
    ///
    /// Every recipient slot is tried; a wrong key or a tampered wrapping
    /// reports [`Error::Authentication`] without revealing which slot failed.
    pub(crate) fn unwrap_master_key_with_recipient(&self, key: &RecipientKey) -> Result<Key> {
        let Self::Slots(config) = self else {
            return Err(Error::Authentication);
        };
        for slot in &config.recipients {
            match slot.open(key) {
                Ok(master) => return Ok(master),
                Err(Error::Authentication) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Authentication)
    }

    /// Re-wraps the slot at `index` under `new_password`.
    ///
    /// A legacy config is rewritten as a current config with a fresh slot id;
    /// an existing slot keeps its id so revocation targets stay stable.
    pub(crate) fn rewrap_slot(
        &self,
        index: usize,
        master: &Key,
        new_password: &str,
    ) -> Result<Self> {
        match self {
            Self::Legacy(_) => {
                if index != 0 {
                    return Err(Error::InvalidVault);
                }
                Self::new(master, new_password, self.kdf_params())
            }
            Self::Slots(config) => {
                let slot = config.slots.get(index).ok_or(Error::InvalidVault)?;
                let id = slot.id.clone();
                let kdf = slot.kdf;
                let mut slots = config.slots.clone();
                slots[index] = KeySlot::wrap_with_id(master, new_password, id, kdf)?;
                Ok(Self::Slots(SlotConfig {
                    version: CONFIG_VERSION,
                    slots,
                    recipients: config.recipients.clone(),
                }))
            }
        }
    }

    /// Adds a slot wrapping `master` under `new_password`.
    ///
    /// `existing_password` must be the passphrase that unlocked a slot; a
    /// legacy config is converted to the current format by re-wrapping its
    /// implicit slot under that same passphrase first, so the upgrade does not
    /// change any credential.
    pub(crate) fn add_slot(
        &self,
        master: &Key,
        existing_password: &str,
        new_password: &str,
    ) -> Result<(Self, KeyslotInfo)> {
        let kdf = self.kdf_params();
        let new_slot = KeySlot::wrap(master, new_password, kdf)?;
        let info = KeyslotInfo {
            id: new_slot.id.clone(),
        };

        let slots = match self {
            Self::Legacy(_) => vec![KeySlot::wrap(master, existing_password, kdf)?, new_slot],
            Self::Slots(config) => {
                let mut slots = config.slots.clone();
                slots.push(new_slot);
                slots
            }
        };
        let recipients = match self {
            Self::Legacy(_) => Vec::new(),
            Self::Slots(config) => config.recipients.clone(),
        };

        Ok((
            Self::Slots(SlotConfig {
                version: CONFIG_VERSION,
                slots,
                recipients,
            }),
            info,
        ))
    }

    /// Removes the slot at `index`, refusing to delete the only remaining
    /// credential.
    pub(crate) fn remove_slot(&self, index: usize) -> Result<Self> {
        match self {
            Self::Legacy(_) => Err(Error::Operation(
                "the legacy config has a single implicit keyslot; add a keyslot first".into(),
            )),
            Self::Slots(config) => {
                if index >= config.slots.len() {
                    return Err(Error::InvalidVault);
                }
                if config.slots.len() == 1 {
                    return Err(Error::Operation(
                        "refusing to remove the only keyslot".into(),
                    ));
                }
                let mut slots = config.slots.clone();
                slots.remove(index);
                Ok(Self::Slots(SlotConfig {
                    version: CONFIG_VERSION,
                    slots,
                    recipients: config.recipients.clone(),
                }))
            }
        }
    }

    /// Adds an X25519 recipient wrapping the master key.
    ///
    /// `existing_password` must unlock a password slot; a legacy config is
    /// upgraded by re-wrapping its implicit slot first.
    pub(crate) fn add_recipient(
        &self,
        master: &Key,
        existing_password: &str,
        public: &RecipientPublicKey,
        label: Option<&str>,
    ) -> Result<(Self, RecipientInfo)> {
        let label = normalize_label(label)?;
        let new_slot = RecipientSlot::wrap(master, public, label)?;
        let info = RecipientInfo {
            id: new_slot.id.clone(),
            label: new_slot.label.clone(),
            public_key: *public,
        };

        let (slots, mut recipients) = match self {
            Self::Legacy(_) => (
                vec![KeySlot::wrap(master, existing_password, self.kdf_params())?],
                Vec::new(),
            ),
            Self::Slots(config) => (config.slots.clone(), config.recipients.clone()),
        };
        recipients.push(new_slot);

        Ok((
            Self::Slots(SlotConfig {
                version: CONFIG_VERSION,
                slots,
                recipients,
            }),
            info,
        ))
    }

    /// Removes the recipient at `index`.
    pub(crate) fn remove_recipient(&self, index: usize) -> Result<Self> {
        match self {
            Self::Legacy(_) => Err(Error::Operation(
                "the legacy config has no recipients; add a keyslot first".into(),
            )),
            Self::Slots(config) => {
                if index >= config.recipients.len() {
                    return Err(Error::InvalidVault);
                }
                let mut recipients = config.recipients.clone();
                recipients.remove(index);
                Ok(Self::Slots(SlotConfig {
                    version: CONFIG_VERSION,
                    slots: config.slots.clone(),
                    recipients,
                }))
            }
        }
    }
}

impl RecipientSlot {
    /// Wraps `master` to `public` with a fresh ephemeral key.
    fn wrap(master: &Key, public: &RecipientPublicKey, label: Option<String>) -> Result<Self> {
        let (ephemeral, shared) = public.ephemeral_agreement()?;
        let recipient_bytes = public.to_bytes();
        let ephemeral_bytes = ephemeral.to_bytes();
        let kek = recipient_kek(&shared, &ephemeral_bytes, &recipient_bytes);
        let id = new_slot_id();
        let nonce = crypto::random_nonce();
        let mut buf = Zeroizing::new(master.expose().to_vec());
        crypto::seal_in_place(
            &nonce,
            &mut buf,
            &kek,
            &recipient_aad(&id, &ephemeral_bytes, &recipient_bytes),
        )?;

        Ok(Self {
            id,
            label,
            public_key: recipient_bytes.to_vec(),
            ephemeral_public: ephemeral_bytes.to_vec(),
            nonce: nonce.to_vec(),
            wrapped_master_key: buf.to_vec(),
        })
    }

    /// Validates structural fields before any expensive work.
    fn validate(&self) -> Result<()> {
        if self.id.is_empty()
            || self.nonce.len() != crypto::NONCE_LEN
            || self.wrapped_master_key.len() != crypto::KEY_LEN + crypto::TAG_LEN
        {
            return Err(Error::InvalidVault);
        }
        // Both keys must be valid contributory X25519 points; this rejects
        // all-zero and every other low-order point before it can sit in the
        // config or reach the agreement step.
        RecipientPublicKey::from_config_bytes(&self.public_key)?;
        RecipientPublicKey::from_config_bytes(&self.ephemeral_public)?;
        if let Some(label) = &self.label {
            if !label_valid(label) {
                return Err(Error::InvalidVault);
            }
        }
        Ok(())
    }

    /// Unwraps the master key with `key`.
    fn open(&self, key: &RecipientKey) -> Result<Key> {
        self.validate()?;
        if key.public_key().to_bytes().as_slice() != self.public_key.as_slice() {
            return Err(Error::Authentication);
        }
        let ephemeral = RecipientPublicKey::from_config_bytes(&self.ephemeral_public)?;
        let shared = key.agree(&ephemeral).ok_or(Error::Authentication)?;
        let recipient = RecipientPublicKey::from_config_bytes(&self.public_key)?;
        let ephemeral_bytes = ephemeral.to_bytes();
        let recipient_bytes = recipient.to_bytes();
        let kek = recipient_kek(&shared, &ephemeral_bytes, &recipient_bytes);
        let nonce = nonce_from_slice(&self.nonce)?;
        let plain = crypto::open(
            &self.wrapped_master_key,
            &nonce,
            &kek,
            &recipient_aad(&self.id, &ephemeral_bytes, &recipient_bytes),
        )?;
        key_from_plaintext(&plain)
    }
}

impl KeySlot {
    /// Wraps `master` under a fresh KEK with a new random id.
    fn wrap(master: &Key, password: &str, params: KdfParams) -> Result<Self> {
        Self::wrap_with_id(master, password, new_slot_id(), params)
    }

    /// Wraps `master` under a fresh KEK, reusing `id` (for password changes).
    fn wrap_with_id(master: &Key, password: &str, id: String, params: KdfParams) -> Result<Self> {
        let mut salt = [0u8; crypto::SALT_LEN];
        crypto::fill_random(&mut salt);
        let kek = crypto::derive_key(password.as_bytes(), &salt, params)?;

        let nonce = crypto::random_nonce();
        // Zeroizing: the buffer holds the raw master key until sealed in
        // place, and must be scrubbed when it goes out of scope.
        let mut buf = Zeroizing::new(master.expose().to_vec());
        crypto::seal_in_place(&nonce, &mut buf, &kek, slot_aad(&id).as_slice())?;

        Ok(Self {
            id,
            kdf: params,
            salt: salt.to_vec(),
            nonce: nonce.to_vec(),
            wrapped_master_key: buf.to_vec(),
        })
    }

    fn aad(&self) -> Vec<u8> {
        slot_aad(&self.id)
    }

    /// Validates structural fields before any expensive work.
    fn validate(&self) -> Result<()> {
        if self.id.is_empty()
            || self.salt.len() < 8
            || self.nonce.len() != crypto::NONCE_LEN
            || self.wrapped_master_key.len() != crypto::KEY_LEN + crypto::TAG_LEN
        {
            return Err(Error::InvalidVault);
        }
        self.kdf.validate()
    }

    /// Unwraps the master key with a password-derived KEK.
    fn open(&self, password: &str) -> Result<Key> {
        self.validate()?;
        let kek = crypto::derive_key(password.as_bytes(), &self.salt, self.kdf)?;
        let nonce = nonce_from_slice(&self.nonce)?;
        let plain = crypto::open(&self.wrapped_master_key, &nonce, &kek, &self.aad())?;
        key_from_plaintext(&plain)
    }
}

fn slot_aad(id: &str) -> Vec<u8> {
    format!("{SLOT_AAD_PREFIX}{id}").into_bytes()
}

fn recipient_kek(
    shared: &[u8; crypto::KEY_LEN],
    ephemeral: &[u8; crypto::KEY_LEN],
    recipient: &[u8; crypto::KEY_LEN],
) -> Key {
    let mut salt = Vec::with_capacity(crypto::KEY_LEN * 2);
    salt.extend_from_slice(ephemeral);
    salt.extend_from_slice(recipient);
    let shared = Key::from_bytes(*shared);
    crypto::derive_subkey(&shared, &salt, RECIPIENT_INFO)
}

fn recipient_aad(
    id: &str,
    ephemeral: &[u8; crypto::KEY_LEN],
    recipient: &[u8; crypto::KEY_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECIPIENT_AAD_PREFIX.len() + id.len() + crypto::KEY_LEN * 2);
    aad.extend_from_slice(RECIPIENT_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(ephemeral);
    aad.extend_from_slice(recipient);
    aad
}

fn label_valid(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= MAX_LABEL_LEN && !label.chars().any(char::is_control)
}

fn normalize_label(label: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !label_valid(trimmed) {
        return Err(Error::Operation(format!(
            "recipient label must be at most {MAX_LABEL_LEN} bytes and contain no control characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_slots(config: &SlotConfig) -> Result<()> {
    // A vault always has at least one password slot. Recipients are additive.
    if config.slots.is_empty() {
        return Err(Error::InvalidVault);
    }
    let mut ids = HashSet::with_capacity(config.slots.len() + config.recipients.len());
    for slot in &config.slots {
        slot.validate()?;
        if !ids.insert(slot.id.as_str()) {
            return Err(Error::InvalidVault);
        }
    }
    for recipient in &config.recipients {
        recipient.validate()?;
        if !ids.insert(recipient.id.as_str()) {
            return Err(Error::InvalidVault);
        }
    }
    Ok(())
}

fn new_slot_id() -> String {
    let mut raw = [0u8; 8];
    crypto::fill_random(&mut raw);
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_legacy(config: &LegacyConfig) -> Result<()> {
    if config.version != LEGACY_CONFIG_VERSION
        || config.salt.len() < 8
        || config.wrapped_master_key.len() != crypto::KEY_LEN + crypto::TAG_LEN
    {
        return Err(Error::InvalidVault);
    }
    config.kdf.validate()
}

/// Opens a legacy single-slot config.
///
/// The fixed nonce is safe here for the same reason it was in 0.5.x: the KEK
/// is unique per vault (fresh random salt) and this exact (key, nonce) pair
/// encrypts exactly one short message ever.
fn open_legacy(config: &LegacyConfig, password: &str) -> Result<Key> {
    validate_legacy(config)?;
    let kek = crypto::derive_key(password.as_bytes(), &config.salt, config.kdf)?;
    let nonce = legacy_nonce();
    let plain = crypto::open(&config.wrapped_master_key, &nonce, &kek, LEGACY_CONFIG_AAD)?;
    key_from_plaintext(&plain)
}

fn legacy_nonce() -> [u8; crypto::NONCE_LEN] {
    let mut nonce = [0xFFu8; crypto::NONCE_LEN];
    nonce[0] = 0x01;
    nonce
}

fn nonce_from_slice(bytes: &[u8]) -> Result<[u8; crypto::NONCE_LEN]> {
    bytes.try_into().map_err(|_| Error::InvalidVault)
}

fn key_from_plaintext(plain: &[u8]) -> Result<Key> {
    if plain.len() != crypto::KEY_LEN {
        return Err(Error::InvalidVault);
    }
    let mut bytes = [0u8; crypto::KEY_LEN];
    bytes.copy_from_slice(plain);
    Ok(Key::from_bytes(bytes))
}

/// In-memory unlocked state of a vault.
#[derive(Default)]
pub(crate) struct KeyStore {
    master_key: Option<Key>,
}

impl KeyStore {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    pub(crate) fn master_key(&self) -> Result<&Key> {
        self.master_key.as_ref().ok_or(Error::VaultLocked)
    }

    /// Creates a fresh master key wrapped under `password`.
    pub(crate) fn init(&mut self, password: &str, kdf: KdfParams) -> Result<VaultConfig> {
        let master = lock_master(Key::generate())?;
        let config = VaultConfig::new(&master, password, kdf)?;
        self.master_key = Some(master);
        Ok(config)
    }

    pub(crate) fn lock(&mut self) {
        self.master_key = None; // Key zeroizes on drop
    }

    /// Installs an already-unwrapped master key.
    pub(crate) fn adopt(&mut self, master: Key) -> Result<()> {
        if self.is_unlocked() {
            return Err(Error::VaultUnlocked);
        }
        let master = lock_master(master)?;
        self.master_key = Some(master);
        Ok(())
    }
}

/// Moves the master key into locked memory when the `memlock` feature is
/// enabled. Locking failure is fatal to the operation rather than silently
/// leaving the key in ordinary memory.
fn lock_master(master: Key) -> Result<Key> {
    #[cfg(feature = "memlock")]
    {
        master
            .lock_in_memory()
            .map_err(|err| Error::MemoryLock(err.to_string()))
    }
    #[cfg(not(feature = "memlock"))]
    {
        Ok(master)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "memlock")]
    #[test]
    fn memlock_master_key_is_locked_and_survives_vault_operations() {
        let mut store = KeyStore::new();
        let password = "correct horse";
        let kdf = KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let config = store.init(password, kdf).unwrap();
        let locked = store.master_key().unwrap();
        assert!(locked.is_locked_in_memory());
        let exposed = *locked.expose();

        let unwrapped = config.unwrap_master_key(password).unwrap();
        assert_eq!(unwrapped.expose(), &exposed);

        store.lock();
        assert!(!store.is_unlocked());

        store
            .adopt(config.unwrap_master_key(password).unwrap())
            .unwrap();
        assert!(store.master_key().unwrap().is_locked_in_memory());
        assert_eq!(store.master_key().unwrap().expose(), &exposed);
        store.lock();

        let mut adopted = KeyStore::new();
        adopted.adopt(Key::from_bytes(exposed)).unwrap();
        assert!(adopted.master_key().unwrap().is_locked_in_memory());
        assert_eq!(adopted.master_key().unwrap().expose(), &exposed);
    }

    /// Builds a legacy (0.5.x) config exactly as the old writer did.
    fn legacy_config(master: &Key, password: &str) -> String {
        let mut salt = [0u8; 32];
        crypto::fill_random(&mut salt);
        let params = KdfParams::new();
        let kek = crypto::derive_key(password.as_bytes(), &salt, params).unwrap();
        let mut buf = Zeroizing::new(master.expose().to_vec());
        crypto::seal_in_place(&legacy_nonce(), &mut buf, &kek, LEGACY_CONFIG_AAD).unwrap();

        serde_json::to_string_pretty(&LegacyConfig {
            version: LEGACY_CONFIG_VERSION,
            kdf: params,
            salt: salt.to_vec(),
            wrapped_master_key: buf.to_vec(),
        })
        .unwrap()
    }

    #[test]
    fn v3_roundtrip_and_slot_listing() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let json = serde_json::to_string_pretty(&config).unwrap();

        let parsed = VaultConfig::parse(&json).unwrap();
        let (unwrapped, index) = parsed.unlock("pw").unwrap();
        assert_eq!(index, 0);
        assert_eq!(unwrapped.expose(), master.expose());

        let ids = parsed.slot_ids();
        assert_eq!(ids.len(), 1);
        assert_eq!(parsed.slot_index(&ids[0].id), Some(0));
        assert_eq!(parsed.slot_index("nope"), None);
    }

    #[test]
    fn legacy_config_unlocks_and_upgrades_on_add() {
        let master = Key::generate();
        let legacy = VaultConfig::parse(&legacy_config(&master, "old")).unwrap();
        assert_eq!(
            legacy.slot_ids(),
            vec![KeyslotInfo {
                id: LEGACY_SLOT_ID.to_string()
            }]
        );
        assert_eq!(
            legacy.unwrap_master_key("old").unwrap().expose(),
            master.expose()
        );

        let (upgraded, info) = legacy.add_slot(&master, "old", "new").unwrap();
        assert!(matches!(upgraded, VaultConfig::Slots(_)));
        assert_eq!(upgraded.slot_ids().len(), 2);
        assert_eq!(
            upgraded.unwrap_master_key("old").unwrap().expose(),
            master.expose()
        );
        assert_eq!(
            upgraded.unwrap_master_key("new").unwrap().expose(),
            master.expose()
        );
        assert!(upgraded.slot_index(&info.id).is_some());
    }

    #[test]
    fn rewrapping_one_slot_keeps_the_others() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "first", KdfParams::new()).unwrap();
        let (config, _) = config.add_slot(&master, "first", "second").unwrap();

        let (_, index) = config.unlock("first").unwrap();
        let changed = config.rewrap_slot(index, &master, "first-new").unwrap();

        assert!(matches!(
            changed.unwrap_master_key("first"),
            Err(Error::Authentication)
        ));
        assert_eq!(
            changed.unwrap_master_key("first-new").unwrap().expose(),
            master.expose()
        );
        assert_eq!(
            changed.unwrap_master_key("second").unwrap().expose(),
            master.expose()
        );
    }

    #[test]
    fn removing_the_only_slot_is_refused() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        assert!(matches!(config.remove_slot(0), Err(Error::Operation(_))));
    }

    #[test]
    fn slot_identity_is_bound_into_the_aad() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config.add_slot(&master, "pw", "other").unwrap();

        let VaultConfig::Slots(mut slots) = config else {
            panic!("expected slot config");
        };
        // Swap the wrapped material but keep each slot's id. The AAD binds
        // the id, so neither slot opens after the transplant.
        let first = slots.slots[0].clone();
        let second = slots.slots[1].clone();
        slots.slots[0].wrapped_master_key = second.wrapped_master_key;
        slots.slots[0].nonce = second.nonce;
        slots.slots[0].salt = second.salt;
        slots.slots[1].wrapped_master_key = first.wrapped_master_key;
        slots.slots[1].nonce = first.nonce;
        slots.slots[1].salt = first.salt;

        let tampered = VaultConfig::Slots(slots);
        assert!(matches!(
            tampered.unwrap_master_key("pw"),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn malformed_and_future_configs_are_rejected() {
        assert!(matches!(
            VaultConfig::parse("{\"version\":5,\"slots\":[]}"),
            Err(Error::UnsupportedVersion(5))
        ));
        assert!(matches!(
            VaultConfig::parse("{\"version\":4,\"slots\":[]}"),
            Err(Error::InvalidVault)
        ));
        assert!(matches!(
            VaultConfig::parse("{\"version\":3,\"slots\":[]}"),
            Err(Error::InvalidVault)
        ));
        assert!(matches!(
            VaultConfig::parse("not json"),
            Err(Error::InvalidVault)
        ));
    }

    fn slots_of(config: &VaultConfig) -> &SlotConfig {
        match config {
            VaultConfig::Slots(config) => config,
            VaultConfig::Legacy(_) => panic!("expected slot config"),
        }
    }

    #[test]
    fn v3_config_parses_and_upgrades_on_write() {
        let master = Key::generate();
        let v4 = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let SlotConfig {
            slots, recipients, ..
        } = slots_of(&v4).to_owned();
        assert!(recipients.is_empty());
        let json = serde_json::to_string(&SlotConfig {
            version: SLOT_CONFIG_VERSION,
            slots,
            recipients,
        })
        .unwrap();

        let parsed = VaultConfig::parse(&json).unwrap();
        assert_eq!(
            parsed.unwrap_master_key("pw").unwrap().expose(),
            master.expose()
        );
        // Any write path rebuilds the config at the current version.
        let (upgraded, _) = parsed
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        assert_eq!(slots_of(&upgraded).version, CONFIG_VERSION);
        assert_eq!(upgraded.recipient_count(), 1);
    }

    #[test]
    fn v3_config_with_recipients_is_rejected() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        let mut slot_config = slots_of(&config).to_owned();
        slot_config.version = SLOT_CONFIG_VERSION;
        let json = serde_json::to_string(&slot_config).unwrap();
        assert!(matches!(
            VaultConfig::parse(&json),
            Err(Error::InvalidVault)
        ));
    }

    #[test]
    fn recipient_roundtrip_and_listing() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let bob = RecipientKey::generate();
        let (config, alice_info) = config
            .add_recipient(&master, "pw", &alice.public_key(), Some(" alice "))
            .unwrap();
        let (config, bob_info) = config
            .add_recipient(&master, "pw", &bob.public_key(), None)
            .unwrap();

        assert_eq!(alice_info.label.as_deref(), Some("alice"));
        assert_eq!(bob_info.label, None);

        let json = serde_json::to_string_pretty(&config).unwrap();
        let parsed = VaultConfig::parse(&json).unwrap();
        assert_eq!(parsed.recipient_count(), 2);
        assert_eq!(parsed.recipient_infos(), vec![alice_info, bob_info.clone()]);
        assert!(parsed
            .recipient_index(&bob_info.id)
            .is_some_and(|index| index == 1));

        assert_eq!(
            parsed
                .unwrap_master_key_with_recipient(&alice)
                .unwrap()
                .expose(),
            master.expose()
        );
        assert_eq!(
            parsed
                .unwrap_master_key_with_recipient(&bob)
                .unwrap()
                .expose(),
            master.expose()
        );
        assert_eq!(
            parsed.unwrap_master_key("pw").unwrap().expose(),
            master.expose()
        );
    }

    #[test]
    fn wrong_recipient_key_is_rejected() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let (config, _) = config
            .add_recipient(&master, "pw", &alice.public_key(), None)
            .unwrap();
        assert!(matches!(
            config.unwrap_master_key_with_recipient(&RecipientKey::generate()),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn every_recipient_field_is_bound() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let (config, _) = config
            .add_recipient(&master, "pw", &alice.public_key(), None)
            .unwrap();

        let base = slots_of(&config).to_owned();

        let mutations: &[fn(&mut RecipientSlot)] = &[
            |slot| slot.id.push('x'),
            |slot| slot.nonce[0] ^= 1,
            |slot| slot.wrapped_master_key[0] ^= 1,
            |slot| slot.ephemeral_public[0] ^= 1,
            |slot| slot.public_key = RecipientKey::generate().public_key().to_bytes().to_vec(),
        ];
        for mutate in mutations {
            let mut slot_config = base.clone();
            mutate(&mut slot_config.recipients[0]);
            let tampered = VaultConfig::Slots(slot_config);
            assert!(
                matches!(
                    tampered.unwrap_master_key_with_recipient(&alice),
                    Err(Error::Authentication | Error::InvalidVault)
                ),
                "mutation was accepted"
            );
        }
    }

    #[test]
    fn recipient_slots_cannot_be_transplanted() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let bob = RecipientKey::generate();
        let (config, _) = config
            .add_recipient(&master, "pw", &alice.public_key(), None)
            .unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &bob.public_key(), None)
            .unwrap();

        let mut slot_config = slots_of(&config).to_owned();
        let first = slot_config.recipients[0].clone();
        slot_config.recipients[0].ephemeral_public =
            slot_config.recipients[1].ephemeral_public.clone();
        slot_config.recipients[0].nonce = slot_config.recipients[1].nonce.clone();
        slot_config.recipients[0].wrapped_master_key =
            slot_config.recipients[1].wrapped_master_key.clone();
        slot_config.recipients[1].ephemeral_public = first.ephemeral_public;
        slot_config.recipients[1].nonce = first.nonce;
        slot_config.recipients[1].wrapped_master_key = first.wrapped_master_key;

        let tampered = VaultConfig::Slots(slot_config);
        assert!(matches!(
            tampered.unwrap_master_key_with_recipient(&alice),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn removing_a_recipient_keeps_password_slots() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, info) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        let index = config.recipient_index(&info.id).unwrap();
        let without = config.remove_recipient(index).unwrap();
        assert_eq!(without.recipient_count(), 0);
        assert_eq!(
            without.unwrap_master_key("pw").unwrap().expose(),
            master.expose()
        );
    }

    #[test]
    fn last_password_slot_survives_recipients() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        assert!(matches!(config.remove_slot(0), Err(Error::Operation(_))));
    }

    #[test]
    fn duplicate_ids_across_slots_and_recipients_are_rejected() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        let mut slot_config = slots_of(&config).to_owned();
        slot_config.recipients[0].id = slot_config.slots[0].id.clone();
        let json = serde_json::to_string(&slot_config).unwrap();
        assert!(matches!(
            VaultConfig::parse(&json),
            Err(Error::InvalidVault)
        ));
    }

    #[test]
    fn all_zero_recipient_public_key_is_rejected() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        let mut slot_config = slots_of(&config).to_owned();
        slot_config.recipients[0].public_key = vec![0; crypto::KEY_LEN];
        let json = serde_json::to_string(&slot_config).unwrap();
        assert!(matches!(
            VaultConfig::parse(&json),
            Err(Error::InvalidVault)
        ));
    }

    #[test]
    fn nonzero_low_order_recipient_keys_are_rejected_at_parse_time() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &RecipientKey::generate().public_key(), None)
            .unwrap();
        let base = slots_of(&config).to_owned();
        let decode = |hex: &str| -> Vec<u8> {
            hex.as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        };
        for point in [
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            for field in 0..2 {
                let mut slot_config = base.clone();
                if field == 0 {
                    slot_config.recipients[0].public_key = decode(point);
                } else {
                    slot_config.recipients[0].ephemeral_public = decode(point);
                }
                let json = serde_json::to_string(&slot_config).unwrap();
                assert!(
                    matches!(VaultConfig::parse(&json), Err(Error::InvalidVault)),
                    "low-order point in field {field} was accepted"
                );
            }
        }
    }

    #[test]
    fn malformed_recipient_fields_are_rejected_at_parse_time() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let (config, _) = config
            .add_recipient(
                &master,
                "pw",
                &RecipientKey::generate().public_key(),
                Some("laptop"),
            )
            .unwrap();
        let base = slots_of(&config).to_owned();

        let mutations: &[fn(&mut SlotConfig)] = &[
            |config| config.recipients[0].id.clear(),
            |config| {
                config.recipients[0].nonce.pop();
            },
            |config| {
                config.recipients[0].wrapped_master_key.pop();
            },
            |config| {
                config.recipients[0].public_key.pop();
            },
            |config| {
                config.recipients[0].ephemeral_public.pop();
            },
            |config| config.recipients[0].ephemeral_public = vec![0; crypto::KEY_LEN],
            |config| config.recipients[0].label = Some("bad\nlabel".into()),
            |config| config.recipients[0].label = Some("a".repeat(MAX_LABEL_LEN + 1)),
            |config| config.recipients[0].label = Some("   ".into()),
            |config| config.slots.clear(),
        ];
        for mutate in mutations {
            let mut slot_config = base.clone();
            mutate(&mut slot_config);
            let json = serde_json::to_string(&slot_config).unwrap();
            assert!(
                matches!(VaultConfig::parse(&json), Err(Error::InvalidVault)),
                "malformed recipient config was accepted"
            );
        }
    }

    #[test]
    fn duplicate_recipient_ids_are_rejected() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let bob = RecipientKey::generate();
        let (config, _) = config
            .add_recipient(&master, "pw", &alice.public_key(), None)
            .unwrap();
        let (config, _) = config
            .add_recipient(&master, "pw", &bob.public_key(), None)
            .unwrap();
        let mut slot_config = slots_of(&config).to_owned();
        slot_config.recipients[1].id = slot_config.recipients[0].id.clone();
        let json = serde_json::to_string(&slot_config).unwrap();
        assert!(matches!(
            VaultConfig::parse(&json),
            Err(Error::InvalidVault)
        ));
    }

    #[test]
    fn recipient_public_key_must_match_the_unlocking_key() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let alice = RecipientKey::generate();
        let bob = RecipientKey::generate();
        let (config, _) = config
            .add_recipient(&master, "pw", &alice.public_key(), None)
            .unwrap();

        let mut slot_config = slots_of(&config).to_owned();
        slot_config.recipients[0].public_key = bob.public_key().to_bytes().to_vec();
        let tampered = VaultConfig::Slots(slot_config);
        assert!(matches!(
            tampered.unwrap_master_key_with_recipient(&bob),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn labels_are_bounded_and_normalized() {
        let master = Key::generate();
        let config = VaultConfig::new(&master, "pw", KdfParams::new()).unwrap();
        let public = RecipientKey::generate().public_key();

        let (config, info) = config
            .add_recipient(&master, "pw", &public, Some("   "))
            .unwrap();
        assert_eq!(info.label, None);

        let long = "a".repeat(MAX_LABEL_LEN + 1);
        assert!(matches!(
            config.add_recipient(&master, "pw", &public, Some(&long)),
            Err(Error::Operation(_))
        ));
        assert!(matches!(
            config.add_recipient(&master, "pw", &public, Some("bad\nlabel")),
            Err(Error::Operation(_))
        ));
    }

    #[test]
    fn legacy_config_can_gain_a_recipient() {
        let master = Key::generate();
        let legacy = VaultConfig::parse(&legacy_config(&master, "old")).unwrap();
        let recipient = RecipientKey::generate();
        let (upgraded, info) = legacy
            .add_recipient(&master, "old", &recipient.public_key(), Some("laptop"))
            .unwrap();
        assert_eq!(slots_of(&upgraded).version, CONFIG_VERSION);
        assert_eq!(upgraded.recipient_count(), 1);
        assert_eq!(
            upgraded
                .unwrap_master_key_with_recipient(&recipient)
                .unwrap()
                .expose(),
            master.expose()
        );
        assert_eq!(
            upgraded.unwrap_master_key("old").unwrap().expose(),
            master.expose()
        );
        assert_eq!(info.label.as_deref(), Some("laptop"));
    }
}
