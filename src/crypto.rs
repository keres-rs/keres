//! Low-level cryptographic primitives.
//!
//! Everything in this module is building-block level: authenticated
//! encryption with associated data (AES-256-GCM), password key derivation
//! (Argon2id), per-file subkey derivation (HKDF-SHA256) and constant-time
//! comparison. The higher-level single-file and vault APIs compose these
//! primitives; most applications should use [`crate::encrypt_file`],
//! [`crate::decrypt_file`] or [`crate::Vault`] instead.
//!
//! # Design notes
//!
//! * By default all keys live in zeroizing memory and are overwritten when
//!   dropped. With the optional `memlock` feature, a vault's long-lived
//!   master key is stored in locked, swap-resistant memory instead; transient
//!   copies made while generating or unwrapping it remain ordinary zeroizing
//!   memory. Keys are passed by reference; no public API hands out raw key
//!   bytes by value.
//! * Every AEAD operation takes associated data (AAD). Callers bind all
//!   unauthenticated header fields through AAD — this is what makes
//!   truncation, reordering and format-confusion attacks detectable.
//! * [`Debug`] for keys is manually implemented and never prints key bytes.

use aes_gcm::{
    aead::{rand_core::RngCore, AeadInPlace, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::KdfParams;

/// Symmetric key length in bytes (AES-256).
pub const KEY_LEN: usize = 32;
/// GCM nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// GCM authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Raw salt length used by new (v3+) containers.
pub const SALT_LEN: usize = 32;

/// A 32-byte symmetric key stored in zeroizing memory by default, or in
/// locked memory when it is a vault master key under the `memlock` feature.
///
/// With the optional `memlock` feature enabled, a vault's long-lived master
/// key is stored in locked, swap-resistant memory (see [`crate::Error::MemoryLock`]).
/// Cloning a key copies its bytes into ordinary zeroizing memory; short-lived
/// per-operation copies and cipher key schedules are not protected.
pub struct Key(KeyStorage);

enum KeyStorage {
    Inline(Zeroizing<[u8; KEY_LEN]>),
    #[cfg(feature = "memlock")]
    Locked(keres_memlock::LockedBytes<KEY_LEN>),
}

impl Clone for Key {
    fn clone(&self) -> Self {
        match &self.0 {
            KeyStorage::Inline(bytes) => Self(KeyStorage::Inline(bytes.clone())),
            #[cfg(feature = "memlock")]
            KeyStorage::Locked(locked) => {
                Self(KeyStorage::Inline(Zeroizing::new(*locked.expose())))
            }
        }
    }
}

impl zeroize::ZeroizeOnDrop for Key {}

impl Key {
    /// Generates a fresh random key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(KeyStorage::Inline(Zeroizing::new(random_key_bytes())))
    }

    /// Constructs a key from existing bytes. The input is copied into
    /// zeroizing memory; callers are responsible for zeroing their own copy.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(KeyStorage::Inline(Zeroizing::new(bytes)))
    }

    /// Borrows the raw key bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        match &self.0 {
            KeyStorage::Inline(bytes) => bytes,
            #[cfg(feature = "memlock")]
            KeyStorage::Locked(locked) => locked.expose(),
        }
    }

    /// Moves this key into locked memory when the `memlock` feature is
    /// enabled; otherwise returns it unchanged.
    #[cfg(feature = "memlock")]
    pub(crate) fn lock_in_memory(self) -> std::result::Result<Self, keres_memlock::Error> {
        let Self(storage) = self;
        match storage {
            KeyStorage::Inline(bytes) => {
                let locked = keres_memlock::LockedBytes::new_with(|dst| {
                    dst.copy_from_slice(&bytes[..]);
                })?;
                Ok(Self(KeyStorage::Locked(locked)))
            }
            KeyStorage::Locked(locked) => Ok(Self(KeyStorage::Locked(locked))),
        }
    }

    #[cfg(all(test, feature = "memlock"))]
    pub(crate) fn is_locked_in_memory(&self) -> bool {
        matches!(&self.0, KeyStorage::Locked(_))
    }

    pub(crate) fn cipher(&self) -> Result<Aes256Gcm> {
        Aes256Gcm::new_from_slice(self.expose()).map_err(|_| Error::Encryption)
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}

/// A 96-bit GCM nonce.
pub type Nonce12 = [u8; NONCE_LEN];

/// Fills `buf` with random bytes from the operating system CSPRNG.
pub fn fill_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

pub(crate) fn random_key_bytes() -> [u8; KEY_LEN] {
    let mut k = [0u8; KEY_LEN];
    fill_random(&mut k);
    k
}

/// Generates a fresh random nonce.
#[must_use]
pub fn random_nonce() -> Nonce12 {
    let mut n = [0u8; NONCE_LEN];
    fill_random(&mut n);
    n
}

/// Encrypts `plaintext` under `key`, binding `aad`.
///
/// Returns `(nonce, ciphertext)` where the ciphertext includes the trailing
/// 16-byte GCM tag.
pub fn seal(plaintext: &[u8], key: &Key, aad: &[u8]) -> Result<(Nonce12, Vec<u8>)> {
    let nonce = random_nonce();
    let mut buf = plaintext.to_vec();
    seal_in_place(&nonce, &mut buf, key, aad)?;
    Ok((nonce, buf))
}

/// In-place encryption: appends the authentication tag to `buf`.
pub(crate) fn seal_in_place(
    nonce: &Nonce12,
    buf: &mut Vec<u8>,
    key: &Key,
    aad: &[u8],
) -> Result<()> {
    let cipher = key.cipher()?;
    cipher
        .encrypt_in_place(Nonce::from_slice(nonce), aad, buf)
        .map_err(|_| Error::Encryption)
}

/// Decrypts `ciphertext_with_tag` under `key` after verifying `aad`.
///
/// Returns the plaintext in zeroizing memory. Fails with
/// [`Error::Authentication`] if the password/key is wrong or the data was
/// modified.
pub fn open(
    ciphertext_with_tag: &[u8],
    nonce: &Nonce12,
    key: &Key,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(ciphertext_with_tag.to_vec());
    open_in_place(nonce, &mut buf, key, aad)?;
    Ok(buf)
}

/// In-place decryption over a buffer holding `ciphertext || tag`.
pub(crate) fn open_in_place(
    nonce: &Nonce12,
    buf: &mut Vec<u8>,
    key: &Key,
    aad: &[u8],
) -> Result<()> {
    let cipher = key.cipher()?;
    cipher
        .decrypt_in_place(Nonce::from_slice(nonce), aad, buf)
        .map_err(|_| Error::Authentication)
}

struct Argon2Instance(Argon2<'static>);

fn make_argon2(params: KdfParams) -> Result<Argon2Instance> {
    let p = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::InvalidKdfParams)?;
    Ok(Argon2Instance(Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        p,
    )))
}

/// Derives a 256-bit key from `password` and `salt` using Argon2id.
///
/// `salt` must be at least 8 bytes; new containers use 32 raw random bytes.
pub fn derive_key(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Key> {
    params.validate()?;
    if salt.len() < 8 {
        return Err(Error::InvalidHeader);
    }

    let argon2 = make_argon2(params)?;

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .0
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    Ok(Key(KeyStorage::Inline(out)))
}

/// Derives an independent per-object subkey from a master key using
/// HKDF-SHA256.
///
/// Each encrypted object uses its own random `salt`, so even if two objects
/// were to end up with identical nonce sequences they would still be
/// protected by distinct keys.
pub(crate) fn derive_subkey(master: &Key, salt: &[u8], info: &[u8]) -> Key {
    let hk = Hkdf::<Sha256>::new(Some(salt), master.expose());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, okm.as_mut())
        .expect("32-byte OKM is valid for SHA-256");
    Key(KeyStorage::Inline(okm))
}

/// Computes HMAC-SHA256 over `data` with `key`.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut normalized = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = Zeroizing::new([0u8; BLOCK]);
    let mut outer_pad = Zeroizing::new([0u8; BLOCK]);
    for i in 0..BLOCK {
        inner_pad[i] = normalized[i] ^ 0x36;
        outer_pad[i] = normalized[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(&inner_pad[..]);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&outer_pad[..]);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&digest);
    tag
}

/// Constant-time equality comparison.
///
/// Unlike `==`, the runtime does not depend on where the first differing byte
/// occurs. Length mismatch still returns `false` immediately (lengths are not
/// secret in this crate).
#[must_use]
pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = Key::generate();
        let (nonce, ct) = seal(b"attack at dawn", &key, b"context").unwrap();
        let pt = open(&ct, &nonce, &key, b"context").unwrap();
        assert_eq!(&pt[..], b"attack at dawn");
    }

    #[test]
    fn aad_is_binding() {
        let key = Key::generate();
        let (nonce, ct) = seal(b"secret", &key, b"aad-1").unwrap();
        assert!(open(&ct, &nonce, &key, b"aad-2").is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let (nonce, ct) = seal(b"secret", &Key::generate(), b"").unwrap();
        assert!(open(&ct, &nonce, &Key::generate(), b"").is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = Key::generate();
        let (nonce, mut ct) = seal(b"secret", &key, b"").unwrap();
        ct[0] ^= 1;
        assert!(open(&ct, &nonce, &key, b"").is_err());
    }

    #[test]
    fn derive_key_matches_params_and_salt() {
        let params = KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let k1 = derive_key(b"pw", b"0123456789abcdef", params).unwrap();
        let k2 = derive_key(b"pw", b"0123456789abcdef", params).unwrap();
        let k3 = derive_key(b"pw", b"fedcba9876543210", params).unwrap();
        assert_eq!(k1.expose(), k2.expose());
        assert_ne!(k1.expose(), k3.expose());
    }

    #[test]
    fn debug_redacts_keys() {
        let key = Key::generate();
        let rendered = format!("{key:?}");
        assert!(
            !rendered.contains("Key(") && !rendered.ends_with(')') || rendered.contains("REDACTED")
        );
    }

    #[test]
    fn secure_compare_basics() {
        assert!(secure_compare(b"abc", b"abc"));
        assert!(!secure_compare(b"abc", b"abd"));
        assert!(!secure_compare(b"abc", b"abcd"));
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_case_2() {
        let tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(tag, expected);
    }

    #[test]
    fn subkeys_are_distinct_per_salt() {
        let master = Key::generate();
        let a = derive_subkey(&master, b"salt-a", b"info");
        let b = derive_subkey(&master, b"salt-b", b"info");
        assert_ne!(a.expose(), b.expose());
    }

    #[cfg(feature = "memlock")]
    #[test]
    fn memlock_locked_key_round_trips_and_clones_to_inline_memory() {
        let key = Key::from_bytes([0x5a; KEY_LEN]).lock_in_memory().unwrap();
        assert!(key.is_locked_in_memory());
        assert_eq!(key.expose(), &[0x5a; KEY_LEN]);

        let copy = key.clone();
        assert!(!copy.is_locked_in_memory());
        assert_eq!(copy.expose(), key.expose());
    }

    #[cfg(feature = "memlock")]
    #[test]
    fn memlock_locking_an_already_locked_key_is_idempotent() {
        let key = Key::from_bytes([0x11; KEY_LEN])
            .lock_in_memory()
            .unwrap()
            .lock_in_memory()
            .unwrap();
        assert!(key.is_locked_in_memory());
        assert_eq!(key.expose(), &[0x11; KEY_LEN]);
    }
}
