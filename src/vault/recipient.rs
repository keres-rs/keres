//! X25519 recipient keys.
//!
//! A recipient is an X25519 key pair. The private half stays with the
//! recipient; the public half is given to a vault owner, who wraps the vault
//! master key to it. See the multi-recipient design note for the full
//! construction.
//!
//! Human-readable encodings use distinct prefixes so a private key pasted
//! where a public key belongs is rejected instead of being accepted as a
//! different key.

use core::fmt;

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};

const KEY_BYTES: usize = 32;
const PUBLIC_PREFIX: &str = "keres1";
const SECRET_PREFIX: &str = "keres-secret1";
const HEX_BYTES: usize = KEY_BYTES * 2;

/// An X25519 private key held in zeroizing memory.
///
/// The secret is never printed or included in error messages. The caller is
/// responsible for storing [`RecipientKey::to_bytes`] output safely; the
/// library and CLI never keep it in the vault.
pub struct RecipientKey {
    secret: StaticSecret,
}

impl RecipientKey {
    /// Generates a fresh recipient key pair from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
        crypto::fill_random(bytes.as_mut());
        Self {
            secret: StaticSecret::from(*bytes),
        }
    }

    /// Loads a private key from raw bytes.
    ///
    /// The input is copied into zeroizing memory; callers should scrub their
    /// own copy.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self {
            secret: StaticSecret::from(bytes),
        }
    }

    /// Borrows the raw private-key bytes.
    ///
    /// The returned buffer zeroizes when dropped. Treat it as a secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Returns the public key corresponding to this private key.
    #[must_use]
    pub fn public_key(&self) -> RecipientPublicKey {
        RecipientPublicKey(*PublicKey::from(&self.secret).as_bytes())
    }

    /// Parses the `keres-secret1…` encoding produced by [`RecipientKey::export`].
    pub fn parse(text: &str) -> Result<Self> {
        let bytes = decode(SECRET_PREFIX, text)?;
        Ok(Self::from_bytes(bytes))
    }

    /// Encodes the private key as `keres-secret1…`.
    ///
    /// The returned string is zeroizing; print or store it only where a
    /// private key is appropriate.
    #[must_use]
    pub fn export(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(SECRET_PREFIX, self.to_bytes().as_ref()))
    }

    /// Performs X25519 with `peer`, returning `None` for a non-contributory
    /// (low-order) exchange.
    pub(crate) fn agree(&self, peer: &RecipientPublicKey) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer.0));
        shared
            .was_contributory()
            .then(|| Zeroizing::new(shared.to_bytes()))
    }
}

impl fmt::Debug for RecipientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecipientKey([REDACTED])")
    }
}

/// An X25519 public key. This is not secret material.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecipientPublicKey([u8; KEY_BYTES]);

impl RecipientPublicKey {
    /// Loads a public key from raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the raw public-key bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEY_BYTES] {
        self.0
    }

    /// Parses the `keres1…` encoding produced by [`RecipientPublicKey`]'s
    /// [`fmt::Display`] implementation.
    pub fn parse(text: &str) -> Result<Self> {
        let key = Self(decode(PUBLIC_PREFIX, text)?);
        key.validate()?;
        Ok(key)
    }

    /// Rejects low-order points that can never produce a contributory
    /// X25519 shared secret.
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.is_contributory() {
            return Err(Error::Operation(
                "recipient public key is not a valid X25519 key".into(),
            ));
        }
        Ok(())
    }

    /// Checks a public key by running it through X25519 with a valid clamped
    /// scalar. Any scalar multiple of the cofactor 8 yields the identity
    /// exactly for points in the low-order subgroup, including non-canonical
    /// encodings.
    fn is_contributory(&self) -> bool {
        let probe = StaticSecret::from([0x42; KEY_BYTES]);
        probe
            .diffie_hellman(&PublicKey::from(self.0))
            .was_contributory()
    }

    /// Generates an ephemeral key pair and agrees with this public key.
    ///
    /// Returns the ephemeral public key and the shared secret. A non-
    /// contributory exchange (low-order public key) is refused.
    pub(crate) fn ephemeral_agreement(
        &self,
    ) -> Result<(RecipientPublicKey, Zeroizing<[u8; KEY_BYTES]>)> {
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
        crypto::fill_random(bytes.as_mut());
        let secret = StaticSecret::from(*bytes);
        let ephemeral = RecipientPublicKey(*PublicKey::from(&secret).as_bytes());
        let shared = secret.diffie_hellman(&PublicKey::from(self.0));
        if !shared.was_contributory() {
            return Err(Error::Operation(
                "recipient public key is not a valid X25519 key".into(),
            ));
        }
        Ok((ephemeral, Zeroizing::new(shared.to_bytes())))
    }

    /// Builds a public key from raw config bytes, validating the length and
    /// rejecting low-order points before any agreement is attempted.
    pub(crate) fn from_config_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| Error::InvalidVault)?;
        let key = Self(bytes);
        if !key.is_contributory() {
            return Err(Error::InvalidVault);
        }
        Ok(key)
    }
}

impl fmt::Display for RecipientPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(PUBLIC_PREFIX, &self.0))
    }
}

impl fmt::Debug for RecipientPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Public description of one enrolled recipient.
///
/// Only public metadata from `vault.config` is exposed: the id, the optional
/// label, and the recipient's X25519 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecipientInfo {
    /// Stable random id used to revoke the recipient later.
    pub id: String,
    /// Optional caller-supplied label. Stored in plaintext.
    pub label: Option<String>,
    /// The recipient's public key.
    pub public_key: RecipientPublicKey,
}

fn encode(prefix: &str, bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(prefix.len() + bytes.len() * 2);
    out.push_str(prefix);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode(prefix: &str, text: &str) -> Result<[u8; KEY_BYTES]> {
    let text = text.trim();
    let hex = text.strip_prefix(prefix).ok_or_else(|| {
        Error::Operation(format!(
            "recipient key must start with {prefix:?} (got a different key type or malformed input)"
        ))
    })?;
    if hex.len() != HEX_BYTES {
        return Err(Error::Operation(
            "recipient key must contain exactly 32 bytes of hex".into(),
        ));
    }
    let mut out = [0u8; KEY_BYTES];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

fn nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::Operation(
            "recipient key contains a non-hex character".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_encodings_roundtrip_and_agree() {
        let key = RecipientKey::generate();
        let public = key.public_key();

        let secret_text = key.export();
        assert!(secret_text.starts_with(SECRET_PREFIX));
        let restored = RecipientKey::parse(&secret_text).unwrap();
        assert_eq!(restored.to_bytes().as_ref(), key.to_bytes().as_ref());

        let public_text = public.to_string();
        assert!(public_text.starts_with(PUBLIC_PREFIX));
        assert_eq!(RecipientPublicKey::parse(&public_text).unwrap(), public);

        let (ephemeral, alice) = public.ephemeral_agreement().unwrap();
        let bob = key.agree(&ephemeral).unwrap();
        assert_eq!(alice.as_ref(), bob.as_ref());
    }

    #[test]
    fn public_and_secret_encodings_are_not_interchangeable() {
        let key = RecipientKey::generate();
        assert!(matches!(
            RecipientPublicKey::parse(&key.export()),
            Err(Error::Operation(_))
        ));
        assert!(matches!(
            RecipientKey::parse(&key.public_key().to_string()),
            Err(Error::Operation(_))
        ));
    }

    #[test]
    fn malformed_encodings_are_rejected() {
        assert!(RecipientPublicKey::parse("").is_err());
        assert!(RecipientPublicKey::parse("keres1").is_err());
        assert!(RecipientPublicKey::parse(&format!("keres1{}", "zz".repeat(32))).is_err());
        assert!(
            RecipientPublicKey::parse(&format!("keres1{}", "00".repeat(31))).is_err(),
            "short keys must be rejected"
        );
    }

    #[test]
    fn low_order_public_key_is_refused() {
        let zero = RecipientPublicKey::from_bytes([0u8; KEY_BYTES]);
        assert!(matches!(
            zero.ephemeral_agreement(),
            Err(Error::Operation(_))
        ));
    }

    fn hex_key(hex: &str) -> String {
        format!("keres1{hex}")
    }

    #[test]
    fn known_nonzero_low_order_points_are_rejected_when_parsed() {
        for point in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            assert!(
                matches!(
                    RecipientPublicKey::parse(&hex_key(point)),
                    Err(Error::Operation(_))
                ),
                "low-order point {point} was accepted"
            );
        }
    }
}
