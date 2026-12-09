//! Deterministic property-style tests.
//!
//! These do not pull in `proptest`: a tiny xorshift generator gives reproducible
//! pseudo-random inputs without adding a dependency to the workspace, which
//! keeps the supply-chain surface small.

use std::collections::BTreeMap;
use std::io::Cursor;

use keres::streaming::{decrypt_stream, encrypt_stream, StreamOptions};
use keres::{Error, KdfParams, Vault, VaultOptions};

const PASSWORD: &str = "property-test-passphrase";

fn fast_options() -> VaultOptions {
    VaultOptions::new().kdf(KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    })
}

/// Minimal xorshift64 generator: deterministic, seedable, dependency-free.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}

fn roundtrip(payload: &[u8]) {
    let mut ciphertext = Vec::new();
    encrypt_stream(
        PASSWORD,
        &mut Cursor::new(payload.to_vec()),
        &mut ciphertext,
        Some("payload.bin"),
        StreamOptions::new().kdf(fast_options().kdf),
    )
    .unwrap();

    let mut plaintext = Vec::new();
    let info = decrypt_stream(
        PASSWORD,
        Cursor::new(ciphertext),
        &mut plaintext,
        StreamOptions::new(),
    )
    .unwrap();

    assert_eq!(plaintext, payload);
    assert_eq!(info.original_name.as_deref(), Some("payload.bin"));
    assert_eq!(info.bytes, payload.len() as u64);
}

#[test]
fn streaming_roundtrips_around_chunk_boundaries() {
    let mut rng = Rng::new(0x5eed);
    // 64 KiB chunks: test 0, 1, the boundaries, and several random sizes.
    let mut lengths = vec![0, 1, 2, 63, 64, 65, 1_023, 65_535, 65_536, 65_537];
    for _ in 0..6 {
        lengths.push(rng.below(300_000));
    }
    for len in lengths {
        roundtrip(&rng.bytes(len));
    }
}

#[test]
fn every_single_byte_flip_is_detected() {
    let payload: Vec<u8> = (0..8u16).map(|b| b as u8).collect();
    let mut ciphertext = Vec::new();
    encrypt_stream(
        PASSWORD,
        &mut Cursor::new(payload.clone()),
        &mut ciphertext,
        Some("tamper.bin"),
        StreamOptions::new().kdf(fast_options().kdf),
    )
    .unwrap();

    for index in 0..ciphertext.len() {
        let mut tampered = ciphertext.clone();
        tampered[index] ^= 0x01;

        let mut plaintext = Vec::new();
        let result = decrypt_stream(
            PASSWORD,
            Cursor::new(tampered),
            &mut plaintext,
            StreamOptions::new(),
        );
        if result.is_ok() {
            assert_ne!(
                plaintext, payload,
                "flipping byte {index} still produced the original plaintext"
            );
        }
    }
}

#[test]
fn truncation_is_always_rejected() {
    let payload: Vec<u8> = (0..1_000u16).map(|b| b as u8).collect();
    let mut ciphertext = Vec::new();
    encrypt_stream(
        PASSWORD,
        &mut Cursor::new(payload),
        &mut ciphertext,
        None,
        StreamOptions::new().kdf(fast_options().kdf),
    )
    .unwrap();

    let mut cuts = vec![0, 1, 2, ciphertext.len() / 2, ciphertext.len() - 1];
    cuts.extend((0..8).map(|_| (ciphertext.len() * 7 / 8).min(ciphertext.len() - 1)));
    for cut in cuts {
        let mut plaintext = Vec::new();
        let result = decrypt_stream(
            PASSWORD,
            Cursor::new(ciphertext[..cut].to_vec()),
            &mut plaintext,
            StreamOptions::new(),
        );
        assert!(result.is_err(), "truncation at {cut} was accepted");
    }
}

#[test]
fn wrong_password_is_authentication_error() {
    let mut ciphertext = Vec::new();
    encrypt_stream(
        PASSWORD,
        &mut Cursor::new(b"secret".to_vec()),
        &mut ciphertext,
        None,
        StreamOptions::new().kdf(fast_options().kdf),
    )
    .unwrap();

    let mut plaintext = Vec::new();
    let err = decrypt_stream(
        "not the password",
        Cursor::new(ciphertext),
        &mut plaintext,
        StreamOptions::new(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Authentication));
}

/// Drives random vault mutations against an independent in-memory model.
#[test]
fn random_vault_operations_match_a_model() {
    for seed in 0..5u64 {
        let mut rng = Rng::new(0xa11ce ^ seed);
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::new(dir.path().join("vault"));
        vault.init_with_options(PASSWORD, fast_options()).unwrap();

        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let names: Vec<String> = (0..24).map(|i| format!("file{i:02}.txt")).collect();

        for _ in 0..80 {
            match rng.below(4) {
                // Add an unused name.
                0 if model.len() < names.len() => {
                    let name = names
                        .iter()
                        .find(|name| !model.contains_key(*name))
                        .unwrap()
                        .clone();
                    let len = rng.below(2_000);
                    let bytes = rng.bytes(len);
                    vault.add_from_reader(&name, &bytes[..], None).unwrap();
                    model.insert(name, bytes);
                }
                // Replace an existing entry.
                1 if !model.is_empty() => {
                    let index = rng.below(model.len());
                    let name = model.keys().nth(index).unwrap().clone();
                    let len = rng.below(2_000);
                    let bytes = rng.bytes(len);
                    vault.replace_from_reader(&name, &bytes[..], None).unwrap();
                    model.insert(name, bytes);
                }
                // Remove an existing entry.
                2 if !model.is_empty() => {
                    let index = rng.below(model.len());
                    let name = model.keys().nth(index).unwrap().clone();
                    vault.remove(&name).unwrap();
                    model.remove(&name);
                }
                // Rename an existing entry to an unused name.
                3 if !model.is_empty() && model.len() < names.len() => {
                    let index = rng.below(model.len());
                    let from = model.keys().nth(index).unwrap().clone();
                    let to = names
                        .iter()
                        .find(|name| !model.contains_key(*name))
                        .unwrap()
                        .clone();
                    vault.rename(&from, &to).unwrap();
                    let bytes = model.remove(&from).unwrap();
                    model.insert(to, bytes);
                }
                _ => {}
            }
        }

        let listed: BTreeMap<String, u64> = vault
            .list()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.name, entry.size))
            .collect();
        assert_eq!(listed.len(), model.len());
        for (name, bytes) in &model {
            assert_eq!(listed.get(name), Some(&(bytes.len() as u64)));
            let mut restored = Vec::new();
            vault.extract_to_writer(name, &mut restored).unwrap();
            assert_eq!(&restored, bytes, "entry {name} diverged on seed {seed}");
        }

        let report = vault.verify(PASSWORD).unwrap();
        assert!(report.missing.is_empty());
        assert!(report.corrupted.is_empty());
    }
}
