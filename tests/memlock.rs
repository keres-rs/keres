//! Integration coverage for the optional memory-locking feature.

#![cfg(feature = "memlock")]

use keres::{KdfParams, RecipientKey, Vault, VaultOptions};

fn fast_options() -> VaultOptions {
    VaultOptions::new().kdf(KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    })
}

#[test]
fn vault_round_trip_with_locked_master_key() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");

    let mut vault = Vault::new(dir.clone());
    vault
        .init_with_options("correct horse", fast_options())
        .unwrap();
    vault
        .add_from_reader("secret.txt", &b"locked master key"[..], Some(16))
        .unwrap();
    vault.lock();
    assert!(!vault.is_unlocked());

    let mut reopened = Vault::new(dir);
    reopened.unlock("correct horse").unwrap();
    assert!(reopened.is_unlocked());
    let mut restored = Vec::new();
    reopened
        .extract_to_writer("secret.txt", &mut restored)
        .unwrap();
    assert_eq!(restored, b"locked master key");
    reopened.lock();
}

#[test]
fn recipient_unlock_uses_locked_master_key() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    let recipient = RecipientKey::generate();

    let mut vault = Vault::new(dir.clone());
    vault
        .init_with_options("correct horse", fast_options())
        .unwrap();
    vault
        .add_from_reader("secret.txt", &b"recipient secret"[..], Some(16))
        .unwrap();
    vault
        .add_recipient("correct horse", &recipient.public_key(), Some("laptop"))
        .unwrap();
    vault.lock();
    assert!(!vault.is_unlocked());

    let mut reopened = Vault::new(dir);
    reopened.unlock_recipient(&recipient).unwrap();
    assert!(reopened.is_unlocked());
    let mut restored = Vec::new();
    reopened
        .extract_to_writer("secret.txt", &mut restored)
        .unwrap();
    assert_eq!(restored, b"recipient secret");
    reopened.lock();
}
