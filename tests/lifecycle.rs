//! End-to-end credential lifecycle: recovery kit, lost config, deep rotation.
//!
//! The crash matrix exercises each operation under process death. This test
//! covers the documented happy path a user follows: create a kit, lose
//! `vault.config`, recover, then rotate the recovered vault and confirm the
//! data survives both credential changes.

use std::path::Path;

use keres::{KdfParams, Vault, VaultOptions};

fn fast_options() -> VaultOptions {
    VaultOptions::new().kdf(KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    })
}

fn extract(vault: &mut Vault, name: &str, scratch: &Path) -> Vec<u8> {
    let out = scratch.join("extracted.bin");
    vault.extract(name, &out).unwrap();
    std::fs::read(out).unwrap()
}

#[test]
fn recover_a_lost_config_then_rotate() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    let mut vault = Vault::new(dir.clone());
    vault
        .init_with_options("original password", fast_options())
        .unwrap();

    let source = tmp.path().join("secret.txt");
    std::fs::write(&source, b"survives recovery and rotation").unwrap();
    vault.add(&source, Some("secret.txt")).unwrap();

    let code = vault.create_recovery_kit("original password").unwrap();
    assert!(vault.has_recovery_kit());

    // The single point of failure this feature targets is gone.
    std::fs::remove_file(dir.join("vault.config")).unwrap();

    let mut recovered = Vault::new(dir.clone());
    recovered
        .recover(code.expose(), "recovered password")
        .unwrap();
    assert!(!recovered.has_recovery_kit(), "kit must be consumed");
    recovered.unlock("recovered password").unwrap();
    assert_eq!(
        extract(&mut recovered, "secret.txt", tmp.path()),
        b"survives recovery and rotation"
    );
    assert!(Vault::new(dir.clone()).unlock("original password").is_err());

    // Rotation changes the master key, not just the wrapping.
    let report = recovered
        .rotate("recovered password", "rotated password")
        .unwrap();
    assert_eq!(report.entries, 1);
    assert!(!recovered.is_unlocked());

    let mut rotated = Vault::new(dir.clone());
    rotated.unlock("rotated password").unwrap();
    assert_eq!(
        extract(&mut rotated, "secret.txt", tmp.path()),
        b"survives recovery and rotation"
    );
    assert!(Vault::new(dir).unlock("recovered password").is_err());
}
