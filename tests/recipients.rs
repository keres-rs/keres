//! X25519 recipient integration tests.

use keres::{Error, RecipientKey, RecipientPublicKey, Vault};
use tempfile::TempDir;

const PASSWORD: &str = "master-password";

fn make_vault(tag: &str) -> (TempDir, Vault) {
    let dir = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
    let vault_dir = dir.path().join("vault");
    let mut vault = Vault::new(vault_dir);
    vault.init(PASSWORD).unwrap();
    let source = dir.path().join("note.txt");
    std::fs::write(&source, b"recipient-visible payload").unwrap();
    vault.add(&source, Some("note.txt")).unwrap();
    (dir, vault)
}

fn read_note(vault: &Vault) -> Vec<u8> {
    let mut out = Vec::new();
    vault.extract_to_writer("note.txt", &mut out).unwrap();
    out
}

#[test]
fn recipient_can_unlock_and_read_entries() {
    let (_dir, mut vault) = make_vault("recipient-ok");
    let key = RecipientKey::generate();
    let info = vault
        .add_recipient(PASSWORD, &key.public_key(), Some("laptop"))
        .unwrap();

    assert_eq!(info.label.as_deref(), Some("laptop"));
    let listed = vault.recipients().unwrap();
    assert_eq!(listed, vec![info.clone()]);
    assert_eq!(listed[0].public_key, key.public_key());

    vault.lock();
    assert!(!vault.is_unlocked());
    vault.unlock_recipient(&key).unwrap();
    assert_eq!(read_note(&vault), b"recipient-visible payload");

    // The original password is untouched.
    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock(PASSWORD).unwrap();
    assert_eq!(read_note(&second), b"recipient-visible payload");
}

#[test]
fn wrong_recipient_key_is_rejected() {
    let (_dir, mut vault) = make_vault("recipient-wrong");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();
    vault.lock();

    assert!(matches!(
        vault.unlock_recipient(&RecipientKey::generate()),
        Err(Error::Authentication)
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn unlocking_twice_is_refused() {
    let (_dir, mut vault) = make_vault("recipient-twice");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();
    assert!(matches!(
        vault.unlock_recipient(&key),
        Err(Error::VaultUnlocked)
    ));
}

#[test]
fn removed_recipient_cannot_unlock_but_password_still_works() {
    let (_dir, mut vault) = make_vault("recipient-revoke");
    let key = RecipientKey::generate();
    let info = vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    vault.remove_recipient(&info.id, PASSWORD).unwrap();
    assert!(vault.recipients().unwrap().is_empty());

    vault.lock();
    assert!(matches!(
        vault.unlock_recipient(&key),
        Err(Error::Authentication)
    ));

    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock(PASSWORD).unwrap();
    assert_eq!(read_note(&second), b"recipient-visible payload");
}

#[test]
fn removing_an_unknown_recipient_fails_without_changing_the_config() {
    let (_dir, mut vault) = make_vault("recipient-unknown");
    let key = RecipientKey::generate();
    let info = vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    assert!(matches!(
        vault.remove_recipient("no-such-id", PASSWORD),
        Err(Error::Operation(_))
    ));
    assert_eq!(vault.recipients().unwrap(), vec![info]);
}

#[test]
fn recipient_management_requires_a_password() {
    let (_dir, mut vault) = make_vault("recipient-auth");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    assert!(matches!(
        vault.add_recipient("wrong-password", &key.public_key(), None),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        vault.remove_recipient("anything", "wrong-password"),
        Err(Error::Authentication)
    ));
}

#[test]
fn multiple_recipients_share_one_master_key() {
    let (_dir, mut vault) = make_vault("recipient-many");
    let alice = RecipientKey::generate();
    let bob = RecipientKey::generate();
    let carol = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &alice.public_key(), Some("alice"))
        .unwrap();
    vault
        .add_recipient(PASSWORD, &bob.public_key(), Some("bob"))
        .unwrap();
    vault
        .add_recipient(PASSWORD, &carol.public_key(), Some("carol"))
        .unwrap();
    assert_eq!(vault.recipients().unwrap().len(), 3);
    vault.lock();

    for key in [&alice, &bob, &carol] {
        let mut handle = Vault::new(vault.path().to_path_buf());
        handle.unlock_recipient(key).unwrap();
        assert_eq!(read_note(&handle), b"recipient-visible payload");
    }
}

#[test]
fn rotation_discards_recipients_and_reports_them() {
    let (_dir, mut vault) = make_vault("recipient-rotate");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    let report = vault.rotate(PASSWORD, "rotated-password").unwrap();
    assert_eq!(report.discarded_recipients, 1);
    assert!(vault.recipients().unwrap().is_empty());
    assert!(matches!(
        vault.unlock_recipient(&key),
        Err(Error::Authentication)
    ));

    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock("rotated-password").unwrap();
    assert_eq!(read_note(&second), b"recipient-visible payload");
}

#[test]
fn recovery_discards_recipients() {
    let (_dir, mut vault) = make_vault("recipient-recover");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();
    let code = vault.create_recovery_kit(PASSWORD).unwrap();

    vault.recover(code.expose(), "recovered-password").unwrap();
    assert!(vault.recipients().unwrap().is_empty());
    assert!(matches!(
        vault.unlock_recipient(&key),
        Err(Error::Authentication)
    ));

    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock("recovered-password").unwrap();
    assert_eq!(read_note(&second), b"recipient-visible payload");
}

#[test]
fn recipient_key_encodings_roundtrip_through_public_api() {
    let key = RecipientKey::generate();
    let secret_text = key.export();
    let public_text = key.public_key().to_string();

    let restored_key = RecipientKey::parse(&secret_text).unwrap();
    let restored_public = RecipientPublicKey::parse(&public_text).unwrap();
    assert_eq!(restored_key.public_key(), restored_public);
    assert_eq!(restored_public, key.public_key());

    // A secret encoding is never accepted as a public key, and vice versa.
    assert!(RecipientPublicKey::parse(&secret_text).is_err());
    assert!(RecipientKey::parse(&public_text).is_err());
}

#[test]
fn recipient_operations_need_an_existing_vault() {
    let dir = tempfile::Builder::new()
        .prefix("recipient-missing")
        .tempdir()
        .unwrap();
    let mut vault = Vault::new(dir.path().join("absent"));
    let key = RecipientKey::generate();
    assert!(matches!(
        vault.add_recipient(PASSWORD, &key.public_key(), None),
        Err(Error::VaultNotFound)
    ));
    assert!(matches!(
        vault.remove_recipient("id", PASSWORD),
        Err(Error::VaultNotFound)
    ));
    assert!(matches!(
        vault.unlock_recipient(&key),
        Err(Error::VaultNotFound)
    ));
    assert!(matches!(vault.recipients(), Err(Error::VaultNotFound)));
}

#[test]
fn changing_the_password_keeps_recipients_working() {
    let (_dir, mut vault) = make_vault("recipient-chpw");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    vault.change_password(PASSWORD, "new-password").unwrap();
    assert_eq!(vault.recipients().unwrap().len(), 1);

    vault.lock();
    vault.unlock_recipient(&key).unwrap();
    assert_eq!(read_note(&vault), b"recipient-visible payload");
}

#[test]
fn keyslot_changes_keep_recipients_working() {
    let (_dir, mut vault) = make_vault("recipient-slots");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    let slot = vault.add_keyslot(PASSWORD, "second-password").unwrap();
    assert_eq!(vault.recipients().unwrap().len(), 1);

    vault.remove_keyslot(&slot.id, PASSWORD).unwrap();
    assert_eq!(vault.recipients().unwrap().len(), 1);

    vault.lock();
    vault.unlock_recipient(&key).unwrap();
    assert_eq!(read_note(&vault), b"recipient-visible payload");
}

#[test]
fn erase_discards_recipients_and_reports_them() {
    let (_dir, mut vault) = make_vault("recipient-erase");
    let alice = RecipientKey::generate();
    let bob = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &alice.public_key(), None)
        .unwrap();
    vault
        .add_recipient(PASSWORD, &bob.public_key(), None)
        .unwrap();

    let report = vault.erase("note.txt", "after-erase").unwrap();
    assert_eq!(report.discarded_recipients, 2);
    assert!(vault.recipients().unwrap().is_empty());

    vault.lock();
    assert!(matches!(
        vault.unlock_recipient(&alice),
        Err(Error::Authentication)
    ));

    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock("after-erase").unwrap();
    assert!(second.list().unwrap().is_empty());
}

#[test]
fn recipient_can_write_entries_that_the_password_owner_reads() {
    let (dir, mut vault) = make_vault("recipient-write");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    let source = dir.path().join("from-alice.txt");
    std::fs::write(&source, b"written by the recipient").unwrap();

    vault.lock();
    vault.unlock_recipient(&key).unwrap();
    vault.add(&source, Some("alice.txt")).unwrap();
    vault.lock();

    let mut owner = Vault::new(vault.path().to_path_buf());
    owner.unlock(PASSWORD).unwrap();
    let mut out = Vec::new();
    owner.extract_to_writer("alice.txt", &mut out).unwrap();
    assert_eq!(out, b"written by the recipient");
}

#[test]
fn verify_unlocked_uses_the_recipient_session() {
    let (_dir, mut vault) = make_vault("recipient-verify");
    let key = RecipientKey::generate();
    vault
        .add_recipient(PASSWORD, &key.public_key(), None)
        .unwrap();

    vault.lock();
    vault.unlock_recipient(&key).unwrap();
    let report = vault.verify_unlocked().unwrap();
    assert_eq!(report.verified, 1);
    assert!(report.missing.is_empty());
    assert!(report.corrupted.is_empty());
}

#[test]
fn low_order_recipient_public_keys_are_refused() {
    let (_dir, mut vault) = make_vault("recipient-loworder");
    let zero = RecipientPublicKey::from_bytes([0u8; 32]);

    assert!(matches!(
        vault.add_recipient(PASSWORD, &zero, None),
        Err(Error::Operation(_))
    ));
    assert!(vault.recipients().unwrap().is_empty());

    // Password access is unaffected by the rejected enrollment.
    let mut second = Vault::new(vault.path().to_path_buf());
    second.unlock(PASSWORD).unwrap();
    assert_eq!(read_note(&second), b"recipient-visible payload");
}

#[test]
fn removing_one_of_several_recipients_leaves_the_others_working() {
    let (_dir, mut vault) = make_vault("recipient-partial-remove");
    let alice = RecipientKey::generate();
    let bob = RecipientKey::generate();
    let alice_info = vault
        .add_recipient(PASSWORD, &alice.public_key(), None)
        .unwrap();
    let bob_info = vault
        .add_recipient(PASSWORD, &bob.public_key(), None)
        .unwrap();

    vault.remove_recipient(&alice_info.id, PASSWORD).unwrap();
    assert_eq!(vault.recipients().unwrap(), vec![bob_info]);

    vault.lock();
    assert!(matches!(
        vault.unlock_recipient(&alice),
        Err(Error::Authentication)
    ));
    vault.unlock_recipient(&bob).unwrap();
    assert_eq!(read_note(&vault), b"recipient-visible payload");
}
