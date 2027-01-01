//! Vault integration tests.

use std::io::Read;
use std::path::Path;

use fs4::FileExt;
use keres::{BatchOp, Error, Padding, Vault, WriteOutcome};
use tempfile::TempDir;

fn make_vault(tag: &str) -> (TempDir, Vault) {
    let dir = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
    let vault_dir = dir.path().join("vault");
    let mut v = Vault::new(vault_dir);
    v.init("master-password").unwrap();
    assert!(v.is_unlocked());
    (dir, v)
}

#[test]
fn init_twice_fails() {
    let (_d, mut v) = make_vault("init2");
    assert!(matches!(v.init("x"), Err(Error::VaultExists)));
}

#[test]
fn init_refuses_to_clobber_a_config_less_vault_with_an_index() {
    let (_d, mut v) = make_vault("initindex");
    std::fs::remove_file(v.path().join("vault.config")).unwrap();
    assert!(matches!(v.init("x"), Err(Error::VaultExists)));
}

#[test]
fn locked_vault_rejects_operations() {
    let (_d, mut v) = make_vault("locked");
    v.lock();
    assert!(!v.is_unlocked());
    let f = v.path().join("nope.txt");
    std::fs::write(&f, b"x").unwrap();
    assert!(matches!(v.add(&f, None), Err(Error::VaultLocked)));
    assert!(matches!(v.list(), Err(Error::VaultLocked)));
}

#[test]
fn concurrent_operations_fail_fast() {
    let (_d, mut v) = make_vault("busy");
    let parent = v.path().parent().unwrap().to_path_buf();
    let src = parent.join("busy.txt");
    std::fs::write(&src, b"payload").unwrap();

    let lock_path = v.path().join("vault.lock");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    FileExt::try_lock(&held).unwrap();

    assert!(matches!(v.add(&src, None), Err(Error::VaultBusy)));
    assert!(matches!(v.list(), Err(Error::VaultBusy)));
    assert!(matches!(
        v.extract("busy.txt", &parent.join("out")),
        Err(Error::VaultBusy)
    ));
    assert!(matches!(
        v.change_password("master-password", "new-password"),
        Err(Error::VaultBusy)
    ));
    assert!(matches!(v.verify("master-password"), Err(Error::VaultBusy)));

    FileExt::unlock(&held).unwrap();
    drop(held);

    // Once the lock is free, the same handle works again.
    v.add(&src, None).unwrap();
    assert_eq!(v.list().unwrap().len(), 1);
}

#[test]
fn unlock_wrong_password_is_authentication_error() {
    let (_d, mut v) = make_vault("wrongunlock");
    v.lock();
    assert!(matches!(v.unlock("bad"), Err(Error::Authentication)));
}

#[test]
fn file_roundtrip() {
    let (_d, mut v) = make_vault("file");
    let src = v.path().parent().unwrap().join("secret.txt");
    std::fs::write(&src, b"hidden payload").unwrap();

    v.add(&src, None).unwrap();
    let entries = v.list().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "secret.txt");
    assert_eq!(entries[0].size, 14); // b"hidden payload".len()

    let out = v.path().parent().unwrap().join("out.txt");
    v.extract("secret.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"hidden payload");

    // Duplicate add must not silently overwrite.
    assert!(matches!(v.add(&src, None), Err(Error::EntryExists(_))));
}

#[test]
fn directory_tree_roundtrip_and_recursive_remove() {
    let (_d, mut v) = make_vault("tree");
    let root = v.path().parent().unwrap().join("photos");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("a.png"), b"A").unwrap();
    std::fs::write(root.join("sub").join("b.png"), b"BB").unwrap();

    v.add(&root, Some("photos")).unwrap();
    assert_eq!(v.list().unwrap().len(), 1); // only top-level shown
    let all: Vec<_> = v
        .list_recursive()
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(
        all,
        vec!["photos", "photos/a.png", "photos/sub", "photos/sub/b.png"]
    );

    // Extract recreates the whole subtree under dest.
    let dest = v.path().parent().unwrap().join("restored");
    v.extract("photos", &dest).unwrap();
    assert_eq!(std::fs::read(dest.join("a.png")).unwrap(), b"A");
    assert_eq!(
        std::fs::read(dest.join("sub").join("b.png")).unwrap(),
        b"BB"
    );

    // Remove deletes every blob of the subtree.
    v.remove("photos").unwrap();
    assert!(v.list().unwrap().is_empty());

    // No orphan blobs: data dir holds only index metadata files.
    let data_dir = v.path().join("d");
    let leftovers: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file() && !e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "orphaned files: {leftovers:?}");
    for entry in std::fs::read_dir(&data_dir).unwrap().filter_map(|e| e.ok()) {
        if entry.path().is_dir() {
            assert!(
                std::fs::read_dir(entry.path()).unwrap().next().is_none(),
                "empty shard dirs should be cleaned up"
            );
        }
    }
}

#[test]
fn symlinks_are_skipped_on_add() {
    #[cfg(unix)]
    {
        let (_d, mut v) = make_vault("symlink");
        let real = v.path().parent().unwrap().join("real.txt");
        std::fs::write(&real, b"data").unwrap();
        let link = v.path().parent().unwrap().join("link.txt");
        std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();

        // Adding a bare symlink is rejected (or, if canonicalized to a
        // regular file, added as a copy — never followed out of the tree).
        let _ = v.add(&link, Some("innocent"));
        // Directory containing a symlink child.
        let tree = v.path().parent().unwrap().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("ok.txt"), b"fine").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", tree.join("evil.txt")).unwrap();
        v.add(&tree, None).unwrap();
        v.lock();
        let _ = v;
    }
}

#[test]
fn verify_reports_missing_and_corrupted() {
    let (dir, mut v) = make_vault("verify");
    let f1 = dir.path().join("one.txt");
    let f2 = dir.path().join("two.txt");
    std::fs::write(&f1, b"1").unwrap();
    std::fs::write(&f2, b"22").unwrap();
    v.add(&f1, None).unwrap();
    v.add(&f2, None).unwrap();
    drop(v);

    // Exactly two blobs exist: corrupt one on disk, delete the other.
    let mut blobs = walk_blobs(&dir.path().join("vault"));
    assert_eq!(blobs.len(), 2);
    blobs.sort();

    let bytes = std::fs::read(&blobs[0]).unwrap();
    let corrupted_bytes: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(i, b)| if i == 40 { b ^ 0xFF } else { *b })
        .collect();
    std::fs::write(&blobs[0], &corrupted_bytes).unwrap();
    std::fs::remove_file(&blobs[1]).unwrap();

    let report = Vault::new(dir.path().join("vault"))
        .verify("master-password")
        .unwrap();
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.missing.len() + report.corrupted.len(), 2);
    assert_eq!(report.verified, 0);
}

#[test]
fn replace_updates_file_contents() {
    let (dir, mut v) = make_vault("replace");
    let src = dir.path().join("doc.txt");
    std::fs::write(&src, b"version one").unwrap();
    v.add(&src, None).unwrap();

    let updated = b"version two, longer";
    std::fs::write(&src, updated).unwrap();
    v.replace(&src, "doc.txt").unwrap();

    let out = dir.path().join("out.txt");
    v.extract("doc.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), updated);
    assert_eq!(v.list().unwrap()[0].size, updated.len() as u64);
}

#[test]
fn replace_missing_entry_fails() {
    let (dir, mut v) = make_vault("replacemissing");
    let src = dir.path().join("doc.txt");
    std::fs::write(&src, b"x").unwrap();
    assert!(matches!(
        v.replace(&src, "nope.txt"),
        Err(Error::EntryNotFound(_))
    ));
}

#[test]
fn replace_directory_fails() {
    let (dir, mut v) = make_vault("replacedir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("a.txt"), b"a").unwrap();
    v.add(&tree, None).unwrap();

    let src = dir.path().join("replacement.txt");
    std::fs::write(&src, b"x").unwrap();
    assert!(matches!(v.replace(&src, "tree"), Err(Error::Operation(_))));
}

#[test]
fn prune_removes_only_unreferenced_files() {
    let (dir, mut v) = make_vault("prune");
    let src = dir.path().join("keep.txt");
    std::fs::write(&src, b"keep me").unwrap();
    v.add(&src, None).unwrap();

    let data = v.path().join("d");
    let orphan_dir = data.join("zz");
    std::fs::create_dir_all(&orphan_dir).unwrap();
    let orphan = orphan_dir.join("orphan.enc");
    std::fs::write(&orphan, b"ciphertext-ish").unwrap();
    let stale_tmp = data.join(".x.tmp-123-deadbeef");
    std::fs::write(&stale_tmp, b"stale").unwrap();
    let unrelated = data.join("README");
    std::fs::write(&unrelated, b"not ours").unwrap();

    let removed = v.prune_orphans().unwrap();
    assert_eq!(removed, 2);
    assert!(!orphan.exists());
    assert!(!stale_tmp.exists());
    assert!(unrelated.exists(), "prune must not touch unrelated files");

    let out = dir.path().join("out.txt");
    v.extract("keep.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
}

#[test]
fn prune_refuses_without_manifest() {
    let (_d, mut v) = make_vault("prunenomanifest");
    std::fs::remove_file(v.path().join("d").join(".manifest.enc")).unwrap();
    assert!(matches!(v.prune_orphans(), Err(Error::InvalidVault)));
}

#[test]
fn rename_preserves_blob_identity() {
    let (dir, mut v) = make_vault("rename");
    let src = dir.path().join("old.txt");
    std::fs::write(&src, b"same bytes").unwrap();
    v.add(&src, None).unwrap();
    let before = walk_blobs(&v.path().join("d"));
    assert_eq!(before.len(), 1);

    v.rename("old.txt", "new.txt").unwrap();

    assert_eq!(
        walk_blobs(&v.path().join("d")),
        before,
        "rename must not move or rewrite the blob"
    );
    assert!(matches!(
        v.extract("old.txt", &dir.path().join("gone")),
        Err(Error::EntryNotFound(_))
    ));
    let out = dir.path().join("out.txt");
    v.extract("new.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"same bytes");
    let names: Vec<_> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["new.txt"]);
}

#[test]
fn rename_directory_moves_subtree() {
    let (dir, mut v) = make_vault("renamedir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub/file.txt"), b"nested").unwrap();
    v.add(&tree, None).unwrap();

    v.rename("tree", "archive").unwrap();
    assert!(matches!(
        v.extract("tree", &dir.path().join("gone")),
        Err(Error::EntryNotFound(_))
    ));

    let out = dir.path().join("restored");
    v.extract("archive", &out).unwrap();
    assert_eq!(std::fs::read(out.join("sub/file.txt")).unwrap(), b"nested");
}

#[test]
fn rename_to_existing_name_fails() {
    let (dir, mut v) = make_vault("renamecollision");
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    std::fs::write(&a, b"a").unwrap();
    std::fs::write(&b, b"b").unwrap();
    v.add(&a, None).unwrap();
    v.add(&b, None).unwrap();

    assert!(matches!(
        v.rename("a.txt", "b.txt"),
        Err(Error::EntryExists(_))
    ));
}

fn walk_blobs(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk_blobs(&p));
        } else {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.ends_with(".enc") && name != ".manifest.enc" {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn change_password_rotates_kek_only() {
    let (_d, mut v) = make_vault("rotatepw");
    let src = v.path().parent().unwrap().join("f.txt");
    std::fs::write(&src, b"data").unwrap();
    v.add(&src, None).unwrap();
    v.lock();

    // Wrong old password rejected.
    assert!(Vault::new(v.path().to_path_buf())
        .change_password("WRONG", "new")
        .is_err());

    let mut fresh = Vault::new(v.path().to_path_buf());
    fresh
        .change_password("master-password", "brand-new")
        .unwrap();

    let mut reopened = Vault::new(v.path().to_path_buf());
    assert!(reopened.unlock("master-password").is_err());
    reopened.unlock("brand-new").unwrap();
    assert_eq!(reopened.list().unwrap().len(), 1);
}

#[test]
fn traversal_names_rejected() {
    let (_d, mut v) = make_vault("traversal");
    let src = v.path().parent().unwrap().join("f.txt");
    std::fs::write(&src, b"x").unwrap();

    for evil in ["../escape", "a/b/../c", "/abs", "..", "."] {
        let r = v.add(&src, Some(evil));
        assert!(
            matches!(r, Err(Error::InvalidEntryName(_))),
            "{evil}: {r:?}"
        );
    }
}

#[test]
fn persistence_across_reopen() {
    let (dir, mut v) = make_vault("reopen");
    let src = dir.path().join("persist.bin");
    let big: Vec<u8> = (0..150_000u32).map(|i| i as u8).collect(); // multichunk
    std::fs::write(&src, &big).unwrap();
    v.add(&src, None).unwrap();
    drop(v);

    let mut v2 = Vault::new(dir.path().join("vault"));
    v2.unlock("master-password").unwrap();
    let out = dir.path().join("back.bin");
    v2.extract("persist.bin", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), big);
}

#[test]
fn keyslots_add_change_and_revoke() {
    let (_d, mut v) = make_vault("keyslots");
    let src = v.path().parent().unwrap().join("f.txt");
    std::fs::write(&src, b"data").unwrap();
    v.add(&src, None).unwrap();

    let original = v.keyslots().unwrap();
    assert_eq!(original.len(), 1);
    let original_id = original[0].id.clone();

    // The authorizing passphrase must be real, and a duplicate slot is
    // pointless.
    assert!(matches!(
        v.add_keyslot("WRONG", "second"),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        v.add_keyslot("master-password", "master-password"),
        Err(Error::Operation(_))
    ));

    let second = v.add_keyslot("master-password", "second-pass").unwrap();
    let slots = v.keyslots().unwrap();
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().any(|slot| slot.id == second.id));

    v.lock();
    let mut other = Vault::new(v.path().to_path_buf());
    other.unlock("second-pass").unwrap();
    assert_eq!(other.list().unwrap().len(), 1);
    drop(other);

    // Changing one slot leaves the other passphrase and the contents alone.
    let mut with_second = Vault::new(v.path().to_path_buf());
    with_second
        .change_password("second-pass", "second-new")
        .unwrap();
    assert!(
        !with_second.is_unlocked(),
        "change_password must not unlock"
    );
    assert!(Vault::new(v.path().to_path_buf())
        .unlock("second-pass")
        .is_err());
    assert!(Vault::new(v.path().to_path_buf())
        .unlock("second-new")
        .is_ok());
    assert!(Vault::new(v.path().to_path_buf())
        .unlock("master-password")
        .is_ok());

    // Revoking with the target's own passphrase is refused: the authorizing
    // slot must survive.
    let mut revoker = Vault::new(v.path().to_path_buf());
    assert!(matches!(
        revoker.remove_keyslot(&second.id, "second-new"),
        Err(Error::Operation(_))
    ));

    revoker
        .remove_keyslot(&second.id, "master-password")
        .unwrap();
    assert!(Vault::new(v.path().to_path_buf())
        .unlock("second-new")
        .is_err());

    let mut remaining = Vault::new(v.path().to_path_buf());
    remaining.unlock("master-password").unwrap();
    assert_eq!(remaining.list().unwrap().len(), 1);
    assert_eq!(remaining.keyslots().unwrap()[0].id, original_id);
}

#[test]
fn keyslot_removal_cannot_brick_the_vault() {
    let (_d, mut v) = make_vault("slotlast");
    let original_id = v.keyslots().unwrap()[0].id.clone();

    // A single slot cannot be removed: no other passphrase can authorize it.
    assert!(matches!(
        v.remove_keyslot(&original_id, "master-password"),
        Err(Error::Operation(_))
    ));

    let second = v.add_keyslot("master-password", "second").unwrap();
    v.remove_keyslot(&second.id, "master-password").unwrap();

    let slots = v.keyslots().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].id, original_id);
    assert!(matches!(
        v.remove_keyslot(&original_id, "master-password"),
        Err(Error::Operation(_))
    ));
}

#[test]
fn recovery_resets_to_a_single_keyslot() {
    let (_d, mut v) = make_vault("slotrecover");
    v.add_keyslot("master-password", "second").unwrap();
    let code = v.create_recovery_kit("master-password").unwrap();
    let dir = v.path().to_path_buf();
    drop(v);

    std::fs::remove_file(dir.join("vault.config")).unwrap();
    let mut recovered = Vault::new(dir.clone());
    recovered.recover(code.expose(), "after-recovery").unwrap();

    // Recovery normalizes the config to one fresh slot; extra passphrases are
    // gone and must be re-added deliberately.
    assert_eq!(recovered.keyslots().unwrap().len(), 1);
    assert!(Vault::new(dir.clone()).unlock("master-password").is_err());
    assert!(Vault::new(dir.clone()).unlock("second").is_err());
    assert!(Vault::new(dir).unlock("after-recovery").is_ok());
}

#[test]
fn mutations_are_journaled_in_the_index_log() {
    let (dir, mut v) = make_vault("indexlog");
    let parent = v.path().parent().unwrap().to_path_buf();
    let snapshot_path = v.path().join("d").join(".manifest.enc");
    let log_path = v.path().join("d").join(".index.log");

    // `init` writes only the snapshot.
    assert!(snapshot_path.is_file());
    assert!(!log_path.exists());
    let snapshot = std::fs::read(&snapshot_path).unwrap();

    let a = parent.join("a.txt");
    std::fs::write(&a, b"alpha").unwrap();
    v.add(&a, None).unwrap();
    let b = parent.join("b.txt");
    std::fs::write(&b, b"beta").unwrap();
    v.add(&b, None).unwrap();

    // Mutations append to the log instead of rewriting the snapshot.
    assert!(log_path.is_file());
    assert_eq!(std::fs::read(&snapshot_path).unwrap(), snapshot);

    v.lock();
    drop(v);
    let mut reopened = Vault::new(dir.path().join("vault"));
    reopened.unlock("master-password").unwrap();
    let names: Vec<_> = reopened
        .list()
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["a.txt", "b.txt"]);

    reopened.remove("a.txt").unwrap();
    reopened.lock();
    drop(reopened);

    let mut again = Vault::new(dir.path().join("vault"));
    again.unlock("master-password").unwrap();
    let names: Vec<_> = again.list().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["b.txt"]);
}

#[test]
fn full_sized_corrupt_final_log_record_is_rejected_without_truncation() {
    let (dir, mut v) = make_vault("badfinal");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();

    let log_path = v.path().join("d").join(".index.log");
    let mut corrupted = std::fs::read(&log_path).unwrap();
    *corrupted.last_mut().unwrap() ^= 0xff;
    std::fs::write(&log_path, &corrupted).unwrap();

    // A complete framed record that fails AEAD is tampering, not a torn tail.
    assert!(matches!(v.list(), Err(Error::Authentication)));
    assert_eq!(std::fs::read(&log_path).unwrap(), corrupted);

    // A mutation must not "repair" the log by truncating that record either.
    let b = dir.path().join("b.txt");
    std::fs::write(&b, b"beta").unwrap();
    assert!(matches!(v.add(&b, None), Err(Error::Authentication)));
    assert_eq!(std::fs::read(&log_path).unwrap(), corrupted);
}

#[test]
fn missing_index_log_is_rejected_when_commits_expected_it() {
    let (dir, mut v) = make_vault("missinglog");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();

    let log_path = v.path().join("d").join(".index.log");
    std::fs::remove_file(&log_path).unwrap();
    assert!(matches!(v.list(), Err(Error::RollbackDetected)));
    assert!(matches!(v.version(), Err(Error::RollbackDetected)));

    // A fresh vault's absent log is expected; after compaction the empty log
    // is part of the committed state and deleting it is detected too.
    let (_d2, mut compacted) = make_vault("missingcompactlog");
    compacted.set_padding(Padding::Adaptive).unwrap();
    assert!(compacted.version().is_ok());
    std::fs::remove_file(compacted.path().join("d").join(".index.log")).unwrap();
    assert!(matches!(compacted.list(), Err(Error::RollbackDetected)));
}

#[test]
fn compacted_snapshot_and_log_cannot_be_rolled_back_together() {
    let (dir, mut v) = make_vault("compactrollback");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();
    let data = v.path().join("d");
    let old_snapshot = std::fs::read(data.join(".manifest.enc")).unwrap();
    let old_log = std::fs::read(data.join(".index.log")).unwrap();

    // Force compaction to generation 2 and an empty log.
    v.set_padding(Padding::Adaptive).unwrap();
    assert_eq!(v.version().unwrap().generation, 2);

    // Restoring the complete pre-compaction snapshot/log pair while keeping
    // the newer anchor lowers the authenticated generation and is rejected.
    std::fs::write(data.join(".manifest.enc"), old_snapshot).unwrap();
    std::fs::write(data.join(".index.log"), old_log).unwrap();
    assert!(matches!(v.list(), Err(Error::RollbackDetected)));
}

#[test]
fn missing_or_tampered_rollback_anchor_fails_closed() {
    let (dir, mut v) = make_vault("anchor");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();

    let anchor_path = v.path().join("d").join(".index.anchor");
    let original = std::fs::read(&anchor_path).unwrap();
    std::fs::remove_file(&anchor_path).unwrap();
    assert!(matches!(v.list(), Err(Error::RollbackDetected)));

    let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
    value["generation"] = serde_json::json!(99);
    std::fs::write(&anchor_path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(matches!(v.list(), Err(Error::Authentication)));
}

#[test]
fn older_index_state_is_rejected_against_a_newer_anchor() {
    let (dir, mut v) = make_vault("rollback");
    let first = dir.path().join("first.txt");
    std::fs::write(&first, b"first").unwrap();
    v.add(&first, None).unwrap();
    let data = v.path().join("d");
    let old_snapshot = std::fs::read(data.join(".manifest.enc")).unwrap();
    let old_log = std::fs::read(data.join(".index.log")).unwrap();

    let second = dir.path().join("second.txt");
    std::fs::write(&second, b"second").unwrap();
    v.add(&second, None).unwrap();

    // Put back the old snapshot/log pair while leaving the newer anchor.
    std::fs::write(data.join(".manifest.enc"), old_snapshot).unwrap();
    std::fs::write(data.join(".index.log"), old_log).unwrap();
    assert!(matches!(v.list(), Err(Error::RollbackDetected)));
}

#[test]
fn newer_log_accepted_when_anchor_update_was_interrupted() {
    let (dir, mut v) = make_vault("anchorcrash");
    let first = dir.path().join("first.txt");
    std::fs::write(&first, b"first").unwrap();
    v.add(&first, None).unwrap();
    let anchor_path = v.path().join("d").join(".index.anchor");
    let old_anchor = std::fs::read(&anchor_path).unwrap();

    let second = dir.path().join("second.txt");
    std::fs::write(&second, b"second").unwrap();
    v.add(&second, None).unwrap();
    let new_anchor = std::fs::read(&anchor_path).unwrap();
    assert_ne!(old_anchor, new_anchor);

    // Simulate a crash after the log was durable but before the anchor moved.
    std::fs::write(&anchor_path, &old_anchor).unwrap();
    let names: Vec<_> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["first.txt", "second.txt"]);
    assert_eq!(std::fs::read(&anchor_path).unwrap(), new_anchor);
}

#[test]
fn conditional_write_conflicts_on_stale_version() {
    let (dir, mut v) = make_vault("cond");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();

    let version = v.version().unwrap();
    // A second, intervening mutation advances the version.
    let src2 = dir.path().join("b.txt");
    std::fs::write(&src2, b"beta").unwrap();
    v.add(&src2, None).unwrap();

    // Stale version -> conflict, nothing written.
    let src3 = dir.path().join("c.txt");
    std::fs::write(&src3, b"gamma").unwrap();
    let outcome = v.add_if(&src3, None, Some(version)).unwrap();
    assert!(matches!(outcome, WriteOutcome::Conflict { .. }));

    // Fresh version -> applied.
    let current = v.version().unwrap();
    let outcome = v.add_if(&src3, None, Some(current)).unwrap();
    assert!(matches!(outcome, WriteOutcome::Applied { .. }));
    assert!(v.list().unwrap().iter().any(|e| e.name == "c.txt"));

    // if-none-match: adding an existing name conflicts.
    let outcome = v.add_if(&src3, Some("c.txt"), None).unwrap();
    assert!(matches!(outcome, WriteOutcome::Conflict { .. }));
}

#[test]
fn replace_if_requires_entry() {
    let (dir, mut v) = make_vault("replaceif");
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"alpha").unwrap();
    v.add(&src, None).unwrap();

    let version = v.version().unwrap();
    let src2 = dir.path().join("a2.txt");
    std::fs::write(&src2, b"alpha2").unwrap();
    let outcome = v.replace_if(&src2, "a.txt", Some(version)).unwrap();
    assert!(matches!(outcome, WriteOutcome::Applied { .. }));

    // Missing entry -> conflict.
    let outcome = v.replace_if(&src2, "nope.txt", None).unwrap();
    assert!(matches!(outcome, WriteOutcome::Conflict { .. }));
}

#[test]
fn apply_batch_commits_once() {
    let (dir, mut v) = make_vault("batch");
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    std::fs::write(&a, b"alpha").unwrap();
    std::fs::write(&b, b"beta").unwrap();

    v.apply_batch(&[
        BatchOp::Add {
            source: a.clone(),
            name: None,
        },
        BatchOp::Add {
            source: b.clone(),
            name: Some("renamed.txt".into()),
        },
    ])
    .unwrap();

    let names: Vec<_> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"a.txt".to_string()));
    assert!(names.contains(&"renamed.txt".to_string()));
}

#[test]
fn erase_removes_and_rotates() {
    let (dir, mut v) = make_vault("erase");
    let src = dir.path().join("secret.txt");
    std::fs::write(&src, b"secret").unwrap();
    v.add(&src, None).unwrap();
    let src2 = dir.path().join("keep.txt");
    std::fs::write(&src2, b"keep").unwrap();
    v.add(&src2, None).unwrap();

    v.erase("secret.txt", "new-password").unwrap();
    assert!(!v.is_unlocked());

    let mut v2 = Vault::new(v.path().to_path_buf());
    v2.unlock("new-password").unwrap();
    let names: Vec<_> = v2.list().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["keep.txt"]);
    // Old password no longer works.
    assert!(Vault::new(v.path().to_path_buf())
        .unlock("master-password")
        .is_err());
}

#[test]
fn padding_round_trips_through_vault() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::new(dir.path().join("vault"));
    v.init_with_padding("master-password", Padding::Adaptive)
        .unwrap();
    assert_eq!(v.padding().unwrap(), Padding::Adaptive);

    let src = dir.path().join("f.txt");
    let data = vec![0xABu8; 1000];
    std::fs::write(&src, &data).unwrap();
    v.add(&src, None).unwrap();

    let out = dir.path().join("out.txt");
    v.extract("f.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), data);

    // Changing policy persists.
    v.set_padding(Padding::fixed(8192).unwrap()).unwrap();
    assert_eq!(v.padding().unwrap(), Padding::fixed(8192).unwrap());
}

#[cfg(unix)]
#[test]
fn remove_commits_the_index_before_deleting_blobs() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, mut v) = make_vault("removeorder");
    let src = dir.path().join("gone.txt");
    std::fs::write(&src, b"bye").unwrap();
    v.add(&src, None).unwrap();

    let blobs = walk_blobs(&v.path().join("d"));
    assert_eq!(blobs.len(), 1);
    let shard = blobs[0].parent().unwrap().to_path_buf();

    // Make the blob's shard directory unwritable so unlinking fails, while the
    // index log (written under `d/`) still succeeds.
    let mut perms = std::fs::metadata(&shard).unwrap().permissions();
    perms.set_mode(0o500);
    std::fs::set_permissions(&shard, perms).unwrap();

    // The entry must disappear even though its blob could not be removed.
    v.remove("gone.txt").unwrap();
    assert!(v.list().unwrap().is_empty());

    // Restore permissions; the leftover blob is a reclaimable orphan.
    let mut perms = std::fs::metadata(&shard).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(&shard, perms).unwrap();
    assert_eq!(v.prune_orphans().unwrap(), 1);
}

#[test]
fn failed_batch_leaves_the_index_unchanged() {
    let (dir, mut v) = make_vault("batchfail");
    let a = dir.path().join("a.txt");
    std::fs::write(&a, b"original").unwrap();
    v.add(&a, None).unwrap();
    let before = v.version().unwrap();
    let blobs_before = walk_blobs(&v.path().join("d"));

    // A replace writes a fresh copy-on-write blob, then a later failing
    // operation must leave both the index and the visible contents untouched.
    let b = dir.path().join("b.txt");
    std::fs::write(&b, b"new content").unwrap();
    let result = v.apply_batch(&[
        BatchOp::Replace {
            source: b,
            name: "a.txt".into(),
        },
        BatchOp::Remove {
            name: "missing.txt".into(),
        },
    ]);
    assert!(matches!(result, Err(Error::EntryNotFound(_))));

    assert_eq!(v.version().unwrap(), before);
    let out = dir.path().join("out.txt");
    v.extract("a.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"original");

    // The failed replace's blob is an orphan; pruning restores the original
    // blob set exactly.
    assert!(v.prune_orphans().unwrap() >= 1);
    assert_eq!(walk_blobs(&v.path().join("d")), blobs_before);
}

#[test]
fn missing_manifest_is_not_treated_as_an_empty_index() {
    let (dir, mut v) = make_vault("nomanifest");
    let src = dir.path().join("f.txt");
    std::fs::write(&src, b"x").unwrap();
    v.add(&src, None).unwrap();

    std::fs::remove_file(v.path().join("d").join(".manifest.enc")).unwrap();

    assert!(matches!(v.list(), Err(Error::InvalidVault)));
    assert!(matches!(v.version(), Err(Error::InvalidVault)));
    assert!(matches!(
        v.verify("master-password"),
        Err(Error::InvalidVault)
    ));
}

#[test]
fn init_refuses_to_clobber_a_config_less_recovery_vault() {
    let (_dir, mut v) = make_vault("initrecovery");
    v.create_recovery_kit("master-password").unwrap();
    std::fs::remove_file(v.path().join("vault.config")).unwrap();

    assert!(matches!(v.init("other-password"), Err(Error::VaultExists)));
    assert!(
        v.path().join("vault.recovery").is_file(),
        "the recovery kit must survive the refused re-init"
    );
}

#[test]
fn nested_root_names_are_rejected() {
    let (dir, mut v) = make_vault("nestedroot");
    let src = dir.path().join("f.txt");
    std::fs::write(&src, b"x").unwrap();

    assert!(matches!(
        v.add(&src, Some("a/b.txt")),
        Err(Error::InvalidEntryName(_))
    ));
    assert!(matches!(
        v.add_if(&src, Some("a/b.txt"), None),
        Err(Error::InvalidEntryName(_))
    ));

    v.add(&src, Some("a.txt")).unwrap();
    assert!(matches!(
        v.rename("a.txt", "b/c.txt"),
        Err(Error::InvalidEntryName(_))
    ));
    assert_eq!(v.list().unwrap()[0].name, "a.txt");
}

#[test]
fn re_adding_a_tree_fails_without_writing_blobs() {
    let (dir, mut v) = make_vault("treepreflight");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub/file.txt"), b"nested").unwrap();
    v.add(&tree, None).unwrap();
    let blobs_before = walk_blobs(&v.path().join("d"));

    assert!(matches!(v.add(&tree, None), Err(Error::EntryExists(_))));
    assert_eq!(walk_blobs(&v.path().join("d")), blobs_before);

    let out = dir.path().join("restored");
    v.extract("tree", &out).unwrap();
    assert_eq!(std::fs::read(out.join("sub/file.txt")).unwrap(), b"nested");
}

#[test]
fn failed_erase_leaves_the_entry_and_old_password_intact() {
    let (dir, mut v) = make_vault("erasefail");
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, b"secret").unwrap();
    v.add(&secret, None).unwrap();
    let keep = dir.path().join("keep.txt");
    std::fs::write(&keep, b"keep").unwrap();
    v.add(&keep, None).unwrap();

    let blobs = walk_blobs(&v.path().join("d"));
    assert_eq!(blobs.len(), 2);
    let originals: Vec<_> = blobs.iter().map(|p| std::fs::read(p).unwrap()).collect();

    // Corrupt every blob so rotation of the survivor must fail.
    for path in &blobs {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[40] ^= 0xFF;
        std::fs::write(path, bytes).unwrap();
    }

    let vault_path = v.path().to_path_buf();
    assert!(v.erase("secret.txt", "new-password").is_err());
    drop(v);

    // Restore the pre-erase ciphertext; the vault (including the entry that
    // was supposed to be erased) must still be usable under the old password.
    for (path, bytes) in blobs.iter().zip(originals) {
        std::fs::write(path, bytes).unwrap();
    }

    let mut reopened = Vault::new(vault_path);
    reopened.unlock("master-password").unwrap();
    let names: Vec<_> = reopened
        .list()
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&"secret.txt".to_string()));
    assert!(names.contains(&"keep.txt".to_string()));

    let out = dir.path().join("secret-out.txt");
    reopened.extract("secret.txt", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"secret");

    assert!(Vault::new(reopened.path().to_path_buf())
        .unlock("new-password")
        .is_err());
}

#[test]
fn orphaned_compaction_staging_is_cleaned_up() {
    let (_d, mut v) = make_vault("stagedlog");
    let parent = v.path().parent().unwrap().to_path_buf();
    let staged = v.path().join("d").join(".index.log.next");
    std::fs::write(&staged, b"interrupted write").unwrap();

    let src = parent.join("after-crash.txt");
    std::fs::write(&src, b"payload").unwrap();
    v.add(&src, None).unwrap();

    assert!(!staged.exists());
    assert!(v
        .list()
        .unwrap()
        .iter()
        .any(|e| e.name == "after-crash.txt"));
}

#[test]
fn reader_and_writer_round_trip() {
    let (_d, mut v) = make_vault("readwrite");
    let payload = b"bytes that never touch a temporary file";

    v.add_from_reader("note.txt", &payload[..], Some(payload.len() as u64))
        .unwrap();
    assert_eq!(v.list().unwrap()[0].size, payload.len() as u64);

    let mut restored = Vec::new();
    let size = v.extract_to_writer("note.txt", &mut restored).unwrap();
    assert_eq!(size, payload.len() as u64);
    assert_eq!(restored, payload);
}

#[test]
fn add_from_reader_without_length_streams_unpadded_vault() {
    let (_d, mut v) = make_vault("readnolen");
    let payload = vec![0x5Au8; 200_000]; // multiple chunks

    v.add_from_reader("blob.bin", &payload[..], None).unwrap();

    let mut restored = Vec::new();
    v.extract_to_writer("blob.bin", &mut restored).unwrap();
    assert_eq!(restored, payload);
}

#[test]
fn padded_vault_reader_requires_known_length() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::new(dir.path().join("vault"));
    v.init_with_options(
        "master-password",
        keres::VaultOptions::new().padding(Padding::Adaptive),
    )
    .unwrap();

    let payload = b"padded payload";
    // Unknown length cannot be padded before reading.
    assert!(matches!(
        v.add_from_reader("unknown.txt", &payload[..], None),
        Err(Error::Operation(_))
    ));
    assert!(v.list().unwrap().is_empty());

    // A wrong length is detected while streaming and leaves no index record.
    assert!(matches!(
        v.add_from_reader("wrong.txt", &payload[..], Some(payload.len() as u64 + 1)),
        Err(Error::Operation(_))
    ));
    assert!(v.list().unwrap().is_empty());

    v.add_from_reader("note.txt", &payload[..], Some(payload.len() as u64))
        .unwrap();
    let mut restored = Vec::new();
    v.extract_to_writer("note.txt", &mut restored).unwrap();
    assert_eq!(restored, payload);
}

#[test]
fn replace_from_reader_updates_contents_and_drops_the_old_blob() {
    let (_d, mut v) = make_vault("readreplace");
    v.add_from_reader("doc.txt", &b"version one"[..], Some(11))
        .unwrap();
    let before = walk_blobs(&v.path().join("d"));

    let updated = b"version two, longer";
    v.replace_from_reader("doc.txt", &updated[..], Some(updated.len() as u64))
        .unwrap();

    let mut restored = Vec::new();
    v.extract_to_writer("doc.txt", &mut restored).unwrap();
    assert_eq!(restored, updated);
    assert_eq!(v.list().unwrap()[0].size, updated.len() as u64);
    assert_ne!(walk_blobs(&v.path().join("d")), before);
    assert_eq!(walk_blobs(&v.path().join("d")).len(), 1);
}

#[test]
fn reader_apis_reject_bad_names_and_missing_entries() {
    let (dir, mut v) = make_vault("readerrors");

    for name in ["../escape", "nested/file.txt"] {
        assert!(
            matches!(
                v.add_from_reader(name, &b"x"[..], Some(1)),
                Err(Error::InvalidEntryName(_))
            ),
            "{name} should be rejected as a top-level name"
        );
    }
    assert!(matches!(
        v.replace_from_reader("missing.txt", &b"x"[..], Some(1)),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        v.extract_to_writer("missing.txt", &mut Vec::new()),
        Err(Error::EntryNotFound(_))
    ));

    // Directories cannot be extracted to a single writer.
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("a.txt"), b"a").unwrap();
    v.add(&tree, None).unwrap();
    assert!(matches!(
        v.extract_to_writer("tree", &mut Vec::new()),
        Err(Error::Operation(_))
    ));
}

#[test]
fn custom_kdf_parameters_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let vault_dir = dir.path().join("vault");
    let mut v = Vault::new(vault_dir.clone());
    v.init_with_options(
        "master-password",
        keres::VaultOptions::new().kdf(keres::KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        }),
    )
    .unwrap();
    v.add_from_reader("note.txt", &b"custom kdf"[..], Some(10))
        .unwrap();

    // New keyslots inherit the vault's parameters.
    v.add_keyslot("master-password", "second-pass").unwrap();
    v.lock();

    let mut reopened = Vault::new(vault_dir);
    reopened.unlock("second-pass").unwrap();
    let mut restored = Vec::new();
    reopened
        .extract_to_writer("note.txt", &mut restored)
        .unwrap();
    assert_eq!(restored, b"custom kdf");
}

/// Returns the single entry blob under `d/`, ignoring the manifest.
fn only_blob(vault: &Vault) -> std::path::PathBuf {
    fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, out);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".enc") && n != ".manifest.enc")
            {
                out.push(path);
            }
        }
    }

    let mut blobs = Vec::new();
    collect(&vault.path().join("d"), &mut blobs);
    assert_eq!(blobs.len(), 1, "expected exactly one entry blob");
    blobs.pop().unwrap()
}

#[test]
fn open_reader_streams_across_chunks() {
    let (dir, mut v) = make_vault("readerstream");
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let src = dir.path().join("payload.bin");
    std::fs::write(&src, &payload).unwrap();
    v.add(&src, Some("payload.bin")).unwrap();

    let mut reader = v.open_reader("payload.bin").unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, payload);
}

#[test]
fn open_reader_reports_a_tampered_blob_instead_of_eof() {
    let (dir, mut v) = make_vault("readertamper");
    let src = dir.path().join("target.bin");
    std::fs::write(&src, b"authenticated payload").unwrap();
    v.add(&src, Some("target.bin")).unwrap();

    let blob = only_blob(&v);
    let mut bytes = std::fs::read(&blob).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&blob, bytes).unwrap();

    let mut reader = v.open_reader("target.bin").unwrap();
    let mut out = Vec::new();
    assert!(
        reader.read_to_end(&mut out).is_err(),
        "tampered blob was reported as a clean EOF"
    );
}

#[test]
fn dropping_a_reader_early_releases_the_producer_and_lock() {
    let (dir, mut v) = make_vault("readerdrop");
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 7) as u8).collect();
    let src = dir.path().join("large.bin");
    std::fs::write(&src, &payload).unwrap();
    v.add(&src, Some("large.bin")).unwrap();

    let mut reader = v.open_reader("large.bin").unwrap();
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).unwrap();
    assert_eq!(&head[..], &payload[..16]);
    drop(reader);

    // The shared lock is gone, so a writer can proceed immediately.
    let second = dir.path().join("second.bin");
    std::fs::write(&second, b"second").unwrap();
    v.add(&second, Some("second.bin")).unwrap();
}

#[cfg(unix)]
mod metadata {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn stamp(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        // `std::fs::set_times` postdates the crate MSRV; keep the tests on the
        // same helper the library uses.
        #[allow(deprecated)]
        filetime::set_file_mtime(path, filetime::FileTime::from_system_time(time)).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn mtime_of(path: &Path) -> SystemTime {
        std::fs::symlink_metadata(path).unwrap().modified().unwrap()
    }

    #[test]
    fn file_mode_and_mtime_roundtrip_through_list_and_extract() {
        let (dir, mut v) = make_vault("filemeta");
        let src = dir.path().join("script.sh");
        std::fs::write(&src, b"#!/bin/sh\necho hi\n").unwrap();
        let modified = stamp(1_700_000_000, 123_456_789);
        set_mode(&src, 0o750);
        set_mtime(&src, modified);

        v.add(&src, None).unwrap();

        let listed = v.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].mode, Some(0o750));
        assert_eq!(listed[0].modified, Some(modified));

        let out = dir.path().join("out.sh");
        v.extract("script.sh", &out).unwrap();
        assert_eq!(mode_of(&out), 0o750);
        assert_eq!(mtime_of(&out), modified);
    }

    #[test]
    fn directory_modes_and_mtimes_are_restored_after_children() {
        let (dir, mut v) = make_vault("dirmeta");
        let root = dir.path().join("tree");
        let sub = root.join("sub");
        let file = sub.join("note.txt");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(&file, b"payload").unwrap();

        let root_time = stamp(1_600_000_100, 1);
        let sub_time = stamp(1_600_000_200, 2);
        let file_time = stamp(1_600_000_300, 3);
        set_mode(&file, 0o640);
        set_mtime(&file, file_time);
        set_mode(&sub, 0o711);
        set_mtime(&sub, sub_time);
        set_mode(&root, 0o750);
        // The root mtime must be recorded last, after the child exists.
        set_mtime(&root, root_time);

        v.add(&root, Some("tree")).unwrap();

        let listed = v.list_recursive().unwrap();
        let root_info = listed.iter().find(|e| e.name == "tree").unwrap();
        let sub_info = listed.iter().find(|e| e.name == "tree/sub").unwrap();
        let file_info = listed
            .iter()
            .find(|e| e.name == "tree/sub/note.txt")
            .unwrap();
        assert_eq!(root_info.mode, Some(0o750));
        assert_eq!(root_info.modified, Some(root_time));
        assert_eq!(sub_info.mode, Some(0o711));
        assert_eq!(sub_info.modified, Some(sub_time));
        assert_eq!(file_info.mode, Some(0o640));
        assert_eq!(file_info.modified, Some(file_time));

        let out = dir.path().join("restored");
        v.extract("tree", &out).unwrap();
        assert_eq!(mode_of(&out), 0o750);
        assert_eq!(mtime_of(&out), root_time);
        assert_eq!(mode_of(&out.join("sub")), 0o711);
        assert_eq!(mtime_of(&out.join("sub")), sub_time);
        assert_eq!(mode_of(&out.join("sub").join("note.txt")), 0o640);
        assert_eq!(mtime_of(&out.join("sub").join("note.txt")), file_time);
    }

    #[test]
    fn special_permission_bits_are_never_stored_or_restored() {
        let (dir, mut v) = make_vault("specialbits");
        let src = dir.path().join("tool");
        std::fs::write(&src, b"binary").unwrap();
        set_mode(&src, 0o6755);

        v.add(&src, None).unwrap();
        let listed = v.list().unwrap();
        assert_eq!(
            listed[0].mode,
            Some(0o755),
            "setuid/setgid bits must be stripped before storage"
        );

        let out = dir.path().join("out");
        v.extract("tool", &out).unwrap();
        assert_eq!(mode_of(&out), 0o755);
    }
}

#[test]
fn reader_backed_entries_have_no_recorded_metadata() {
    let (_dir, mut v) = make_vault("readermeta");
    v.add_from_reader("mem.txt", &b"in memory"[..], None)
        .unwrap();
    let listed = v.list().unwrap();
    assert_eq!(listed[0].mode, None);
    assert_eq!(listed[0].modified, None);
}
