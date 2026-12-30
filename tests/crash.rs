//! Crash-injection matrix for the vault write paths.
//!
//! Each mutation runs in a child process that aborts at one of its durable
//! checkpoints. The parent then reopens the vault exactly as a user would and
//! checks that:
//!
//! * the index still authenticates and loads;
//! * every referenced blob is present and verifies;
//! * data that the operation was not supposed to touch is unchanged.
//!
//! Enumerate with:
//!
//! ```text
//! cargo test --features fault-injection --test crash
//! ```
//!
//! The harness is intentionally a real process death (`abort`), not an
//! injected error: cleanup code never runs, so the on-disk state matches a
//! power loss at that step.

#![cfg(feature = "fault-injection")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use keres::{BatchOp, KdfParams, Padding, RecipientKey, Vault, VaultOptions};

const PASSWORD: &str = "crash-test-passphrase";
const ROTATED_PASSWORD: &str = "crash-rotated-passphrase";
const RECOVERED_PASSWORD: &str = "crash-recovered-passphrase";
const WORKER_ENV: &str = "KERES_CRASH_WORKER";
const RECOVERY_CODE_ENV: &str = "KERES_CRASH_RECOVERY_CODE";

/// Minimum accepted Argon2 cost: the harness derives a key per child, so the
/// default 64 MiB / 4 passes would dominate the runtime.
fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn fast_options() -> VaultOptions {
    VaultOptions::new().kdf(fast_kdf())
}

fn write_source(root: &Path, file: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(file);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn add(vault: &mut Vault, root: &Path, name: &str, bytes: &[u8]) {
    let src = write_source(root, &format!("src-{name}"), bytes);
    vault.add(&src, Some(name)).unwrap();
}

/// Deterministic recipient key so the parent and child processes agree.
fn crash_recipient_key() -> RecipientKey {
    RecipientKey::from_bytes([0x42; 32])
}

/// Builds the pre-crash vault for `op` inside `root`.
fn setup(op: &str, root: &Path) {
    if op == "init" {
        // `init` starts from an empty directory rather than an existing vault.
        return;
    }
    if op == "migrate" {
        keres::fault_injection::seed_legacy_vault(
            &root.join("vault"),
            PASSWORD,
            &[
                ("keep.txt", Some(b"keep")),
                ("target.txt", Some(b"old contents")),
            ],
            fast_kdf(),
        )
        .unwrap();
        // Upgrading the config to v4 before the legacy migration proves that
        // migration rewrites the manifest without dropping recipients.
        let mut legacy = Vault::new(root.join("vault"));
        legacy.unlock(PASSWORD).unwrap();
        legacy
            .add_recipient(PASSWORD, &crash_recipient_key().public_key(), Some("crash"))
            .unwrap();
        legacy.lock();
        return;
    }

    let mut vault = Vault::new(root.join("vault"));
    vault.init_with_options(PASSWORD, fast_options()).unwrap();
    add(&mut vault, root, "keep.txt", b"keep");

    match op {
        "add" | "set_padding" | "dir_add" | "recipient_add" => {}
        "replace" => add(&mut vault, root, "target.txt", b"old contents"),
        "remove" => add(&mut vault, root, "target.txt", b"remove me"),
        "rename" => add(&mut vault, root, "old.txt", b"rename me"),
        "batch" => {
            add(&mut vault, root, "a.txt", b"old a");
            add(&mut vault, root, "b.txt", b"remove b");
        }
        "rotate" => {
            add(&mut vault, root, "target.txt", b"rotate me");
            vault.add_keyslot(PASSWORD, "crash-second-slot").unwrap();
            let _kit = vault.create_recovery_kit(PASSWORD).unwrap();
        }
        "recover" => {
            add(&mut vault, root, "target.txt", b"recover me");
            let code = vault.create_recovery_kit(PASSWORD).unwrap();
            std::fs::write(root.join("recovery-code.txt"), code.expose()).unwrap();
        }
        "recipient_remove" => {
            vault
                .add_recipient(PASSWORD, &crash_recipient_key().public_key(), Some("crash"))
                .unwrap();
        }
        other => panic!("unknown scenario {other}"),
    }
    vault.lock();
}

/// Performs the mutation in the child process.
fn run_op(vault_path: &Path, op: &str) {
    let root = vault_path.parent().unwrap();
    let mut vault = Vault::new(vault_path.to_path_buf());
    if op == "init" {
        vault.init_with_options(PASSWORD, fast_options()).unwrap();
        return;
    }
    vault.unlock(PASSWORD).unwrap();

    match op {
        "add" => {
            let src = write_source(root, "new-source.txt", b"new payload");
            vault.add(&src, Some("new.txt")).unwrap();
        }
        "replace" => {
            let src = write_source(root, "new-source.txt", b"replacement payload");
            vault.replace(&src, "target.txt").unwrap();
        }
        "remove" => vault.remove("target.txt").unwrap(),
        "rename" => vault.rename("old.txt", "new.txt").unwrap(),
        "set_padding" => vault.set_padding(Padding::Adaptive).unwrap(),
        "batch" => {
            let added = write_source(root, "batch-add.txt", b"batch added");
            let replaced = write_source(root, "batch-replace.txt", b"new a");
            vault
                .apply_batch(&[
                    BatchOp::Add {
                        source: added,
                        name: Some("c.txt".into()),
                    },
                    BatchOp::Replace {
                        source: replaced,
                        name: "a.txt".into(),
                    },
                    BatchOp::Remove {
                        name: "b.txt".into(),
                    },
                ])
                .unwrap();
        }
        "dir_add" => {
            let tree = root.join("tree-source");
            std::fs::create_dir_all(tree.join("sub")).unwrap();
            std::fs::write(tree.join("a.txt"), b"tree a").unwrap();
            std::fs::write(tree.join("sub").join("b.txt"), b"tree b").unwrap();
            vault.add(&tree, Some("tree")).unwrap();
        }
        "rotate" => {
            vault.rotate(PASSWORD, ROTATED_PASSWORD).unwrap();
        }
        "recover" => {
            let code = std::env::var(RECOVERY_CODE_ENV).expect("recovery code in environment");
            vault.recover(&code, RECOVERED_PASSWORD).unwrap();
        }
        "recipient_add" => {
            vault
                .add_recipient(PASSWORD, &crash_recipient_key().public_key(), Some("crash"))
                .unwrap();
        }
        "recipient_remove" => {
            let key = crash_recipient_key();
            let info = vault
                .recipients()
                .unwrap()
                .into_iter()
                .find(|recipient| recipient.public_key == key.public_key())
                .expect("setup enrolled the crash recipient");
            vault.remove_recipient(&info.id, PASSWORD).unwrap();
        }
        "migrate" => {
            vault.migrate(PASSWORD).unwrap();
        }
        other => panic!("unknown scenario {other}"),
    }
}

/// Child entry point: reset the counter, apply the limit, run the mutation.
#[test]
#[ignore = "spawned by the crash harness"]
fn crash_worker_child() {
    let Ok(vault) = std::env::var("KERES_CRASH_VAULT") else {
        return;
    };
    let op = std::env::var("KERES_CRASH_OP").unwrap();
    let limit: u64 = std::env::var("KERES_CRASH_LIMIT").unwrap().parse().unwrap();

    keres::fault_injection::reset();
    if limit > 0 {
        keres::fault_injection::set_limit(Some(limit));
    }
    run_op(Path::new(&vault), &op);
    println!("steps={}", keres::fault_injection::steps());
}

fn run_worker(vault: &Path, op: &str, limit: u64, recovery_code: Option<&str>) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", "crash_worker_child", "--nocapture"])
        .env(WORKER_ENV, "1")
        .env("KERES_CRASH_VAULT", vault)
        .env("KERES_CRASH_OP", op)
        .env("KERES_CRASH_LIMIT", limit.to_string());
    if let Some(code) = recovery_code {
        command.env(RECOVERY_CODE_ENV, code);
    }
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

fn fresh_vault_copy(template: &Path, root: &Path) {
    let source = template.join("vault");
    if source.exists() {
        copy_tree(&source, &root.join("vault"));
    }
}

fn read_entry(vault: &Vault, name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match vault.extract_to_writer(name, &mut out) {
        Ok(_) => Some(out),
        Err(keres::Error::EntryNotFound(_)) => None,
        Err(e) => panic!("{name} unreadable after crash: {e}"),
    }
}

/// Reopens the vault after the simulated crash and checks its invariants.
fn verify_after_crash(vault_path: &Path, op: &str) {
    if op == "init" {
        let mut vault = Vault::new(vault_path.to_path_buf());
        if vault.exists() {
            // A crash after the config commit leaves a usable vault.
            vault
                .unlock(PASSWORD)
                .unwrap_or_else(|e| panic!("unlock failed after crash during init: {e}"));
        } else {
            // A crash before the commit must leave an init that can be
            // retried without manual cleanup.
            vault
                .init_with_options(PASSWORD, fast_options())
                .unwrap_or_else(|e| panic!("init retry failed after crash: {e}"));
        }
        assert!(
            !vault_path.join("vault.init").exists(),
            "init marker left behind after retry"
        );
        let report = vault.verify(PASSWORD).unwrap();
        assert!(report.missing.is_empty());
        assert!(report.corrupted.is_empty());
        assert!(vault.list().unwrap().is_empty());
        return;
    }

    let (mut vault, password) = match op {
        // A crash before the cut-over leaves the legacy manifest in place.
        // Finishing the upgrade is the documented recovery path, and the
        // re-run must preserve the old contents.
        "migrate" => {
            let mut vault = Vault::new(vault_path.to_path_buf());
            vault
                .unlock(PASSWORD)
                .unwrap_or_else(|e| panic!("unlock failed after crash during migrate: {e}"));
            if matches!(vault.list(), Err(keres::Error::MigrationRequired)) {
                vault
                    .migrate(PASSWORD)
                    .unwrap_or_else(|e| panic!("re-migration failed after crash: {e}"));
            }
            (vault, PASSWORD.to_string())
        }
        // Rotation and recovery change which passphrase opens the vault. Try
        // the post-operation password first: unlocking also finishes a
        // journaled rotation, after which the old password stops working.
        "rotate" => unlock_after_crash(vault_path, op, &[ROTATED_PASSWORD, PASSWORD]),
        "recover" => unlock_after_crash(vault_path, op, &[RECOVERED_PASSWORD, PASSWORD]),
        _ => unlock_after_crash(vault_path, op, &[PASSWORD]),
    };

    let report = vault
        .verify(&password)
        .unwrap_or_else(|e| panic!("verify failed after crash during {op}: {e}"));
    assert!(
        report.missing.is_empty(),
        "missing blobs after crash during {op}: {:?}",
        report.missing
    );
    assert!(
        report.corrupted.is_empty(),
        "corrupted blobs after crash during {op}: {:?}",
        report.corrupted
    );

    // `keep.txt` is never touched by any scenario.
    let mut out = Vec::new();
    vault
        .extract_to_writer("keep.txt", &mut out)
        .unwrap_or_else(|e| panic!("keep.txt unreadable after crash during {op}: {e}"));
    assert_eq!(out, b"keep", "keep.txt changed after crash during {op}");

    // Every entry the index still references must be fully readable.
    for entry in vault.list().unwrap() {
        if entry.is_directory {
            continue;
        }
        let mut bytes = Vec::new();
        vault
            .extract_to_writer(&entry.name, &mut bytes)
            .unwrap_or_else(|e| panic!("{} unreadable after {op}: {e}", entry.name));
    }

    // Operation-specific: the mutation is either fully visible or fully
    // absent, and a half-applied state is never observable.
    match op {
        "add" => {
            if let Some(bytes) = read_entry(&vault, "new.txt") {
                assert_eq!(bytes, b"new payload");
            }
        }
        "replace" => {
            let bytes = read_entry(&vault, "target.txt").unwrap();
            assert!(
                bytes == b"old contents" || bytes == b"replacement payload",
                "replace left a mixed state"
            );
        }
        "remove" => {
            if let Some(bytes) = read_entry(&vault, "target.txt") {
                assert_eq!(bytes, b"remove me");
            }
        }
        "rename" => {
            let old = read_entry(&vault, "old.txt");
            let new = read_entry(&vault, "new.txt");
            assert!(
                old.is_some() != new.is_some(),
                "rename left both or neither name visible"
            );
        }
        "batch" => {
            let added = read_entry(&vault, "c.txt");
            let removed = read_entry(&vault, "b.txt");
            let replaced = read_entry(&vault, "a.txt").unwrap();
            if added.is_some() {
                assert!(removed.is_none(), "batch partially applied");
                assert_eq!(replaced, b"new a");
            } else {
                assert!(removed.is_some(), "batch partially rolled back");
                assert_eq!(replaced, b"old a");
            }
        }
        "dir_add" => {
            if read_entry(&vault, "tree/sub/b.txt").is_some() {
                assert_eq!(read_entry(&vault, "tree/a.txt").unwrap(), b"tree a");
            }
        }
        "set_padding" => {}
        "rotate" => {
            assert_eq!(read_entry(&vault, "target.txt").unwrap(), b"rotate me");
        }
        "recover" => {
            assert_eq!(read_entry(&vault, "target.txt").unwrap(), b"recover me");
        }
        "migrate" => {
            assert_eq!(read_entry(&vault, "target.txt").unwrap(), b"old contents");
            assert_eq!(
                vault.recipients().unwrap().len(),
                1,
                "migration dropped a recipient"
            );
            let mut recipient = Vault::new(vault_path.to_path_buf());
            recipient
                .unlock_recipient(&crash_recipient_key())
                .unwrap_or_else(|e| panic!("recipient failed after migration: {e}"));
            let mut out = Vec::new();
            recipient.extract_to_writer("keep.txt", &mut out).unwrap();
            assert_eq!(out, b"keep");
        }
        "recipient_add" | "recipient_remove" => {
            // The config write is atomic: the recipient is either fully
            // enrolled or fully absent, never half-present.
            let mut recipient = Vault::new(vault_path.to_path_buf());
            match recipient.unlock_recipient(&crash_recipient_key()) {
                Ok(()) => {
                    let mut out = Vec::new();
                    recipient.extract_to_writer("keep.txt", &mut out).unwrap();
                    assert_eq!(out, b"keep");
                }
                Err(keres::Error::Authentication) => {}
                Err(e) => panic!("unexpected recipient error after {op}: {e}"),
            }
        }
        other => panic!("unknown scenario {other}"),
    }
}

/// Unlocks after a crash, trying the post-operation password first.
fn unlock_after_crash(vault_path: &Path, op: &str, candidates: &[&str]) -> (Vault, String) {
    let mut last = None;
    for password in candidates {
        let mut vault = Vault::new(vault_path.to_path_buf());
        match vault.unlock(password) {
            Ok(()) => return (vault, (*password).to_string()),
            Err(e) => last = Some(e),
        }
    }
    panic!(
        "unlock failed after crash during {op}: {}",
        last.expect("at least one candidate")
    );
}

fn crash_matrix(op: &str) {
    let template_dir = tempfile::tempdir().unwrap();
    setup(op, template_dir.path());
    // The recovery kit is created once during setup; the printed code is not
    // stored in the vault, so it is passed to each child through the
    // environment.
    let recovery_code = if op == "recover" {
        Some(std::fs::read_to_string(template_dir.path().join("recovery-code.txt")).unwrap())
    } else {
        None
    };

    // Measure the number of durable checkpoints on an untouched copy.
    let measure_dir = tempfile::tempdir().unwrap();
    fresh_vault_copy(template_dir.path(), measure_dir.path());
    let measured = run_worker(
        &measure_dir.path().join("vault"),
        op,
        0,
        recovery_code.as_deref(),
    );
    assert!(
        measured.status.success(),
        "measurement run failed for {op}: {}",
        String::from_utf8_lossy(&measured.stderr)
    );
    let stdout = String::from_utf8_lossy(&measured.stdout);
    let total: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("steps="))
        .unwrap_or_else(|| panic!("no step count for {op}: {stdout}"))
        .parse()
        .unwrap();
    assert!(total > 0, "no crash points recorded for {op}");

    // Abort at every checkpoint, then verify the reopened vault.
    for step in 1..=total {
        let case_dir = tempfile::tempdir().unwrap();
        fresh_vault_copy(template_dir.path(), case_dir.path());
        let vault_path = case_dir.path().join("vault");

        let output = run_worker(&vault_path, op, step, recovery_code.as_deref());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !output.status.success(),
            "worker did not abort at checkpoint {step}/{total} for {op}"
        );
        assert!(
            !stdout.contains("steps="),
            "worker completed instead of aborting at checkpoint {step}/{total} for {op}"
        );

        verify_after_crash(&vault_path, op);
    }
}

#[test]
fn add_is_crash_safe_at_every_checkpoint() {
    crash_matrix("add");
}

#[test]
fn replace_is_crash_safe_at_every_checkpoint() {
    crash_matrix("replace");
}

#[test]
fn remove_is_crash_safe_at_every_checkpoint() {
    crash_matrix("remove");
}

#[test]
fn rename_is_crash_safe_at_every_checkpoint() {
    crash_matrix("rename");
}

#[test]
fn batch_is_crash_safe_at_every_checkpoint() {
    crash_matrix("batch");
}

#[test]
fn directory_add_is_crash_safe_at_every_checkpoint() {
    crash_matrix("dir_add");
}

#[test]
fn compaction_is_crash_safe_at_every_checkpoint() {
    crash_matrix("set_padding");
}

#[test]
fn rotation_is_crash_safe_at_every_checkpoint() {
    crash_matrix("rotate");
}

#[test]
fn recovery_is_crash_safe_at_every_checkpoint() {
    crash_matrix("recover");
}

#[test]
fn recipient_enrollment_is_crash_safe_at_every_checkpoint() {
    crash_matrix("recipient_add");
}

#[test]
fn recipient_removal_is_crash_safe_at_every_checkpoint() {
    crash_matrix("recipient_remove");
}

#[test]
fn migration_is_crash_safe_at_every_checkpoint() {
    crash_matrix("migrate");
}

#[test]
fn init_is_crash_safe_at_every_checkpoint() {
    crash_matrix("init");
}
