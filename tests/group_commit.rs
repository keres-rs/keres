//! Group commit: concurrent writers share durability barriers without losing
//! entries or violating authentication.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use keres::{Error, KdfParams, Vault, VaultOptions};

const PASSWORD: &str = "group-commit-password";

fn fast_options() -> VaultOptions {
    VaultOptions::new().kdf(KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    })
}

/// Commits the operation, backing off while another writer holds the lock.
fn retry<T>(mut op: impl FnMut() -> keres::Result<T>) -> T {
    loop {
        match op() {
            Ok(value) => return value,
            Err(Error::VaultBusy) => thread::yield_now(),
            Err(e) => panic!("commit failed: {e}"),
        }
    }
}

#[test]
fn concurrent_writers_all_commit_and_verify() {
    const WRITERS: usize = 8;
    const PER_WRITER: usize = 6;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    let mut init = Vault::new(dir.clone());
    init.init_with_options(PASSWORD, fast_options()).unwrap();
    init.lock();

    let mut expected = BTreeSet::new();
    thread::scope(|scope| {
        for writer in 0..WRITERS {
            expected.extend((0..PER_WRITER).map(|i| format!("w{writer}-{i}.txt")));
            let dir = Arc::new(dir.clone());
            scope.spawn(move || {
                let mut vault = Vault::new((*dir).clone());
                vault.unlock(PASSWORD).unwrap();
                for i in 0..PER_WRITER {
                    let name = format!("w{writer}-{i}.txt");
                    let payload = format!("payload {writer}/{i}");
                    retry(|| vault.add_from_reader(&name, payload.as_bytes(), None));
                }
                vault.lock();
            });
        }
    });

    let mut vault = Vault::new(dir);
    vault.unlock(PASSWORD).unwrap();
    let listed: BTreeSet<String> = vault
        .list()
        .unwrap()
        .into_iter()
        .filter(|entry| !entry.is_directory)
        .map(|entry| entry.name)
        .collect();
    assert_eq!(listed, expected);

    let report = vault.verify(PASSWORD).unwrap();
    assert!(report.missing.is_empty(), "missing: {:?}", report.missing);
    assert!(
        report.corrupted.is_empty(),
        "corrupted: {:?}",
        report.corrupted
    );

    for name in &expected {
        let mut out = Vec::new();
        vault.extract_to_writer(name, &mut out).unwrap();
        let (writer, index) = name
            .trim_start_matches('w')
            .trim_end_matches(".txt")
            .split_once('-')
            .unwrap();
        assert_eq!(
            out,
            format!("payload {writer}/{index}").as_bytes(),
            "wrong payload for {name}"
        );
    }
}

#[test]
fn a_conditional_write_reports_the_version_of_its_own_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    let mut vault = Vault::new(dir);
    vault.init_with_options(PASSWORD, fast_options()).unwrap();

    let source = tmp.path().join("source.txt");
    std::fs::write(&source, b"conditional").unwrap();

    let before = vault.version().unwrap();
    let outcome = vault.add_if(&source, Some("a.txt"), Some(before)).unwrap();
    let keres::WriteOutcome::Applied { version } = outcome else {
        panic!("first conditional write should apply");
    };
    assert_eq!(version, vault.version().unwrap());
    assert!(version.records > before.records || version.generation > before.generation);

    // The same baseline is now stale and must not overwrite anything.
    let conflict = vault.add_if(&source, Some("b.txt"), Some(before)).unwrap();
    assert!(matches!(conflict, keres::WriteOutcome::Conflict { .. }));
}
