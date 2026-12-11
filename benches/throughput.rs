//! Throughput benchmarks for the container chunk pipeline and the
//! single-file convenience API.

#![allow(missing_docs)] // criterion's macros generate undocumented items

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use keres::{Error, KdfParams, Vault, VaultOptions};

const MIB: usize = 1024 * 1024;

fn container_pipeline(c: &mut Criterion) {
    let plaintext = vec![0xA5u8; 8 * MIB];
    let identity = "bench/entry";
    let container = keres::test_vectors::hkdf_file(&plaintext, identity);

    let mut group = c.benchmark_group("container");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));

    group.bench_function("write_8MiB", |b| {
        b.iter(|| {
            black_box(keres::test_vectors::hkdf_file(&plaintext, identity));
        })
    });

    group.bench_function("read_8MiB", |b| {
        b.iter(|| {
            keres::fuzz_support::read_hkdf_file(black_box(&container), identity).unwrap();
        })
    });

    group.finish();
}

fn single_file(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let data = vec![0x5Au8; MIB];
    std::fs::write(&source, &data).unwrap();

    let encrypted = dir.path().join("vector.krs");
    keres::encrypt_file("benchmark password", &source, Some(&encrypted)).unwrap();

    let mut group = c.benchmark_group("single_file_1MiB");
    // Each iteration pays an Argon2id derivation; keep the sample count low.
    group.sample_size(10);
    group.throughput(Throughput::Bytes(data.len() as u64));

    group.bench_function("encrypt", |b| {
        b.iter(|| {
            let out = dir.path().join("out.krs");
            keres::encrypt_file("benchmark password", &source, Some(&out)).unwrap();
        })
    });

    group.bench_function("decrypt", |b| {
        b.iter(|| {
            let out = dir.path().join("out.bin");
            keres::decrypt_file("benchmark password", &encrypted, &out).unwrap();
        })
    });

    group.finish();
}

/// Small mutations through the index log. The concurrent case shares group
/// commit barriers across eight handles; the sequential case pays one barrier
/// per replace.
fn vault_group_commit(c: &mut Criterion) {
    const WRITERS: usize = 8;
    const PAYLOAD: [u8; 64] = [0xA5; 64];

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    let options = VaultOptions::new().kdf(KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    });

    let mut init = Vault::new(dir.clone());
    init.init_with_options("bench", options).unwrap();
    let names: Vec<String> = (0..WRITERS).map(|i| format!("f{i}.bin")).collect();
    for name in &names {
        init.add_from_reader(name, &PAYLOAD[..], None).unwrap();
    }
    init.lock();

    let mut handles: Vec<Vault> = (0..WRITERS)
        .map(|_| {
            let mut vault = Vault::new(dir.clone());
            vault.unlock("bench").unwrap();
            vault
        })
        .collect();

    fn commit(vault: &mut Vault, name: &str) {
        loop {
            match vault.replace_from_reader(name, &PAYLOAD[..], None) {
                Ok(()) => return,
                Err(Error::VaultBusy) => std::thread::yield_now(),
                Err(e) => panic!("benchmark commit failed: {e}"),
            }
        }
    }

    let mut group = c.benchmark_group("vault_commit_8x64B");
    group.bench_function("sequential", |b| {
        b.iter(|| {
            for name in &names {
                commit(&mut handles[0], name);
            }
        })
    });
    group.bench_function("concurrent", |b| {
        b.iter(|| {
            std::thread::scope(|scope| {
                for (index, vault) in handles.iter_mut().enumerate() {
                    let name = names[index].as_str();
                    scope.spawn(move || commit(vault, name));
                }
            });
        })
    });
    group.finish();
}

criterion_group!(benches, container_pipeline, single_file, vault_group_commit);
criterion_main!(benches);
