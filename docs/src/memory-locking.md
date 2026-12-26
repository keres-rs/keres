# Memory locking (optional)

By default, Keres keeps keys in `Zeroizing` buffers: they are scrubbed on drop,
but the operating system may still copy them to unencrypted swap or include
them in a core dump. The **`memlock` feature** is an opt-in hardening layer
for that narrow window. It is disabled by default and does not change the
vault format or the default build.

## Enabling the feature

Consumers enable the feature on the `keres` dependency:

```toml
[dependencies]
keres = { version = "0.9", features = ["memlock"] }
```

The CLI and desktop builds do not enable it by default. Long-running
consumers such as `keres-desktop` can opt in the same way; short-lived CLI
processes gain little from the protection.

## What is protected

With `memlock` enabled, the vault's long-lived master key (`KeyStore.master_key`)
is moved into a `keres_memlock::LockedBytes<32>` as soon as it is generated or
unwrapped:

- After locking, the bytes are stored in a dedicated page-aligned mapping,
  never in the normal heap.
- The mapping is locked in physical memory with `mlock` on Unix or
  `VirtualLock` on Windows, so it is not written to swap or the pagefile.
- On Linux and Android, `madvise(MADV_DONTDUMP)` excludes the page from core
  dumps. On FreeBSD and DragonFly BSD the equivalent `MADV_NOCORE` is used.
- `Vault::lock` and dropping the vault overwrite the stored bytes with volatile
  zero stores, then unlock and unmap/unreserve the region. The wipe happens
  before the unlock.

If locking or core-dump exclusion fails, construction returns an error. Vault
initialization, unlock, and recipient unlock propagate this as
`Error::MemoryLock` instead of silently leaving the key in ordinary memory.
The operation does not store a key that failed to lock: for unlock attempts
the vault remains locked, and for initialization no config or manifest is
written.

The unsafe system calls live in the small `keres-memlock` workspace crate.
The main `keres` crate keeps `#![forbid(unsafe_code)]`.

## What is not protected

This feature is deliberately narrow. It does **not** protect:

- **Transient copies while locking.** Generating or unwrapping the master key
  first produces it in ordinary zeroizing memory, then copies it into the
  locked region and wipes the temporary. That short-lived copy is not locked.
- **Per-operation key copies.** Vault operations borrow or clone the master
  key into ordinary zeroizing memory. `Key::clone` always produces an inline
  zeroizing copy, and derived subkeys, cipher key schedules, password/Argon2
  buffers, recovery codes, and decrypted chunk buffers are not locked.
- **Hibernation or suspend-to-disk.** A hibernation image contains all of
  RAM, including locked pages. Use encrypted swap or disable hibernation when
  this matters.
- **Debuggers, `ptrace`, root, or a compromised kernel.** Locking is not a
  same-privilege isolation mechanism.
- **Forked children.** A forked process receives a copy of the parent's
  memory; this crate does not special-case fork.
- **Core dumps on unsupported platforms.** macOS and Windows do not expose a
  per-page core-dump exclusion primitive here. Their locked pages still
  resist swap/pagefile paging, but core-dump exclusion needs process-level
  configuration (for example `ulimit -c 0`) by the application.
- **Memory outside the vault master key.** Standalone `.krs` content keys,
  recipient secret keys during their local lifetime, temporary `Key` values,
  and plaintext buffers use the normal zeroizing path.
- **Sealing against stray pointers.** `keres-memlock` does not apply
  `PROT_NONE` between reads and does not abort the process on re-seal failure.
  Keres's threat model already excludes an attacker with code execution inside
  the process; the goal here is keeping long-lived key bytes out of swap and
  core dumps without surprising a GUI with process aborts.

## Platform behaviour

| Platform | Swap/pagefile protection | Core-dump exclusion |
|---|---|---|
| Linux, Android | `mlock` | `MADV_DONTDUMP` |
| FreeBSD, DragonFly BSD | `mlock` | `MADV_NOCORE` |
| Other Unix (including macOS) | `mlock` | Not available per page |
| Windows | `VirtualLock` | Not available per page |

On Unix, locking is subject to the process's `RLIMIT_MEMLOCK` (or container
equivalent); Windows is subject to the process working-set limit. Keres locks
only one page for the master key, but an unusually low limit still causes
`Error::MemoryLock`.

## Testing and audit status

`keres-memlock` has unit tests for round-tripping initialization,
zero-length rejection, repeated allocation/drop, and `Send`/`Sync`. On Linux
its test reads `/proc/self/smaps` and verifies the mapping has both the `lo`
(locked) and `dd` (do-not-dump) `VmFlags`. Run the feature tests with:

```console
$ cargo test -p keres --features memlock
```

The crate is intentionally small, but neither `keres-memlock` nor Keres has
had an independent security audit. The unsafe boundary is listed in the
[security model's audit scope](./security.md#audit-scope).
