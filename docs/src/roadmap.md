# Roadmap

Keres is developed security-first. This page lists the work that remains, not
the work that is finished; completed changes are recorded in
[CHANGELOG.md](https://github.com/Keres-rs/keres/blob/main/CHANGELOG.md).

Anything that weakens an authenticated property will not be accepted for
compatibility or convenience.

## 0.9.x follow-ups

- **Timing and count hardening.** Explore optional timing jitter and mutation
  count bucketing for the index log. Access-pattern hiding remains out of
  scope. See the [design note](./timing-hardening.md).
- **External rollback anchors.** The in-vault authenticated anchor now detects
  log deletion/substitution and committed-record truncation. A
  MAC'd monotonically increasing generation stored outside the vault directory
  would also detect whole-directory rollback, but without trusted external
  state detection, not prevention, is possible. See the
  [design note](./rollback-detection.md).
- **Documentation and examples.** Keep the book, rustdoc, and CLI help in
  sync; add end-to-end examples for recovery and rotation.
- **Embedding ergonomics.** Continue widening the in-memory API (for example
  streaming `Read` handles for vault entries). `keres-desktop/` is the
  in-repo local-first consumer; use its friction reports to drive API work
  rather than adding speculative surface.

## 1.0 readiness

- **External security audit.** A professional review of the container format,
  key hierarchy, and implementation. No amount of internal review substitutes
  for this.
- **Memory locking.** The off-by-default `memlock` Cargo feature pins the
  long-lived vault master key with `mlock`/`VirtualLock` and core-dump
  exclusion where supported, behind the small `keres-memlock` unsafe
  boundary. Audit this boundary and its platform coverage before treating it
  as fully hardened; see [Memory locking](./memory-locking.md).
- **Hardware-backed factors.** Optional TPM, Secure Enclave, or FIDO2
  `hmac-secret` support combined with a password. Plain password vaults remain
  the default.
- **API stabilization.** Freeze the public Rust API and commit to semantic
  versioning. `#[non_exhaustive]`, `#[must_use]`, `cargo-semver-checks`, and
  the [MSRV policy](./stability.md) are already in place; the remaining work
  is the 1.0 review. Until then, minor releases may change APIs.
- **Format freeze.** Declare the current envelope, config, and manifest
  versions stable and document the long-term compatibility promise.
- **Operational hardening.** The crash-injection matrix covers add, replace,
  remove, rename, batch, directory add, compaction, rotation, migration, and
  recovery on Linux, macOS, and Windows. Behavior on network and FUSE
  filesystems still needs characterization.

## Explicitly out of scope

- **Plausible deniability / hidden volumes.** The container magic is a
  feature; deniable schemes conflict with authenticated formats and invite
  catastrophic user error.
- **Backward-compatibility readers for retired formats.** Only the current
  format is accepted. The sole exception is the one-way v2 → v3 vault upgrade
  in `keres migrate`.
- **Access-pattern hiding (ORAM).** Keres documents access-pattern leakage
  rather than claiming to hide it.
- **Network synchronization.** Keres encrypts local files; syncing services
  are outside the trust boundary.

## How priorities are chosen

1. Security defects and data-loss risks.
2. Correctness and crash safety.
3. Documentation and usability gaps that can cause data loss.
4. Performance and ergonomics.

Proposals that add a new format, a new primitive, or a new privileged code
path need a written design and tests before implementation.
