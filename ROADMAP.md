# Roadmap

Keres is pre-1.0 and developed security-first. The primary user is a Rust
developer embedding the library in a local-first application; the CLI is the
reference implementation, and `keres-desktop/` is an in-repo consumer. This page summarizes the current priorities; the detailed, itemized
roadmap is in [docs/src/roadmap.md](docs/src/roadmap.md), and completed work is
recorded in [CHANGELOG.md](CHANGELOG.md).

## Before 1.0

- **External security audit.** A professional review of the container format,
  key hierarchy, and implementation. Internal review and fuzzing are not a
  substitute.
- **API and format freeze.** Stabilize the public Rust API and commit to the
  current envelope, config, and manifest versions as the long-term
  compatibility contract. `#[non_exhaustive]`, `#[must_use]`,
  `cargo-semver-checks`, and the [MSRV policy](docs/src/stability.md) are in
  place; the remaining work is the 1.0 review and format freeze.
- **Normative format specification.** Turn the architecture chapter and test
  vectors into a standalone document so applications are not locked to this
  crate.
- **Memory locking.** The off-by-default `memlock` Cargo feature pins the
  long-lived vault master key with `mlock`/`VirtualLock` and core-dump
  exclusion where supported, behind the small `keres-memlock` unsafe
  boundary. Audit this boundary and its platform coverage before treating it
  as fully hardened; see [memory locking](docs/src/memory-locking.md).
- **Hardware-backed factors.** Optional TPM, Secure Enclave, or FIDO2
  `hmac-secret` support alongside a password.

## Operational hardening

- Cross-platform filesystem coverage, including behavior on network and
  FUSE filesystems.
- Optional timing and mutation-count coarsening for the index log
  ([design note](docs/src/timing-hardening.md)).
- Rollback detection using a MAC'd external anchor
  ([design note](docs/src/rollback-detection.md)).

## Performance and ergonomics

The parallel chunk pipeline, entry mode/mtime preservation, recursive
listing, and X25519 recipients shipped in the current development cycle.

## Out of scope

- Plausible deniability and hidden volumes. The container magic is deliberate;
  deniable schemes conflict with authenticated formats and invite user error.
- Backward-compatibility readers for retired formats. The one exception is
  the one-way v2 → v3 vault upgrade in `keres migrate`.
- Access-pattern hiding (ORAM). Keres documents access-pattern leakage rather
  than claiming to hide it.
- Network synchronization. Keres encrypts local files; syncing services are
  outside the trust boundary.

## How priorities are chosen

1. Security defects and data-loss risks.
2. Correctness and crash safety.
3. Documentation and usability gaps that can cause data loss.
4. Performance and ergonomics.

Proposals that add a new format, a new primitive, or a new privileged code
path need a written design and tests before implementation.
