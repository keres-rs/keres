# Changelog

All notable changes to this workspace are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.2] - 2027-01-01

### Security

- Authenticate the rotation (`vault.rotate`) and compaction
  (`.index.compact`) crash-recovery journals with HMAC-SHA256 under keys
  derived from the vault master, and verify them only after the installed
  config authenticates the caller. Recovery no longer trusts journal-supplied
  configs, blob paths, snapshot hashes, or staging files without that check,
  preventing forged journals from replacing the config, skipping commits, or
  deleting data.
- Bound metadata reads for `vault.config`, recovery kits, and both recovery
  journals to fixed size limits before allocation.
- Add an HMAC-authenticated rollback anchor (`d/.index.anchor`) and a stable
  v5 manifest `vault_id`. Replay rejects a fully-framed final log record that
  fails AEAD instead of silently truncating it, and deleting or replacing a
  committed `.index.log` returns `Error::RollbackDetected`. Commits,
  compaction, rotation, recovery, and migration update the anchor only after
  the corresponding log/snapshot state is durable.
- Reject all-zero and nonzero low-order X25519 public keys when parsing
  recipient configs and public-key strings, before any agreement is attempted.
- Surface directory-open and directory-fsync failures from Unix `atomic_write`
  and other durability paths, except when the filesystem reports directory
  fsync as unsupported; non-Unix platforms remain best-effort.
- Fill encrypted chunks across short source reads instead of emitting small
  chunks when a reader returns partial data.
- The CLI captures `KERES_PASSWORD` into zeroizing memory and removes it from
  its process environment at startup, and bounds password and recipient-key
  file reads to 64 KiB.
- The desktop client generates passwords with rejection sampling instead of
  modulo reduction, stores secret UI fields in zeroizing buffers, clears
  completed passphrase inputs, and scrubs copied secrets from the clipboard
  after 30 seconds.

### Fixed

- `Vault::init` writes a bounded `vault.init` marker naming its empty snapshot
  before installing the snapshot and commits `vault.config` last. A crash
  before the config commit can now be retried instead of failing with
  `VaultExists`, while an unrelated config-less index, index log, blobs, or
  recovery kit is still never overwritten. A failed initialization also locks
  the in-memory keystore so an unpersisted master key does not linger.
- Manifest version 5 adds `vault_id` and is written on the first mutation of
  older v3/v4 vaults, even when the logical index is unchanged. Whole-vault
  rollback including the in-vault anchor remains a documented limitation.
- Documented that a failed group-commit barrier is sticky only for the live
  shared in-process state and that the failed mutation may still have applied;
  the error text now includes retry guidance.

## [0.9.1] - 2026-12-26

### Added

- Optional memory locking for the vault master key. The off-by-default
  `memlock` Cargo feature stores the long-lived `KeyStore.master_key` in the
  new `keres-memlock` workspace crate, using `mmap` + `mlock` on Unix and
  `VirtualAlloc` + `VirtualLock` on Windows, with `MADV_DONTDUMP` on
  Linux/Android and `MADV_NOCORE` on FreeBSD/DragonFly. The region is wiped
  before unlock/unmap on `Vault::lock` or drop. Locking failure returns
  `Error::MemoryLock` instead of falling back silently. The default build,
  vault format, and `#![forbid(unsafe_code)]` in the core crate are unchanged.
  Only the master key's long-lived storage is covered; see
  `docs/src/memory-locking.md`.

## [0.9.0] - 2026-12-14

### Added

- `Vault::list_recursive` returns every entry in path order, including the
  contents of directories. `keres list --recursive` exposes the same view in
  the CLI.
- File and directory permission bits and modification times are captured on
  `add`/`replace` and restored on `extract`. `EntryInfo` exposes the recorded
  `mode` and `modified` values. Only the low nine mode bits are stored;
  setuid, setgid and sticky bits are never preserved.
- X25519 recipients. `Vault::add_recipient`, `remove_recipient`,
  `unlock_recipient`, and `recipients` grant read/write access to a public key
  without sharing a password, and `keres recipient
  generate|add|list|remove` plus the global `--recipient-key <PATH>` flag
  expose the same workflow. Recipient wrappings use ephemeral-static X25519,
  HKDF-SHA256, and AES-256-GCM with AAD binding the recipient id and both
  public keys; non-contributory exchanges are rejected. At least one password
  keyslot always remains and recipient keys cannot manage credentials.
- GitHub releases now use release notes generated from the reviewed changelog
  section, with installation, download-verification, documentation, and
  contributor sections. Contributors are collected from the GitHub compare API
  between the previous and current tags, with bots removed; collection is
  advisory. A missing, undated, or empty changelog section fails the release
  instead of publishing auto-generated pull-request titles.

### Changed

- Container chunks are encrypted and decrypted by a bounded ordered worker
  pipeline (up to eight workers, two chunks in flight per worker). The wire
  format and authentication are unchanged; output is byte-identical to the
  sequential engine. Single-chunk objects stay sequential.
- The vault manifest is now version 4. Version 3 manifests are read normally
  and upgraded on the first write, even when the logical index is unchanged.
  Entry metadata added by a newer build cannot be silently dropped by an older
  one after that upgrade.
- `vault.config` is now version 4, adding an optional `recipients` table to the
  existing password keyslots. Version 2 and version 3 configs are read and
  upgraded on the next key operation. `RotationReport` gains
  `discarded_recipients`; deep rotation, erasure, and recovery discard every
  recipient wrapping, while migration keeps them. See the multi-recipient
  design note.

### Security

- Updated `x25519-dalek` to 3.0.0 and `curve25519-dalek` to 5.1.0, clearing
  RUSTSEC-2026-0620, a scalar-multiplication arithmetic bug in the AVX-512
  backend. The X25519 API and the recipient construction are unchanged.
- Updated `serde`, `serde_core`, and `serde_derive` to 1.0.230, replacing the
  yanked 1.0.229 releases.

## [0.8.3] - 2026-12-11

### Added

- Crash-injection coverage for deep rotation, recovery kits, and the v2 → v3
  migration. Each operation is replayed through the same abort-at-every-
  checkpoint harness as ordinary mutations; an interrupted migration is
  verified by re-running it, which is the documented recovery path.
- `Vault::open_reader` and `EntryReader`: a lazy `std::io::Read` handle that
  decrypts one entry on demand while holding a shared lock, so applications
  can parse or forward an entry without staging its plaintext first.
- Group commit for the index log. Concurrent writers now share one `sync_data`
  barrier instead of paying a separate flush per mutation, while every
  successful mutation still returns only after its record is durable.
  Compaction, rotation, and migration flush pending records before replacing
  or deleting the log.

### Changed

- A mutation may become visible to a concurrent reader before its writer
  returns. A failed mutation should be treated as "may have applied": its
  record can still reach disk on a later barrier or writeback.
- `EntryReader` holds a shared vault lock for its lifetime, so a reader that is
  kept open across writes can make other writers see `Error::VaultBusy`.

## [0.8.2] - 2026-12-09

### Changed

- Package and release names now distinguish the parts. The CLI ships as
  `keres-cli` (Homebrew formula, Scoop manifest, winget package
  `Keres-rs.keres-cli`, and archives `keres-cli-v<version>-<target>.*`) and the
  GUI as `keres-desktop`. The bare name `keres` is reserved for the library
  crate. The installed command is still `keres`.

## [0.8.1] - 2026-12-09

### Added

- Package-manager distribution for the CLI. The release workflow renders
  Homebrew, Scoop, and winget manifests with each archive's SHA-256, publishes
  an aggregate `SHA256SUMS`, and builds an Intel macOS CLI archive alongside
  the Apple Silicon one. When a `PACKAGING_TOKEN` secret is configured it also
  pushes the Homebrew formula and Scoop manifest into their channel
  repositories. The package manager's pinned hash is the trust anchor, so no OS
  code signing is required. See `packaging/render.py` and
  [Verifying a release](https://keres-rs.github.io/release.html#verifying-a-release).
- Linux AppImage for the desktop client
  (`keres-desktop-<version>-x86_64.AppImage`). The release workflow builds it
  from the GUI binary with `assets/keres.svg` as the icon and a checked-in
  `.desktop` entry. It is unsigned, so it is verified through the release
  `SHA256SUMS`.
- Crash-injection test matrix (`tests/crash.rs`, `fault-injection` feature). It
  replays add, replace, remove, rename, batch, directory add, and compaction in
  a child process that calls `abort()` at every durable checkpoint, then
  reopens the vault and verifies the index, blob authenticity, and untouched
  data. CI runs it as a dedicated job; see the new
  [Crash safety](https://keres-rs.github.io/crash-safety.html) chapter.
- Deterministic property-style tests for chunk-boundary round trips,
  byte-flip and truncation rejection, and randomized vault mutation sequences
  checked against an in-memory model.

### Changed

- The production dependency graph no longer includes `walkdir`. Directory adds
  and orphan pruning use an internal ordered, symlink-safe `std::fs::read_dir`
  walker that preserves the previous parents-before-children and sorted-sibling
  behaviour. `walkdir` remains only as a transitive dev-dependency of
  `criterion`.

### Security

- Vault index snapshots are bounded before they are written. Mutations and
  rotation now refuse a catalog whose encoded snapshot would exceed the
  64 MiB limit instead of committing a vault the reader will reject. The
  check serializes the catalog on each mutation, so write cost scales with
  index size.
- `vault.config` writes are capped at 1 MiB to match the reader, including
  the direct write performed during rotation.

### Fixed

- The desktop client no longer overwrites existing files when encrypting,
  decrypting, or extracting. Outputs are staged and committed with a
  no-clobber rename, and directory extraction always creates a fresh child
  folder. Case-only name collisions are rejected before extraction on Windows
  and macOS; reserved device names remain a documented limitation.
- The desktop client rejects blank new vault passphrases, resolves its data
  directory from `USERPROFILE` on Windows, and syncs the destination directory
  after committing an exported file.

## [0.8.0] - 2026-12-02

### Added

- In-memory vault access: `Vault::add_from_reader`,
  `Vault::replace_from_reader`, and `Vault::extract_to_writer` store and read
  entries from any `std::io::Read`/`std::io::Write` without temporary files.
  Padded vaults require the exact plaintext length up front; unpadded vaults
  may stream an unknown length.
- Configurable Argon2id cost: `EncryptOptions` /
  `encrypt_file_with_options`, `VaultOptions` / `Vault::init_with_options`,
  and `StreamOptions::kdf`. `KdfParams` is re-exported from the crate root,
  and new keyslots inherit the vault's parameters.
- `examples/in_memory.rs` and `examples/vault_store.rs` show embedded use.
- New "Embedding Keres" book chapter covering async wrapping, key management,
  concurrency, padding, and API stability.
- `keres-desktop/`, a Rust + iced client, now embeds the library
  directly. It has a vault dashboard, creation options (padding and Argon2id
  presets), in-place migration of legacy v2 vaults, entry rename/replace/
  verify/extract/remove actions, keyslot and recovery-kit flows, rotation and
  crypto-erasure, and a security page that states the audit status and known
  limitations. It is a separate workspace and remains outside the library's
  API contract.
- The desktop client has navbar zoom controls (80–300%, default 115%) and a
  sharp-corner visual style. The generic symmetric, hash, key, and sign pages
  were removed so the storage workflows lead and the dependency tree stays
  small.

### Changed

- The crate is now positioned as an embedded storage engine for Rust
  applications. The CLI is documented as the reference implementation.
- The crate-level and `Vault` quick-start examples no longer call `unlock`
  immediately after `init` (which already leaves a new vault unlocked).
- Public API hardening. `Error`, `BatchOp`, `WriteOutcome`, `Padding`,
  `EncryptOptions`, `VaultOptions`, `EntryInfo`, `StreamInfo`,
  `IntegrityReport`, `IndexVersion`, `KeyslotInfo`, `MigrationReport`, and
  `RotationReport` are now `#[non_exhaustive]`, so future fields and variants
  can be added without another breaking change. Downstream code that matched
  these enums exhaustively or used struct literals must add a wildcard arm or
  switch to a constructor. `IndexVersion::new` was added for the conditional
  write APIs.
- Constructors, getters, and builder methods whose result is easy to discard
  by accident are now `#[must_use]`.
- New [API stability and versioning](https://keres-rs.github.io/stability.html)
  chapter covering the pre-1.0 policy, deprecation, MSRV, and format
  versioning. Releases now run `cargo-semver-checks` before publishing.

### Security

- Vault entry content-hash checks now compare digests in constant time.
- Reads of `vault.config` are capped at 1 MiB, so a hostile on-disk file
  cannot force a large allocation before parsing.
- Clarified in the container documentation that the envelope version is bound
  through the record AAD domain rather than key derivation; the tamper
  property is unchanged.
- The container fuzz target now exercises the v2 padding-header decoder
  directly, which is otherwise gated behind a valid AEAD record.
- The security model now documents the lack of a key-commitment tag and the
  whole-vault rollback limitation, and defines a prioritized audit scope
  covering the format, key hierarchy, rollback, metadata leakage, crash
  safety, and API misuse resistance.

## [0.7.1] - 2026-11-25

This release contains no container-format, vault-format, or API changes.
Vaults and `.krs` containers written by 0.7.0 remain readable.

### Changed

- Repository layout now puts the library at the repository root, matching the
  smithay-style workspace layout. The `keres` crate occupies `src/`, `tests/`,
  and `benches/` with the root `Cargo.toml` serving as both its package
  manifest and the workspace manifest; `keres-cli` stays in `keres-cli/`.
  Install the CLI with `cargo install --path keres-cli` or, from crates.io,
  `cargo install keres-cli`.
- Documentation rewritten as a complete reference. The book is organized into
  getting started, guides, and reference chapters, with new pages for the CLI
  reference, recovery and rotation, performance, and troubleshooting. The
  README, `CONTRIBUTING.md`, `SECURITY.md`, and `ROADMAP.md` were rewritten to
  match, and the published crate now excludes repository-only files.

## [0.7.0] - 2026-11-19

### Added

- Append-only encrypted index log. Vault mutations now append authenticated
  `put`/`delete` batches to `d/.index.log` instead of rewriting the whole
  `d/.manifest.enc` snapshot. A batch is keyed from the master and a random
  per-log id, uses a fresh nonce, and binds the log header plus record index
  in its AAD. Loading decodes the snapshot and replays the log; the next save
  compacts into a fresh snapshot after 512 records or 8 MiB. Compaction is
  journaled in `d/.index.compact`, and deep rotation or migration discard any
  log encrypted under the old index.

### Changed

- Vault locking now recovers interrupted journals centrally. Both exclusive
  and shared lock acquisition finish a committed rotation or index compaction
  before the config or index is read, so a crash between a journal write and
  its cleanup cannot make the vault unreadable.
- Index state now carries an authenticated internal generation. The snapshot
  records it, a log must declare the same value as the snapshot it extends,
  and compaction advances it by one. Pre-generation snapshots read as
  generation 0. This makes snapshot/log swaps unambiguous for crash recovery;
  it is not a rollback guarantee without hardware-backed state.
- Opt-in L2 size padding. `Padding::{None, Adaptive, Fixed}` policies round
  file payloads up to a bucket before encryption, using a new envelope
  version 2 with an authenticated fixed-width prelude and a trailer that
  binds the padded length. Vault policy is stored in the authenticated
  index snapshot (`ManifestFile.padding`), so storage attackers cannot
  silently disable it. `Vault::init_with_padding` / `padding` / `set_padding`,
  `encrypt_file_with_padding`, and CLI `--padding` / `padding` expose it.
  `DecryptReader` reads padded containers; `EncryptWriter` stays unpadded.
- Conditional writes and explicit batch commit. `Vault::version()` exposes an
  authenticated index version (generation + record count); `add_if` /
  `replace_if` apply a mutation only when the captured version still matches
  (if-match), and `add_if` also refuses to overwrite an existing entry
  (if-none-match), returning `WriteOutcome`. `Vault::apply_batch` commits
  several adds/replaces/removals in a single index commit. New
  `Error::Conflict` reports a failed precondition.
- Forward key invalidation with `Vault::erase`. The entry is omitted from the
  index and every survivor is re-encrypted under a fresh master key in one
  journaled commit; the vault ends up locked under the new password. This is
  not retroactive crypto-erasure: a copy of the deleted blob captured earlier
  with the old key or config remains decryptable. Ordinary `remove` documents
  the same limitation. CLI `erase` command added. Metadata-leakage matrix
  published in `docs/src/security.md`.
- Per-entry content hashes. The authenticated index records the plaintext
  SHA-256 and size; `verify` and `extract` reject a substituted or stale blob
  even when it authenticates under the same entry ID. Legacy entries without a
  hash are size-checked only.

### Fixed

- `remove` commits the index before deleting blobs, so a failed deletion
  leaves a pruneable orphan instead of an index that points at missing data.
- `apply_batch` is all-or-nothing for the visible index: adds and replaces use
  copy-on-write entry IDs, removals only drop index records, and old blobs are
  deleted after the single commit. A failing operation leaves the prior index
  and contents intact.
- A missing `d/.manifest.enc` is now `InvalidVault` instead of an empty index.
  `init` writes the first snapshot explicitly and refuses to clobber a
  config-less vault that still has a recovery kit.
- Root entry names are single components: `add`, `add_if`, batch adds, and
  `rename` reject names containing `/`. Directory adds and directory renames
  pre-flight every destination before writing anything.
- `erase` no longer removes the entry under the old key before rotating.
  Removal and rotation commit together, so a failed rotation leaves the old
  vault and entry intact.
- `Vault::init` refuses to overwrite a vault directory whose index already
  exists, and reports a clear error when a recovery kit cannot be deleted
  after a successful recovery.
- Rotation journals record old-key blob paths, so recovery can delete them
  even though the old master is no longer available.

## [0.6.0] - 2026-11-19 (never published; folded into 0.7.0)

### Added

- Committed format test vectors with a pinned SHA-256, hidden fuzz entry
  points, a `cargo-fuzz` workspace with a seeded corpus and weekly workflow,
  and Criterion throughput benchmarks.
- `Vault::replace` / `keres replace` updates an existing file entry without a
  remove-then-add window.
- `Vault::prune_orphans` / `keres verify --prune` reclaims ciphertext blobs
  and stale temp files that no manifest record references, refusing to run
  when the manifest is missing.
- `Vault::rename` / `keres rename` renames a top-level file or directory
  without re-encrypting it. Entries now carry a stable 128-bit random ID, and
  blob paths plus container AAD derive from that ID rather than the path.
- `Vault::migrate` / `keres migrate` upgrades a 0.5.0 (manifest v2) vault in
  place: every entry is re-encrypted under a fresh stable ID, the v3 manifest
  is committed atomically, and legacy path-addressed blobs are removed. The
  master key is unchanged (this is not key rotation), and a failure before the
  commit leaves the legacy vault readable.
- Printable recovery kits: `Vault::create_recovery_kit` / `keres recovery
  create` writes a second wrapping of the master key to `vault.recovery`,
  protected by a random 160-bit Crockford Base32 code with a checksum.
  `Vault::recover` / `keres recovery use` recreates a lost or corrupt
  `vault.config`, validates the key against the encrypted index, resets the
  password, and consumes the kit.
- LUKS-style keyslots: `vault.config` v3 stores a table of independent
  passphrase wrappings of the same master key. `Vault::add_keyslot` /
  `Vault::remove_keyslot` and `keres keyslot add|remove|list` add or revoke a
  passphrase; `change_password` re-wraps only the matching slot. Version 2
  configs are read and upgraded on the next key-changing operation.
- Opt-in deep rotation: `Vault::rotate` / `keres rotate` generates a fresh
  master key, streams every entry through re-encryption, and rewrites the
  index. The new config has one keyslot under the new password, so extra
  keyslots and any recovery kit are invalidated. A `vault.rotate` journal
  lets the next open finish or roll back an interrupted run.
- Streaming API: `keres::streaming` provides `EncryptWriter` / `DecryptReader`
  `io::Write` / `io::Read` adapters plus `encrypt_stream` / `decrypt_stream`.
  `StreamOptions` supports a cumulative-byte progress callback and an
  `AtomicBool` cancellation flag; cancellation reports the new
  `Error::Cancelled`. Output is format-compatible with `encrypt_file` and
  `decrypt_file`.
- CLI password sources: `--password-file` and `--password-stdin`, with all
  password buffers zeroized. `--force` and an interactive confirmation guard
  destructive operations.
- Tag-driven release workflow: `keres` then `keres-cli` published via
  crates.io Trusted Publishing, cross-platform `keres` binary archives with
  SHA-256 checksums and build-provenance attestations, and a GitHub Release.

### Changed

- The vault manifest schema is now version 3. Each entry records a non-empty
  random ID; version 2 manifests now return `Error::MigrationRequired`
  (version 3 manifests with a missing ID are still `InvalidVault`). Blobs are
  named from the ID, so entry paths are no longer part of the on-disk layout
  or the AAD.
- `vault.config` is now version 3: a slot table instead of a single wrapped
  key. Version 2 configs still unlock and are rewritten as version 3 on the
  next key-changing operation. `Vault::change_password` now re-wraps only the
  slot that matched and leaves a locked vault locked. `Vault::recover` writes
  a fresh single-slot config, dropping any additional keyslots.
- `unlock` now takes a shared advisory lock, so it cannot read the config in
  the middle of a concurrent password change. When a rotation journal exists,
  `unlock`, `keyslots`, `verify`, and the config-changing operations take the
  exclusive lock first and finish the journal.
- CI now runs doctests explicitly and gates advisories, licenses, and sources
  with `cargo-deny`; Dependabot keeps the workflow actions current.
- Minimum supported Rust version is now 1.85, matching the current
  dependency graph (`clap`, `rpassword`, `zeroize`, `base64ct`).

### Fixed

- Adding a directory tree failed on Windows with `InvalidEntryName` because
  vault-relative names were built with the platform separator. Manifest names
  now always use `/`, independent of the host filesystem.
- `change-password` no longer reuses a `--password-file` or `KERES_PASSWORD`
  value for the new password. The new secret is prompted separately, so those
  sources can be used without a terminal conflict.

### Upgrade note

- Vaults written by 0.5.0 use manifest v2 and are rejected by the 0.6.0
  reader. Back up the vault directory, then run `keres migrate <vault>`
  (or `Vault::migrate`). The password is unchanged and the legacy blobs are
  removed after the v3 manifest is committed. Migration is one-way; keep the
  backup until you have verified the upgraded vault.

## [0.5.0] - 2026-11-10

### Added

- Monorepo workspace containing `keres`, `keres-cli`, and the
  documentation book.
- Root `CONTRIBUTING.md`, `SECURITY.md`, `ROADMAP.md`, and `CHANGELOG.md`.
- Workspace-level CI for tests, linting, rustdoc, package dry-runs, and the
  mdBook build, with Windows and macOS test jobs.
- Advisory vault locking (`vault.lock`): writers take an exclusive lock,
  readers a shared lock, and concurrent access fails fast with
  `Error::VaultBusy` instead of racing on the manifest.

### Changed

- Renamed the project from Krypton to Keres:
  - library crate and Rust import path: `keres`
  - CLI package: `keres-cli`
  - binary: `keres`
  - environment variables: `KERES_HOME`, `KERES_PASSWORD`
  - default single-file extension: `.krs`
- Only `KERES\0\0\0` containers are accepted. Every other format, including
  pre-rename Krypton containers and pre-0.4 formats, returns
  `Error::IncompatibleFormat`. Use the release that wrote the data to
  extract and migrate it.
- Atomic replacement now uses `rename` directly on Windows as well, removing
  the non-atomic delete-then-rename fallback.
- `keres` now lives at `crates/keres`.
- `keres-cli` now depends on the local library via a path dependency.
- Release profile is defined once at the workspace root.

### Security

- Temp files are now created with `O_CREAT | O_EXCL` and, on Unix, mode
  `0600` at creation time. Previously the file was created with the umask
  default (typically `0644`) and only then `chmod`ed, and `File::create`
  would follow a planted symlink. This affects single-file
  encryption/decryption, vault blob writes, and vault extraction; decrypted
  plaintext is no longer briefly world-readable, and a pre-created temp path
  now fails the operation instead of being written through.
- Directories created by the library now use mode `0700` at creation time
  rather than being chmod'ed afterwards.

## [0.4.2] - 2026-08-26

### Changed

- Renamed the crates.io package to `krypton-core` while keeping the library
  name `krypton` for API compatibility.
- Updated repository metadata.

## [0.4.1] - 2026-08-24

### Changed

- Version bump and lockfile update after the 0.4.0 release.

## [0.4.0] - 2026-08-23

### Added

- Universal container format shared by `.krf` files, vault blobs, and
  manifests.
- Argon2id password derivation with per-container KDF parameters.
- Per-object HKDF subkeys, counter nonces, and AAD binding for every record.
- Vault integrity verification (`Vault::verify`).
- Crash-safe atomic writes for configs, manifests, and outputs.

### Changed

- Pre-0.4 formats are retired; old files are rejected.

[0.9.2]: https://github.com/Keres-rs/keres/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/Keres-rs/keres/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/Keres-rs/keres/compare/v0.8.3...v0.9.0
[0.7.1]: https://github.com/Keres-rs/keres/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/Keres-rs/keres/compare/v0.5.0...v0.7.0
[0.5.0]: https://github.com/Keres-rs/keres/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/Keres-rs/keres/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/Keres-rs/keres/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Keres-rs/keres/releases/tag/v0.4.0
