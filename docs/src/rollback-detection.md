# Rollback detection

> Status: **design note, not implemented.** This page records the threat, the
> options considered, and a proposed opt-in design. Nothing here is a current
> security guarantee.

## The gap

An attacker with write access to a vault directory can replace it with an
older, internally valid copy: the same `vault.config`, a snapshot and log that
were once committed, and the blobs those records reference. Every AEAD tag,
size check, and content hash still verifies. The vault is authentic but stale,
and deleting newer entries or restoring a revoked password becomes invisible.

Keres already authenticates a monotonic `generation` in each snapshot and binds
the log header to it. That makes an *in-place* swap of one snapshot for another
unambiguous, but it cannot help when the attacker rolls back the generation
together with the rest of the directory. Without state outside the attacker's
write scope there is nothing to compare against.

Detection, not prevention, is the realistic goal:

- with a trusted external anchor, Keres can notice that the vault is older than
  the newest state it has seen;
- without one, a rollback is indistinguishable from restoring a backup, which
  is a legitimate operation.

## Proposed design

An optional, per-vault **rollback anchor** stored outside the vault directory.
Likely locations, in order of strength:

1. a hardware monotonic counter or TPM NV index;
2. the OS keychain / credential store;
3. a path the embedding application controls, ideally on different media with
   different permissions from the vault.

The anchor holds only public metadata:

```text
vault_id       128-bit random identifier, fixed at init
generation     authenticated snapshot generation
records        number of log records on top of that snapshot
log_id         identifier of the current log, if any
mac            HMAC-SHA-256 over the fields above
```

The MAC key is derived from the vault master:
`HKDF(master, "keres-rollback-anchor-v1")`. The anchor never contains the
master, a password, or plaintext entry data. It is written with the same
atomic temp + `sync_all` + `rename` + `sync_dir` discipline as the vault
metadata and restricted to the owner.

Ordering of an ordinary commit:

1. append the log record and make it durable (the group-commit barrier);
2. update the anchor to the new `(generation, records, log_id)` and make it
   durable;
3. return success.

On open, after the master is unwrapped and the index authenticates:

- if the anchor is absent and the feature was requested, fail closed;
- if the anchor's `vault_id` does not match, fail with a rollback/cross-vault
  error (a copied vault must not silently adopt another anchor);
- if the on-disk `(generation, records)` is **older** than the anchor's tuple,
  fail with a new `Error::RollbackDetected` variant;
- if it is newer, the previous process crashed between commit and anchor
  update. Accept the state and refresh the anchor;
- if it is equal but `log_id` differs, the log was replaced without an anchor
  update; fail closed.

Comparing `(generation, records)` lexicographically covers both snapshot
compaction (generation advances) and ordinary appends (record count advances).
A rollback to an earlier snapshot necessarily lowers the tuple. Record count
alone is not enough because compaction resets it.

## Failure modes

- **Anchor is also writable by the attacker.** Detection fails. The design is
  only as strong as the anchor's isolation.
- **Anchor is lost or corrupted.** Operators must choose between fail-closed
  (safest, but a lost keychain entry bricks the vault until an explicit
  recovery command) and a warning + re-anchor. The default should be
  fail-closed for vaults that opted in.
- **Crash between commit and anchor update.** The vault is newer than the
  anchor; this is accepted and the anchor is refreshed. The reverse ordering
  (anchor first) would let a crash create a false rollback, so it is not used.
- **Rollback of the anchor and the vault together.** Undetectable, by
  definition.
- **Restoring a backup.** A deliberate restore trips the check until the
  operator confirms it with an explicit `re-anchor` operation. The confirmation
  must be authenticated with the master key (unlock first) and logged.

## What it does not do

- It does not prevent rollback; it only detects a state older than the anchor.
- It does not hide *which* version was restored, and it does not detect
  rollback within a state that never updated the anchor (for example, a vault
  used only on a machine that cannot reach the anchor).
- It is not a replacement for backups, audit logs, or the
  [erasure](./operations.md) semantics of `keres erase`.
- It cannot detect an attacker who can also write the anchor.

## API and format impact

- `VaultOptions::rollback_anchor(path)` opt-in, plus a `rollback: RollbackPolicy`
  (`Off`, `RequireAnchor`, `WarnOnly`) for recovery workflows.
- A new non-exhaustive `Error::RollbackDetected { .. }` that carries no
  attacker-controlled detail beyond a redacted version hint.
- No change to the container or manifest format: `vault_id` and the anchor
  tuple live in the authenticated snapshot (or are derived from it) and in the
  external file. A future format freeze must include `vault_id` if this ships.
- `keres verify --anchor <path>` to check an offline copy before restoring it.

## Testing plan

- Restore an older directory copy and assert open fails once the anchor is
  newer.
- Crash between commit and anchor update; assert the next open accepts and
  refreshes.
- Missing anchor under `RequireAnchor`; corrupt anchor; wrong `vault_id`.
- Concurrent writers: the anchor update must be serialized under the same
  commit discipline as the log, including the group-commit barrier.
- Rotation and migration must update the anchor in the same transaction; a
  crash before the anchor update must converge on the new tuple.
- Property test: for any sequence of commits and copies, the anchor only ever
  moves forward.

## Recommendation

Keep this out of 0.9.0. It needs an external-state UX (where to put the anchor,
what happens when it is lost), a new error surface, and a reviewed ordering
argument. The detection benefit is real for the common "attacker can write the
vault directory but not the OS keychain" case, but it is easy to overstate:
without an anchor outside the attacker's reach, Keres cannot tell a rollback
from a restore.
