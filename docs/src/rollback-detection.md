# Rollback detection

> Status: **partially implemented.** Every v5 vault carries an authenticated
> in-vault rollback anchor that detects log deletion, log substitution, and
> truncation of committed records. Detecting a coherent rollback of the whole
> vault directory requires an anchor outside the attacker's write scope and
> remains future work.

## The gap

An attacker with write access to a vault directory could otherwise remove
`d/.index.log`, truncate its committed tail, or replace an index state with an
older internally valid copy while leaving every AEAD tag, size check, and
content hash intact. The vault would be authentic but stale, silently losing
entries or reverting a revoked credential.

Keres already authenticates a monotonic `generation` in each snapshot and binds
the log header to it. Manifest version 5 adds a random 128-bit `vault_id`, and
`d/.index.anchor` records the committed `(vault_id, generation, records,
log_id)` tuple under an HMAC-SHA256 tag derived from the vault master key.
This detects state changes that leave the anchor ahead of, or inconsistent
with, the recovered index without requiring any state outside the vault.

## Implemented anchor

`d/.index.anchor` is a small bounded JSON file containing only public metadata
plus its MAC:

```text
version         anchor schema version (1)
vault_id        random 128-bit identifier stored in the v5 snapshot
generation      authenticated snapshot generation
records         number of log records on top of that snapshot
log_id          identifier of the active log, or absent before the first write
mac             HMAC-SHA-256 over the fields above
```

The MAC key is derived from the vault master:
`HKDF(master, "keres-rollback-anchor-salt-v1", "keres-rollback-anchor-v1")`.
The anchor never contains the master key, a password, or plaintext entry data.
It is written with the same atomic temp + `sync_all` + `rename` + `sync_dir`
discipline as other vault metadata and restricted to the owner.

Ordering of an ordinary commit:

1. append the log record under the exclusive lock;
2. in the group-commit barrier, `sync_data` the log to make the record durable;
3. atomically write the anchor for the new `(generation, records, log_id)`
   before releasing the lock and acknowledging the commit.

Compaction, rotation, and migration flush pending group commits (including the
anchor update) and advance the anchor before removing their recovery journal.
`init` creates the initial snapshot and matching anchor before committing the
config.

On load, after the snapshot authenticates and the log replays:

- a missing anchor for a v5 snapshot is `Error::RollbackDetected`;
- a mismatched `vault_id`, a tuple older than the anchor, or a different
  `log_id` for the same tuple is `Error::RollbackDetected`;
- a missing `.index.log` when the anchor records one is
  `Error::RollbackDetected` (a fresh vault with no log yet has a matching
  no-log anchor);
- if the replayed state is **newer** than the anchor, a crash happened between
  log durability and the anchor update. The state is accepted and the anchor
  is refreshed;
- if the anchor is corrupt or fails its MAC, loading fails with
  `Authentication`/`InvalidVault`.

Log replay itself is strict about the final record. A short trailing write is
an interrupted append and is ignored (then truncated by the next append), but
a fully-framed final record that fails AEAD is `Authentication` and is never
silently dropped. If that record was committed, the anchor also records it;
replacing it by an older committed prefix is `RollbackDetected`.

Legacy v3/v4 snapshots lack a `vault_id` and are migrated to v5 (with an
anchor) on their next write.

## Remaining limits

- **Whole-directory rollback.** The anchor lives inside the vault directory.
  An attacker who restores an older coherent snapshot, log, and anchor together
  recreates a state that is internally consistent and undetectable. The same
  is true for a legitimate backup restore.
- **Anchor loss or tampering.** Loss or corruption fails closed for v5 vaults;
  there is no bypass or automatic re-anchor command yet.
- **Crash window.** A crash after the log is durable but before the anchor is
  updated leaves the log newer than the anchor. This is indistinguishable from
  a newer committed state and is accepted and re-anchored on load. The reverse
  ordering (anchor before log durability) is never used because it would turn
  a crash into a false rollback.
- **Uncommitted tail.** A short trailing write from a crash is ignored by
  design. A committed record is protected by the anchor.

## External anchor (future work)

To detect coherent whole-directory rollback, the same tuple can later be
mirrored outside the vault directory in a hardware monotonic counter/TPM NV
index, the OS keychain, or an application-controlled path on separate media.
Without state outside the attacker's write scope, Keres cannot tell a rollback
from restoring a backup, so any future external-anchor API must make the
fail-closed/re-anchor policy explicit.

## Testing

The test suite covers:

- a full-sized final record that fails AEAD is rejected and not truncated;
- deleting the log after a commit or compaction returns `RollbackDetected`;
- restoring an older snapshot/log pair while keeping the newer anchor returns
  `RollbackDetected`;
- replacing the log id for the same record count is detected;
- a newer log with a stale anchor is accepted and refreshes the anchor;
- missing or tampered anchors fail closed;
- crash-injection at every checkpoint, including anchor writes, during init,
  commits, compaction, rotation, recovery, and migration.
