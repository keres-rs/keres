# Crash safety

Keres is written to one invariant:

> A crash may lose the **current** operation, never corrupt **previous** state.

The test suite does not take this on faith. `tests/crash.rs` kills the process
at every durable checkpoint of a mutation, then reopens the vault and checks
that the index authenticates, every referenced blob verifies, and unrelated
data is unchanged.

## Why a real process death

Injecting an `Err` from a filesystem call is not a crash. Error paths run
cleanup code: temp files are removed, journals may be deleted, destructors
zeroize keys. A power loss does none of that.

The harness therefore runs the mutation in a child process and calls
`std::process::abort()` at the selected checkpoint. No unwinding, no `Drop`, no
cleanup — the on-disk state is exactly what a power cut at that instruction
would leave behind. The parent then treats the directory as a fresh user would.

## How it works

A `fault-injection` feature adds an empty inlined `faults::hit()` call after
each step that changes durable state. Production builds pay only that no-op.

The checkpoints cover:

- creating, writing, syncing, and renaming an atomic temp file, plus the
  parent-directory sync;
- writing the initialization marker, initial snapshot, rollback anchor, and
  config commit;
- writing entry blobs and directory placeholders;
- truncating a torn log tail, appending a new record (`write_all`,
  `sync_data`), and advancing the rollback anchor;
- staging, committing, and cleaning up a compaction;
- the rotation journal, manifest swap, config replacement, and log reset;
- deleting blobs after a committed removal;
- streaming extraction and single-file output renames.

The harness measures the total checkpoint count for an operation, then replays
the same operation once per checkpoint with an abort at that step. Each run
starts from a byte-identical copy of the prepared vault.

Run it locally with:

```sh
cargo test --features fault-injection --test crash
```

CI runs the same command as the `Crash-injection matrix` job on Linux,
Windows, and macOS. The scenario table is identical on every platform: the
harness only uses public API calls plus process spawning, copying, and
`abort`, all of which are portable.

## Scenarios

| Scenario | Pre-state | Mutation | Invariant checked after every crash point |
|---|---|---|---|
| `init` | empty directory | initialize a new vault | replay `init` when no config was committed and unlock when it was; marker is cleaned up and the empty index verifies |
| `add` | `keep.txt` | add `new.txt` | `keep.txt` readable; index verifies; `new.txt` either fully present or absent |
| `replace` | `keep.txt`, `target.txt` | replace `target.txt` | old or new contents, never a mix; `keep.txt` unchanged |
| `remove` | `keep.txt`, `target.txt` | remove `target.txt` | index never references a deleted blob; `keep.txt` unchanged |
| `rename` | `keep.txt`, `old.txt` | rename to `new.txt` | exactly one live name; both index states verify |
| `batch` | `keep.txt`, `a.txt`, `b.txt` | add + replace + remove in one commit | commit is all-or-nothing |
| `dir_add` | `keep.txt` | add a two-level tree | tree is fully present or absent; no dangling index records |
| `set_padding` | `keep.txt` | policy change (forces compaction) | snapshot/log pair is consistent; interrupted compaction recovers |
| `rotate` | `keep.txt`, `target.txt`, a second keyslot, a recovery kit | deep rotation to a new password | one password opens the vault; every entry verifies; kit and journal reach a consistent state |
| `recover` | `keep.txt`, `target.txt`, a recovery kit | reset the password with the code | data verifies under the old or the recovered password; the kit is consumed only after the config commit |
| `migrate` | legacy manifest v2 with `keep.txt`, `target.txt` | v2 → current upgrade | if the cut-over was not reached, re-running `migrate` preserves the contents; no mixed index |
| `add`/`replace`/`remove`/`rename` | — | — | every referenced entry is extracted and compared with its authenticated size and hash |

Verification uses the public API only: `Vault::unlock`, `Vault::verify`,
`Vault::list`, and `Vault::extract_to_writer`. A failure therefore means a real
user-visible inconsistency, not an internal assertion.

## What it proves, and what it does not

Covered:

- every single-step crash in the listed mutation paths, including crashes
  between two renames and between a commit and its cleanup;
- retrying `init` after a crash before the config commit, re-running a
  migration that crashed before its cut-over, and finishing an interrupted
  rotation or recovery transition;
- recovery of interrupted compaction and rotation journals on the next open;
- torn final log records: short trailing bytes are ignored and the next append
  truncates them, while a full-sized record that fails AEAD is an error;
- rollback-anchor ordering: a record can be newer than the anchor after a
  crash, and is accepted and re-anchored on load;
- the copy-on-write rule for replaces and the commit-before-delete rule for
  removals.
- directory-sync failures on Unix are reported except where the filesystem
  reports directory fsync unsupported; the failure may occur after the rename.

Not covered by this harness:

- **Filesystem or device reordering.** The model assumes `sync_all`,
  `sync_data`, and directory `sync` order writes as documented. A buggy
  filesystem or a lying device can still lose data.
- **Concurrent writers.** The vault uses an advisory lock; the matrix exercises
  a single writer that dies. Multi-process interleavings are a separate
  concern.
- **Filesystem-specific durability details.** CI runs the matrix on Linux,
  Windows, and macOS, so the platform rename and lock code is exercised under
  real process death. The harness cannot prove that a particular filesystem
  honors `sync_data`/`sync_all` as documented, and it does not force
  `F_FULLFSYNC` on macOS; a lying device remains out of scope.
- **Key material in memory.** `abort()` does not scrub process memory; memory
  hygiene is covered by `zeroize` and code review, not by this harness.

These gaps are listed in the [security model](./security.md) and the
[roadmap](./roadmap.md) rather than papered over.

## Extending the matrix

Add a scenario to `setup` and `run_op` in `tests/crash.rs`, then add a test
that calls `crash_matrix("<name>")`. If a new write path is added, place a
`faults::hit()` call between each pair of durable operations; the harness
automatically includes it in the next run.
