# Timing and count hardening

> Status: **design note, not implemented.** Access-pattern hiding is explicitly
> out of scope; this page explores optional, off-by-default measures that make
> *when* and *how many* mutations slightly less precise.

## What is observable

The index log is append-only. A local observer (or a backup/sync service that
captures the directory) can see:

- the number and size of records;
- the time each record and snapshot was written;
- when the log compacts and how large it was before compaction;
- which blob files were touched, by name and mtime.

The first two are not hidden by encryption. Group commit already coalesces
concurrent `sync_data` calls, so the number of *fsync events* no longer equals
the number of mutations. It does not change the number of log records.

## Count bucketing

The goal is to make the on-disk record count reveal only a bucket, not the
exact number of user operations.

One option is to append authenticated **padding records** that replay as
no-ops. The payload is encrypted like any other record, so an attacker without
the log key cannot tell a padding record from a real one; they only see the
count.

- After a commit, append `Noop` records until the total is a multiple of the
  bucket size, or until a randomized target inside the next bucket is reached.
- Use a logarithmic or geometric policy (for example, pad to the next power of
  two, or to the nearest 8/16) with a random offset so the boundary is not
  predictable.
- Bound the overhead: never append more than a fixed number of padding
  records per commit, and let compaction absorb them.

Trade-offs:

- A padding record is a full AEAD record and a replay step; it costs space and
  read time.
- Conditional writes compare the authenticated record count. Padding records
  advance the count, so an unrelated `add_if`/`replace_if` can conflict even
  though the index content did not change. Spurious conflicts are safe
  (optimistic concurrency), but they are a visible behavior change; the
  version token could instead count only non-padding records, at the cost of
  no longer being a monotone index of on-disk state.
- The compaction threshold counts records. Padding records must not trigger a
  compaction storm; the threshold should count only real records, or the
  bucket size must be small relative to it.
- Padding must be generated with the same authenticated framing and random
  nonces; it must never be a raw zero page an attacker could strip without
  detection.

## Size bucketing

Record sizes already depend on the encrypted metadata. For a vault with many
small entries, the log record size leaks roughly how much metadata changed.
Padding each record to a size bucket (for example, the next KiB or the next
power of two) reduces that. It also increases log growth and compaction
frequency, so it should share the same bucket and cap policy as count padding.
The authenticated `len` field already rejects a record whose framing does not
match its ciphertext; padding is inside the ciphertext, not a change to the
framing.

## Timing jitter

An observer correlating an external event (a UI action, a network request)
with a disk write can infer which entry was changed even without names.

A simple mitigation is a random delay before the durability barrier:

- sample a delay from a distribution with a bounded maximum (for example,
  uniform 0–20 ms) and sleep before the fsync;
- the operation still returns only after the fsync, so the write time is
  blurred but the caller pays the latency;
- disable it for reads, or apply it only to writes, to avoid hurting the
  common path;
- make the distribution and maximum configurable, and document that jitter
  raises the cost of correlation rather than hiding it.

Limits:

- Averaging many observations defeats a bounded delay; a high-traffic vault
  leaks the pattern anyway.
- The filesystem, SSD, backup agent, and power monitor have their own
  timestamps.
- Sleeping does not help if the attacker can observe the operation's start and
  end (for example, a remote API call), because the end time still changes.
- Jitter must not be applied while holding the vault lock; otherwise it
  serializes writers and turns a privacy knob into a throughput collapse.

## Interaction with group commit

Group commit already batches fsyncs, so timing jitter should be applied to the
*barrier*, not to every writer. A single randomized delay per group is cheaper
and does not multiply latency. A padding record should be appended under the
same lock as the commit and made durable by the same barrier, so it cannot be
distinguished by a separate fsync.

## What this does not do

- It is not ORAM. It does not hide which blob was accessed, the total vault
  size, or long-term activity levels.
- It does not protect against an attacker who can read the log key or watch
  memory.
- It does not make a single operation indistinguishable; it makes the
  distribution coarser.

## Testing and evaluation

- Replay must authenticate and apply padding records exactly like ordinary
  ones; a stripped or reordered padding record is a normal authentication or
  ordering failure.
- Version-token semantics need a decision and a test: either padding advances
  the token (spurious conflicts) or it does not (the token is no longer the
  on-disk count). Whichever is chosen must be documented.
- Benchmark the log growth, compaction frequency, and latency with padding on
  and off.
- Simulate correlation attacks on a trace of write timestamps to quantify the
  benefit; if the improvement is not measurable, do not ship the complexity.

## Recommendation

Treat both measures as optional hardening, not as a default. Count bucketing is
the more durable improvement because it changes what is stored; timing jitter
is easy to add but easy to defeat. Neither should delay 0.9.0, and neither may
weaken the authenticated record format.
