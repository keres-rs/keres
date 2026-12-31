//! Group commit for the append-only index log.
//!
//! Each mutation appends one record to `d/.index.log` under the exclusive
//! vault lock, then releases the lock and waits for the record to become
//! durable. The wait is coordinated per vault directory: whichever waiter
//! reaches the coordinator first takes the exclusive lock back, fsyncs the
//! log once for every record appended since the previous barrier, and wakes
//! the whole group.
//!
//! A single `sync_data` therefore covers every record that was written while
//! an earlier batch was still being flushed. Because a log is a single file,
//! a durable record implies every earlier record in the same log is durable
//! too: one fsync flushes the complete prefix. Writers that do not find a
//! batch still pay exactly one fsync, so the mechanism never weakens
//! durability; it only shares the cost.
//!
//! # Lock order
//!
//! Callers hold the exclusive [`VaultLock`] while appending (ensuring record
//! indexes are assigned in file order) and release it before waiting. The
//! waiter takes the lock again to fsync. Compaction, rotation, and migration
//! hold the lock throughout and call [`flush_locked`] before replacing or
//! deleting the log, so a pending record can never be dropped by a snapshot
//! swap that did not include it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};

use crate::crypto::Key;
use crate::error::{Error, Result};
use crate::vault::index_log::{self, AnchorTarget};
use crate::vault::lock::VaultLock;

/// A registered append that has been written but not necessarily fsynced.
pub(crate) struct Ticket {
    state: Arc<State>,
    vault_dir: PathBuf,
    epoch: u64,
}

#[derive(Default)]
struct State {
    inner: Mutex<Inner>,
    ready: Condvar,
}

#[derive(Default)]
struct Inner {
    /// Epoch of the most recently registered append.
    next_epoch: u64,
    /// Every epoch up to and including this one is durable.
    completed_epoch: u64,
    /// Whether a waiter is currently performing the group fsync.
    syncing: bool,
    /// Sticky I/O error from a failed barrier. Shared only by tickets for
    /// this `State`; because the registry holds a `Weak` reference, a fresh
    /// operation after all in-flight peers have dropped starts a new state.
    failed: Option<String>,
    /// Latest rollback-anchor target registered with the log record.
    pending_anchor: Option<(u64, Key, AnchorTarget)>,
}

impl Ticket {
    /// Blocks until this record is durable, sharing one fsync with the group.
    pub(crate) fn wait(self) -> Result<()> {
        let mut inner = guard(&self.state.inner);
        loop {
            if let Some(message) = inner.failed.clone() {
                return Err(commit_failed(&message));
            }
            if inner.completed_epoch >= self.epoch {
                return Ok(());
            }
            if !inner.syncing {
                inner.syncing = true;
                drop(inner);

                // Give a writer that has just appended a chance to register
                // before the barrier, so its record joins this fsync.
                std::thread::yield_now();
                let lock = match VaultLock::exclusive_blocking(&self.vault_dir) {
                    Ok(lock) => lock,
                    Err(e) => {
                        let mut inner = guard(&self.state.inner);
                        inner.syncing = false;
                        inner.failed = Some(e.to_string());
                        self.state.ready.notify_all();
                        return Err(e);
                    }
                };

                inner = guard(&self.state.inner);
                if let Some(message) = inner.failed.clone() {
                    inner.syncing = false;
                    self.state.ready.notify_all();
                    return Err(commit_failed(&message));
                }
                if inner.completed_epoch >= self.epoch {
                    inner.syncing = false;
                    self.state.ready.notify_all();
                    return Ok(());
                }
                // The lock guarantees no append is in flight, so every
                // registered epoch is fully written to this log.
                let target = inner.next_epoch;
                let anchor = take_pending_anchor(&mut inner, target);
                drop(inner);

                let result = index_log::sync_log(&self.vault_dir).and_then(|()| {
                    // The record is durable now; advance the rollback anchor
                    // before releasing the lock so a rollback cannot hide the
                    // acknowledged commit.
                    persist_anchor(&self.vault_dir, anchor)
                });
                drop(lock);

                inner = guard(&self.state.inner);
                inner.syncing = false;
                match result {
                    Ok(()) => inner.completed_epoch = inner.completed_epoch.max(target),
                    Err(e) => inner.failed = Some(e.to_string()),
                }
                self.state.ready.notify_all();
                continue;
            }
            inner = self
                .state
                .ready
                .wait(inner)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// Registers a record that has just been written to the log.
pub(crate) fn register(vault_dir: &Path, master: &Key, anchor: Option<AnchorTarget>) -> Ticket {
    let state = state_for(vault_dir);
    let epoch = {
        let mut inner = guard(&state.inner);
        inner.next_epoch += 1;
        let epoch = inner.next_epoch;
        if let Some(anchor) = anchor {
            inner.pending_anchor = Some((epoch, master.clone(), anchor));
        }
        epoch
    };
    Ticket {
        state,
        vault_dir: canonical(vault_dir),
        epoch,
    }
}

/// Makes every record appended so far durable before the caller replaces or
/// removes the log, and advances the rollback anchor for them.
///
/// Callers must hold the exclusive vault lock, which prevents new appends from
/// registering while this runs. Returns immediately when this process has no
/// pending records.
pub(crate) fn flush_locked(vault_dir: &Path) -> Result<()> {
    let Some(state) = lookup(vault_dir) else {
        return Ok(());
    };

    let mut inner = guard(&state.inner);
    if let Some(message) = inner.failed.clone() {
        return Err(commit_failed(&message));
    }
    let target = inner.next_epoch;
    if target <= inner.completed_epoch {
        return Ok(());
    }
    let anchor = take_pending_anchor(&mut inner, target);
    drop(inner);

    let result = index_log::sync_log(vault_dir).and_then(|()| persist_anchor(vault_dir, anchor));

    let mut inner = guard(&state.inner);
    match &result {
        Ok(()) => inner.completed_epoch = inner.completed_epoch.max(target),
        Err(e) => inner.failed = Some(e.to_string()),
    }
    state.ready.notify_all();
    result
}

/// Takes the newest pending anchor target covered by `target`, releasing the
/// cloned master key from global state once the barrier handles it.
fn take_pending_anchor(inner: &mut Inner, target: u64) -> Option<(Key, AnchorTarget)> {
    if inner
        .pending_anchor
        .as_ref()
        .is_some_and(|(epoch, _, _)| *epoch <= target)
    {
        inner
            .pending_anchor
            .take()
            .map(|(_, master, target)| (master, target))
    } else {
        None
    }
}

fn persist_anchor(vault_dir: &Path, anchor: Option<(Key, AnchorTarget)>) -> Result<()> {
    match anchor {
        Some((master, target)) => index_log::write_anchor_monotonic(vault_dir, &master, &target),
        None => Ok(()),
    }
}

fn commit_failed(message: &str) -> Error {
    Error::Operation(format!(
        "index commit failed: {message}; the mutation may have applied — retry after concurrent writers finish"
    ))
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn canonical(vault_dir: &Path) -> PathBuf {
    std::fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf())
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Weak<State>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Weak<State>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lookup(vault_dir: &Path) -> Option<Arc<State>> {
    let key = canonical(vault_dir);
    let map = guard(registry());
    map.get(&key).and_then(Weak::upgrade)
}

fn state_for(vault_dir: &Path) -> Arc<State> {
    let key = canonical(vault_dir);
    let mut map = guard(registry());
    if let Some(state) = map.get(&key).and_then(Weak::upgrade) {
        return state;
    }
    // Expired states are dropped here. A failed barrier therefore poisons
    // only tickets that were live together; a later operation starts clean.
    map.retain(|_, weak| weak.strong_count() > 0);
    let state = Arc::new(State::default());
    map.insert(key, Arc::downgrade(&state));
    state
}
