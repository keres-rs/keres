//! Lazy [`std::io::Read`] handle for a vault entry.
//!
//! Extraction to a writer is the simplest way to consume an entry, but it
//! forces the caller to provide a sink up front. Applications that wrap a
//! vault entry in a parser, a hash, or a network response often want the
//! opposite shape: a reader they pull from on demand.
//!
//! [`EntryReader`] runs the authenticated read on a helper thread and exposes
//! the plaintext through a bounded channel. Only a few chunks are buffered, so
//! a reader that is dropped early stops the producer instead of decrypting the
//! rest of a large entry. The container is authenticated chunk by chunk; the
//! final size and content hash are checked once the end of the stream is
//! reached, so a truncated or substituted blob reports an error on the read
//! that would have returned EOF.

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::mpsc;

use zeroize::Zeroizing;

use crate::crypto::Key;
use crate::error::{Error, Result};
use crate::vault::file_ops as blobs;
use crate::vault::lock::VaultLock;
use crate::vault::manifest::EntryMetadata;

/// Number of decrypted chunks buffered ahead of the consumer.
const BUFFERED_CHUNKS: usize = 4;

/// An authenticated, streaming reader for one vault entry.
///
/// Created by [`crate::Vault::open_reader`]. The handle holds a shared vault
/// lock for its lifetime, so a concurrent writer cannot remove the entry while
/// it is being read. Dropping the reader early disconnects the producer.
pub struct EntryReader {
    rx: Option<mpsc::Receiver<io::Result<Zeroizing<Vec<u8>>>>>,
    handle: Option<std::thread::JoinHandle<()>>,
    chunk: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl EntryReader {
    pub(crate) fn open(
        vault_dir: PathBuf,
        lock: VaultLock,
        master: Key,
        meta: EntryMetadata,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::sync_channel(BUFFERED_CHUNKS);
        let handle = std::thread::Builder::new()
            .name("keres-entry-reader".into())
            .spawn(move || {
                // Keep the shared lock alive until the producer is done.
                let _lock = lock;
                let result = blobs::read_entry_checked(&vault_dir, &master, &meta, |chunk| {
                    tx.send(Ok(Zeroizing::new(chunk.to_vec()))).map_err(|_| {
                        Error::Operation(
                            "entry reader was dropped before the entry was fully read".into(),
                        )
                    })
                });
                if let Err(e) = result {
                    // Surface hash/size/tag failures after the chunks that were
                    // already yielded, instead of reporting a clean EOF.
                    let _ = tx.send(Err(io::Error::other(e)));
                }
            })
            .map_err(Error::Io)?;

        Ok(Self {
            rx: Some(rx),
            handle: Some(handle),
            chunk: Zeroizing::new(Vec::new()),
            pos: 0,
        })
    }
}

impl Read for EntryReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.chunk.len() {
            let Some(rx) = self.rx.as_ref() else {
                return Ok(0);
            };
            match rx.recv() {
                Ok(Ok(next)) => {
                    self.chunk = next;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }

        let n = out.len().min(self.chunk.len() - self.pos);
        out[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Drop for EntryReader {
    fn drop(&mut self) {
        // Disconnect first: a producer blocked on a full channel must be able
        // to observe the closed receiver and stop decrypting.
        self.rx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
