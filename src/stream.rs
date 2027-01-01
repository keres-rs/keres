//! Chunked, memory-bounded encryption stream engine.
//!
//! The record layout shared by all containers:
//!
//! ```text
//! [data chunk 0] [data chunk 1] ... [data chunk N-1] [end marker] [trailer]
//! ```
//!
//! Each record on disk is `[length: u32 LE][ciphertext || GCM tag]`.
//!
//! # Nonce strategy
//!
//! Chunk `i` is encrypted under an object-specific subkey with the
//! deterministic nonce `[0x00 ×4 || i: u64 BE]`. Counter nonces eliminate
//! the random-nonce birthday collision risk when many chunks share one key,
//! and embedding the index makes reordering detectable.
//!
//! The trailer uses the reserved all-`0xFF` nonce, which data chunks can
//! never produce; see [`crate::container`] for the trailer itself.
//!
//! # Tamper resistance
//!
//! * Chunk index is bound via nonce **and** AAD (`context || index`).
//! * Record lengths are capped before allocation, so hostile files cannot
//!   trigger huge allocations.

use std::io::{Read, Write};

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Key, TAG_LEN};
use crate::error::{Error, Result};

/// Maximum plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Upper bound accepted for a trailer record (hostile-input guard).
pub(crate) const MAX_TRAILER_LEN: usize = 1024 * 1024;
/// Sanity cap on chunk count (~1 TiB with 64 KiB chunks).
pub(crate) const MAX_CHUNK_COUNT: u32 = 1 << 24;

/// Reserved nonce used exclusively by the trailer record.
pub(crate) const TRAILER_NONCE: crypto::Nonce12 = [0xFFu8; 12];

/// Marks the boundary between the chunk section and the trailer.
///
/// The marker is deliberately unauthenticated: moving or removing it always
/// causes the authenticated trailer's chunk-count/size checks (or the chunk
/// authentication) to fail, so tampering gains nothing.
pub(crate) const CHUNKS_END_MARKER: [u8; 4] = [0u8; 4];

/// Reads one framed record `[len u32 LE][payload]`, enforcing `max`.
pub(crate) fn read_record<R: Read>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    r.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > max {
        return Err(Error::InvalidHeader);
    }
    let mut rec = vec![0u8; len];
    r.read_exact(&mut rec)?;
    Ok(rec)
}

/// Encrypts one buffered chunk and writes `[len u32 LE][ciphertext || tag]`.
///
/// `buf` holds plaintext on entry and ciphertext (plus tag) on return.
pub(crate) fn seal_chunk<W: Write>(
    dst: &mut W,
    key: &Key,
    context: &[u8],
    index: u32,
    buf: &mut Zeroizing<Vec<u8>>,
) -> Result<()> {
    crypto::seal_in_place(&chunk_nonce(index), buf, key, &chunk_aad(context, index))?;
    dst.write_all(&(buf.len() as u32).to_le_bytes())?;
    dst.write_all(buf)?;
    Ok(())
}

/// Reads and authenticates one chunk.
///
/// Returns `None` at the end-of-chunks marker, leaving the stream positioned
/// at the trailer record. Rejects oversized length prefixes before
/// allocation and requires the length to cover a tag and at most
/// [`CHUNK_SIZE`] plaintext bytes.
pub(crate) fn read_chunk<R: Read>(
    src: &mut R,
    key: &Key,
    context: &[u8],
    index: u32,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_bytes = [0u8; 4];
    match src.read_exact(&mut len_bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(Error::InvalidHeader); // missing trailer entirely
        }
        Err(e) => return Err(e.into()),
    }

    if len_bytes == CHUNKS_END_MARKER {
        return Ok(None);
    }

    let len = u32::from_le_bytes(len_bytes) as usize;
    if !(TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&len) {
        return Err(Error::InvalidHeader);
    }

    let mut rec = Zeroizing::new(vec![0u8; len]);
    src.read_exact(rec.as_mut())?;
    crypto::open_in_place(
        &chunk_nonce(index),
        &mut rec,
        key,
        &chunk_aad(context, index),
    )?;
    Ok(Some(rec))
}

/// Maximum number of worker threads used by the chunk pipeline.
const MAX_PIPELINE_WORKERS: usize = 8;

/// Picks a bounded worker count for the current machine.
///
/// The cap keeps per-object memory use predictable; chunks are independent
/// 64 KiB records, so more workers than this rarely help.
fn pipeline_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, MAX_PIPELINE_WORKERS)
}

struct PipelineJob<T> {
    index: u32,
    payload: T,
}

/// Runs a bounded, ordered worker pipeline.
///
/// `produce` yields the payload for chunk `index` (or `None` at end of
/// stream); `worker` transforms it (seals or opens one chunk); `consume` sees
/// transformed chunks strictly in index order. At most `workers * 2` chunks
/// are in flight, so memory stays bounded and independent of object size.
///
/// A worker panic is converted into `Error::Encryption` for that chunk rather
/// than leaving the collector waiting forever.
fn run_ordered<T, R>(
    workers: usize,
    limit: u32,
    limit_error: fn() -> Error,
    mut produce: impl FnMut(u32) -> Result<Option<T>>,
    worker: impl Fn(u32, T) -> Result<R> + Sync,
    mut consume: impl FnMut(R) -> Result<()>,
) -> Result<u32>
where
    T: Send,
    R: Send,
{
    if workers <= 1 {
        let mut count = 0u32;
        while count < limit {
            let Some(payload) = produce(count)? else {
                return Ok(count);
            };
            let out = worker(count, payload)?;
            consume(out)?;
            count += 1;
            if count >= limit {
                return Err(limit_error());
            }
        }
        return Err(limit_error());
    }

    // Two slots per worker hides read/encrypt latency without growing memory
    // with the object size.
    let window = (workers * 2).max(2);

    std::thread::scope(|scope| -> Result<u32> {
        let (result_tx, result_rx) = std::sync::mpsc::channel::<(u32, Result<R>)>();
        let mut senders = Vec::with_capacity(workers);
        let worker = &worker;

        for _ in 0..workers {
            // Each worker gets its own queue; jobs are small and uniform, so
            // round-robin dispatch balances them without a shared lock.
            let (job_tx, job_rx) = std::sync::mpsc::channel::<PipelineJob<T>>();
            senders.push(job_tx);
            let result_tx = result_tx.clone();
            scope.spawn(move || {
                for job in job_rx {
                    let index = job.index;
                    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        worker(index, job.payload)
                    }))
                    .unwrap_or(Err(Error::Encryption));
                    if result_tx.send((index, out)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(result_tx);

        let mut slots: std::collections::VecDeque<Option<Result<R>>> =
            std::collections::VecDeque::with_capacity(window);
        let mut next_index = 0u32;
        let mut next_write = 0u32;
        let mut done = false;

        loop {
            while slots.len() < window && !done && next_index < limit {
                match produce(next_index)? {
                    Some(payload) => {
                        senders[(next_index as usize) % workers]
                            .send(PipelineJob {
                                index: next_index,
                                payload,
                            })
                            .map_err(|_| Error::Encryption)?;
                        slots.push_back(None);
                        next_index += 1;
                    }
                    None => done = true,
                }
            }
            if slots.is_empty() {
                break;
            }
            let (index, result) = result_rx.recv().map_err(|_| Error::Encryption)?;
            let offset = index.wrapping_sub(next_write) as usize;
            if offset >= slots.len() {
                // A worker returned an index outside the live window; this
                // cannot happen with the scheduler above, but never trust it.
                return Err(Error::Encryption);
            }
            slots[offset] = Some(result);
            while matches!(slots.front(), Some(Some(_))) {
                let out = slots
                    .pop_front()
                    .expect("front was checked")
                    .expect("front held a result");
                consume(out?)?;
                next_write += 1;
                if next_write >= limit {
                    return Err(limit_error());
                }
            }
        }
        Ok(next_write)
    })
}

/// Reads one raw plaintext chunk of up to [`CHUNK_SIZE`] bytes.
///
/// Loops until the buffer is full or the source reaches EOF so a reader that
/// returns short reads still produces full-sized chunks whenever more data is
/// available.
fn read_raw_chunk(src: &mut dyn Read) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut filled = 0;
    while filled < CHUNK_SIZE {
        match src.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    if filled == 0 {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

/// Encrypts everything readable from `src` into `dst` as chunk records.
///
/// Returns `(total_plaintext_bytes, chunk_count)`.
pub(crate) fn write_chunks<W: Write>(
    dst: &mut W,
    src: &mut dyn Read,
    key: &Key,
    context: &[u8],
) -> Result<(u64, u32)> {
    write_chunks_impl(dst, src, key, context, pipeline_workers())
}

fn write_chunks_impl<W: Write>(
    dst: &mut W,
    src: &mut dyn Read,
    key: &Key,
    context: &[u8],
    workers: usize,
) -> Result<(u64, u32)> {
    // Prefetch two chunks: a single-chunk object stays on the allocation-free
    // sequential path, while anything larger can use the worker pipeline.
    let Some(first) = read_raw_chunk(src)? else {
        return Ok((0, 0));
    };
    let Some(second) = read_raw_chunk(src)? else {
        let mut buf = first;
        let n = buf.len() as u64;
        seal_chunk(dst, key, context, 0, &mut buf)?;
        return Ok((n, 1));
    };

    let mut prefetched = std::collections::VecDeque::from([first, second]);
    let mut total: u64 = 0;
    let count = run_ordered(
        workers,
        MAX_CHUNK_COUNT,
        || Error::Encryption,
        |_index| {
            if let Some(buf) = prefetched.pop_front() {
                Ok(Some(buf))
            } else {
                read_raw_chunk(src)
            }
        },
        |index, mut buf: Zeroizing<Vec<u8>>| {
            crypto::seal_in_place(
                &chunk_nonce(index),
                &mut buf,
                key,
                &chunk_aad(context, index),
            )?;
            Ok(buf)
        },
        |buf: Zeroizing<Vec<u8>>| {
            dst.write_all(&(buf.len() as u32).to_le_bytes())?;
            dst.write_all(&buf)?;
            total += (buf.len() - TAG_LEN) as u64;
            Ok(())
        },
    )?;
    Ok((total, count))
}

/// Encrypts exactly `padded_len` plaintext bytes from `src`, filling the tail
/// with zeros after the source ends.
///
/// `expected_len` is the caller's authenticated source length. It must equal
/// the number of real bytes read; a file that grew or shrank between `stat`
/// and read fails the operation instead of producing a misleading container.
///
/// Chunk boundaries depend only on `padded_len`, never on `expected_len`: a
/// partially-read final chunk is zero-filled to its full length before it is
/// sealed. Without that property, the last record's length would reveal the
/// exact plaintext size and defeat the bucket.
///
/// Returns `(real_plaintext_bytes, chunk_count)`.
pub(crate) fn write_chunks_padded<W: Write>(
    dst: &mut W,
    src: &mut dyn Read,
    key: &Key,
    context: &[u8],
    expected_len: u64,
    padded_len: u64,
) -> Result<(u64, u32)> {
    write_chunks_padded_impl(
        dst,
        src,
        key,
        context,
        expected_len,
        padded_len,
        pipeline_workers(),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_chunks_padded_impl<W: Write>(
    dst: &mut W,
    src: &mut dyn Read,
    key: &Key,
    context: &[u8],
    expected_len: u64,
    padded_len: u64,
    workers: usize,
) -> Result<(u64, u32)> {
    debug_assert!(padded_len >= expected_len);
    let total_chunks = padded_len.div_ceil(CHUNK_SIZE as u64);

    if workers <= 1 || total_chunks <= 1 {
        return write_chunks_padded_sequential(dst, src, key, context, expected_len, padded_len);
    }

    let mut remaining = padded_len;
    let mut real_total: u64 = 0;
    let mut eof = false;
    let count = run_ordered(
        workers,
        MAX_CHUNK_COUNT,
        || Error::Encryption,
        |_index| {
            if remaining == 0 {
                return Ok(None);
            }
            let want = remaining.min(CHUNK_SIZE as u64) as usize;
            let mut buf = Zeroizing::new(vec![0u8; want]);
            let mut filled = 0usize;
            if !eof {
                while filled < want {
                    let n = match src.read(&mut buf[filled..want]) {
                        Ok(n) => n,
                        Err(e) => return Err(e.into()),
                    };
                    if n == 0 {
                        eof = true;
                        break;
                    }
                    filled += n;
                }
            }
            // After EOF the rest of this chunk (and all later chunks) is
            // padding.
            buf[filled..want].fill(0);
            real_total += filled as u64;
            remaining -= want as u64;
            Ok(Some(buf))
        },
        |index, mut buf: Zeroizing<Vec<u8>>| {
            crypto::seal_in_place(
                &chunk_nonce(index),
                &mut buf,
                key,
                &chunk_aad(context, index),
            )?;
            Ok(buf)
        },
        |buf: Zeroizing<Vec<u8>>| {
            dst.write_all(&(buf.len() as u32).to_le_bytes())?;
            dst.write_all(&buf)?;
            Ok(())
        },
    )?;

    if !eof {
        let mut probe = [0u8; 1];
        if src.read(&mut probe)? != 0 {
            return Err(Error::Operation(
                "input changed while it was being encrypted".into(),
            ));
        }
    }
    if real_total != expected_len {
        return Err(Error::Operation(
            "input changed while it was being encrypted".into(),
        ));
    }
    Ok((real_total, count))
}

fn write_chunks_padded_sequential<W: Write>(
    dst: &mut W,
    src: &mut dyn Read,
    key: &Key,
    context: &[u8],
    expected_len: u64,
    padded_len: u64,
) -> Result<(u64, u32)> {
    debug_assert!(padded_len >= expected_len);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut remaining = padded_len;
    let mut real_total: u64 = 0;
    let mut count: u32 = 0;
    let mut eof = false;

    while remaining > 0 {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        // Reset the buffer to exactly `want` plaintext bytes; the previous
        // iteration left ciphertext behind for efficiency.
        buf.resize(want, 0);
        let mut filled = 0usize;
        if !eof {
            while filled < want {
                let n = match src.read(&mut buf[filled..want]) {
                    Ok(n) => n,
                    Err(e) => {
                        // Source failed mid-stream; scrub whatever was buffered
                        // before reporting.
                        buf.zeroize();
                        return Err(e.into());
                    }
                };
                if n == 0 {
                    eof = true;
                    break;
                }
                filled += n;
            }
        }
        // After EOF the rest of this chunk (and all later chunks) is padding.
        buf[filled..want].fill(0);
        seal_chunk(dst, key, context, count, &mut buf)?;

        real_total += filled as u64;
        remaining -= want as u64;
        count = count.checked_add(1).ok_or(Error::Encryption)?;
        if count >= MAX_CHUNK_COUNT {
            return Err(Error::Encryption);
        }
    }

    if !eof {
        let mut probe = [0u8; 1];
        if src.read(&mut probe)? != 0 {
            return Err(Error::Operation(
                "input changed while it was being encrypted".into(),
            ));
        }
    }

    if real_total != expected_len {
        return Err(Error::Operation(
            "input changed while it was being encrypted".into(),
        ));
    }

    Ok((real_total, count))
}

fn chunk_nonce(index: u32) -> crypto::Nonce12 {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&(u64::from(index)).to_be_bytes());
    n
}

fn chunk_aad(context: &[u8], index: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(context.len() + 8);
    aad.extend_from_slice(context);
    aad.extend_from_slice(&index.to_be_bytes());
    aad
}

/// Reads one framed chunk record without authenticating it.
///
/// Returns `None` at the end-of-chunks marker, leaving the stream positioned
/// at the trailer record.
fn read_chunk_record<R: Read>(src: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_bytes = [0u8; 4];
    match src.read_exact(&mut len_bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(Error::InvalidHeader); // missing trailer entirely
        }
        Err(e) => return Err(e.into()),
    }

    if len_bytes == CHUNKS_END_MARKER {
        return Ok(None);
    }

    let len = u32::from_le_bytes(len_bytes) as usize;
    if !(TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&len) {
        return Err(Error::InvalidHeader);
    }

    let mut rec = Zeroizing::new(vec![0u8; len]);
    src.read_exact(rec.as_mut())?;
    Ok(Some(rec))
}

/// Decrypts and verifies all chunk records, feeding plaintext slices to
/// `sink`. Returns `(total_bytes, chunk_count)`.
///
/// Stops at the end-of-chunks marker; the stream is then positioned at the
/// trailer record for the caller to authenticate.
pub(crate) fn read_chunks<R: Read>(
    src: &mut R,
    key: &Key,
    context: &[u8],
    sink: impl FnMut(&[u8]) -> Result<()>,
) -> Result<(u64, u32)> {
    read_chunks_impl(src, key, context, sink, pipeline_workers())
}

fn read_chunks_impl<R: Read>(
    src: &mut R,
    key: &Key,
    context: &[u8],
    mut sink: impl FnMut(&[u8]) -> Result<()>,
    workers: usize,
) -> Result<(u64, u32)> {
    // As with encryption, keep empty and single-chunk objects on the
    // sequential path.
    let Some(first) = read_chunk_record(src)? else {
        return Ok((0, 0));
    };
    let Some(second) = read_chunk_record(src)? else {
        let mut rec = first;
        crypto::open_in_place(&chunk_nonce(0), &mut rec, key, &chunk_aad(context, 0))?;
        let len = rec.len() as u64;
        sink(&rec)?;
        return Ok((len, 1));
    };

    let mut prefetched = std::collections::VecDeque::from([first, second]);
    let mut total: u64 = 0;
    let count = run_ordered(
        workers,
        MAX_CHUNK_COUNT,
        || Error::InvalidHeader,
        |_index| {
            if let Some(rec) = prefetched.pop_front() {
                Ok(Some(rec))
            } else {
                read_chunk_record(src)
            }
        },
        |index, mut rec: Zeroizing<Vec<u8>>| {
            crypto::open_in_place(
                &chunk_nonce(index),
                &mut rec,
                key,
                &chunk_aad(context, index),
            )?;
            Ok(rec)
        },
        |rec: Zeroizing<Vec<u8>>| {
            sink(&rec)?;
            total += rec.len() as u64;
            Ok(())
        },
    )?;
    Ok((total, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn nonce_layout_leaves_trailer_domain() {
        // Highest chunk counter must never collide with the trailer nonce.
        let n = chunk_nonce(u32::MAX);
        assert_ne!(n, TRAILER_NONCE);
        assert_eq!(&n[..4], &[0u8; 4]);
        assert_eq!(&n[4..], &u64::from(u32::MAX).to_be_bytes());
    }

    #[test]
    fn oversized_length_prefix_rejected_before_alloc() {
        // A record length beyond any legal chunk is refused without
        // allocating; exercised through read_chunks with a bogus prefix.
        let mut malicious = u32::MAX.to_le_bytes().to_vec();
        malicious.extend_from_slice(&[0u8; TAG_LEN]);
        let mut src = Cursor::new(malicious);
        let err = read_chunks(&mut src, &Key::generate(), b"ctx", |_| Ok(())).unwrap_err();
        assert!(matches!(err, Error::InvalidHeader));
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
    }

    fn decrypt(data: &[u8], key: &Key, workers: usize) -> (Vec<u8>, u64, u32) {
        let mut framed = data.to_vec();
        framed.extend_from_slice(&CHUNKS_END_MARKER);
        let mut out = Vec::new();
        let (total, count) = read_chunks_impl(
            &mut Cursor::new(&framed),
            key,
            b"context",
            |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            },
            workers,
        )
        .unwrap();
        (out, total, count)
    }

    #[test]
    fn parallel_and_sequential_encryption_are_byte_identical() {
        let key = Key::generate();
        let data = payload(CHUNK_SIZE * 5 + 123);

        let mut sequential = Vec::new();
        let seq = write_chunks_impl(
            &mut sequential,
            &mut Cursor::new(&data),
            &key,
            b"context",
            1,
        )
        .unwrap();

        let mut parallel = Vec::new();
        let par =
            write_chunks_impl(&mut parallel, &mut Cursor::new(&data), &key, b"context", 4).unwrap();

        assert_eq!(seq, par);
        assert_eq!(sequential, parallel);
        assert_eq!(seq.0, data.len() as u64);

        for workers in [1, 2, 4] {
            let (plain, total, count) = decrypt(&parallel, &key, workers);
            assert_eq!(plain, data);
            assert_eq!(total, data.len() as u64);
            assert_eq!(count, par.1);
        }
    }

    #[test]
    fn parallel_padded_encryption_matches_sequential() {
        let key = Key::generate();
        let expected = CHUNK_SIZE * 3 + 17;
        let padded = CHUNK_SIZE * 5;
        let data = payload(expected);

        let mut sequential = Vec::new();
        let seq = write_chunks_padded_impl(
            &mut sequential,
            &mut Cursor::new(&data),
            &key,
            b"padded",
            expected as u64,
            padded as u64,
            1,
        )
        .unwrap();

        let mut parallel = Vec::new();
        let par = write_chunks_padded_impl(
            &mut parallel,
            &mut Cursor::new(&data),
            &key,
            b"padded",
            expected as u64,
            padded as u64,
            4,
        )
        .unwrap();

        assert_eq!(seq, par);
        assert_eq!(sequential, parallel);
        assert_eq!(seq.0, expected as u64);
        assert_eq!(seq.1, 5);
    }

    #[test]
    fn parallel_decryption_rejects_a_corrupt_chunk() {
        let key = Key::generate();
        let data = payload(CHUNK_SIZE * 4 + 9);
        let mut sealed = Vec::new();
        write_chunks_impl(&mut sealed, &mut Cursor::new(&data), &key, b"context", 4).unwrap();

        // Corrupt plaintext bytes inside the second record, after its length
        // prefix and the first full chunk record.
        let second = 4 + CHUNK_SIZE + TAG_LEN;
        sealed[second + 17] ^= 0x80;
        sealed.extend_from_slice(&CHUNKS_END_MARKER);

        let err = read_chunks_impl(&mut Cursor::new(&sealed), &key, b"context", |_| Ok(()), 4)
            .unwrap_err();
        assert!(
            matches!(err, Error::Authentication),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parallel_decryption_rejects_a_truncated_record() {
        let key = Key::generate();
        let data = payload(CHUNK_SIZE * 3);
        let mut sealed = Vec::new();
        write_chunks_impl(&mut sealed, &mut Cursor::new(&data), &key, b"context", 4).unwrap();
        sealed.pop();

        let mut out = Vec::new();
        let err = read_chunks_impl(
            &mut Cursor::new(&sealed),
            &key,
            b"context",
            |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            },
            4,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Io(_) | Error::InvalidHeader));
    }

    #[test]
    fn parallel_roundtrip_with_many_chunks_preserves_order() {
        let key = Key::generate();
        let data = payload(CHUNK_SIZE * 40 + 7);
        let mut sealed = Vec::new();
        let (total, count) =
            write_chunks_impl(&mut sealed, &mut Cursor::new(&data), &key, b"context", 4).unwrap();
        assert_eq!(total, data.len() as u64);
        assert_eq!(count, 41);

        let (plain, read_total, read_count) = decrypt(&sealed, &key, 4);
        assert_eq!(plain, data);
        assert_eq!(read_total, total);
        assert_eq!(read_count, count);
    }

    struct Dribble<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl Read for Dribble<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn short_reads_are_coalesced_into_full_chunks() {
        let key = Key::generate();
        let data = payload(CHUNK_SIZE + 17);
        let mut src = Dribble {
            data: &data,
            pos: 0,
        };
        let mut sealed = Vec::new();
        let (total, count) = write_chunks_impl(&mut sealed, &mut src, &key, b"context", 1).unwrap();
        assert_eq!(total, data.len() as u64);
        assert_eq!(count, 2, "short reads must not create extra chunks");

        let (plain, read_total, read_count) = decrypt(&sealed, &key, 1);
        assert_eq!(plain, data);
        assert_eq!(read_total, total);
        assert_eq!(read_count, count);
    }
}
