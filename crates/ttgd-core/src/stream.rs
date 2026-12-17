//! The transform: archive bytes to a decrypted (and optionally inflated) stream that compresses
//! well, and back, byte for byte.
//!
//! The encoder reads any byte stream (one archive, or many files concatenated as a compressor
//! hands them over), finds `.ttarch2` chunk containers in it and rewrites them; everything
//! else passes through. The decoder restores the original bytes exactly. Both work on
//! streams (stdin to stdout is fine) with bounded memory, and process chunks on several
//! threads with output that does not depend on the thread count.
//!
//! # Stream format, version 1
//!
//! All integers little-endian; `varint` is unsigned LEB128.
//!
//! ```text
//! stream    = "TTGD" version:u8(=1) record* end
//! end       = 0x00
//! record    = raw | ttarch2
//! raw       = 0x01 len:varint bytes[len]                 ; copied as is
//! ttarch2   = 0x02 key header chunk* 0xFF
//! key       = variant:u8 (0 none, 1 legacy, 2 v7) len:u8 bytes[len]
//! header    = len:varint bytes[len]                      ; the container header, verbatim
//! chunk     = 0x00 len:varint bytes[len]                 ; stored chunk, verbatim
//!           | 0x01 len:varint bytes[len]                 ; decrypted chunk: encrypt to restore
//!           | 0x02 level:u8 mem:u8 len:varint bytes[len] ; inflated chunk: raw deflate with
//!                                                        ; zlib (level, memLevel), then encrypt
//!                                                        ; if the container is encrypted
//! ```
//!
//! The chunks of a record follow the header in order. A record may hold fewer chunks than the
//! header lists (the input ended inside the container); the bytes after the last chunk are
//! then in the next `raw` record. A chunk is only inflated when deflating it again was checked
//! to give the original bytes.

use crate::blowfish::{Blowfish, Variant};
use crate::keys::{games, ArchiveKind};
use crate::ttarch2::{self, Compression, Parse};
use crate::varint;
use std::io::{self, Read, Write};

/// Stream magic.
pub const MAGIC: &[u8; 4] = b"TTGD";
/// Stream format version written and understood.
pub const FORMAT_VERSION: u8 = 1;

const TAG_END: u8 = 0x00;
const TAG_RAW: u8 = 0x01;
const TAG_TTARCH2: u8 = 0x02;

const CHUNK_VERBATIM: u8 = 0x00;
const CHUNK_DECRYPTED: u8 = 0x01;
const CHUNK_INFLATED: u8 = 0x02;
const CHUNK_END: u8 = 0xFF;

/// zlib settings tried, in order, to reproduce a compressed chunk. Telltale's chunks all match
/// the first in every sample seen so far.
const DEFLATE_PARAMS: [(u8, u8); 3] = [(9, 9), (9, 8), (6, 8)];

/// How much input is read ahead while looking for containers.
const SCAN_WINDOW: usize = 1 << 20;
/// Largest raw record written.
const MAX_RAW_RECORD: usize = 1 << 20;

/// Which key to decrypt encrypted containers with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyChoice {
    /// Try the predefined keys on each container and use the first that works.
    Auto,
    /// The key of this game id.
    Game(u32),
    /// This key.
    Custom(Vec<u8>),
}

/// Options of [`encode`].
#[derive(Clone, Debug)]
pub struct EncodeOptions {
    /// Key selection.
    pub key: KeyChoice,
    /// Also inflate compressed chunks (when they can be deflated back exactly).
    pub recompress: bool,
    /// Only accept a container when its first chunk decrypts (and inflates) correctly with
    /// the key; otherwise it passes through unchanged.
    pub strict: bool,
    /// Worker threads; 0 means one per CPU.
    pub threads: usize,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        EncodeOptions {
            key: KeyChoice::Auto,
            recompress: false,
            strict: false,
            threads: 0,
        }
    }
}

/// What [`encode`] found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Bytes read.
    pub bytes_in: u64,
    /// Bytes written.
    pub bytes_out: u64,
    /// Containers rewritten.
    pub containers: u64,
    /// Chunks kept verbatim.
    pub chunks_verbatim: u64,
    /// Chunks decrypted only.
    pub chunks_decrypted: u64,
    /// Chunks inflated.
    pub chunks_inflated: u64,
    /// Game ids of the keys used, one entry per encrypted container (None: custom key).
    pub keys_used: Vec<Option<u32>>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn resolve_threads(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    } else {
        threads
    }
}

/// Runs `f` over `items` on up to `threads` threads; results come back in order.
fn par_map<T: Sync, U: Send>(items: &[T], threads: usize, f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    if threads <= 1 || items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let per = items.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(per)
            .map(|part| s.spawn(|| part.iter().map(&f).collect::<Vec<U>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker thread panicked"))
            .collect()
    })
}

/// Counting writer.
struct Out<W> {
    w: W,
    n: u64,
}

impl<W: Write> Write for Out<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.w.write(buf)?;
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Input with look-ahead.
struct Input<R> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    total: u64,
}

impl<R: Read> Input<R> {
    fn new(r: R) -> Self {
        Input {
            r,
            buf: Vec::new(),
            pos: 0,
            eof: false,
            total: 0,
        }
    }

    fn data(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        debug_assert!(self.pos <= self.buf.len());
    }

    /// Reads until `want` bytes are available or the input ends.
    fn fill(&mut self, want: usize) -> io::Result<()> {
        if self.buf.len() - self.pos >= want || self.eof {
            return Ok(());
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        while self.buf.len() < want && !self.eof {
            let old = self.buf.len();
            let step = (want - old).max(1 << 16);
            self.buf.resize(old + step, 0);
            let n = loop {
                match self.r.read(&mut self.buf[old..]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.buf.truncate(old);
                        return Err(e);
                    }
                }
            };
            self.buf.truncate(old + n);
            self.total += n as u64;
            if n == 0 {
                self.eof = true;
            }
        }
        Ok(())
    }
}

/// Position of the next possible container magic in `d`.
fn find_magic(d: &[u8]) -> Option<usize> {
    let mut from = 0;
    while from + 4 <= d.len() {
        let k = d[from + 1..].windows(3).position(|w| w == b"CTT")?;
        let p = from + k;
        if ttarch2::is_magic(&d[p..]) {
            return Some(p);
        }
        from = p + 1;
    }
    None
}

fn write_raw<W: Write>(w: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = data.len().min(MAX_RAW_RECORD);
        w.write_all(&[TAG_RAW])?;
        varint::write(w, n as u64)?;
        w.write_all(&data[..n])?;
        data = &data[n..];
    }
    Ok(())
}

/// One processed chunk.
enum Entry {
    Verbatim(Vec<u8>),
    Decrypted(Vec<u8>),
    Inflated((u8, u8), Vec<u8>),
}

struct ChunkCtx<'a> {
    cipher: Option<&'a Blowfish>,
    zlib: bool,
    chunk_size: usize,
    recompress: bool,
}

/// Tries to inflate a decrypted chunk so that deflating it again gives the same bytes.
fn try_inflate(data: &[u8], chunk_size: usize) -> Option<((u8, u8), Vec<u8>)> {
    let raw = ttgd_zlib::inflate_raw(data, chunk_size).ok()?;
    DEFLATE_PARAMS
        .iter()
        .find(|&&(level, mem)| {
            ttgd_zlib::deflate_raw(&raw, i32::from(level), i32::from(mem)) == data
        })
        .map(|&p| (p, raw))
}

fn encode_chunk(ctx: &ChunkCtx, stored: &[u8]) -> Entry {
    let mut data = stored.to_vec();
    if let Some(c) = ctx.cipher {
        c.decrypt(&mut data);
    }
    if ctx.recompress && ctx.zlib && data.len() != ctx.chunk_size {
        if let Some((p, raw)) = try_inflate(&data, ctx.chunk_size) {
            return Entry::Inflated(p, raw);
        }
    }
    if ctx.cipher.is_some() {
        Entry::Decrypted(data)
    } else {
        Entry::Verbatim(data)
    }
}

/// Whether `cipher` turns the first compressed chunk among `chunks` into valid deflate.
fn key_fits(cipher: &Blowfish, chunks: &[&[u8]], chunk_size: usize) -> bool {
    let Some(c) = chunks.iter().find(|c| c.len() != chunk_size) else {
        return false;
    };
    let mut data = c.to_vec();
    cipher.decrypt(&mut data);
    ttgd_zlib::inflate_raw(&data, chunk_size).is_ok()
}

/// Encoder state kept between containers.
struct Encoder<'o> {
    opts: &'o EncodeOptions,
    threads: usize,
    /// The custom or game key, keyed once.
    fixed: Option<(Option<u32>, Blowfish)>,
    /// Game id of the key that worked last (tried first next time).
    last_auto: Option<u32>,
    stats: Stats,
}

impl Encoder<'_> {
    /// Chooses the cipher for an encrypted container; `None` if no key fits (strict or auto).
    fn choose_key(
        &mut self,
        h: &ttarch2::Header,
        first: &[&[u8]],
    ) -> Option<(Option<u32>, Blowfish)> {
        let checkable = h.compression == Compression::Zlib;
        if let Some((id, bf)) = &self.fixed {
            if self.opts.strict && (!checkable || !key_fits(bf, first, h.chunk_size as usize)) {
                return None;
            }
            return Some((*id, bf.clone()));
        }
        // Auto: only verifiable for zlib containers.
        if !checkable {
            return None;
        }
        let mut order: Vec<u32> = Vec::new();
        order.extend(self.last_auto);
        order.extend(
            games()
                .iter()
                .filter(|g| g.kind == ArchiveKind::Ttarch2)
                .map(|g| g.id),
        );
        order.extend(
            games()
                .iter()
                .filter(|g| g.kind == ArchiveKind::Ttarch)
                .map(|g| g.id),
        );
        for id in order {
            let g = &games()[id as usize];
            let bf = Blowfish::new(g.key, Variant::V7).expect("table keys are not empty");
            if key_fits(&bf, first, h.chunk_size as usize) {
                self.last_auto = Some(id);
                return Some((Some(id), bf));
            }
        }
        None
    }

    /// Looks at a container header at the start of `input`'s data and, if accepted, rewrites
    /// the whole container. Returns false (consuming nothing) if it is not accepted.
    fn container<R: Read, W: Write>(
        &mut self,
        input: &mut Input<R>,
        out: &mut W,
        h: ttarch2::Header,
    ) -> io::Result<bool> {
        let chunk_size = h.chunk_size as usize;
        // Look at the first few chunks (as far as they are available) to check the key.
        let probe = h.count().min(4);
        let probe_end = h.offsets[probe] as usize;
        input.fill(probe_end)?;
        let avail = input.data().len();
        let first: Vec<&[u8]> = (0..probe)
            .take_while(|&i| h.offsets[i + 1] as usize <= avail)
            .map(|i| &input.data()[h.offsets[i] as usize..h.offsets[i + 1] as usize])
            .collect();

        let zlib = h.compression == Compression::Zlib;
        let key = if h.encrypted {
            match self.choose_key(&h, &first) {
                Some(k) => Some(k),
                None if self.opts.strict => return Ok(false),
                None => None,
            }
        } else {
            if self.opts.strict && zlib {
                let ok = first
                    .iter()
                    .find(|c| c.len() != chunk_size)
                    .is_some_and(|c| ttgd_zlib::inflate_raw(c, chunk_size).is_ok());
                if !ok {
                    return Ok(false);
                }
            }
            None
        };
        drop(first);

        // A container with nothing to do (Oodle without key, or no recompression of a plain
        // container) is still written as a record: it costs a few bytes and keeps the logic
        // in one place.
        out.write_all(&[TAG_TTARCH2])?;
        match &key {
            Some((_, bf)) => {
                let key_bytes: &[u8] = match (&self.opts.key, key.as_ref().and_then(|k| k.0)) {
                    (KeyChoice::Custom(k), _) => k,
                    (_, Some(id)) => games()[id as usize].key,
                    _ => unreachable!("a key without source"),
                };
                let key_bytes = &key_bytes[..key_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(key_bytes.len())];
                let variant = match bf.variant() {
                    Variant::Legacy => 1,
                    Variant::V7 => 2,
                };
                out.write_all(&[variant, key_bytes.len() as u8])?;
                out.write_all(key_bytes)?;
            }
            None => out.write_all(&[0, 0])?,
        }
        varint::write(out, h.len as u64)?;
        out.write_all(&input.data()[..h.len])?;
        input.consume(h.len);

        let cipher = key.as_ref().map(|k| &k.1);
        let ctx = ChunkCtx {
            cipher,
            zlib,
            chunk_size,
            recompress: self.opts.recompress,
        };
        let batch = (self.threads * 8).max(1);
        let mut i = 0;
        while i < h.count() {
            let end = (i + batch).min(h.count());
            let base = h.offsets[i];
            input.fill((h.offsets[end] - base) as usize)?;
            let avail = input.data().len() as u64;
            // Only chunks that are complete in the input.
            let end = (i..end)
                .take_while(|&j| h.offsets[j + 1] - base <= avail)
                .last()
                .map_or(i, |j| j + 1);
            if end == i {
                break; // the input ends inside the container
            }
            let chunks: Vec<&[u8]> = (i..end)
                .map(|j| {
                    &input.data()
                        [(h.offsets[j] - base) as usize..(h.offsets[j + 1] - base) as usize]
                })
                .collect();
            let entries = par_map(&chunks, self.threads, |c| encode_chunk(&ctx, c));
            for e in &entries {
                let (tag, data) = match e {
                    Entry::Verbatim(d) => {
                        self.stats.chunks_verbatim += 1;
                        (CHUNK_VERBATIM, d)
                    }
                    Entry::Decrypted(d) => {
                        self.stats.chunks_decrypted += 1;
                        (CHUNK_DECRYPTED, d)
                    }
                    Entry::Inflated((level, mem), d) => {
                        self.stats.chunks_inflated += 1;
                        out.write_all(&[CHUNK_INFLATED, *level, *mem])?;
                        varint::write(out, d.len() as u64)?;
                        out.write_all(d)?;
                        continue;
                    }
                };
                out.write_all(&[tag])?;
                varint::write(out, data.len() as u64)?;
                out.write_all(data)?;
            }
            input.consume((h.offsets[end] - base) as usize);
            i = end;
        }
        out.write_all(&[CHUNK_END])?;
        self.stats.containers += 1;
        if let Some((id, _)) = key {
            self.stats.keys_used.push(id);
        }
        Ok(true)
    }
}

/// Encodes `r` into `w`. See the module documentation for the format.
pub fn encode<R: Read, W: Write>(r: R, w: W, opts: &EncodeOptions) -> io::Result<Stats> {
    let fixed = match &opts.key {
        KeyChoice::Auto => None,
        KeyChoice::Game(id) => {
            let g =
                crate::keys::game(*id).ok_or_else(|| invalid(format!("unknown game id {id}")))?;
            Some((
                Some(*id),
                Blowfish::new(g.key, Variant::V7).expect("table keys are not empty"),
            ))
        }
        KeyChoice::Custom(k) => {
            let bf = Blowfish::new(k, Variant::V7)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if k.iter().take_while(|&&b| b != 0).count() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "key longer than 255 bytes",
                ));
            }
            Some((None, bf))
        }
    };
    let mut enc = Encoder {
        opts,
        threads: resolve_threads(opts.threads),
        fixed,
        last_auto: None,
        stats: Stats::default(),
    };
    let mut input = Input::new(r);
    let mut out = Out { w, n: 0 };
    out.write_all(MAGIC)?;
    out.write_all(&[FORMAT_VERSION])?;

    // Bytes before `scan` in input.data() are known not to start a container.
    let mut scan = 0usize;
    loop {
        input.fill(scan + SCAN_WINDOW)?;
        let d = input.data();
        let found = find_magic(&d[scan..]).map(|k| scan + k);
        let Some(p) = found else {
            // Keep the last 3 bytes: a magic may continue in the next read.
            let upto = if input.eof {
                d.len()
            } else {
                d.len().saturating_sub(3)
            };
            write_raw(&mut out, &d[..upto])?;
            input.consume(upto);
            scan = 0;
            if input.eof && input.data().is_empty() {
                break;
            }
            continue;
        };

        // Parse the header, reading more as it asks.
        let parsed = loop {
            match ttarch2::parse(&input.data()[p..]) {
                Parse::NeedBytes(n) if !input.eof && input.data().len() < p + n => {
                    input.fill(p + n)?
                }
                Parse::NeedBytes(_) => break None,
                Parse::No => break None,
                Parse::Yes(h) => break Some(h),
            }
        };
        if let Some(h) = parsed {
            write_raw(&mut out, &input.data()[..p])?;
            input.consume(p);
            scan = 0;
            if enc.container(&mut input, &mut out, h)? {
                continue;
            }
            // Not accepted: the magic byte is plain data.
            scan = 1;
        } else {
            scan = p + 1;
        }
        if scan > SCAN_WINDOW {
            write_raw(&mut out, &input.data()[..scan])?;
            input.consume(scan);
            scan = 0;
        }
    }
    out.write_all(&[TAG_END])?;
    out.flush()?;
    enc.stats.bytes_in = input.total;
    enc.stats.bytes_out = out.n;
    Ok(enc.stats)
}

/// Options of [`decode`].
#[derive(Clone, Debug, Default)]
pub struct DecodeOptions {
    /// Worker threads; 0 means one per CPU.
    pub threads: usize,
}

fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_vec<R: Read>(r: &mut R, len: u64, limit: usize, what: &str) -> io::Result<Vec<u8>> {
    if len > limit as u64 {
        return Err(invalid(format!(
            "{what} of {len} bytes exceeds the limit of {limit}"
        )));
    }
    let mut v = vec![0u8; len as usize];
    r.read_exact(&mut v)?;
    Ok(v)
}

fn decode_chunk(cipher: Option<&Blowfish>, e: Entry) -> io::Result<Vec<u8>> {
    let encrypt = |mut d: Vec<u8>| -> io::Result<Vec<u8>> {
        let c = cipher.ok_or_else(|| invalid("encrypted chunk in a record without key"))?;
        c.encrypt(&mut d);
        Ok(d)
    };
    match e {
        Entry::Verbatim(d) => Ok(d),
        Entry::Decrypted(d) => encrypt(d),
        Entry::Inflated((level, mem), d) => {
            if !(1..=9).contains(&level) || !(1..=9).contains(&mem) {
                return Err(invalid("bad deflate parameters"));
            }
            let packed = ttgd_zlib::deflate_raw(&d, i32::from(level), i32::from(mem));
            match cipher {
                Some(_) => encrypt(packed),
                None => Ok(packed),
            }
        }
    }
}

/// Restores the original bytes from a stream made by [`encode`].
pub fn decode<R: Read, W: Write>(r: R, w: W, opts: &DecodeOptions) -> io::Result<u64> {
    let threads = resolve_threads(opts.threads);
    let mut r = io::BufReader::with_capacity(1 << 20, r);
    let mut out = Out { w, n: 0 };
    let mut magic = [0u8; 5];
    r.read_exact(&mut magic)
        .map_err(|_| invalid("not a TTGD stream (too short)"))?;
    if &magic[..4] != MAGIC {
        return Err(invalid("not a TTGD stream"));
    }
    if magic[4] != FORMAT_VERSION {
        return Err(invalid(format!(
            "TTGD stream version {} is not supported",
            magic[4]
        )));
    }
    loop {
        match read_u8(&mut r)? {
            TAG_END => break,
            TAG_RAW => {
                let len = varint::read(&mut r)?;
                if len > MAX_RAW_RECORD as u64 {
                    return Err(invalid("raw record too long"));
                }
                let n = io::copy(&mut (&mut r).take(len), &mut out)?;
                if n != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            TAG_TTARCH2 => {
                let variant = read_u8(&mut r)?;
                let key_len = read_u8(&mut r)?;
                let key = read_vec(&mut r, u64::from(key_len), 255, "key")?;
                let cipher = match variant {
                    0 => None,
                    1 | 2 => {
                        let v = if variant == 1 {
                            Variant::Legacy
                        } else {
                            Variant::V7
                        };
                        Some(Blowfish::new(&key, v).map_err(|e| invalid(e.to_string()))?)
                    }
                    _ => return Err(invalid("bad key variant")),
                };
                let hlen = varint::read(&mut r)?;
                let max_header = 16 + 8 * (ttarch2::MAX_CHUNKS as usize + 1);
                let header = read_vec(&mut r, hlen, max_header, "container header")?;
                let Parse::Yes(h) = ttarch2::parse(&header) else {
                    return Err(invalid("bad container header"));
                };
                if h.len != header.len() {
                    return Err(invalid("container header length mismatch"));
                }
                out.write_all(&header)?;
                let chunk_size = h.chunk_size as usize;
                let max_stored = chunk_size + chunk_size / 8 + 64;
                let batch = (threads * 8).max(1);
                let mut done = false;
                while !done {
                    let mut entries = Vec::with_capacity(batch);
                    while entries.len() < batch {
                        let tag = read_u8(&mut r)?;
                        let e = match tag {
                            CHUNK_END => {
                                done = true;
                                break;
                            }
                            CHUNK_VERBATIM | CHUNK_DECRYPTED => {
                                let len = varint::read(&mut r)?;
                                let d = read_vec(&mut r, len, max_stored, "chunk")?;
                                if tag == CHUNK_VERBATIM {
                                    Entry::Verbatim(d)
                                } else {
                                    Entry::Decrypted(d)
                                }
                            }
                            CHUNK_INFLATED => {
                                let level = read_u8(&mut r)?;
                                let mem = read_u8(&mut r)?;
                                let len = varint::read(&mut r)?;
                                Entry::Inflated(
                                    (level, mem),
                                    read_vec(&mut r, len, chunk_size, "chunk")?,
                                )
                            }
                            _ => return Err(invalid("bad chunk tag")),
                        };
                        entries.push(std::sync::Mutex::new(Some(e)));
                    }
                    let restored = par_map(&entries, threads, |e| {
                        let e = e.lock().expect("unpoisoned").take().expect("taken once");
                        decode_chunk(cipher.as_ref(), e)
                    });
                    for c in restored {
                        out.write_all(&c?)?;
                    }
                }
            }
            t => return Err(invalid(format!("bad record tag {t:#04x}"))),
        }
    }
    out.flush()?;
    Ok(out.n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a container of `chunks` (already compressed or stored) around them.
    fn container(magic: &[u8; 4], chunk_size: u32, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut b = magic.to_vec();
        b.extend_from_slice(&chunk_size.to_le_bytes());
        b.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        let mut off = 12 + 8 * (chunks.len() as u64 + 1);
        b.extend_from_slice(&off.to_le_bytes());
        for c in chunks {
            off += c.len() as u64;
            b.extend_from_slice(&off.to_le_bytes());
        }
        for c in chunks {
            b.extend_from_slice(c);
        }
        b
    }

    fn sample_data(n: usize, seed: u32) -> Vec<u8> {
        // Text-like, compressible.
        let words = [
            &b"actor "[..],
            b"scene ",
            b"dialog ",
            b"texture ",
            b"lua ",
            b"bone ",
        ];
        let mut x = seed;
        let mut v = Vec::new();
        while v.len() < n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            v.extend_from_slice(words[(x >> 16) as usize % words.len()]);
        }
        v.truncate(n);
        v
    }

    /// A synthetic encrypted container with the key of game `id`: compressed chunks, one
    /// stored chunk and a short last chunk.
    fn synthetic(id: u32, encrypted: bool) -> Vec<u8> {
        let cs = 0x1000usize;
        let bf = Blowfish::new(games()[id as usize].key, Variant::V7).unwrap();
        let mut chunks = Vec::new();
        for i in 0..5u32 {
            let raw = sample_data(if i == 4 { 1234 } else { cs }, i);
            let mut c = if i == 2 {
                (0..cs).map(|k| (k * 31 % 256) as u8).collect() // stored
            } else {
                ttgd_zlib::deflate_raw(&raw, 9, 9)
            };
            if encrypted {
                bf.encrypt(&mut c);
            }
            chunks.push(c);
        }
        container(
            if encrypted { b"ECTT" } else { b"ZCTT" },
            cs as u32,
            &chunks,
        )
    }

    fn round_trip(input: &[u8], opts: &EncodeOptions) -> (Vec<u8>, Stats) {
        let mut enc = Vec::new();
        let stats = encode(input, &mut enc, opts).unwrap();
        let mut dec = Vec::new();
        decode(enc.as_slice(), &mut dec, &DecodeOptions { threads: 3 }).unwrap();
        assert_eq!(dec, input, "round trip differs");
        (enc, stats)
    }

    #[test]
    fn plain_bytes_pass_through() {
        for input in [
            Vec::new(),
            b"hello".to_vec(),
            b"xxZCTTyyECTT".repeat(1000),
            sample_data(3 << 20, 9),
        ] {
            let (_, s) = round_trip(&input, &EncodeOptions::default());
            assert_eq!(s.containers, 0);
            assert_eq!(s.bytes_in, input.len() as u64);
        }
    }

    #[test]
    fn encrypted_container_auto_key_and_recompress() {
        let arc = synthetic(60, true);
        let mut input = b"some leading bytes".to_vec();
        input.extend_from_slice(&arc);
        input.extend_from_slice(b"and trailing ones");
        input.extend_from_slice(&synthetic(67, true));

        let opts = EncodeOptions {
            recompress: true,
            threads: 2,
            ..Default::default()
        };
        let (enc, s) = round_trip(&input, &opts);
        assert_eq!(s.containers, 2);
        assert_eq!(s.keys_used, vec![Some(60), Some(67)]);
        assert_eq!(
            (s.chunks_inflated, s.chunks_decrypted, s.chunks_verbatim),
            (8, 2, 0)
        );
        // The text of the chunks is visible in the encoded stream.
        assert!(enc.windows(8).any(|w| w == b"texture "));

        let opts = EncodeOptions {
            recompress: false,
            threads: 1,
            ..Default::default()
        };
        let (_, s) = round_trip(&input, &opts);
        assert_eq!((s.chunks_inflated, s.chunks_decrypted), (0, 10));
    }

    #[test]
    fn wrong_or_strict_key() {
        let input = synthetic(60, true);
        // Non-strict with the wrong game: still lossless.
        let opts = EncodeOptions {
            key: KeyChoice::Game(3),
            recompress: true,
            ..Default::default()
        };
        let (_, s) = round_trip(&input, &opts);
        assert_eq!((s.containers, s.chunks_inflated), (1, 0));
        // Strict with the wrong game: the container passes through.
        let opts = EncodeOptions {
            key: KeyChoice::Game(3),
            strict: true,
            ..Default::default()
        };
        let (_, s) = round_trip(&input, &opts);
        assert_eq!(s.containers, 0);
        // Custom key equal to the game's.
        let opts = EncodeOptions {
            key: KeyChoice::Custom(games()[60].key.to_vec()),
            recompress: true,
            ..Default::default()
        };
        let (_, s) = round_trip(&input, &opts);
        assert_eq!((s.chunks_inflated, s.keys_used.clone()), (4, vec![None]));
    }

    #[test]
    fn plain_container_and_truncation() {
        let arc = synthetic(0, false);
        let opts = EncodeOptions {
            recompress: true,
            ..Default::default()
        };
        let (_, s) = round_trip(&arc, &opts);
        assert_eq!(
            (s.containers, s.chunks_inflated, s.chunks_verbatim),
            (1, 4, 1)
        );
        // Cut inside the header, inside a chunk, and inside the last chunk.
        for cut in [10, 30, 60, 100, 5000, arc.len() - 1] {
            round_trip(&arc[..cut], &opts);
        }
        let arc = synthetic(5, true);
        for cut in [100, 5000, arc.len() / 2, arc.len() - 3] {
            round_trip(&arc[..cut], &opts);
        }
    }

    #[test]
    fn same_output_for_any_thread_count() {
        let input = [synthetic(60, true), synthetic(0, false)].concat();
        let mut outs = Vec::new();
        for t in [1, 2, 8] {
            let opts = EncodeOptions {
                recompress: true,
                threads: t,
                ..Default::default()
            };
            outs.push(round_trip(&input, &opts).0);
        }
        assert!(outs.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn decoder_rejects_garbage() {
        let opts = DecodeOptions { threads: 1 };
        for bad in [
            &b""[..],
            b"TTGD",
            b"TTGD\x02\x00",
            b"XXXX\x01\x00",
            b"TTGD\x01\x07",
            b"TTGD\x01\x01\x05ab",
        ] {
            assert!(decode(bad, Vec::new(), &opts).is_err(), "{bad:?}");
        }
        // Every truncation of a valid stream fails instead of panicking.
        let mut enc = Vec::new();
        encode(
            synthetic(60, true).as_slice(),
            &mut enc,
            &EncodeOptions {
                recompress: true,
                ..Default::default()
            },
        )
        .unwrap();
        for cut in 0..enc.len() {
            assert!(decode(&enc[..cut], Vec::new(), &opts).is_err(), "cut {cut}");
        }
    }
}
