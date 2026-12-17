//! The transform: archive bytes to a decrypted (and optionally inflated) stream that compresses
//! well, and back, byte for byte.
//!
//! The encoder reads any byte stream (one archive, or many files concatenated as a compressor
//! hands them over), finds `.ttarch2` chunk containers and `.ttarch` archives in it and
//! rewrites them; everything else passes through. The decoder restores the original bytes
//! exactly. Both work on streams (stdin to stdout is fine) with bounded memory, and process
//! chunks on several threads with output that does not depend on the thread count.
//!
//! # Stream format, version 1
//!
//! All integers little-endian; `varint` is unsigned LEB128.
//!
//! ```text
//! stream   = "TTGD" version:u8(=1) record* 0x00
//! record   = raw | ttarch2 | ttarch
//! raw      = 0x01 len:varint bytes[len]               ; copied as is
//! ttarch2  = 0x02 key header piece* 0xFF               ; header: the container header
//! ttarch   = 0x03 kind:u8 key header table piece* 0xFF ; kind 0: versions 1-9, 1: old mode 2
//!                                                      ; header: everything before the table
//! key      = variant:u8 (0 none, 1 legacy, 2 v7) len:u8 bytes[len]
//! header   = len:varint bytes[len]                     ; verbatim
//! table    = piece                                     ; the file table
//! piece    = flags:u8 [level:u8 mem:u8 wbits:i8] len:varint bytes[len]
//! ```
//!
//! A piece was stored as `encrypt(deflate(encrypt(bytes)))` with each step optional; `flags`
//! says which were undone: 1 the outer encryption, 2 the compression (then the zlib settings
//! follow: level, memLevel, window bits -15 raw or 15 zlib), 4 the inner encryption. The
//! encoder only undoes a compression after checking that deflating again gives the original
//! bytes.
//!
//! The pieces of a record are the chunks, in order. A record may hold fewer than the header
//! lists (the input ended inside the archive); the bytes after the last piece are then in the
//! next `raw` record. Unchunked `.ttarch` data follows its record as ordinary input.

use crate::blowfish::{Blowfish, Variant};
use crate::keys::{games, ArchiveKind};
use crate::piece::{self, Params, Piece, Plan};
use crate::ttarch;
use crate::ttarch2::{self, Compression};
use crate::varint;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;

/// Stream magic.
pub const MAGIC: &[u8; 4] = b"TTGD";
/// Stream format version written and understood.
pub const FORMAT_VERSION: u8 = 1;

const TAG_END: u8 = 0x00;
const TAG_RAW: u8 = 0x01;
const TAG_TTARCH2: u8 = 0x02;
const TAG_TTARCH: u8 = 0x03;

const KIND_CLASSIC: u8 = 0;
const KIND_OLD2: u8 = 1;

/// How much input is read ahead while looking for archives.
const SCAN_WINDOW: usize = 1 << 20;
/// Largest raw record written.
const MAX_RAW_RECORD: usize = 1 << 20;
/// Largest `.ttarch` header (with its chunk table).
const MAX_TTARCH_HEADER: usize = 64 + 4 * ttarch::MAX_CHUNKS as usize;
/// Bytes kept back at the end of a scan window: a header may continue in the next read.
const SCAN_TAIL: usize = 15;

/// Which key to decrypt encrypted archives with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyChoice {
    /// Try the predefined keys on each archive and use the first that works.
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
    /// Blowfish variant for `.ttarch` archives, as a format version (`ver=` of cls-ttgd: 7
    /// or more selects the V7 variant). `None`: the version in each archive's header.
    pub version: Option<u32>,
    /// Also inflate compressed chunks (when they can be deflated back exactly).
    pub recompress: bool,
    /// Only accept an archive when its first chunk decrypts (and inflates) correctly;
    /// otherwise it passes through unchanged.
    pub strict: bool,
    /// Worker threads; 0 means one per CPU.
    pub threads: usize,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        EncodeOptions {
            key: KeyChoice::Auto,
            version: None,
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
    /// `.ttarch2` containers rewritten.
    pub containers: u64,
    /// `.ttarch` archives rewritten.
    pub archives: u64,
    /// Chunks kept as they are.
    pub chunks_verbatim: u64,
    /// Chunks decrypted only.
    pub chunks_decrypted: u64,
    /// Chunks inflated.
    pub chunks_inflated: u64,
    /// Game ids of the keys used, one entry per encrypted archive (None: custom key).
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
    /// Bytes consumed so far: the stream offset of `data()[0]`.
    consumed: u64,
}

impl<R: Read> Input<R> {
    fn new(r: R) -> Self {
        Input {
            r,
            buf: Vec::new(),
            pos: 0,
            eof: false,
            total: 0,
            consumed: 0,
        }
    }

    fn data(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        self.consumed += n as u64;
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

    /// Makes `want` bytes available; false if the input ends first.
    fn have(&mut self, want: usize) -> io::Result<bool> {
        self.fill(want)?;
        Ok(self.data().len() >= want)
    }
}

/// Position of the next `.ttarch2` magic in `d`.
fn find_ttarch2(d: &[u8]) -> Option<usize> {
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

/// Position of the next possible `.ttarch` header in `d`.
fn find_ttarch(d: &[u8]) -> Option<usize> {
    (0..d.len().saturating_sub(11)).find(|&p| {
        (1..=9).contains(&d[p]) && d[p + 1..p + 4] == [0, 0, 0] && ttarch::could_start(&d[p..])
    })
}

/// Position of the next possible old mode 2 archive: a table size, then a table whose first
/// block decrypts to a small folder count and a short name.
fn find_old2(d: &[u8], key: &Blowfish) -> Option<usize> {
    (0..d.len().saturating_sub(12)).find(|&p| {
        let size = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]);
        if !(16..=ttarch::MAX_INFO).contains(&size) || size % 8 != 0 {
            return false;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[p + 4..p + 12]);
        key.decrypt(&mut b);
        let folders = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let name = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        folders < 4096 && (1..=1024).contains(&name)
    })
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

/// A chosen key: where it came from and the cipher.
#[derive(Clone)]
struct Key {
    game: Option<u32>,
    bytes: Vec<u8>,
    cipher: Blowfish,
}

fn write_key<W: Write>(w: &mut W, key: Option<&Key>) -> io::Result<()> {
    match key {
        Some(k) => {
            let variant = match k.cipher.variant() {
                Variant::Legacy => 1,
                Variant::V7 => 2,
            };
            w.write_all(&[variant, k.bytes.len() as u8])?;
            w.write_all(&k.bytes)
        }
        None => w.write_all(&[0, 0]),
    }
}

/// Where to look for a key, in order.
fn auto_order(last: Option<u32>, prefer: ArchiveKind) -> Vec<u32> {
    let mut order: Vec<u32> = Vec::new();
    order.extend(last);
    for g in games()
        .iter()
        .filter(|g| g.kind == prefer)
        .chain(games().iter().filter(|g| g.kind != prefer))
    {
        if !order.contains(&g.id) {
            order.push(g.id);
        }
    }
    order
}

/// What was decided about a `.ttarch` candidate.
struct TtarchPlan {
    key: Option<Arc<Key>>,
}

/// Encoder state kept between archives.
struct Encoder<'o> {
    opts: &'o EncodeOptions,
    threads: usize,
    /// Keyed ciphers by (game id or none for the custom key, variant).
    ciphers: HashMap<(Option<u32>, Variant), Arc<Key>>,
    /// Game id of the key that worked last (tried first next time).
    last_auto: Option<u32>,
    stats: Stats,
}

impl Encoder<'_> {
    fn key(&mut self, game: Option<u32>, variant: Variant) -> Arc<Key> {
        let opts = self.opts;
        self.ciphers
            .entry((game, variant))
            .or_insert_with(|| {
                let bytes: Vec<u8> = match (game, &opts.key) {
                    (Some(id), _) => games()[id as usize].key.to_vec(),
                    (None, KeyChoice::Custom(k)) => k.clone(),
                    (None, _) => {
                        unreachable!("a custom key is only asked for with KeyChoice::Custom")
                    }
                };
                let bytes: Vec<u8> = bytes.into_iter().take_while(|&b| b != 0).collect();
                let cipher = Blowfish::new(&bytes, variant)
                    .expect("keys are checked when the encoder starts");
                Arc::new(Key {
                    game,
                    bytes,
                    cipher,
                })
            })
            .clone()
    }

    /// Candidate keys for an archive, in the order to try them.
    fn candidates(&mut self, variants: &[Variant], prefer: ArchiveKind) -> Vec<Arc<Key>> {
        let ids: Vec<Option<u32>> = match self.opts.key {
            KeyChoice::Auto => auto_order(self.last_auto, prefer)
                .into_iter()
                .map(Some)
                .collect(),
            KeyChoice::Game(id) => vec![Some(id)],
            KeyChoice::Custom(_) => vec![None],
        };
        let mut v = Vec::new();
        for g in ids {
            for &var in variants {
                v.push(self.key(g, var));
            }
        }
        v
    }

    fn found_key(&mut self, k: &Key) {
        if self.opts.key == KeyChoice::Auto {
            self.last_auto = k.game;
        }
        self.stats.keys_used.push(k.game);
    }

    /// Finds the zlib settings of the first compressed piece among `pieces`, trying every
    /// setting; returns the order to try settings in for the rest.
    fn probe_params(pieces: &[Vec<u8>], windows: &[i8], limit: usize) -> Vec<Params> {
        let mut out: Vec<Params> = Vec::new();
        'pieces: for p in pieces {
            for &w in windows {
                if let Some((found, _)) =
                    piece::find_inflation(p, &[w], limit, &piece::all_params(w))
                {
                    out.push(found);
                    break 'pieces;
                }
            }
        }
        for w in windows {
            for d in piece::DEFAULT_PARAMS {
                let d = Params {
                    window_bits: *w,
                    ..d
                };
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
        out
    }

    /// Writes the pieces of `lens` (stored lengths, contiguous from the start of the input)
    /// in batches, then the end marker. Stops early if the input ends.
    fn pieces<R: Read, W: Write>(
        &mut self,
        input: &mut Input<R>,
        out: &mut W,
        lens: &[u64],
        plan: &Plan,
    ) -> io::Result<()> {
        let batch = (self.threads * 8).max(1);
        let mut i = 0;
        while i < lens.len() {
            let group = &lens[i..(i + batch).min(lens.len())];
            let want: u64 = group.iter().sum();
            input.fill(usize::try_from(want).unwrap_or(usize::MAX))?;
            let avail = input.data().len() as u64;
            let mut take = Vec::new();
            let mut at = 0u64;
            for &l in group {
                if at + l > avail {
                    break;
                }
                take.push((at as usize, (at + l) as usize));
                at += l;
            }
            if take.is_empty() {
                break; // the input ends inside the archive
            }
            let data = input.data();
            let slices: Vec<&[u8]> = take.iter().map(|&(a, b)| &data[a..b]).collect();
            let results = par_map(&slices, self.threads, |s| piece::encode(plan, s));
            for p in &results {
                if p.flags & piece::INFLATED != 0 {
                    self.stats.chunks_inflated += 1;
                } else if p.flags & piece::OUTER != 0 {
                    self.stats.chunks_decrypted += 1;
                } else {
                    self.stats.chunks_verbatim += 1;
                }
                piece::write(out, p)?;
            }
            input.consume(at as usize);
            i += take.len();
        }
        out.write_all(&[piece::END])
    }

    /// Copies of the first few pieces of `lens`, `start` bytes into the input, as far as the
    /// input has them.
    fn first_pieces<R: Read>(
        input: &mut Input<R>,
        start: usize,
        lens: &[u64],
    ) -> io::Result<Vec<Vec<u8>>> {
        let n = lens.len().min(4);
        let want = start as u64 + lens[..n].iter().sum::<u64>();
        input.fill(usize::try_from(want).unwrap_or(usize::MAX))?;
        let d = input.data();
        let mut v = Vec::new();
        let mut at = start;
        for &l in &lens[..n] {
            let end = at + l as usize;
            if end > d.len() {
                break;
            }
            v.push(d[at..end].to_vec());
            at = end;
        }
        Ok(v)
    }

    /// A `.ttarch2` container at the start of the input. Returns false (consuming nothing)
    /// if it is not accepted.
    fn ttarch2<R: Read, W: Write>(
        &mut self,
        input: &mut Input<R>,
        out: &mut W,
        h: ttarch2::Header,
    ) -> io::Result<bool> {
        let chunk_size = h.chunk_size as usize;
        let lens: Vec<u64> = h.offsets.windows(2).map(|w| w[1] - w[0]).collect();
        let first = Self::first_pieces(input, h.len, &lens)?;
        let zlib = h.compression == Compression::Zlib;

        let inflates = |bf: Option<&Blowfish>| {
            first
                .iter()
                .find(|c| c.len() != chunk_size)
                .is_some_and(|c| {
                    let mut d = c.clone();
                    if let Some(bf) = bf {
                        bf.decrypt(&mut d);
                    }
                    ttgd_zlib::inflate_raw(&d, chunk_size).is_ok()
                })
        };
        let key = if h.encrypted {
            let candidates = self.candidates(&[Variant::V7], ArchiveKind::Ttarch2);
            let fixed = self.opts.key != KeyChoice::Auto;
            let found = if zlib {
                candidates
                    .iter()
                    .find(|k| inflates(Some(&k.cipher)))
                    .cloned()
            } else {
                None
            };
            match found {
                Some(k) => Some(k),
                None if self.opts.strict => return Ok(false),
                // A given key is used even if it cannot be checked.
                None if fixed => candidates.into_iter().next(),
                None => None,
            }
        } else {
            if self.opts.strict && zlib && !inflates(None) {
                return Ok(false);
            }
            None
        };

        let mut decrypted_first = first.clone();
        if let Some(k) = &key {
            for c in &mut decrypted_first {
                k.cipher.decrypt(c);
            }
            self.found_key(k);
        }
        let compressed_first: Vec<Vec<u8>> = decrypted_first
            .into_iter()
            .filter(|c| c.len() != chunk_size)
            .collect();
        let params = if self.opts.recompress && zlib {
            Self::probe_params(&compressed_first, &[-15], chunk_size)
        } else {
            Vec::new()
        };

        out.write_all(&[TAG_TTARCH2])?;
        write_key(out, key.as_deref())?;
        varint::write(out, h.len as u64)?;
        out.write_all(&input.data()[..h.len])?;
        input.consume(h.len);

        let plan = Plan {
            cipher: key.as_ref().map(|k| &k.cipher),
            outer: h.encrypted,
            compressed: self.opts.recompress && zlib,
            inner: false,
            windows: &[-15],
            limit: chunk_size,
            params: &params,
            plain_len: Some(chunk_size),
        };
        self.pieces(input, out, &lens, &plan)?;
        self.stats.containers += 1;
        Ok(true)
    }

    fn ttarch_variants(&self, h: &ttarch::Header, kind: u8) -> Vec<Variant> {
        match (self.opts.version, kind) {
            (Some(v), _) => vec![Variant::for_version(v)],
            (None, KIND_OLD2) => vec![Variant::Legacy, Variant::V7],
            (None, _) => vec![Variant::for_version(h.version)],
        }
    }

    /// Decides whether a `.ttarch` candidate `offset` bytes into the input is accepted: the
    /// file table must check out (with a key, if it is encrypted) and, if strict, the first
    /// chunk must inflate. Consumes nothing.
    fn ttarch_accept<R: Read>(
        &mut self,
        input: &mut Input<R>,
        offset: usize,
        h: &ttarch::Header,
        kind: u8,
    ) -> io::Result<Option<TtarchPlan>> {
        let table_start = offset + h.len;
        let table_end = table_start + h.table_len();
        let info_size = h.info_size as usize;
        let variants = self.ttarch_variants(h, kind);

        // First a cheap look at the start of an uncompressed table, with every candidate key,
        // before reading the whole table.
        let mut keys: Vec<Arc<Key>> = Vec::new();
        if h.info_zsize.is_none() {
            let prefix_len = h.table_len().min(16) / 8 * 8;
            if !input.have(table_start + prefix_len)? {
                return Ok(None);
            }
            let prefix = &input.data()[table_start..table_start + prefix_len];
            if h.info_mode == 1 {
                for k in self.candidates(&variants, ArchiveKind::Ttarch) {
                    let mut p = prefix.to_vec();
                    k.cipher.decrypt(&mut p);
                    if ttarch::table_prefix_ok(&p, info_size) {
                        keys.push(k);
                    }
                }
                if keys.is_empty() {
                    return Ok(None);
                }
            } else if !ttarch::table_prefix_ok(prefix, info_size) {
                return Ok(None);
            }
        } else if h.info_mode == 1 {
            keys = self.candidates(&variants, ArchiveKind::Ttarch);
        }

        if !input.have(table_end)? {
            return Ok(None);
        }
        let stored = &input.data()[table_start..table_end];
        let table: Vec<u8> = match h.info_zsize {
            Some(_) => match ttgd_zlib::inflate(stored, info_size, 15)
                .or_else(|_| ttgd_zlib::inflate_raw(stored, info_size))
            {
                Ok(t) => t,
                Err(_) => return Ok(None),
            },
            None => stored.to_vec(),
        };
        let key = if h.info_mode == 1 {
            let prefix_len = table.len().min(16) / 8 * 8;
            let found = keys.into_iter().find(|k| {
                let mut prefix = table[..prefix_len].to_vec();
                k.cipher.decrypt(&mut prefix);
                if !ttarch::table_prefix_ok(&prefix, table.len()) {
                    return false;
                }
                let mut t = table.clone();
                k.cipher.decrypt(&mut t);
                ttarch::check_table(&t).is_some()
            });
            match found {
                Some(k) => Some(k),
                None => return Ok(None),
            }
        } else {
            if !ttarch::table_prefix_ok(&table, table.len())
                || ttarch::check_table(&table).is_none()
            {
                return Ok(None);
            }
            None
        };

        // A plain table and no chunks to inflate: nothing to gain, and plain tables are what
        // false matches in ordinary data look like. A plain archive is only taken when its
        // chunks are recompressed and the first one inflates.
        let plain = h.info_mode == 0;
        if plain && (h.chunk_sizes.is_empty() || !self.opts.recompress) {
            return Ok(None);
        }
        if (self.opts.strict || plain) && !h.chunk_sizes.is_empty() {
            let lens: Vec<u64> = h.chunk_sizes.iter().map(|&s| u64::from(s)).collect();
            let chunk_size = h.chunk_size as usize;
            let mut first = Self::first_pieces(input, table_end, &lens)?;
            if h.chunks_encrypted() {
                if let Some(k) = &key {
                    first.iter_mut().for_each(|c| k.cipher.decrypt(c));
                }
            }
            let inflates = |c: &Vec<u8>| {
                ttgd_zlib::inflate(c, chunk_size, 15).is_ok()
                    || ttgd_zlib::inflate_raw(c, chunk_size).is_ok()
            };
            let first_compressed = first.iter().find(|c| c.len() != chunk_size);
            let ok = if plain {
                first_compressed.is_some_and(inflates)
            } else {
                first_compressed.is_none_or(inflates)
            };
            if !ok {
                return Ok(None);
            }
        }
        Ok(Some(TtarchPlan { key }))
    }

    /// Rewrites an accepted `.ttarch` archive at the start of the input.
    fn ttarch<R: Read, W: Write>(
        &mut self,
        input: &mut Input<R>,
        out: &mut W,
        h: ttarch::Header,
        kind: u8,
        plan: TtarchPlan,
    ) -> io::Result<()> {
        let key = plan.key;
        if let Some(k) = &key {
            self.found_key(k);
        }
        out.write_all(&[TAG_TTARCH, kind])?;
        write_key(out, key.as_deref())?;
        varint::write(out, h.len as u64)?;
        out.write_all(&input.data()[..h.len])?;
        input.consume(h.len);

        // The table: always undone as far as possible (it is small).
        let table_len = h.table_len();
        let table_windows: [i8; 2] = [15, -15];
        let mut table_params = piece::all_params(15);
        table_params.extend(piece::all_params(-15));
        let table_plan = Plan {
            cipher: key.as_ref().map(|k| &k.cipher),
            outer: h.info_mode == 1 && h.info_zsize.is_none(),
            compressed: h.info_zsize.is_some(),
            inner: h.info_mode == 1,
            windows: &table_windows,
            limit: h.info_size as usize,
            params: &table_params,
            plain_len: None,
        };
        piece::write(out, &piece::encode(&table_plan, &input.data()[..table_len]))?;
        input.consume(table_len);

        let chunk_size = h.chunk_size as usize;
        let lens: Vec<u64> = h.chunk_sizes.iter().map(|&s| u64::from(s)).collect();
        let windows: [i8; 2] = [15, -15];
        let params = if self.opts.recompress && !lens.is_empty() {
            let mut first = Self::first_pieces(input, 0, &lens)?;
            if h.chunks_encrypted() {
                if let Some(k) = &key {
                    first.iter_mut().for_each(|c| k.cipher.decrypt(c));
                }
            }
            first.retain(|c| c.len() != chunk_size);
            Self::probe_params(&first, &windows, chunk_size)
        } else {
            Vec::new()
        };
        let plan = Plan {
            cipher: key.as_ref().map(|k| &k.cipher),
            outer: h.chunks_encrypted(),
            compressed: self.opts.recompress,
            inner: false,
            windows: &windows,
            limit: chunk_size,
            params: &params,
            plain_len: Some(chunk_size),
        };
        self.pieces(input, out, &lens, &plan)?;
        self.stats.archives += 1;
        Ok(())
    }

    /// The key old mode 2 archives are looked for with, if any: only when the game chosen is
    /// one of the old mode 2 games (looking for them costs a decryption per position).
    fn old2_key(&mut self) -> Option<Blowfish> {
        match self.opts.key {
            KeyChoice::Game(id) if games()[id as usize].old_mode == 2 => {
                let v = Variant::for_version(self.opts.version.unwrap_or(1));
                Some(self.key(Some(id), v).cipher.clone())
            }
            _ => None,
        }
    }
}

/// The last result of one finder, in stream offsets, so that a failed candidate does not
/// make the whole window be searched again.
#[derive(Default)]
struct Cached {
    /// Searched from here...
    from: u64,
    /// ...to here (exclusive)...
    to: u64,
    /// ...and found this first (or nothing).
    at: Option<u64>,
}

impl Cached {
    /// The first match at or after stream offset `scan`, searching `d[scan..]` (where `d`
    /// starts at stream offset `base`) only if the cache cannot answer.
    fn find(
        &mut self,
        d: &[u8],
        base: u64,
        scan: usize,
        f: impl Fn(&[u8]) -> Option<usize>,
    ) -> Option<usize> {
        let abs_scan = base + scan as u64;
        let abs_end = base + d.len() as u64;
        match self.at {
            Some(a) if a >= abs_scan && self.from <= abs_scan => return Some((a - base) as usize),
            None if self.from <= abs_scan && self.to >= abs_end => return None,
            _ => {}
        }
        let found = f(&d[scan..]).map(|p| scan + p);
        *self = Cached {
            from: abs_scan,
            to: abs_end,
            at: found.map(|p| base + p as u64),
        };
        found
    }
}

/// A candidate archive start.
#[derive(Clone, Copy)]
enum Candidate {
    Ttarch2(usize),
    Ttarch(usize),
    Old2(usize),
}

impl Candidate {
    fn pos(self) -> usize {
        match self {
            Candidate::Ttarch2(p) | Candidate::Ttarch(p) | Candidate::Old2(p) => p,
        }
    }
}

/// Encodes `r` into `w`. See the module documentation for the format.
pub fn encode<R: Read, W: Write>(r: R, w: W, opts: &EncodeOptions) -> io::Result<Stats> {
    match &opts.key {
        KeyChoice::Auto => {}
        KeyChoice::Game(id) => {
            crate::keys::game(*id).ok_or_else(|| invalid(format!("unknown game id {id}")))?;
        }
        KeyChoice::Custom(k) => {
            Blowfish::new(k, Variant::V7)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if k.iter().take_while(|&&b| b != 0).count() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "key longer than 255 bytes",
                ));
            }
        }
    }
    let mut enc = Encoder {
        opts,
        threads: resolve_threads(opts.threads),
        ciphers: HashMap::new(),
        last_auto: None,
        stats: Stats::default(),
    };
    let old2_key = enc.old2_key();

    let mut input = Input::new(r);
    let mut out = Out { w, n: 0 };
    out.write_all(MAGIC)?;
    out.write_all(&[FORMAT_VERSION])?;

    // Bytes before `scan` in input.data() are known not to start an archive.
    let mut scan = 0usize;
    let mut caches: [Cached; 3] = Default::default();
    loop {
        input.fill(scan + SCAN_WINDOW)?;
        let d = input.data();
        let base = input.consumed;
        let [c2, c1, c0] = &mut caches;
        let candidates = [
            c2.find(d, base, scan, find_ttarch2).map(Candidate::Ttarch2),
            c1.find(d, base, scan, find_ttarch).map(Candidate::Ttarch),
            old2_key
                .as_ref()
                .and_then(|k| c0.find(d, base, scan, |w| find_old2(w, k)))
                .map(Candidate::Old2),
        ];
        let found = candidates.into_iter().flatten().min_by_key(|c| c.pos());

        let Some(c) = found else {
            let upto = if input.eof {
                d.len()
            } else {
                d.len().saturating_sub(SCAN_TAIL).max(scan)
            };
            write_raw(&mut out, &d[..upto])?;
            input.consume(upto);
            scan = 0;
            if input.eof && input.data().is_empty() {
                break;
            }
            continue;
        };
        let p = c.pos();

        match c {
            Candidate::Ttarch2(_) => {
                let parsed = loop {
                    match ttarch2::parse(&input.data()[p..]) {
                        ttarch2::Parse::NeedBytes(n)
                            if !input.eof && input.data().len() < p + n =>
                        {
                            input.fill(p + n)?
                        }
                        ttarch2::Parse::Yes(h) => break Some(h),
                        _ => break None,
                    }
                };
                if let Some(h) = parsed {
                    write_raw(&mut out, &input.data()[..p])?;
                    input.consume(p);
                    // If it is not accepted, its first byte is plain data.
                    scan = if enc.ttarch2(&mut input, &mut out, h)? {
                        0
                    } else {
                        1
                    };
                    continue;
                }
            }
            Candidate::Ttarch(_) | Candidate::Old2(_) => {
                let (kind, parse): (u8, fn(&[u8]) -> ttarch::Parse) = match c {
                    Candidate::Old2(_) => (KIND_OLD2, ttarch::parse_old_mode2),
                    _ => (KIND_CLASSIC, ttarch::parse),
                };
                let parsed = loop {
                    match parse(&input.data()[p..]) {
                        ttarch::Parse::NeedBytes(n)
                            if n <= MAX_TTARCH_HEADER
                                && !input.eof
                                && input.data().len() < p + n =>
                        {
                            input.fill(p + n)?
                        }
                        ttarch::Parse::Yes(h) => break Some(h),
                        _ => break None,
                    }
                };
                if let Some(h) = parsed {
                    if let Some(plan) = enc.ttarch_accept(&mut input, p, &h, kind)? {
                        write_raw(&mut out, &input.data()[..p])?;
                        input.consume(p);
                        enc.ttarch(&mut input, &mut out, h, kind, plan)?;
                        scan = 0;
                        continue;
                    }
                }
            }
        }
        // Not an archive: the byte at p is plain data.
        scan = p + 1;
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

fn read_key<R: Read>(r: &mut R) -> io::Result<Option<Blowfish>> {
    let variant = read_u8(r)?;
    let len = read_u8(r)?;
    let key = read_vec(r, u64::from(len), 255, "key")?;
    match variant {
        0 => Ok(None),
        1 | 2 => {
            let v = if variant == 1 {
                Variant::Legacy
            } else {
                Variant::V7
            };
            Ok(Some(
                Blowfish::new(&key, v).map_err(|e| invalid(e.to_string()))?,
            ))
        }
        _ => Err(invalid("bad key variant")),
    }
}

/// Reads pieces until the end marker and writes them restored, in batches.
fn decode_pieces<R: Read, W: Write>(
    r: &mut R,
    out: &mut W,
    cipher: Option<&Blowfish>,
    limit_stored: usize,
    limit_inflated: usize,
    threads: usize,
) -> io::Result<()> {
    let batch = (threads * 8).max(1);
    loop {
        let mut pieces = Vec::with_capacity(batch);
        let mut done = false;
        while pieces.len() < batch {
            let flags = read_u8(r)?;
            if flags == piece::END {
                done = true;
                break;
            }
            pieces.push(std::sync::Mutex::new(Some(piece::read(
                r,
                flags,
                limit_stored,
                limit_inflated,
            )?)));
        }
        let restored = par_map(&pieces, threads, |p| {
            let p: Piece = p.lock().expect("unpoisoned").take().expect("taken once");
            piece::decode(cipher, p)
        });
        for c in restored {
            out.write_all(&c?)?;
        }
        if done {
            return Ok(());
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
                let cipher = read_key(&mut r)?;
                let hlen = varint::read(&mut r)?;
                let max_header = 16 + 8 * (ttarch2::MAX_CHUNKS as usize + 1);
                let header = read_vec(&mut r, hlen, max_header, "container header")?;
                let ttarch2::Parse::Yes(h) = ttarch2::parse(&header) else {
                    return Err(invalid("bad container header"));
                };
                if h.len != header.len() {
                    return Err(invalid("container header length mismatch"));
                }
                out.write_all(&header)?;
                let cs = h.chunk_size as usize;
                decode_pieces(
                    &mut r,
                    &mut out,
                    cipher.as_ref(),
                    cs + cs / 8 + 64,
                    cs,
                    threads,
                )?;
            }
            TAG_TTARCH => {
                let kind = read_u8(&mut r)?;
                let cipher = read_key(&mut r)?;
                let hlen = varint::read(&mut r)?;
                let header = read_vec(&mut r, hlen, MAX_TTARCH_HEADER, "archive header")?;
                let parsed = match kind {
                    KIND_CLASSIC => ttarch::parse(&header),
                    KIND_OLD2 => ttarch::parse_old_mode2(&header),
                    _ => return Err(invalid("bad archive kind")),
                };
                let ttarch::Parse::Yes(h) = parsed else {
                    return Err(invalid("bad archive header"));
                };
                if h.len != header.len() {
                    return Err(invalid("archive header length mismatch"));
                }
                out.write_all(&header)?;
                let flags = read_u8(&mut r)?;
                let table = piece::read(&mut r, flags, h.table_len(), h.info_size as usize)?;
                out.write_all(&piece::decode(cipher.as_ref(), table)?)?;
                let cs = h.chunk_size as usize;
                decode_pieces(
                    &mut r,
                    &mut out,
                    cipher.as_ref(),
                    cs + cs / 8 + 64,
                    cs,
                    threads,
                )?;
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
    /// A synthetic `.ttarch` in the layout of ttarchext's rebuild and of the reader:
    /// `version`, encrypted table, optional chunking (with encrypted chunks when
    /// `files_mode` is 2) and optional table compression (version 7+, files_mode 2).
    fn ttarch_archive(
        id: u32,
        version: u32,
        files_mode: u32,
        chunked: bool,
        zlib_wrapper: bool,
    ) -> Vec<u8> {
        let variant = Variant::for_version(version);
        let bf = Blowfish::new(games()[id as usize].key, variant).unwrap();
        let files: Vec<(String, Vec<u8>)> = (0..6)
            .map(|i| {
                (
                    format!("file{i}.lua"),
                    sample_data(30_000 + i * 7_000, i as u32 + 40),
                )
            })
            .collect();
        let names: Vec<(&str, u32)> = files
            .iter()
            .map(|(n, d)| (n.as_str(), d.len() as u32))
            .collect();
        let mut table = crate::ttarch::tests::table(&["data"], &names, version);
        bf.encrypt(&mut table);
        let data: Vec<u8> = files.iter().flat_map(|(_, d)| d.clone()).collect();

        let chunk_size = 0x10000usize;
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        if chunked {
            for (i, part) in data.chunks(chunk_size).enumerate() {
                let mut c = if i == 1 && part.len() == chunk_size {
                    part.to_vec() // stored
                } else {
                    ttgd_zlib::deflate(part, 6, 8, if zlib_wrapper { 15 } else { -15 })
                };
                if files_mode >= 2 {
                    bf.encrypt(&mut c);
                }
                chunks.push(c);
            }
        }
        let compress_table = version >= 7 && files_mode >= 2;
        let stored_table = if compress_table {
            ttgd_zlib::deflate(&table, 9, 9, 15)
        } else {
            table.clone()
        };

        let mut h: Vec<u8> = Vec::new();
        let mut put = |v: u32| h.extend_from_slice(&v.to_le_bytes());
        put(version);
        put(1); // info_mode
        put(2); // type3
        if version >= 3 {
            put(files_mode);
            put(chunks.len() as u32);
            for c in &chunks {
                put(c.len() as u32);
            }
            put(data.len() as u32);
            if version >= 4 {
                put(0);
                put(0);
                if version >= 7 {
                    put(1);
                    put(1);
                    put((chunk_size / 1024) as u32);
                }
            }
        }
        if version >= 8 {
            h.push(0);
            if version >= 9 && files_mode >= 2 {
                h.extend_from_slice(&0x1234_5678u32.to_le_bytes());
            }
        }
        h.extend_from_slice(&(table.len() as u32).to_le_bytes());
        if compress_table {
            h.extend_from_slice(&(stored_table.len() as u32).to_le_bytes());
        }
        h.extend_from_slice(&stored_table);
        if chunked {
            for c in &chunks {
                h.extend_from_slice(c);
            }
        } else {
            h.extend_from_slice(&data);
        }
        h
    }

    #[test]
    fn ttarch_versions_round_trip() {
        // (game, version, files_mode, chunked, zlib wrapper)
        let cases = [
            (7u32, 2u32, 0u32, false, false),
            (12, 5, 1, false, false),
            (24, 7, 1, true, true),
            (26, 7, 2, true, true),
            (41, 8, 2, true, false),
            (53, 9, 2, true, true),
        ];
        for (id, version, files_mode, chunked, wrapper) in cases {
            let arc = ttarch_archive(id, version, files_mode, chunked, wrapper);
            let mut input = b"lead".to_vec();
            input.extend_from_slice(&arc);
            input.extend_from_slice(b"trail");
            for (key, recompress) in [(KeyChoice::Auto, true), (KeyChoice::Game(id), false)] {
                let opts = EncodeOptions {
                    key,
                    recompress,
                    threads: 2,
                    ..Default::default()
                };
                let (enc, s) = round_trip(&input, &opts);
                assert_eq!(s.archives, 1, "v{version} fm{files_mode}");
                assert_eq!(s.keys_used, vec![Some(id)], "v{version}");
                if chunked && recompress {
                    assert!(s.chunks_inflated >= 1, "v{version}: {s:?}");
                    assert!(
                        enc.windows(6).any(|w| w == b"scene "),
                        "v{version}: data not visible"
                    );
                }
                // The file names of the table are visible.
                assert!(
                    enc.windows(9).any(|w| w == b"file3.lua"),
                    "v{version}: table not decrypted"
                );
            }
            // Strict with the wrong key: passes through.
            let opts = EncodeOptions {
                key: KeyChoice::Game(0),
                strict: true,
                ..Default::default()
            };
            let (_, s) = round_trip(&arc, &opts);
            assert_eq!(s.archives, 0);
            // Every cut of the archive still round-trips.
            let opts = EncodeOptions {
                recompress: true,
                threads: 1,
                ..Default::default()
            };
            for cut in [5, 40, arc.len() / 3, arc.len() - 1] {
                round_trip(&arc[..cut], &opts);
            }
        }
    }

    #[test]
    fn old_mode2_round_trip() {
        let id = 65;
        let bf = Blowfish::new(games()[id].key, Variant::Legacy).unwrap();
        let mut table =
            crate::ttarch::tests::table(&["data"], &[("a.prop", 100), ("b.lua", 50)], 7);
        let size = table.len() as u32;
        bf.encrypt(&mut table);
        let mut arc = b"junk before".to_vec();
        arc.extend_from_slice(&size.to_le_bytes());
        arc.extend_from_slice(&table);
        arc.extend_from_slice(&sample_data(150, 3));
        let opts = EncodeOptions {
            key: KeyChoice::Game(id as u32),
            ..Default::default()
        };
        let (enc, s) = round_trip(&arc, &opts);
        assert_eq!(s.archives, 1);
        assert!(enc.windows(6).any(|w| w == b"a.prop"));
        // Without the game id, old mode 2 is not looked for.
        let (_, s) = round_trip(&arc, &EncodeOptions::default());
        assert_eq!(s.archives, 0);
    }

    #[test]
    fn random_data_has_no_false_archives() {
        // Pseudo-random bytes with many "version-like" words sprinkled in.
        let mut x = 7u32;
        let mut data: Vec<u8> = (0..2_000_000)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        for i in (0..data.len() - 16).step_by(997) {
            data[i..i + 12].copy_from_slice(&[7, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
        }
        let (_, s) = round_trip(
            &data,
            &EncodeOptions {
                threads: 2,
                ..Default::default()
            },
        );
        assert_eq!((s.archives, s.containers), (0, 0));
    }
}
