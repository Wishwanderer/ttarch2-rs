//! The `.ttarch` archive (format versions 1 to 9).
//!
//! Translated in part from ttarchext 0.3.2 (`ttarch_extract`, `rebuild_it`), Copyright
//! 2009-2019 Luigi Auriemma, GPL-2.0-or-later; rewritten in Rust and changed (bounds checks,
//! validation for finding archives inside a stream). Nothing here is confirmed on real
//! `.ttarch` files yet.
//!
//! Layout, all little-endian u32 unless noted:
//!
//! ```text
//! version (1..9), info_mode (0 or 1: the file table is encrypted), type3
//! version >= 3: files_mode (0..2), chunk count, chunk sizes[count], data size
//!   version >= 4: two u32
//!     version >= 7: two u32, chunk size in KiB
//!       version >= 8: one byte
//!         version >= 9 and files_mode >= 2: one u32
//! info size (if 0, the real one follows)
//! version >= 7 and files_mode >= 2: compressed info size
//! file table: info size bytes, or the compressed size of zlib/deflate data
//! data: the chunks (when the count is not 0) or the files as they are
//! ```
//!
//! The table is encrypted (when `info_mode` is 1) before it is compressed. Chunks are
//! encrypted when `files_mode >= 2` and `info_mode >= 1`, after compression; a chunk stored at
//! the full chunk size is not compressed. Compressed data is zlib or raw deflate.
//!
//! "Old mode 2" archives (Bone 2.0) have no header but the info size: u32 info size, then the
//! encrypted table, then the files.

/// Largest chunk count accepted.
pub const MAX_CHUNKS: u32 = 1 << 20;
/// Largest file table accepted.
pub const MAX_INFO: u32 = 64 << 20;

/// A parsed archive header (everything before the file table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Format version, 1 to 9 (0 for old mode 2).
    pub version: u32,
    /// 1 when the file table is encrypted.
    pub info_mode: u32,
    /// 2 or more when chunks are encrypted (with `info_mode` 1) and the table compressed
    /// (version 7 and later).
    pub files_mode: u32,
    /// Stored size of each chunk; empty when the data is not chunked.
    pub chunk_sizes: Vec<u32>,
    /// Uncompressed chunk size.
    pub chunk_size: u32,
    /// Size of the data area, when the header gives it (version 3 and later).
    pub data_size: Option<u32>,
    /// Size of the file table.
    pub info_size: u32,
    /// Stored size of the compressed file table, if it is compressed.
    pub info_zsize: Option<u32>,
    /// Header length in bytes: where the file table starts.
    pub len: usize,
}

impl Header {
    /// Whether the chunks are encrypted.
    pub fn chunks_encrypted(&self) -> bool {
        self.files_mode >= 2 && self.info_mode >= 1
    }

    /// Stored length of the file table.
    pub fn table_len(&self) -> usize {
        self.info_zsize.unwrap_or(self.info_size) as usize
    }

    /// Total stored length of the chunks.
    pub fn chunks_len(&self) -> u64 {
        self.chunk_sizes.iter().map(|&s| u64::from(s)).sum()
    }
}

/// Result of looking for a header at the start of a buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Parse {
    /// No archive starts here.
    No,
    /// Could be one; at least this many bytes are needed to decide.
    NeedBytes(usize),
    /// A plausible header (the file table still has to be checked).
    Yes(Header),
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

/// Reading past the buffer: how many bytes would have been needed.
struct Short(usize);

impl Cursor<'_> {
    fn u32(&mut self) -> Result<u32, Short> {
        let end = self.at + 4;
        let s = self.b.get(self.at..end).ok_or(Short(end))?;
        self.at = end;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u8(&mut self) -> Result<u8, Short> {
        let v = *self.b.get(self.at).ok_or(Short(self.at + 1))?;
        self.at += 1;
        Ok(v)
    }
}

/// Quick test of the first 16 bytes, to skip most positions of a stream cheaply.
pub fn could_start(b: &[u8]) -> bool {
    if b.len() < 12 {
        return false;
    }
    let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let (version, info_mode, type3) = (w(0), w(4), w(8));
    (1..=9).contains(&version) && info_mode <= 1 && type3 <= 0xff
}

/// Parses a version 1 to 9 header at the start of `b`.
pub fn parse(b: &[u8]) -> Parse {
    match parse_inner(b) {
        Ok(Some(h)) => Parse::Yes(h),
        Ok(None) => Parse::No,
        Err(Short(n)) => Parse::NeedBytes(n),
    }
}

fn parse_inner(b: &[u8]) -> Result<Option<Header>, Short> {
    let mut c = Cursor { b, at: 0 };
    let version = c.u32()?;
    let info_mode = c.u32()?;
    let type3 = c.u32()?;
    if !(1..=9).contains(&version) || info_mode > 1 || type3 > 0xff {
        return Ok(None);
    }
    let mut files_mode = 0;
    let mut chunk_sizes = Vec::new();
    let mut chunk_size = 0x10000;
    let mut data_size = None;
    if version >= 3 {
        files_mode = c.u32()?;
        if files_mode > 2 {
            return Ok(None);
        }
        let count = c.u32()?;
        if count > MAX_CHUNKS {
            return Ok(None);
        }
        // Ask for the whole table at once rather than 4 bytes at a time.
        if b.len() < c.at + 4 * count as usize {
            return Err(Short(c.at + 4 * count as usize + 64));
        }
        for _ in 0..count {
            chunk_sizes.push(c.u32()?);
        }
        data_size = Some(c.u32()?);
        if version >= 4 {
            c.u32()?;
            c.u32()?;
            if version >= 7 {
                c.u32()?;
                c.u32()?;
                let kib = c.u32()?;
                if kib == 0 || kib > 16 * 1024 {
                    return Ok(None);
                }
                chunk_size = kib * 1024;
                if version >= 8 {
                    if c.u8()? > 1 {
                        return Ok(None);
                    }
                    if version >= 9 && files_mode >= 2 {
                        c.u32()?;
                    }
                }
            }
        }
    }
    let mut info_size = c.u32()?;
    if info_size == 0 {
        info_size = c.u32()?;
    }
    let info_zsize = if version >= 7 && files_mode >= 2 {
        Some(c.u32()?)
    } else {
        None
    };
    if !(8..=MAX_INFO).contains(&info_size) || info_zsize.is_some_and(|z| z == 0 || z > MAX_INFO) {
        return Ok(None);
    }
    // Encrypted tables need not be a whole number of Blowfish blocks: ttarchext pads the ones
    // it writes, Telltale's own do not always (the tail stays unencrypted).
    let max_chunk = chunk_size + chunk_size / 8 + 64;
    if chunk_sizes.iter().any(|&s| s == 0 || s > max_chunk) {
        return Ok(None);
    }
    Ok(Some(Header {
        version,
        info_mode,
        files_mode,
        chunk_sizes,
        chunk_size,
        data_size,
        info_size,
        info_zsize,
        len: c.at,
    }))
}

/// Parses an old mode 2 header: just the info size.
pub fn parse_old_mode2(b: &[u8]) -> Parse {
    if b.len() < 4 {
        return Parse::NeedBytes(4);
    }
    let info_size = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if !(8..=MAX_INFO).contains(&info_size) || info_size % 8 != 0 {
        return Parse::No;
    }
    Parse::Yes(Header {
        version: 0,
        info_mode: 1,
        files_mode: 0,
        chunk_sizes: Vec::new(),
        chunk_size: 0x10000,
        data_size: None,
        info_size,
        info_zsize: None,
        len: 4,
    })
}

/// Cheap test of the first 16 bytes of a decrypted table, before decrypting all of it: a
/// small folder count, then a plausible name length and the first bytes of the name (or, with
/// no folders, a plausible file count and the first file's name).
pub fn table_prefix_ok(t: &[u8], full_len: usize) -> bool {
    let w = |i: usize| {
        t.get(i..i + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let printable = |from: usize, len: u32| {
        let end = (from + len as usize).min(t.len());
        t.get(from..end)
            .is_some_and(|s| s.iter().all(|&b| b >= 0x20 && b != 0x7f))
    };
    let name_at = |i: usize| w(i).is_some_and(|n| (1..=1024).contains(&n) && printable(i + 4, n));
    match w(0) {
        Some(f) if f > 0 && f as usize <= full_len / 5 => name_at(4),
        Some(0) => match w(4) {
            Some(0) => true,
            Some(n) if n as usize <= full_len / 17 => name_at(8),
            Some(_) => false,
            None => false,
        },
        _ => false,
    }
}

/// What a valid file table says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// Number of folders.
    pub folders: u32,
    /// Number of files.
    pub files: u32,
    /// End of the furthest file in the data area.
    pub data_end: u64,
}

/// Checks that `t` (decrypted and inflated) is a file table: folder names, then files with a
/// name, a zero, an offset and a size, then at most 16 bytes of trailer plus padding.
/// Names must be printable and not empty.
pub fn check_table(t: &[u8]) -> Option<Table> {
    let mut at = 0usize;
    let u32_at = |at: &mut usize| -> Option<u32> {
        let s = t.get(*at..*at + 4)?;
        *at += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let name = |at: &mut usize| -> Option<()> {
        let n = u32_at(at)? as usize;
        if n == 0 || n > 1024 {
            return None;
        }
        let s = t.get(*at..*at + n)?;
        if s.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return None;
        }
        *at += n;
        Some(())
    };
    let folders = u32_at(&mut at)?;
    if folders as usize > t.len() / 5 {
        return None;
    }
    for _ in 0..folders {
        name(&mut at)?;
    }
    let files = u32_at(&mut at)?;
    if files as usize > t.len() / 17 {
        return None;
    }
    let mut data_end = 0u64;
    for _ in 0..files {
        name(&mut at)?;
        let zero = u32_at(&mut at)?;
        let offset = u32_at(&mut at)?;
        let size = u32_at(&mut at)?;
        if zero != 0 {
            return None;
        }
        data_end = data_end.max(u64::from(offset) + u64::from(size));
    }
    if t.len() - at > 16 + 7 {
        return None;
    }
    Some(Table {
        folders,
        files,
        data_end,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A file table in the layout ttarchext writes.
    pub(crate) fn table(folders: &[&str], files: &[(&str, u32)], version: u32) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&(folders.len() as u32).to_le_bytes());
        for f in folders {
            t.extend_from_slice(&(f.len() as u32).to_le_bytes());
            t.extend_from_slice(f.as_bytes());
        }
        t.extend_from_slice(&(files.len() as u32).to_le_bytes());
        let mut off = 0u32;
        for (name, size) in files {
            t.extend_from_slice(&(name.len() as u32).to_le_bytes());
            t.extend_from_slice(name.as_bytes());
            t.extend_from_slice(&0u32.to_le_bytes());
            t.extend_from_slice(&off.to_le_bytes());
            t.extend_from_slice(&size.to_le_bytes());
            off += size;
        }
        if version <= 2 {
            let n = t.len() as u32;
            for v in [n + 4, off, 0xfeedface, 0xfeedface] {
                t.extend_from_slice(&v.to_le_bytes());
            }
        }
        while t.len() % 8 != 0 {
            t.push(0);
        }
        t
    }

    #[test]
    fn table_check() {
        let t = table(&["data"], &[("a.lua", 10), ("b.d3dtx", 20)], 7);
        assert_eq!(
            check_table(&t),
            Some(Table {
                folders: 1,
                files: 2,
                data_end: 30
            })
        );
        let t2 = table(&[], &[("x", 5)], 2);
        assert_eq!(check_table(&t2).unwrap().data_end, 5);
        // Damaged: non-zero "zero" field, name with a control byte, trailing junk, cut.
        let mut bad = t.clone();
        let p = 4 + 4 + 4 + 4 + 5;
        bad[p] = 1;
        assert!(check_table(&bad).is_none());
        let mut bad = t.clone();
        bad[12] = 0x01;
        assert!(check_table(&bad).is_none());
        let mut bad = t.clone();
        bad.extend_from_slice(&[0; 32]);
        assert!(check_table(&bad).is_none());
        assert!(check_table(&t[..t.len() - 12]).is_none());
        assert!(table_prefix_ok(&t[..16], t.len()));
        assert!(table_prefix_ok(&t2[..16], t2.len()));
        assert!(!table_prefix_ok(&[0xff; 16], 64));
        assert!(!table_prefix_ok(
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64
        ));
    }

    #[test]
    fn header_versions() {
        // version 2: no files_mode, no chunks
        let mut b = Vec::new();
        for v in [2u32, 1, 2, 64] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let Parse::Yes(h) = parse(&b) else { panic!() };
        assert_eq!(
            (h.version, h.len, h.info_size, h.chunk_sizes.len()),
            (2, 16, 64, 0)
        );
        // An encrypted table need not be a whole number of blocks (as in Sam & Max 303).
        b[12] = 61;
        assert!(matches!(parse(&b), Parse::Yes(_)));

        // version 9, files_mode 2, two chunks, compressed table
        let mut b = Vec::new();
        for v in [9u32, 1, 2, 2, 2, 100, 200, 300, 0, 0, 1, 1, 64] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.push(1);
        for v in [0xabcdu32, 0, 512, 77] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let Parse::Yes(h) = parse(&b) else {
            panic!("{:?}", parse(&b))
        };
        assert_eq!(h.chunk_sizes, vec![100, 200]);
        assert_eq!(
            (h.chunk_size, h.data_size, h.info_size, h.info_zsize),
            (0x10000, Some(300), 512, Some(77))
        );
        assert_eq!(h.len, b.len());
        assert!(h.chunks_encrypted());
        for cut in 0..b.len() {
            assert!(matches!(parse(&b[..cut]), Parse::NeedBytes(_)), "cut {cut}");
        }

        assert_eq!(parse(&[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Parse::No);
        assert_eq!(parse(&[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]), Parse::No);
    }
}
