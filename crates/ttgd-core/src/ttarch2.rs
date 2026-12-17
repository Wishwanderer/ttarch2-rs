//! The `.ttarch2` chunk container header (`ZCTT`, `ECTT`, `zCTT`, `eCTT`).
//!
//! Layout (little-endian): 4-byte magic; for the lower-case magics a u32 compression id
//! (0 zlib, 1 Oodle); u32 chunk size; u32 chunk count; count + 1 u64 offsets from the start of
//! the container. Chunk `i` is stored at `offsets[i]..offsets[i + 1]`. A chunk stored at exactly
//! the chunk size is not compressed; any other chunk is one compressed chunk of data. In the
//! `E` variants every chunk is encrypted on its own with the V7 Blowfish.
//! `NCTT` (uncompressed) needs no processing and is not recognised here.

/// Largest chunk count accepted (the header is then 8 MiB).
pub const MAX_CHUNKS: u32 = 1 << 20;
/// Smallest and largest chunk size accepted.
pub const CHUNK_SIZE_RANGE: (u32, u32) = (0x400, 0x0100_0000);

/// How the chunks are compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// Raw deflate.
    Zlib,
    /// Oodle (cannot be recompressed here; only decrypted).
    Oodle,
    /// An id this implementation does not know.
    Other(u32),
}

/// A parsed container header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Whether the chunks are encrypted (`E`/`e`).
    pub encrypted: bool,
    /// Chunk compression.
    pub compression: Compression,
    /// Uncompressed size of every chunk but the last.
    pub chunk_size: u32,
    /// Chunk offsets from the start of the container, one more than there are chunks.
    pub offsets: Vec<u64>,
    /// Length of the header in bytes (where the first chunk must start).
    pub len: usize,
}

/// Result of looking for a header at the start of a buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Parse {
    /// No container starts here.
    No,
    /// Could be one; at least this many bytes are needed to decide.
    NeedBytes(usize),
    /// A container header.
    Yes(Header),
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Whether `b` starts with one of the four container magics.
pub fn is_magic(b: &[u8]) -> bool {
    b.len() >= 4 && matches!(&b[..4], b"ZCTT" | b"ECTT" | b"zCTT" | b"eCTT")
}

/// Parses a header at the start of `b` and checks that it is consistent: a plausible chunk
/// size and count, the first chunk right after the header, offsets that never go back and
/// chunks no larger than a chunk of data plus deflate's worst-case overhead.
pub fn parse(b: &[u8]) -> Parse {
    if b.len() < 4 {
        return Parse::NeedBytes(4);
    }
    if !is_magic(b) {
        return Parse::No;
    }
    let lower = b[0].is_ascii_lowercase();
    let encrypted = b[0].eq_ignore_ascii_case(&b'E');
    let mut at = 4;
    let compression = if lower {
        if b.len() < 8 {
            return Parse::NeedBytes(8);
        }
        at = 8;
        match u32_at(b, 4) {
            0 => Compression::Zlib,
            1 => Compression::Oodle,
            n => Compression::Other(n),
        }
    } else {
        Compression::Zlib
    };
    if b.len() < at + 8 {
        return Parse::NeedBytes(at + 8);
    }
    let chunk_size = u32_at(b, at);
    let count = u32_at(b, at + 4);
    if !chunk_size.is_power_of_two()
        || chunk_size < CHUNK_SIZE_RANGE.0
        || chunk_size > CHUNK_SIZE_RANGE.1
        || count == 0
        || count > MAX_CHUNKS
    {
        return Parse::No;
    }
    let len = at + 8 + 8 * (count as usize + 1);
    if b.len() < len {
        return Parse::NeedBytes(len);
    }
    let offsets: Vec<u64> = b[at + 8..len]
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().expect("8 bytes")))
        .collect();
    let max_chunk = u64::from(chunk_size) + u64::from(chunk_size) / 8 + 64;
    if offsets[0] != len as u64
        || offsets
            .windows(2)
            .any(|w| w[1] < w[0] || w[1] - w[0] > max_chunk)
    {
        return Parse::No;
    }
    Parse::Yes(Header {
        encrypted,
        compression,
        chunk_size,
        offsets,
        len,
    })
}

impl Header {
    /// Number of chunks.
    pub fn count(&self) -> usize {
        self.offsets.len() - 1
    }

    /// Stored length of chunk `i`.
    pub fn chunk_len(&self, i: usize) -> usize {
        (self.offsets[i + 1] - self.offsets[i]) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(magic: &[u8], extra: Option<u32>, chunk: u32, offsets: &[u64]) -> Vec<u8> {
        let mut b = magic.to_vec();
        if let Some(e) = extra {
            b.extend_from_slice(&e.to_le_bytes());
        }
        b.extend_from_slice(&chunk.to_le_bytes());
        b.extend_from_slice(&((offsets.len() - 1) as u32).to_le_bytes());
        for o in offsets {
            b.extend_from_slice(&o.to_le_bytes());
        }
        b
    }

    #[test]
    fn parses_and_rejects() {
        let b = header(b"ECTT", None, 0x10000, &[36, 100, 200]);
        let Parse::Yes(h) = parse(&b) else { panic!() };
        assert!(h.encrypted && h.compression == Compression::Zlib && h.count() == 2 && h.len == 36);
        assert_eq!(h.chunk_len(1), 100);

        let b = header(b"zCTT", Some(1), 0x10000, &[32, 50]);
        let Parse::Yes(h) = parse(&b) else { panic!() };
        assert!(!h.encrypted && h.compression == Compression::Oodle);

        assert_eq!(parse(&b[..20]), Parse::NeedBytes(32));
        assert_eq!(parse(b"ZCT"), Parse::NeedBytes(4));
        assert_eq!(parse(b"NCTTxxxxxxxxxxxx"), Parse::No);
        // first chunk not right after the header
        assert_eq!(
            parse(&header(b"ZCTT", None, 0x10000, &[37, 100])),
            Parse::No
        );
        // offsets go back
        assert_eq!(
            parse(&header(b"ZCTT", None, 0x10000, &[36, 100, 90])),
            Parse::No
        );
        // chunk far larger than a chunk of data
        assert_eq!(
            parse(&header(b"ZCTT", None, 0x1000, &[28, 0x2000])),
            Parse::No
        );
        // chunk size not a power of two
        assert_eq!(parse(&header(b"ZCTT", None, 0x10001, &[28, 30])), Parse::No);
    }
}
