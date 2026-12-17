//! One stored piece of an archive (a chunk or a file table) and how it was transformed.
//!
//! A piece is stored as `encrypt_outer(deflate(encrypt_inner(data)))`, with each step
//! optional. The encoder undoes as many steps as it can prove it can redo exactly; the
//! decoder redoes them.

use crate::blowfish::Blowfish;
use crate::varint;
use std::io::{self, Read, Write};

/// The outer encryption was removed.
pub const OUTER: u8 = 1;
/// The piece was inflated.
pub const INFLATED: u8 = 2;
/// The inner encryption (under the compression) was removed.
pub const INNER: u8 = 4;
/// End of a list of pieces.
pub const END: u8 = 0xFF;

/// zlib settings tried by default, in order. Telltale's `.ttarch2` chunks all match the first.
pub const DEFAULT_PARAMS: [Params; 3] = [
    Params {
        level: 9,
        mem: 9,
        window_bits: -15,
    },
    Params {
        level: 9,
        mem: 8,
        window_bits: -15,
    },
    Params {
        level: 6,
        mem: 8,
        window_bits: -15,
    },
];

/// zlib deflate settings that reproduce a piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Compression level, 1 to 9.
    pub level: u8,
    /// memLevel, 1 to 9.
    pub mem: u8,
    /// -15: raw deflate; 15: zlib wrapper.
    pub window_bits: i8,
}

impl Params {
    fn valid(&self) -> bool {
        (1..=9).contains(&self.level)
            && (1..=9).contains(&self.mem)
            && matches!(self.window_bits, -15 | 15)
    }

    fn deflate(&self, data: &[u8]) -> Vec<u8> {
        ttgd_zlib::deflate(
            data,
            i32::from(self.level),
            i32::from(self.mem),
            i32::from(self.window_bits),
        )
    }

    /// Same settings with the other wrapper.
    fn with_window(self, window_bits: i8) -> Self {
        Params {
            window_bits,
            ..self
        }
    }
}

/// Every setting, best guesses first; used to find the settings of the first piece of an
/// archive.
pub fn all_params(window_bits: i8) -> Vec<Params> {
    let mut v: Vec<Params> = DEFAULT_PARAMS
        .iter()
        .map(|p| p.with_window(window_bits))
        .collect();
    for level in (1..=9).rev() {
        for mem in (1..=9).rev() {
            let p = Params {
                level,
                mem,
                window_bits,
            };
            if !v.contains(&p) {
                v.push(p);
            }
        }
    }
    v
}

/// A transformed piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// `OUTER`, `INFLATED`, `INNER` bits.
    pub flags: u8,
    /// Deflate settings, when `INFLATED` is set.
    pub params: Option<Params>,
    /// The bytes after the transform.
    pub data: Vec<u8>,
}

/// How a piece may be stored, and what to try.
pub struct Plan<'a> {
    /// Key, if the archive has one.
    pub cipher: Option<&'a Blowfish>,
    /// The piece is encrypted on the outside.
    pub outer: bool,
    /// The piece may be compressed (try to inflate it).
    pub compressed: bool,
    /// The piece is encrypted under the compression.
    pub inner: bool,
    /// Inflate with these window bits, in order (-15 raw, 15 zlib).
    pub windows: &'a [i8],
    /// Largest inflated size.
    pub limit: usize,
    /// Settings to try, in order.
    pub params: &'a [Params],
    /// A piece of exactly this length is stored uncompressed (the chunk size).
    pub plain_len: Option<usize>,
}

/// Inflates `data` with one of `windows` such that one of `params` deflates it back exactly.
pub fn find_inflation(
    data: &[u8],
    windows: &[i8],
    limit: usize,
    params: &[Params],
) -> Option<(Params, Vec<u8>)> {
    for &w in windows {
        let Ok(raw) = ttgd_zlib::inflate(data, limit, i32::from(w)) else {
            continue;
        };
        for p in params {
            let p = p.with_window(w);
            if p.deflate(&raw) == data {
                return Some((p, raw));
            }
        }
        return None;
    }
    None
}

/// Undoes what can be undone of `stored`.
pub fn encode(plan: &Plan, stored: &[u8]) -> Piece {
    let mut data = stored.to_vec();
    let mut flags = 0;
    if plan.outer {
        if let Some(c) = plan.cipher {
            c.decrypt(&mut data);
            flags |= OUTER;
        }
    }
    let mut params = None;
    if plan.compressed && plan.plain_len != Some(stored.len()) {
        if let Some((p, raw)) = find_inflation(&data, plan.windows, plan.limit, plan.params) {
            data = raw;
            flags |= INFLATED;
            params = Some(p);
            if plan.inner {
                if let Some(c) = plan.cipher {
                    c.decrypt(&mut data);
                    flags |= INNER;
                }
            }
        }
    }
    Piece {
        flags,
        params,
        data,
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Redoes the transform of `piece`.
pub fn decode(cipher: Option<&Blowfish>, piece: Piece) -> io::Result<Vec<u8>> {
    let key = || cipher.ok_or_else(|| invalid("encrypted piece in a record without key"));
    let mut data = piece.data;
    if piece.flags & INNER != 0 {
        key()?.encrypt(&mut data);
    }
    if piece.flags & INFLATED != 0 {
        let p = piece
            .params
            .ok_or_else(|| invalid("inflated piece without settings"))?;
        data = p.deflate(&data);
    }
    if piece.flags & OUTER != 0 {
        key()?.encrypt(&mut data);
    }
    Ok(data)
}

/// Writes a piece: `flags [level mem window_bits] len:varint bytes`.
pub fn write<W: Write>(w: &mut W, piece: &Piece) -> io::Result<()> {
    w.write_all(&[piece.flags])?;
    if let Some(p) = piece.params {
        w.write_all(&[p.level, p.mem, p.window_bits as u8])?;
    }
    varint::write(w, piece.data.len() as u64)?;
    w.write_all(&piece.data)
}

/// Reads a piece whose flags byte `flags` was already read. `limit_stored` bounds pieces kept
/// compressed, `limit_inflated` inflated ones.
pub fn read<R: Read>(
    r: &mut R,
    flags: u8,
    limit_stored: usize,
    limit_inflated: usize,
) -> io::Result<Piece> {
    if flags & !(OUTER | INFLATED | INNER) != 0 || (flags & INNER != 0 && flags & INFLATED == 0) {
        return Err(invalid("bad piece flags"));
    }
    let params = if flags & INFLATED != 0 {
        let mut b = [0u8; 3];
        r.read_exact(&mut b)?;
        let p = Params {
            level: b[0],
            mem: b[1],
            window_bits: b[2] as i8,
        };
        if !p.valid() {
            return Err(invalid("bad deflate settings"));
        }
        Some(p)
    } else {
        None
    };
    let len = varint::read(r)?;
    let limit = if params.is_some() {
        limit_inflated
    } else {
        limit_stored
    };
    if len > limit as u64 {
        return Err(invalid("piece longer than its limit"));
    }
    let mut data = vec![0u8; len as usize];
    r.read_exact(&mut data)?;
    Ok(Piece {
        flags,
        params,
        data,
    })
}
