//! Deflate streams, raw or with the zlib wrapper, through the reference zlib.
//!
//! Recompression must reproduce the original compressed bytes exactly, so this crate links
//! the C zlib that `libz-sys` builds from source on every target instead of a Rust
//! reimplementation: zlib-rs, for one, gives different output at level 9.
//!
//! This is the only crate of the workspace with `unsafe` code: the calls into zlib.

use libz_sys as z;
use std::mem::MaybeUninit;
use std::os::raw::c_int;

/// Raw deflate: no zlib header or trailer.
const RAW_WINDOW_BITS: c_int = -15;

/// Why a raw deflate stream could not be inflated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InflateError {
    /// The data is not a valid deflate stream.
    Corrupt,
    /// The stream ends before its final block.
    Truncated,
    /// The output would exceed the given limit.
    TooLarge,
    /// The stream ends before the end of the input (trailing bytes).
    TrailingData,
}

impl std::fmt::Display for InflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            InflateError::Corrupt => "corrupt deflate stream",
            InflateError::Truncated => "truncated deflate stream",
            InflateError::TooLarge => "deflate stream inflates beyond the limit",
            InflateError::TrailingData => "data after the end of the deflate stream",
        })
    }
}

impl std::error::Error for InflateError {}

fn len_u32(n: usize) -> z::uInt {
    // Callers bound sizes well below 4 GiB; a larger buffer is a bug, not input.
    z::uInt::try_from(n).expect("buffer larger than 4 GiB")
}

/// Inflates a complete raw deflate stream of `input`, producing at most `limit` bytes.
pub fn inflate_raw(input: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    inflate(input, limit, RAW_WINDOW_BITS)
}

/// Inflates a complete stream with zlib's `window_bits`: -15 for raw deflate, 15 for the zlib
/// wrapper (header and Adler-32 trailer).
pub fn inflate(input: &[u8], limit: usize, window_bits: i32) -> Result<Vec<u8>, InflateError> {
    assert!(
        window_bits == 15 || window_bits == RAW_WINDOW_BITS,
        "unsupported window bits"
    );
    let mut out = vec![0u8; limit];
    let mut strm = MaybeUninit::<z::z_stream>::zeroed();
    // SAFETY: a zeroed z_stream (null zalloc/zfree/opaque) is the documented way to request
    // the default allocator; inflateInit2_ initialises the rest.
    let rc = unsafe {
        z::inflateInit2_(
            strm.as_mut_ptr(),
            window_bits,
            z::zlibVersion(),
            std::mem::size_of::<z::z_stream>() as c_int,
        )
    };
    assert_eq!(rc, z::Z_OK, "inflateInit2 failed");
    // SAFETY: initialised by inflateInit2_ above.
    let strm = unsafe { strm.assume_init_mut() };
    strm.next_in = input.as_ptr() as *mut _;
    strm.avail_in = len_u32(input.len());
    strm.next_out = out.as_mut_ptr();
    strm.avail_out = len_u32(limit);
    // SAFETY: the pointers above stay valid for the call; zlib reads at most avail_in bytes
    // and writes at most avail_out bytes.
    let rc = unsafe { z::inflate(strm, z::Z_FINISH) };
    let produced = limit - strm.avail_out as usize;
    let consumed = input.len() - strm.avail_in as usize;
    // SAFETY: strm was initialised by inflateInit2_.
    unsafe { z::inflateEnd(strm) };
    match rc {
        z::Z_STREAM_END if consumed == input.len() => {
            out.truncate(produced);
            Ok(out)
        }
        z::Z_STREAM_END => Err(InflateError::TrailingData),
        z::Z_BUF_ERROR if strm.avail_out == 0 => Err(InflateError::TooLarge),
        z::Z_BUF_ERROR => Err(InflateError::Truncated),
        _ => Err(InflateError::Corrupt),
    }
}

/// Deflates `input` as one raw deflate stream with zlib's `level` (0 to 9) and `mem_level`
/// (1 to 9) and the default strategy and a 32 KiB window.
pub fn deflate_raw(input: &[u8], level: i32, mem_level: i32) -> Vec<u8> {
    deflate(input, level, mem_level, RAW_WINDOW_BITS)
}

/// Deflates `input` as [`deflate_raw`] does, with zlib's `window_bits` (-15 raw, 15 with the
/// zlib wrapper).
pub fn deflate(input: &[u8], level: i32, mem_level: i32, window_bits: i32) -> Vec<u8> {
    assert!((0..=9).contains(&level) && (1..=9).contains(&mem_level));
    assert!(
        window_bits == 15 || window_bits == RAW_WINDOW_BITS,
        "unsupported window bits"
    );
    let mut strm = MaybeUninit::<z::z_stream>::zeroed();
    // SAFETY: as in inflate_raw.
    let rc = unsafe {
        z::deflateInit2_(
            strm.as_mut_ptr(),
            level,
            z::Z_DEFLATED,
            window_bits,
            mem_level,
            z::Z_DEFAULT_STRATEGY,
            z::zlibVersion(),
            std::mem::size_of::<z::z_stream>() as c_int,
        )
    };
    assert_eq!(rc, z::Z_OK, "deflateInit2 failed");
    // SAFETY: initialised by deflateInit2_ above.
    let strm = unsafe { strm.assume_init_mut() };
    // SAFETY: deflateBound only reads the stream state.
    let bound = unsafe { z::deflateBound(strm, input.len() as z::uLong) } as usize;
    let mut out = vec![0u8; bound];
    strm.next_in = input.as_ptr() as *mut _;
    strm.avail_in = len_u32(input.len());
    strm.next_out = out.as_mut_ptr();
    strm.avail_out = len_u32(bound);
    // SAFETY: valid pointers; deflateBound guarantees Z_FINISH completes in one call.
    let rc = unsafe { z::deflate(strm, z::Z_FINISH) };
    let produced = bound - strm.avail_out as usize;
    // SAFETY: initialised by deflateInit2_.
    unsafe { z::deflateEnd(strm) };
    assert_eq!(
        rc,
        z::Z_STREAM_END,
        "deflate did not finish within deflateBound"
    );
    out.truncate(produced);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_errors() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let packed = deflate_raw(&data, 9, 9);
        assert!(packed.len() < data.len());
        assert_eq!(inflate_raw(&packed, data.len()).unwrap(), data);
        assert_eq!(
            inflate_raw(&packed, data.len() - 1),
            Err(InflateError::TooLarge)
        );
        assert_eq!(
            inflate_raw(&packed[..packed.len() / 2], data.len()),
            Err(InflateError::Truncated)
        );
        let mut extra = packed.clone();
        extra.push(0);
        assert_eq!(
            inflate_raw(&extra, data.len()),
            Err(InflateError::TrailingData)
        );
        assert_eq!(inflate_raw(&[0xff; 16], 100), Err(InflateError::Corrupt));
        assert_eq!(
            inflate_raw(&deflate_raw(&[], 9, 9), 0).unwrap(),
            Vec::<u8>::new()
        );
    }

    /// Fixed output of the reference zlib, so a different zlib on some target shows up.
    #[test]
    fn output_is_reference_zlib() {
        let data: Vec<u8> = b"Telltale Telltale Telltale archive ".repeat(20);
        let packed = deflate_raw(&data, 9, 9);
        let hex: String = packed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "0b49cdc92949cc495508c1602416256764966193195532aa6410280100"
        );
    }
}
