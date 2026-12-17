//! LEB128 unsigned integers, the length encoding of the stream format.

use std::io::{self, Read, Write};

/// Writes `v` as LEB128.
pub fn write<W: Write + ?Sized>(w: &mut W, mut v: u64) -> io::Result<()> {
    let mut buf = [0u8; 10];
    let mut n = 0;
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf[n] = byte;
            n += 1;
            break;
        }
        buf[n] = byte | 0x80;
        n += 1;
    }
    w.write_all(&buf[..n])
}

/// Reads a LEB128 value of at most 64 bits.
pub fn read<R: Read + ?Sized>(r: &mut R) -> io::Result<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let mut b = [0u8];
        r.read_exact(&mut b)?;
        let bits = u64::from(b[0] & 0x7f);
        if i == 9 && b[0] > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "varint overflows 64 bits",
            ));
        }
        v |= bits << (7 * i);
        if b[0] & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "varint longer than 10 bytes",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        for v in [0u64, 1, 127, 128, 300, 1 << 32, u64::MAX] {
            let mut buf = Vec::new();
            super::write(&mut buf, v).unwrap();
            assert_eq!(super::read(&mut buf.as_slice()).unwrap(), v);
        }
        assert!(super::read(&mut [0xffu8; 11].as_slice()).is_err());
        assert!(super::read(&mut [0x80u8].as_slice()).is_err());
    }
}
