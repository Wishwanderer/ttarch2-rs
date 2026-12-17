//! Blowfish as Telltale Tool uses it.
//!
//! Two variants exist:
//!
//! * [`Variant::Legacy`] (archive versions 1 to 6): textbook Blowfish (Schneier 1993), except
//!   that each 8-byte block is read as two **little-endian** 32-bit words, the left half first.
//! * [`Variant::V7`] (archive version 7 and later, and every `.ttarch2`): the same, with two
//!   changes found by reverse engineering Telltale's implementation:
//!   1. before the key schedule, entry 118 of the first S-box is byte-swapped;
//!   2. the encryption and decryption rounds use the P-array with entries 1 and 3, and 2 and 4,
//!      exchanged. The key schedule itself still runs the unmodified rounds.
//!
//! In both variants a trailing partial block (fewer than 8 bytes) is left as it is, and the key
//! ends at its first zero byte (Telltale passes it as a C string).

use crate::pi_tables::{P_INIT, S_INIT};

/// Which Blowfish variant to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Variant {
    /// Archive versions 1 to 6.
    Legacy,
    /// Archive versions 7 and later, and all `.ttarch2` archives.
    V7,
}

impl Variant {
    /// The variant an archive of format `version` uses (`ver=` of cls-ttgd, 1 to 9).
    pub fn for_version(version: u32) -> Self {
        if version >= 7 {
            Variant::V7
        } else {
            Variant::Legacy
        }
    }
}

/// Error for a key that cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyKey;

impl std::fmt::Display for EmptyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the Blowfish key is empty (or starts with a zero byte)")
    }
}

impl std::error::Error for EmptyKey {}

/// A keyed Telltale Blowfish cipher.
#[derive(Clone)]
pub struct Blowfish {
    /// P-array in the order the encryption rounds use it (already permuted for V7).
    p: [u32; 18],
    s: [[u32; 256]; 4],
    variant: Variant,
}

impl std::fmt::Debug for Blowfish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blowfish")
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

impl Blowfish {
    /// Keys the cipher. `key` is used up to its first zero byte; at most 72 bytes matter.
    pub fn new(key: &[u8], variant: Variant) -> Result<Self, EmptyKey> {
        let key = match key.iter().position(|&b| b == 0) {
            Some(n) => &key[..n],
            None => key,
        };
        if key.is_empty() {
            return Err(EmptyKey);
        }

        let mut bf = Blowfish {
            p: P_INIT,
            s: S_INIT,
            variant,
        };
        if variant == Variant::V7 {
            bf.s[0][118] = bf.s[0][118].swap_bytes();
        }

        let mut j = 0usize;
        for p in bf.p.iter_mut() {
            let mut data = 0u32;
            for _ in 0..4 {
                data = (data << 8) | u32::from(key[j]);
                j += 1;
                if j >= key.len() {
                    j = 0;
                }
            }
            *p ^= data;
        }

        // The key schedule uses the unmodified round order in both variants.
        let (mut l, mut r) = (0u32, 0u32);
        for i in (0..18).step_by(2) {
            (l, r) = bf.encrypt_words(l, r);
            bf.p[i] = l;
            bf.p[i + 1] = r;
        }
        for b in 0..4 {
            for i in (0..256).step_by(2) {
                (l, r) = bf.encrypt_words(l, r);
                bf.s[b][i] = l;
                bf.s[b][i + 1] = r;
            }
        }

        if variant == Variant::V7 {
            bf.p.swap(1, 3);
            bf.p.swap(2, 4);
        }
        Ok(bf)
    }

    /// The variant this cipher was keyed for.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    #[inline(always)]
    fn f(&self, x: u32) -> u32 {
        let a = self.s[0][(x >> 24) as usize];
        let b = self.s[1][((x >> 16) & 0xff) as usize];
        let c = self.s[2][((x >> 8) & 0xff) as usize];
        let d = self.s[3][(x & 0xff) as usize];
        (a.wrapping_add(b) ^ c).wrapping_add(d)
    }

    /// Encrypts one block given as its two words (left, right).
    #[inline]
    pub fn encrypt_words(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in (0..16).step_by(2) {
            l ^= self.p[i];
            r ^= self.f(l);
            r ^= self.p[i + 1];
            l ^= self.f(r);
        }
        (r ^ self.p[17], l ^ self.p[16])
    }

    /// Decrypts one block given as its two words (left, right).
    #[inline]
    pub fn decrypt_words(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in (2..18).rev().step_by(2) {
            l ^= self.p[i];
            r ^= self.f(l);
            r ^= self.p[i - 1];
            l ^= self.f(r);
        }
        (r ^ self.p[0], l ^ self.p[1])
    }

    /// Encrypts `data` in place, 8 bytes at a time; a trailing partial block is left as it is.
    pub fn encrypt(&self, data: &mut [u8]) {
        for block in data.chunks_exact_mut(8) {
            let (l, r) = read_block(block);
            let (l, r) = self.encrypt_words(l, r);
            write_block(block, l, r);
        }
    }

    /// Decrypts `data` in place, 8 bytes at a time; a trailing partial block is left as it is.
    pub fn decrypt(&self, data: &mut [u8]) {
        for block in data.chunks_exact_mut(8) {
            let (l, r) = read_block(block);
            let (l, r) = self.decrypt_words(l, r);
            write_block(block, l, r);
        }
    }
}

#[inline(always)]
fn read_block(block: &mut [u8]) -> (u32, u32) {
    let l = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    let r = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    (l, r)
}

#[inline(always)]
fn write_block(block: &mut [u8], l: u32, r: u32) {
    block[..4].copy_from_slice(&l.to_le_bytes());
    block[4..8].copy_from_slice(&r.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Eric Young's published Blowfish test vector (key FEDCBA9876543210): the legacy variant
    /// is textbook Blowfish on words.
    #[test]
    fn legacy_matches_textbook_blowfish() {
        let bf = Blowfish::new(&hex("FEDCBA9876543210"), Variant::Legacy).unwrap();
        assert_eq!(
            bf.encrypt_words(0x0123_4567, 0x89AB_CDEF),
            (0x0ACE_AB0F, 0xC6A0_A28D)
        );
        assert_eq!(
            bf.decrypt_words(0x0ACE_AB0F, 0xC6A0_A28D),
            (0x0123_4567, 0x89AB_CDEF)
        );
    }

    /// Vectors from a model of Telltale's Blowfish routines (both variants), built by
    /// disassembly and confirmed on real archives. 19 bytes: the last 3 stay as they are.
    #[test]
    fn reference_vectors() {
        let cases: [(&[u8], Variant, &str); 4] = [
            (
                b"TestKey7",
                Variant::V7,
                "55f1fb0d1e7952420871a23e7a69d97b101112",
            ),
            (
                b"TestKey7",
                Variant::Legacy,
                "97c9909f0ea4ef307a98973e4dbdd523101112",
            ),
            (
                &[0x96, 0xca, 0x99, 0x9f],
                Variant::V7,
                "c28d55ad34d0246a0b18dafbfa3891c6101112",
            ),
            (
                &[0x96, 0xca, 0x99, 0x9f],
                Variant::Legacy,
                "74bd86f074c35042d030c933fd690399101112",
            ),
        ];
        let plain: Vec<u8> = (0..19).collect();
        for (key, variant, want) in cases {
            // The second key repeats 14 times in the model; the schedule cycles the key, so a
            // single copy gives the same cipher.
            let bf = Blowfish::new(key, variant).unwrap();
            let mut data = plain.clone();
            bf.encrypt(&mut data);
            assert_eq!(data, hex(want), "{variant:?}");
            bf.decrypt(&mut data);
            assert_eq!(data, plain);
        }
    }

    #[test]
    fn key_ends_at_zero_byte() {
        let a = Blowfish::new(b"abc\0def", Variant::V7).unwrap();
        let b = Blowfish::new(b"abc", Variant::V7).unwrap();
        assert_eq!(a.encrypt_words(1, 2), b.encrypt_words(1, 2));
        assert_eq!(Blowfish::new(b"\0abc", Variant::V7).unwrap_err(), EmptyKey);
        assert_eq!(Blowfish::new(b"", Variant::Legacy).unwrap_err(), EmptyKey);
    }
}
