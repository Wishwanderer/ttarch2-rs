//! Checks the ciphers on real archives, when the owner points `TTGD_SAMPLES` at a folder of
//! them. Nothing from the samples is stored in the repository; without the variable the test
//! does nothing.
//!
//! For each `.ttarch2` file: every chunk of an `ECTT` container must decrypt (with the game key
//! found on the first chunk) to raw deflate that inflates to at most one chunk; every chunk of
//! a `ZCTT` container must inflate as it is.

use std::path::PathBuf;
use ttgd_core::{games, ArchiveKind, Blowfish, Variant};

fn inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(data, limit).ok()?;
    Some(out)
}

#[test]
fn ttarch2_samples_decrypt_and_inflate() {
    let Some(dir) = std::env::var_os("TTGD_SAMPLES") else {
        eprintln!("TTGD_SAMPLES not set; skipped");
        return;
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ttarch2"))
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no .ttarch2 files in TTGD_SAMPLES");

    for (n, path) in files.iter().enumerate() {
        let data = std::fs::read(path).unwrap();
        let magic = &data[0..4];
        let chunk_size = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        let offsets: Vec<usize> = (0..=count)
            .map(|i| u64::from_le_bytes(data[12 + 8 * i..20 + 8 * i].try_into().unwrap()) as usize)
            .collect();
        let chunk = |i: usize| &data[offsets[i]..offsets[i + 1]];

        let cipher = match magic {
            b"ZCTT" => None,
            b"ECTT" => {
                let found = games()
                    .iter()
                    .filter(|g| g.kind == ArchiveKind::Ttarch2)
                    .find_map(|g| {
                        let bf = Blowfish::new(g.key, Variant::V7).unwrap();
                        let mut c = chunk(0).to_vec();
                        bf.decrypt(&mut c);
                        inflate(&c, chunk_size).map(|_| (g.id, bf))
                    });
                let (id, bf) = found.expect("no predefined key decrypts the first chunk");
                eprintln!("sample {n}: ECTT, game id {id}");
                Some(bf)
            }
            other => panic!("sample {n}: unexpected magic {other:?}"),
        };

        let mut total = 0usize;
        let mut stored = 0usize;
        for i in 0..count {
            let mut c = chunk(i).to_vec();
            if let Some(bf) = &cipher {
                bf.decrypt(&mut c);
            }
            // A chunk stored at full size is not compressed (as ttarchext reads it).
            let out = if c.len() == chunk_size {
                stored += 1;
                c
            } else {
                inflate(&c, chunk_size)
                    .unwrap_or_else(|| panic!("sample {n}: chunk {i} does not inflate"))
            };
            assert!(
                i + 1 == count || out.len() == chunk_size,
                "sample {n}: short chunk {i}"
            );
            if i == 0 {
                assert_eq!(&out[1..4], b"ATT", "sample {n}: no TTAx header");
            }
            total += out.len();
        }
        eprintln!("sample {n}: {count} chunks ({stored} stored), {total} bytes unpacked: ok");
    }
}

/// Every `.ttarch2` and `.ttarch` sample survives encode (with recompression) and decode byte
/// for byte, and each is found as an archive. A `.ttarch` with a plain table and no chunks
/// has nothing to undo and is allowed to pass through.
#[test]
fn samples_round_trip() {
    let Some(dir) = std::env::var_os("TTGD_SAMPLES") else {
        eprintln!("TTGD_SAMPLES not set; skipped");
        return;
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|e| {
                e.eq_ignore_ascii_case("ttarch2") || e.eq_ignore_ascii_case("ttarch")
            })
        })
        .collect();
    files.sort();
    for (n, path) in files.iter().enumerate() {
        let data = std::fs::read(path).unwrap();
        let mut enc = Vec::new();
        let opts = ttgd_core::EncodeOptions {
            recompress: true,
            ..Default::default()
        };
        let s = ttgd_core::encode(data.as_slice(), &mut enc, &opts).unwrap();
        let mut dec = Vec::new();
        ttgd_core::decode(enc.as_slice(), &mut dec, &Default::default()).unwrap();
        assert!(dec == data, "sample {n}: round trip differs");
        let plain_unchunked = data.len() > 8 && data[4] == 0 && data[16..20] == [0, 0, 0, 0];
        assert!(
            s.containers + s.archives == 1 || plain_unchunked,
            "sample {n}: not found as an archive"
        );
        eprintln!(
            "sample {n}: {} containers, {} archives, keys {:?}; chunks {} inflated, {} decrypted, {} as is: round trip ok",
            s.containers, s.archives, s.keys_used, s.chunks_inflated, s.chunks_decrypted, s.chunks_verbatim
        );
    }
}
