# Telltale archive formats and ciphers

Each fact carries where it comes from:

- **[DLL]** read in the disassembly of `blowfish_ttarch.dll` (the QuickBMS helper) or
  `cls-ttgd(-x64).dll`, and confirmed on real archives;
- **[EXT]** read in the ttarchext 0.3.2 source, not yet confirmed by a run;
- **[REAL]** confirmed on real archives (counts only are recorded).

## 1. Blowfish

Both variants read each 8-byte block as two little-endian 32-bit words, left word first, and
leave a trailing partial block untouched. The key ends at its first zero byte (it is passed as
a C string) and is cycled over the 18 P entries as in textbook Blowfish. [DLL]

| Variant | Used for | Difference from textbook Blowfish |
|---|---|---|
| Legacy | `.ttarch` versions 1 to 6 | none, apart from the word order above [DLL] |
| V7 | `.ttarch` versions 7 to 9, all `.ttarch2` | S-box 0 entry 118 is byte-swapped before the key schedule; the encrypt and decrypt rounds use P with entries 1<->3 and 2<->4 exchanged; the key schedule runs the unmodified rounds [DLL][REAL] |

The variant switch is `version >= 7`. [DLL][EXT]

## 2. Game keys

cls-ttgd numbers 71 games (ids 0 to 70; its readme says 0 to 69). Ids 0 to 67 are
ttarchext's table in the same order; 68 (The Walking Dead: The Final Season), 69 and 70 (the
Sam & Max remasters) are new in cls-ttgd. Three games use ttarchext's "old mode": 22 (mode 1),
65 and 66 (mode 2). [DLL][EXT]

## 3. `.ttarch2` chunk containers

| Magic (bytes) | Meaning |
|---|---|
| `NCTT` | uncompressed: u64 data size, then the `TTA*` data [EXT] |
| `ZCTT` | compressed chunks [EXT][REAL] |
| `ECTT` | compressed and encrypted chunks (V7) [EXT][REAL] |
| `zCTT` / `eCTT` | as above, followed by a u32 compression id: 0 zlib, 1 Oodle [EXT] |

`ZCTT`/`ECTT` header: u32 chunk size (0x10000 in every sample), u32 chunk count, then
count + 1 u64 absolute offsets. Each chunk is raw deflate (no zlib header) of one chunk of
data, except that a chunk whose stored size equals the chunk size is kept uncompressed. In
`ECTT` every chunk is encrypted separately, whole 8-byte blocks only. Changing `ECTT` to
`ZCTT` and decrypting each chunk is exactly what the QuickBMS script does. [EXT][REAL]

Inside is a `TTA4` (or `TTA3`, `TTA2`) archive: names size, file count, a 32-byte record
per file (u64 name hash, u64 offset, u32 size, u32 unknown, u16 name block, u16 name
offset), the names, then the data. [EXT][REAL: first chunk starts with `4ATT`]

## 4. Recompression

Every compressed chunk of the three samples (9,460 chunks) is reproduced exactly by zlib
1.3/1.4 `deflateInit2(level 9, Z_DEFLATED, windowBits -15, memLevel 9, Z_DEFAULT_STRATEGY)`.
zlib-rs 0.5 with the same settings reproduces about 3% of them, so the reference C zlib is
used. [REAL]

## 5. Open

- Oodle-compressed containers (`zCTT`/`eCTT` with id 1) are only decrypted, not unpacked.
- cls-ttgd's own FreeArc stream layout is not reproduced (owner's decision: not needed).
- `.ttarch` versions 1 to 9 and the old modes, from the ttarchext source; no `.ttarch`
  samples yet.
