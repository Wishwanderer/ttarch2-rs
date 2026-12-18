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

## 4. `.ttarch` (versions 1 to 9)

The layout is described at the top of `crates/ttgd-core/src/ttarch.rs`. [EXT] In short: a
header (version, info_mode, type3, and from version 3 files_mode, the chunk table, the data
size, version-dependent fields and the chunk size in KiB from version 7), the info size (and
from version 7 with files_mode 2 the compressed size), the file table, then the data.

- The table is encrypted when info_mode is 1 (the variant follows the version: V7 from 7), and
  from version 7 with files_mode 2 the encrypted table is then compressed. [EXT]
- Chunks (when the chunk count is not 0) are zlib or raw deflate, encrypted after compression
  when files_mode is 2 or more and info_mode is 1; a chunk at the full chunk size is stored.
  [EXT]
- Old mode 2 (Bone 2.0, games 65 and 66): just a u32 table size, the encrypted table and the
  files. Old mode 1 (game 22) has nothing encrypted. [EXT]
- Unchunked data that is encrypted as a whole (files_mode 2 without chunks) is left as it is:
  ttarchext's handling of it is unclear. [EXT]

Finding archives in a stream: a header is only taken when its file table checks out
(folder and file names printable, every "zero" field zero, nothing left over but the
version 1-2 trailer and padding), after decryption with a key when it is encrypted. A plain
table is only taken when its chunks are being recompressed and the first one inflates, since
plain tables are what false matches in other data look like. None of this is confirmed on
real `.ttarch` files... was the state before the owner's samples; now:

**Confirmed on 9 real archives** (Tales of Monkey Island 104, Sam & Max 303, Poker Night 2;
versions 7 and 8) [REAL]:

- The header layout above, for versions 7 and 8, with and without chunks.
- Encrypted tables with the game key and the V7 variant (games 29, 35, 53), found
  automatically. Encrypted tables are **not** always a whole number of Blowfish blocks
  (Sam & Max 303 voice: 86,125 bytes); the tail is not encrypted.
- Chunked archives (files_mode 2, 64 KiB chunks): every one of 8,636 compressed chunks
  recompresses exactly. One chunked archive has a plain table (info_mode 0) and plain chunks.
- Unchunked archives hold files as they are: meta streams (`ERTM`, not encrypted), FSB and
  AUD audio, and `.lenc` scripts, which are encrypted file by file (not handled yet).
- Every archive round-trips byte for byte; `xz` on the chunked Sam & Max data archive
  shrinks by 25% more after `ttgd encode -r`.

## 5. Recompression

Every compressed chunk of the three samples (9,460 chunks) is reproduced exactly by zlib
1.3/1.4 `deflateInit2(level 9, Z_DEFLATED, windowBits -15, memLevel 9, Z_DEFAULT_STRATEGY)`.
zlib-rs 0.5 with the same settings reproduces about 3% of them, so the reference C zlib is
used. [REAL] For other archives the encoder finds the settings of the first compressed chunk
by trying every level and memLevel, with and without the zlib wrapper, then tries those first.

## 6. Open

- Oodle-compressed containers (`zCTT`/`eCTT` with id 1) are only decrypted, not unpacked.
- cls-ttgd's own FreeArc stream layout is not reproduced (owner's decision: not needed).
- Versions 1 to 6 and old mode 2 are still only checked on synthetic archives.
- `.lenc` files (encrypted Lua) inside archives are not decrypted; they are a few MB per game.
