# ttarch2-rs

A Rust reimplementation of **cls-ttgd**, the FreeArc filter that decrypts and encrypts Telltale
Games archives (`.ttarch`, `.ttarch2`) on the fly, for Windows x86-64, Linux x86-64 and Linux
aarch64. It is built from the published source of ttarchext (Luigi Auriemma) and from reverse
engineering of the binaries cls-ttgd and the QuickBMS scripts ship. The later goal is a native
plugin for rxtool.

## Status

| Step | What | State |
|---|---|---|
| 1 | Crypto core: both Telltale Blowfish variants, the 71 game keys | done |
| 2a | `.ttarch2` containers: scanning, auto key, strict check, bit-exact recompression, threads | done |
| 2b | `.ttarch` archives, versions 1 to 9 and old mode 2 | done; versions 7 and 8 confirmed on 9 real archives |
| 3 | Command-line tool `ttgd` with the cls-ttgd options, stdin and stdout | working; grows with 2b |
| 4 | Release builds for the three targets | push a `v*` tag: the Release workflow attaches them to a GitHub release |

## Usage

```sh
ttgd encode -r game.ttarch2 game.ttgd     # decrypt and unpack (any key found automatically)
ttgd decode game.ttgd game.ttarch2        # restore the original, byte for byte
cat *.ttarch2 | ttgd encode -r | zstd -19 > packed.zst   # streams work too
ttgd games                                # the 71 predefined keys
```

Options of `encode`: `-g N` (game key), `-k HEX` (custom key), `-r` (inflate compressed
chunks), `-s` (strict: only touch containers the key checks out on), `-t N` (threads). The
cls-ttgd spelling works as well: `ttgd encode game=60:r:t=4 in out`.

`-V N` (or `ver=N`) picks the Blowfish variant for `.ttarch` as a format version; by default
each archive's own version decides. Old mode 2 archives (Bone 2.0) are only looked for with
`-g 65` or `-g 66`.

The encoder finds archives anywhere in its input (one archive, or many files concatenated),
so it fits in front of any compressor. The output format is described at the top of
`crates/ttgd-core/src/stream.rs`. It is not compatible with what cls-ttgd writes into a
FreeArc archive.

## Layout

- `crates/ttgd` - the command-line tool.
- `crates/ttgd-core` - the library: `blowfish` (the two variants), `keys` (the game table and
  hex key parsing), `ttarch2` (container headers), `stream` (encoder and decoder).
- `crates/ttgd-zlib` - raw deflate through the reference zlib, built from source on every
  target, so recompression is bit-exact everywhere. The only crate with `unsafe` code.
- `tools/gen_pi_tables.py` - regenerates the Blowfish constants from the digits of pi.
- `docs/FORMATS.md` - what is known about the ciphers and containers, with where each fact
  comes from.

## Testing on real archives

No game files are in this repository. To check the ciphers on your own archives:

```sh
TTGD_SAMPLES=/path/to/folder/with/ttarch2/files cargo test --release --test real_samples -- --nocapture
```

## Licence

GPL-3.0-or-later. Parts are translated from ttarchext 0.3.2, Copyright 2009-2019 Luigi
Auriemma, GPL-2.0-or-later; each such file says so.
