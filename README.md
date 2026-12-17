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
| 2 | `.ttarch` (versions 1 to 9) and `.ttarch2` containers, strict check, recompression, threads | next |
| 3 | Command-line tool with the cls-ttgd options, stdin and stdout | planned |
| 4 | Release builds for the three targets | CI in place |

## Layout

- `crates/ttgd-core` - the library: `blowfish` (the two variants), `keys` (the game table and
  hex key parsing).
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
