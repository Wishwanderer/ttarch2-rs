//! `ttgd`: the command-line front end.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::process::ExitCode;
use ttgd_core::{decode, encode, games, parse_hex_key, DecodeOptions, EncodeOptions, KeyChoice};

const USAGE: &str = "\
ttgd - Telltale Games archive filter (a Rust reimplementation of cls-ttgd)

Usage:
  ttgd encode [options] [INPUT [OUTPUT]]   archive bytes -> TTGD stream
  ttgd decode [options] [INPUT [OUTPUT]]   TTGD stream -> original bytes
  ttgd games                               list the predefined game keys

INPUT and OUTPUT default to standard input and output; '-' names them too.

Options (encode):
  -g, --game N     use the key of game N (see 'ttgd games'); default: try all keys
  -k, --key HEX    use this key, in hexadecimal (\"96CA99...\" or \"\\x96\\xCA...\")
  -V, --ver N      Blowfish variant for .ttarch as a format version (7+: the
                   version 7 cipher); default: each archive's own version
  -r, --recompress also inflate compressed chunks (restored bit-exactly)
  -s, --strict     only touch containers whose first chunk checks out with the key
  -t, --threads N  worker threads (default: one per CPU)
  -q, --quiet      no summary on standard error
cls-ttgd style options are accepted too: game=N key=HEX ver=N r strict t=N, joined
with ':' as in 'game=60:r:t=4'.

Options (decode):
  -t, --threads N  worker threads (default: one per CPU)
";

struct Args {
    cmd: String,
    enc: EncodeOptions,
    quiet: bool,
    files: Vec<String>,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let cmd = it.next().ok_or("no command given")?;
    let mut a = Args {
        cmd,
        enc: EncodeOptions::default(),
        quiet: false,
        files: Vec::new(),
    };
    let num = |v: Option<String>, what: &str| -> Result<u32, String> {
        let v = v.ok_or(format!("{what} needs a value"))?;
        v.parse().map_err(|_| format!("bad {what}: {v}"))
    };
    let key = |v: &str| -> Result<KeyChoice, String> {
        let k = parse_hex_key(v);
        if k.is_empty() {
            return Err(format!("bad key: {v}"));
        }
        Ok(KeyChoice::Custom(k))
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-g" | "--game" => a.enc.key = KeyChoice::Game(num(it.next(), "game")?),
            "-k" | "--key" => a.enc.key = key(&it.next().ok_or("key needs a value")?)?,
            "-V" | "--ver" => a.enc.version = Some(num(it.next(), "version")?),
            "-r" | "--recompress" => a.enc.recompress = true,
            "-s" | "--strict" => a.enc.strict = true,
            "-t" | "--threads" => a.enc.threads = num(it.next(), "thread count")? as usize,
            "-q" | "--quiet" => a.quiet = true,
            "-h" | "--help" => return Err(String::new()),
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option {s}")),
            s if s.contains('=') || s == "r" || s == "strict" || s.contains(':') => {
                for part in s.split(':').filter(|p| !p.is_empty()) {
                    let (k, v) = part.split_once('=').unwrap_or((part, ""));
                    match k {
                        "game" => a.enc.key = KeyChoice::Game(num(Some(v.into()), "game")?),
                        "key" => a.enc.key = key(v)?,
                        "r" => a.enc.recompress = true,
                        "strict" => a.enc.strict = true,
                        "t" => a.enc.threads = num(Some(v.into()), "thread count")? as usize,
                        "ver" => a.enc.version = Some(num(Some(v.into()), "version")?),
                        "ttgd" => {}
                        _ => return Err(format!("unknown option {part}")),
                    }
                }
            }
            _ => a.files.push(arg),
        }
    }
    if a.files.len() > 2 {
        return Err("too many file names".into());
    }
    if let KeyChoice::Game(id) = a.enc.key {
        if ttgd_core::game(id).is_none() {
            return Err(format!("unknown game id {id} (0 to {})", games().len() - 1));
        }
    }
    Ok(a)
}

fn open_in(name: Option<&String>) -> io::Result<Box<dyn Read>> {
    match name.map(String::as_str) {
        None | Some("-") => Ok(Box::new(io::stdin().lock())),
        Some(p) => Ok(Box::new(File::open(p)?)),
    }
}

fn open_out(name: Option<&String>) -> io::Result<Box<dyn Write>> {
    match name.map(String::as_str) {
        None | Some("-") => Ok(Box::new(BufWriter::with_capacity(
            1 << 20,
            io::stdout().lock(),
        ))),
        Some(p) => Ok(Box::new(BufWriter::with_capacity(
            1 << 20,
            File::create(p)?,
        ))),
    }
}

fn run(a: Args) -> io::Result<()> {
    match a.cmd.as_str() {
        "games" => {
            let mut out = io::stdout().lock();
            for g in games() {
                let kind = match g.kind {
                    ttgd_core::ArchiveKind::Ttarch => "ttarch ",
                    ttgd_core::ArchiveKind::Ttarch2 => "ttarch2",
                };
                writeln!(out, "{:>3}  {kind}  {}", g.id, g.name)?;
            }
            Ok(())
        }
        "encode" | "e" => {
            let input = open_in(a.files.first())?;
            let output = open_out(a.files.get(1))?;
            let s = encode(input, output, &a.enc)?;
            if !a.quiet {
                let keys: Vec<String> = s
                    .keys_used
                    .iter()
                    .map(|k| k.map_or("custom".to_string(), |id| format!("game {id}")))
                    .collect();
                eprintln!(
                    "ttgd: {} -> {} bytes; {} .ttarch2 containers, {} .ttarch archives ({}); chunks: {} inflated, {} decrypted, {} as is",
                    s.bytes_in,
                    s.bytes_out,
                    s.containers,
                    s.archives,
                    if keys.is_empty() { "no keys".to_string() } else { keys.join(", ") },
                    s.chunks_inflated,
                    s.chunks_decrypted,
                    s.chunks_verbatim
                );
            }
            Ok(())
        }
        "decode" | "d" => {
            let input = open_in(a.files.first())?;
            let output = open_out(a.files.get(1))?;
            decode(
                input,
                output,
                &DecodeOptions {
                    threads: a.enc.threads,
                },
            )?;
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown command {other}"),
        )),
    }
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("ttgd: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ttgd: {e}");
            ExitCode::FAILURE
        }
    }
}
