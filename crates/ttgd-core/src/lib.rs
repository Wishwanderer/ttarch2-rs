//! Telltale Games archive cryptography and container formats.
//!
//! A Rust reimplementation of the parts of cls-ttgd (a FreeArc compression-chain filter by
//! the krinkels.org community) and ttarchext (Luigi Auriemma) that read and write Telltale Tool
//! archives: the Blowfish variants, the game key table and the `.ttarch` and `.ttarch2`
//! containers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod blowfish;
pub mod keys;
mod keys_table;
mod pi_tables;
pub mod piece;
pub mod stream;
pub mod ttarch;
pub mod ttarch2;
mod varint;

pub use blowfish::{Blowfish, Variant};
pub use keys::{game, games, parse_hex_key, ArchiveKind, GameKey};
pub use stream::{decode, encode, DecodeOptions, EncodeOptions, KeyChoice, Stats};
