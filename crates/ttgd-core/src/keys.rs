//! The predefined game keys and custom key parsing.

use crate::blowfish::Variant;

/// Which archive family a game uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArchiveKind {
    /// `.ttarch`, format versions 1 to 9.
    Ttarch,
    /// `.ttarch2` (`TTA2`..`TTA4` inside `NCTT`/`ZCTT`/`ECTT` chunk containers).
    Ttarch2,
}

/// One entry of the predefined key table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameKey {
    /// The game id (`game=` of cls-ttgd).
    pub id: u32,
    /// The game's name.
    pub name: &'static str,
    /// The Blowfish key.
    pub key: &'static [u8],
    /// Archive family the game ships.
    pub kind: ArchiveKind,
    /// ttarchext's "old mode": 0 = normal, 1 = old header layout without encryption of the
    /// table, 2 = old layout with an encrypted table.
    pub old_mode: u8,
}

impl GameKey {
    /// The Blowfish variant used when no archive version says otherwise: V7 for `.ttarch2`
    /// games, as ttarchext does. For `.ttarch` the version in the archive header decides.
    pub fn default_variant(&self) -> Variant {
        match self.kind {
            ArchiveKind::Ttarch2 => Variant::V7,
            ArchiveKind::Ttarch => Variant::Legacy,
        }
    }
}

/// All predefined games, indexed by id.
pub fn games() -> &'static [GameKey] {
    crate::keys_table::GAMES
}

/// The game with this id, if there is one.
pub fn game(id: u32) -> Option<&'static GameKey> {
    games().get(id as usize)
}

/// Parses a key written in hexadecimal, as ttarchext's `-k` and cls-ttgd's `key=` accept it:
/// spaces, control characters, backslashes and `x` are skipped between byte pairs (so
/// `"\x96\xCA..."`, `96 CA ...` and `96CA...` all work), parsing stops at the first pair that is
/// not hexadecimal, and the key ends at its first zero byte.
pub fn parse_hex_key(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while i < bytes.len() && (bytes[i] <= b' ' || bytes[i] == b'\\' || bytes[i] == b'x') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // sscanf("%02x") accepts one or two hex digits.
        let mut n = 0u32;
        let mut digits = 0;
        while digits < 2 && i < bytes.len() {
            match (bytes[i] as char).to_digit(16) {
                Some(d) => {
                    n = n * 16 + d;
                    digits += 1;
                    i += 1;
                }
                None => break,
            }
        }
        if digits == 0 {
            break;
        }
        if n == 0 {
            break;
        }
        out.push(n as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_indexed_by_id() {
        assert_eq!(games().len(), 71);
        for (i, g) in games().iter().enumerate() {
            assert_eq!(g.id as usize, i);
            assert!(!g.key.is_empty() && !g.key.contains(&0), "{}", g.name);
        }
        assert_eq!(game(54).unwrap().name, "The Wolf Among Us");
        assert_eq!(game(54).unwrap().kind, ArchiveKind::Ttarch2);
        assert_eq!(game(22).unwrap().old_mode, 1);
        assert!(game(71).is_none());
    }

    #[test]
    fn hex_key_forms() {
        let want = vec![0x96, 0xCA, 0x01];
        assert_eq!(parse_hex_key("96CA01"), want);
        assert_eq!(parse_hex_key("96 ca 01"), want);
        assert_eq!(parse_hex_key("\\x96\\xCA\\x01"), want);
        assert_eq!(parse_hex_key("96CA01zz55"), want);
        assert_eq!(parse_hex_key("96CA0055"), vec![0x96, 0xCA]);
    }
}
