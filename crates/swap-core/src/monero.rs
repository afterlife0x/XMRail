//! Monero address encoding (PROTOCOL.md §3.5).
//!
//! Monero uses a block-wise base58 (8-byte blocks → 11 characters) and a
//! 4-byte Keccak-256 checksum. Only the pieces needed by the swap are
//! implemented: building the joint standard address and validating
//! destination addresses (standard, subaddress, integrated).

use core::fmt;
use std::str::FromStr;

use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::keys::PublicKey;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const FULL_BLOCK: usize = 8;
const FULL_ENCODED_BLOCK: usize = 11;
/// Encoded length for a block of `i` bytes.
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

/// Piconero per XMR.
pub const PICONERO_PER_XMR: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("invalid base58 character")]
    InvalidCharacter,
    #[error("invalid base58 block length")]
    InvalidLength,
    #[error("base58 block overflow")]
    Overflow,
    #[error("checksum mismatch")]
    Checksum,
    #[error("unknown address prefix {0}")]
    UnknownPrefix(u64),
    #[error("address belongs to {found:?}, expected {expected:?}")]
    WrongNetwork { expected: Network, found: Network },
    #[error("address key is not a valid curve point")]
    InvalidKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Network {
    Mainnet = 0,
    Stagenet = 1,
    Testnet = 2,
}

impl Network {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Mainnet),
            1 => Some(Self::Stagenet),
            2 => Some(Self::Testnet),
            _ => None,
        }
    }

    const fn prefixes(self) -> [u64; 3] {
        // (standard, integrated, subaddress)
        match self {
            Network::Mainnet => [18, 19, 42],
            Network::Stagenet => [24, 25, 36],
            Network::Testnet => [53, 54, 63],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Standard,
    Subaddress,
    Integrated { payment_id: [u8; 8] },
}

/// A parsed Monero address. Keys are checked to decompress; they are not
/// required to be torsion-free (that is the owner's concern for destinations).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub kind: AddressKind,
    pub spend: [u8; 32],
    pub view: [u8; 32],
}

impl Address {
    /// Standard (main) address for the given public keys.
    pub fn standard(network: Network, spend: &PublicKey, view: &PublicKey) -> Self {
        Self { network, kind: AddressKind::Standard, spend: spend.to_bytes(), view: view.to_bytes() }
    }

    pub fn parse(s: &str) -> Result<Self, AddressError> {
        let raw = decode(s)?;
        if raw.len() < 1 + 64 + 4 {
            return Err(AddressError::InvalidLength);
        }
        let (body, checksum) = raw.split_at(raw.len() - 4);
        if Keccak256::digest(body)[..4] != *checksum {
            return Err(AddressError::Checksum);
        }
        let (prefix, used) = read_varint(body).ok_or(AddressError::InvalidLength)?;
        let rest = &body[used..];
        let (network, kind_idx) = [Network::Mainnet, Network::Stagenet, Network::Testnet]
            .into_iter()
            .find_map(|n| n.prefixes().iter().position(|p| *p == prefix).map(|i| (n, i)))
            .ok_or(AddressError::UnknownPrefix(prefix))?;
        let expected_len = if kind_idx == 1 { 72 } else { 64 };
        if rest.len() != expected_len {
            return Err(AddressError::InvalidLength);
        }
        let mut spend = [0u8; 32];
        let mut view = [0u8; 32];
        spend.copy_from_slice(&rest[..32]);
        view.copy_from_slice(&rest[32..64]);
        // Points, in their one canonical encoding, as Monero requires.
        for k in [&spend, &view] {
            match CompressedEdwardsY(*k).decompress() {
                Some(p) if p.compress().0 == *k => {}
                _ => return Err(AddressError::InvalidKey),
            }
        }
        let kind = match kind_idx {
            0 => AddressKind::Standard,
            1 => {
                let mut payment_id = [0u8; 8];
                payment_id.copy_from_slice(&rest[64..72]);
                AddressKind::Integrated { payment_id }
            }
            _ => AddressKind::Subaddress,
        };
        Ok(Self { network, kind, spend, view })
    }

    /// Parses and requires a specific network.
    pub fn parse_for(s: &str, network: Network) -> Result<Self, AddressError> {
        let a = Self::parse(s)?;
        if a.network != network {
            return Err(AddressError::WrongNetwork { expected: network, found: a.network });
        }
        Ok(a)
    }

    fn encode(&self) -> String {
        let [std, integ, sub] = self.network.prefixes();
        let prefix = match self.kind {
            AddressKind::Standard => std,
            AddressKind::Integrated { .. } => integ,
            AddressKind::Subaddress => sub,
        };
        let mut body = Vec::with_capacity(1 + 72 + 4);
        write_varint(&mut body, prefix);
        body.extend_from_slice(&self.spend);
        body.extend_from_slice(&self.view);
        if let AddressKind::Integrated { payment_id } = self.kind {
            body.extend_from_slice(&payment_id);
        }
        let checksum = Keccak256::digest(&body);
        body.extend_from_slice(&checksum[..4]);
        encode(&body)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.encode())
    }
}

impl FromStr for Address {
    type Err = AddressError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Address::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Monero's varint, read as strictly as Monero does: no overlong form (a
/// final zero byte after the first) and no value above `u64::MAX`.
fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &b) in data.iter().enumerate().take(10) {
        let bits = u64::from(b & 0x7f);
        if i == 9 && bits > 1 {
            return None;
        }
        v |= bits << (7 * i);
        if b & 0x80 == 0 {
            if b == 0 && i > 0 {
                return None;
            }
            return Some((v, i + 1));
        }
    }
    None
}

fn encode_block(block: &[u8], out: &mut Vec<u8>) {
    debug_assert!(!block.is_empty() && block.len() <= FULL_BLOCK);
    let mut num = block.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let size = ENCODED_BLOCK_SIZES[block.len()];
    let mut chars = [ALPHABET[0]; FULL_ENCODED_BLOCK];
    let mut i = size;
    while num > 0 {
        i -= 1;
        chars[i] = ALPHABET[(num % 58) as usize];
        num /= 58;
    }
    out.extend_from_slice(&chars[..size]);
}

/// Monero base58 encoding.
pub fn encode(data: &[u8]) -> String {
    let mut out = Vec::with_capacity(data.len() / FULL_BLOCK * FULL_ENCODED_BLOCK + FULL_ENCODED_BLOCK);
    for chunk in data.chunks(FULL_BLOCK) {
        encode_block(chunk, &mut out);
    }
    String::from_utf8(out).expect("alphabet is ASCII")
}

fn decode_block(chars: &[u8], out: &mut Vec<u8>) -> Result<(), AddressError> {
    let size = ENCODED_BLOCK_SIZES.iter().position(|s| *s == chars.len()).ok_or(AddressError::InvalidLength)?;
    if size == 0 {
        return Err(AddressError::InvalidLength);
    }
    let mut num: u128 = 0;
    for c in chars {
        let digit = ALPHABET.iter().position(|a| a == c).ok_or(AddressError::InvalidCharacter)?;
        num = num * 58 + digit as u128;
    }
    if num >> (8 * size) != 0 {
        return Err(AddressError::Overflow);
    }
    let bytes = (num as u64).to_be_bytes();
    out.extend_from_slice(&bytes[FULL_BLOCK - size..]);
    Ok(())
}

/// Monero base58 decoding.
pub fn decode(s: &str) -> Result<Vec<u8>, AddressError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / FULL_ENCODED_BLOCK * FULL_BLOCK + FULL_BLOCK);
    for chunk in bytes.chunks(FULL_ENCODED_BLOCK) {
        decode_block(chunk, &mut out)?;
    }
    Ok(out)
}

/// Formats piconero as a decimal XMR string (exact, no floating point).
pub fn format_xmr(piconero: u64) -> String {
    let whole = piconero / PICONERO_PER_XMR;
    let frac = piconero % PICONERO_PER_XMR;
    if frac == 0 {
        return format!("{whole}");
    }
    let s = format!("{frac:012}");
    format!("{whole}.{}", s.trim_end_matches('0'))
}

/// Parses a decimal XMR string into piconero (exact, at most 12 decimals).
pub fn parse_xmr(s: &str) -> Option<u64> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if frac.len() > 12 || (whole.is_empty() && frac.is_empty()) || !digits(whole) || !digits(frac) {
        return None;
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let frac_val: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<12}").parse().ok()? };
    whole.checked_mul(PICONERO_PER_XMR)?.checked_add(frac_val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;
    use rand::rngs::OsRng;

    /// Monero General Fund donation address (mainnet), widely published.
    const GENERAL_FUND: &str =
        "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H";

    #[test]
    fn parses_known_mainnet_address() {
        let a = Address::parse(GENERAL_FUND).unwrap();
        assert_eq!(a.network, Network::Mainnet);
        assert_eq!(a.kind, AddressKind::Subaddress);
        assert_eq!(a.to_string(), GENERAL_FUND);
    }

    /// An address from raw parts, with a valid checksum.
    fn raw_address(prefix: &[u8], spend: &[u8; 32], view: &[u8; 32]) -> String {
        let mut body = prefix.to_vec();
        body.extend_from_slice(spend);
        body.extend_from_slice(view);
        let checksum = Keccak256::digest(&body);
        body.extend_from_slice(&checksum[..4]);
        encode(&body)
    }

    #[test]
    fn non_canonical_addresses_are_refused_as_monero_does() {
        let spend = SecretKey::generate(&mut OsRng).public_key().to_bytes();
        let view = SecretKey::generate(&mut OsRng).public_key().to_bytes();
        // Mainnet standard prefix 18, canonical and overlong.
        assert!(Address::parse(&raw_address(&[0x12], &spend, &view)).is_ok());
        assert!(Address::parse(&raw_address(&[0x92, 0x00], &spend, &view)).is_err(), "overlong varint");
        // y = p + 1: decompresses (to the identity) but is not canonical.
        let mut p_plus_1 = [0xffu8; 32];
        p_plus_1[0] = 0xee;
        p_plus_1[31] = 0x7f;
        assert!(CompressedEdwardsY(p_plus_1).decompress().is_some());
        assert_eq!(Address::parse(&raw_address(&[0x12], &p_plus_1, &view)), Err(AddressError::InvalidKey));
        assert_eq!(Address::parse(&raw_address(&[0x12], &spend, &p_plus_1)), Err(AddressError::InvalidKey));
    }

    #[test]
    fn varints_are_read_strictly() {
        assert_eq!(read_varint(&[0x00]), Some((0, 1)));
        assert_eq!(read_varint(&[0x80, 0x01]), Some((128, 2)));
        assert_eq!(read_varint(&[0x80, 0x00]), None, "overlong zero");
        assert_eq!(read_varint(&[0xff; 9].iter().copied().chain([0x01]).collect::<Vec<_>>()), Some((u64::MAX, 10)));
        assert_eq!(read_varint(&[0xff; 9].iter().copied().chain([0x02]).collect::<Vec<_>>()), None, "above u64::MAX");
        assert_eq!(read_varint(&[0x80; 10]), None, "unterminated");
    }

    #[test]
    fn roundtrip_generated_addresses() {
        for network in [Network::Mainnet, Network::Stagenet, Network::Testnet] {
            let spend = SecretKey::generate(&mut OsRng).public_key();
            let view = SecretKey::generate(&mut OsRng).public_key();
            let a = Address::standard(network, &spend, &view);
            let s = a.to_string();
            assert_eq!(s.len(), 95);
            assert_eq!(Address::parse(&s).unwrap(), a);
            assert!(Address::parse_for(&s, network).is_ok());
            let other = if network == Network::Mainnet { Network::Stagenet } else { Network::Mainnet };
            assert!(matches!(Address::parse_for(&s, other), Err(AddressError::WrongNetwork { .. })));
        }
        let mainnet_prefix = Address::standard(
            Network::Mainnet,
            &SecretKey::generate(&mut OsRng).public_key(),
            &SecretKey::generate(&mut OsRng).public_key(),
        )
        .to_string();
        assert!(mainnet_prefix.starts_with('4'));
    }

    #[test]
    fn rejects_corruption() {
        let mut s = GENERAL_FUND.to_string().into_bytes();
        s[10] = if s[10] == b'a' { b'b' } else { b'a' };
        assert!(Address::parse(core::str::from_utf8(&s).unwrap()).is_err());
        assert_eq!(Address::parse(&GENERAL_FUND.replace('8', "0")), Err(AddressError::InvalidCharacter));
        assert!(Address::parse(&GENERAL_FUND[..90]).is_err());
    }

    #[test]
    fn base58_block_edges() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
            let ff = vec![0xffu8; len];
            assert_eq!(decode(&encode(&ff)).unwrap(), ff);
        }
        // "zzzzzzzzzzz" overflows 64 bits.
        assert_eq!(decode("zzzzzzzzzzz"), Err(AddressError::Overflow));
    }

    #[test]
    fn xmr_amounts() {
        assert_eq!(parse_xmr("1.5"), Some(1_500_000_000_000));
        assert_eq!(parse_xmr("0.000000000001"), Some(1));
        assert_eq!(parse_xmr(".25"), Some(250_000_000_000));
        assert_eq!(parse_xmr("0.0000000000001"), None);
        assert_eq!(parse_xmr("abc"), None);
        for signed in ["+1", "-1", "1.+5", "0.-5", "1.5 ", "1_000"] {
            assert_eq!(parse_xmr(signed), None, "{signed}");
        }
        assert_eq!(parse_xmr("18446745"), None); // overflow
        assert_eq!(format_xmr(1_500_000_000_000), "1.5");
        assert_eq!(format_xmr(1), "0.000000000001");
        assert_eq!(format_xmr(3 * PICONERO_PER_XMR), "3");
    }
}
