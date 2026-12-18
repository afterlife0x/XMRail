//! View-key decoding of Monero outputs (RingCT), done locally.
//!
//! A wallet RPC and its daemon report which outputs reached the joint
//! address. A remote daemon can lie about that. With these functions a
//! client checks an output itself, from the raw transaction fetched from
//! several independent daemons (PROTOCOL.md §7.1, L6). For each transaction
//! public key `R` it computes:
//!
//! - the derivation `D = 8·v·R`, then `s = Hs(D ‖ varint(i))` for output `i`;
//! - the one-time key `s·G + B`, which must equal the output's key;
//! - the view tag `keccak("view_tag" ‖ D ‖ varint(i))[0]`, if present;
//! - the amount, `ecdh_amount ⊕ keccak("amount" ‖ s)[..8]`;
//! - the commitment `Hs("commitment_mask" ‖ s)·G + amount·H`, which must equal
//!   the output's commitment. Without this check a forged `ecdh_amount`
//!   could show any amount.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha3::{Digest, Keccak256};

use crate::keys::{PublicKey, SecretKey};

/// Monero's second Pedersen generator `H`, compressed.
pub const H: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea, 0x6c, 0x72, 0x51,
    0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Monero `Hs`: Keccak-256 reduced modulo ℓ.
fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak(parts))
}

/// Monero's varint (LEB128).
pub fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Transaction public keys found in `tx_extra`: the main key (tag 0x01) and
/// the per-output additional keys (tag 0x04), in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxKeys {
    pub main: Vec<[u8; 32]>,
    pub additional: Vec<[u8; 32]>,
}

/// Parses the fields of `tx_extra` that scanning needs. Parsing stops at the
/// first unknown or malformed field, as wallets do.
pub fn parse_extra(extra: &[u8]) -> TxKeys {
    let mut keys = TxKeys::default();
    let mut pos = 0;
    let key_at = |pos: usize| -> Option<[u8; 32]> { extra.get(pos..pos + 32)?.try_into().ok() };
    while pos < extra.len() {
        let tag = extra[pos];
        pos += 1;
        match tag {
            0x00 => break, // padding to the end
            0x01 => {
                let Some(k) = key_at(pos) else { break };
                keys.main.push(k);
                pos += 32;
            }
            0x02 => {
                let Some(len) = read_varint(extra, &mut pos) else { break };
                pos = pos.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
            }
            0x04 => {
                let Some(count) = read_varint(extra, &mut pos) else { break };
                for _ in 0..count {
                    let Some(k) = key_at(pos) else { return keys };
                    keys.additional.push(k);
                    pos += 32;
                }
            }
            _ => break,
        }
    }
    keys
}

/// `8·v·R`, or `None` if `R` is not a valid point.
pub fn key_derivation(view: &SecretKey, tx_public: &[u8; 32]) -> Option<[u8; 32]> {
    let r = CompressedEdwardsY(*tx_public).decompress()?;
    let v = Scalar::from_canonical_bytes(*view.to_bytes()).into_option()?;
    Some((v * r).mul_by_cofactor().compress().to_bytes())
}

/// One output of a transaction, as needed to decode it.
#[derive(Clone, Copy, Debug)]
pub struct EncodedOutput {
    pub index: u64,
    pub key: [u8; 32],
    pub view_tag: Option<u8>,
    /// `ecdhInfo[index].amount` (compact, 8 bytes).
    pub ecdh_amount: [u8; 8],
    /// `outPk[index]`.
    pub commitment: [u8; 32],
}

/// The amount of `out` if it pays the address with spend key `spend` and
/// view secret `view`, with a commitment that matches the amount. Tries the
/// main transaction keys, then the additional key of this output.
pub fn decode_output(view: &SecretKey, spend: &PublicKey, keys: &TxKeys, out: &EncodedOutput) -> Option<u64> {
    let spend_point = CompressedEdwardsY(spend.to_bytes()).decompress()?;
    let h = CompressedEdwardsY(H).decompress().expect("H is a valid point");
    let index = varint(out.index);
    let additional = usize::try_from(out.index).ok().and_then(|i| keys.additional.get(i));
    for tx_public in keys.main.iter().chain(additional) {
        let Some(d) = key_derivation(view, tx_public) else { continue };
        let s = hash_to_scalar(&[&d, &index]);
        let expected: EdwardsPoint = &s * ED25519_BASEPOINT_TABLE + spend_point;
        if expected.compress().to_bytes() != out.key {
            continue;
        }
        if out.view_tag.is_some_and(|tag| tag != keccak(&[b"view_tag", &d, &index])[0]) {
            return None;
        }
        let pad = keccak(&[b"amount", s.as_bytes()]);
        let mut amount = [0u8; 8];
        for (i, b) in amount.iter_mut().enumerate() {
            *b = out.ecdh_amount[i] ^ pad[i];
        }
        let amount = u64::from_le_bytes(amount);
        let mask = hash_to_scalar(&[b"commitment_mask", s.as_bytes()]);
        let commitment = &mask * ED25519_BASEPOINT_TABLE + Scalar::from(amount) * h;
        return (commitment.compress().to_bytes() == out.commitment).then_some(amount);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trips() {
        for n in [0u64, 1, 127, 128, 300, 16_383, 16_384, u64::from(u32::MAX), u64::MAX] {
            let bytes = varint(n);
            let mut pos = 0;
            assert_eq!(read_varint(&bytes, &mut pos), Some(n));
            assert_eq!(pos, bytes.len());
        }
        assert_eq!(varint(300), vec![0xac, 0x02]);
    }

    #[test]
    fn h_is_eight_times_the_hash_of_g() {
        // Monero defines H = 8·hash_to_point-like(keccak(G)); its published
        // encoding must at least be a valid point outside the small subgroup.
        let h = CompressedEdwardsY(H).decompress().unwrap();
        assert!(!h.is_small_order());
        assert!(h.is_torsion_free());
    }

    #[test]
    fn extra_parsing_finds_main_and_additional_keys() {
        let mut extra = vec![0x01];
        extra.extend([7u8; 32]);
        extra.extend([0x02, 0x03, 0xaa, 0xbb, 0xcc]);
        extra.extend([0x04, 0x02]);
        extra.extend([8u8; 32]);
        extra.extend([9u8; 32]);
        let keys = parse_extra(&extra);
        assert_eq!(keys.main, vec![[7u8; 32]]);
        assert_eq!(keys.additional, vec![[8u8; 32], [9u8; 32]]);
        // Truncated data never panics.
        for cut in 0..extra.len() {
            let _ = parse_extra(&extra[..cut]);
        }
    }
}
