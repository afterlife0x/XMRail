//! Swap terms, canonical encoding and digest (PROTOCOL.md §4).

use core::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    chain::Chain,
    keys::hex32,
    monero::{Address, AddressKind, Network},
};

pub const PROTOCOL_VERSION: u16 = 1;
const TERMS_TAG: &[u8] = b"xmr-sol-swap/v1/terms";

/// A 32-byte Solana address, displayed in base58. Kept dependency-free so the
/// core does not pull in the Solana SDK.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct SolPubkey(pub [u8; 32]);

impl SolPubkey {
    pub const ZERO: SolPubkey = SolPubkey([0u8; 32]);

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl fmt::Display for SolPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&bs58::encode(self.0).into_string())
    }
}

impl fmt::Debug for SolPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SolPubkey({self})")
    }
}

impl FromStr for SolPubkey {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 32];
        let n = bs58::decode(s).onto(&mut out).map_err(|e| e.to_string())?;
        if n != 32 {
            return Err(format!("expected 32 bytes, got {n}"));
        }
        Ok(SolPubkey(out))
    }
}

impl Serialize for SolPubkey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SolPubkey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The Solana-side asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Asset {
    Native,
    Token { mint: SolPubkey, token_program: SolPubkey },
}

impl Asset {
    pub fn mint(&self) -> SolPubkey {
        match self {
            Asset::Native => SolPubkey::ZERO,
            Asset::Token { mint, .. } => *mint,
        }
    }

    pub fn token_program(&self) -> SolPubkey {
        match self {
            Asset::Native => SolPubkey::ZERO,
            Asset::Token { token_program, .. } => *token_program,
        }
    }
}

/// Swap terms (PROTOCOL.md §4.1). Fields are in canonical-encoding order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapTerms {
    pub version: u16,
    /// The escrow chain. Selects how the chain fields below are read and
    /// which parameters apply; the digest commits to it (§4.3).
    #[serde(default)]
    pub chain: Chain,
    #[serde(with = "hex32")]
    pub solana_genesis: [u8; 32],
    pub program_id: SolPubkey,
    pub monero_network: Network,
    pub alice_sol: SolPubkey,
    pub bob_sol: SolPubkey,
    pub asset: Asset,
    pub sol_amount: u64,
    pub xmr_amount: u64,
    pub xmr_confirmations: u16,
    /// Seconds Bob has, from the escrow's `created_at`, to send the XMR lock.
    /// Separate from `t0_delay` so that a long safety window for a mobile
    /// Alice does not lengthen Bob's option to delay (§9).
    pub lock_window: u32,
    pub t0_delay: u32,
    pub t1_delay: u32,
    /// Bob can claim only after Alice's `ready`, and Alice can refund at any
    /// time until then (§6.3). Set whenever Alice is the wallet user.
    pub ready_required: bool,
    pub xmr_restore_height: u64,
    pub expires_at: i64,
    /// Lamports Alice sends to `bob_sol` in her `lock` transaction, so that a
    /// recipient without SOL can pay for `claim` (§8.1, A1). Zero or within
    /// `[MIN_GAS_TOP_UP, MAX_GAS_TOP_UP]`.
    #[serde(default)]
    pub gas_top_up: u32,
    /// Piconero Bob pays Alice before she locks, in a transaction of its own
    /// (§8.1): it prices a swap the taker abandons, and the top-up. Non-zero
    /// whenever `gas_top_up` is.
    pub upfront_fee_xmr: u64,
    /// Confirmations the fee needs before Alice locks (§8.1): 1 to 10, or 0
    /// when there is no fee.
    pub upfront_fee_confirmations: u16,
    /// Alice's Monero address (a fresh subaddress) for `upfront_fee_xmr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upfront_fee_address: Option<Address>,
    #[serde(with = "hex32")]
    pub alice_entropy: [u8; 32],
    #[serde(with = "hex32")]
    pub bob_entropy: [u8; 32],
}

impl SwapTerms {
    /// Length of the canonical encoding.
    pub const ENCODED_LEN: usize = 2 + 1 + 32 * 8 + 1 + 8 * 5 + 2 * 2 + 4 * 4 + 1 + 65;

    /// Canonical encoding: every field fixed-width, little-endian, in order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.chain as u8);
        out.extend_from_slice(&self.solana_genesis);
        out.extend_from_slice(&self.program_id.0);
        out.push(self.monero_network as u8);
        out.extend_from_slice(&self.alice_sol.0);
        out.extend_from_slice(&self.bob_sol.0);
        out.extend_from_slice(&self.asset.mint().0);
        out.extend_from_slice(&self.asset.token_program().0);
        out.extend_from_slice(&self.sol_amount.to_le_bytes());
        out.extend_from_slice(&self.xmr_amount.to_le_bytes());
        out.extend_from_slice(&self.xmr_confirmations.to_le_bytes());
        out.extend_from_slice(&self.lock_window.to_le_bytes());
        out.extend_from_slice(&self.t0_delay.to_le_bytes());
        out.extend_from_slice(&self.t1_delay.to_le_bytes());
        out.push(u8::from(self.ready_required));
        out.extend_from_slice(&self.xmr_restore_height.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&self.gas_top_up.to_le_bytes());
        out.extend_from_slice(&self.upfront_fee_xmr.to_le_bytes());
        out.extend_from_slice(&self.upfront_fee_confirmations.to_le_bytes());
        // 65 bytes: kind (0 none, 1 standard, 2 subaddress), spend key, view key.
        match &self.upfront_fee_address {
            None => out.extend_from_slice(&[0u8; 65]),
            Some(a) => {
                out.push(match a.kind {
                    AddressKind::Standard => 1,
                    AddressKind::Subaddress => 2,
                    // Rejected by validation; encoded distinctly all the same.
                    AddressKind::Integrated { .. } => 3,
                });
                out.extend_from_slice(&a.spend);
                out.extend_from_slice(&a.view);
            }
        }
        out.extend_from_slice(&self.alice_entropy);
        out.extend_from_slice(&self.bob_entropy);
        out
    }

    /// `D = SHA-256("xmr-sol-swap/v1/terms" ‖ encode(terms))`, also the swap id.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(TERMS_TAG);
        h.update(self.encode());
        h.finalize().into()
    }

    pub fn is_native(&self) -> bool {
        matches!(self.asset, Asset::Native)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> SwapTerms {
        SwapTerms {
            version: PROTOCOL_VERSION,
            chain: crate::chain::Chain::Solana,
            solana_genesis: [1; 32],
            program_id: SolPubkey([2; 32]),
            monero_network: Network::Stagenet,
            alice_sol: SolPubkey([3; 32]),
            bob_sol: SolPubkey([4; 32]),
            asset: Asset::Native,
            sol_amount: 5_000_000_000,
            xmr_amount: 1_000_000_000_000,
            xmr_confirmations: 10,
            lock_window: 1_200,
            t0_delay: 5_400,
            t1_delay: 10_800,
            ready_required: false,
            xmr_restore_height: 1_234_567,
            expires_at: 1_800_000_300,
            gas_top_up: 0,
            upfront_fee_xmr: 0,
            upfront_fee_confirmations: 0,
            upfront_fee_address: None,
            alice_entropy: [5; 32],
            bob_entropy: [6; 32],
        }
    }

    #[test]
    fn encoding_is_fixed_width() {
        let t = sample();
        assert_eq!(
            t.encode().len(),
            2 + 1 + 32 + 32 + 1 + 32 * 4 + 8 + 8 + 2 + 4 + 4 + 4 + 1 + 8 + 8 + 4 + 8 + 2 + 65 + 32 + 32
        );
        assert_eq!(t.encode().len(), SwapTerms::ENCODED_LEN);
    }

    type Mutation = Box<dyn Fn(&mut SwapTerms)>;

    #[test]
    fn digest_changes_with_every_field() {
        let base = sample();
        let d = base.digest();
        let mutations: Vec<Mutation> = vec![
            Box::new(|t| t.version += 1),
            Box::new(|t| t.solana_genesis[0] ^= 1),
            Box::new(|t| t.program_id.0[0] ^= 1),
            Box::new(|t| t.monero_network = Network::Mainnet),
            Box::new(|t| t.alice_sol.0[0] ^= 1),
            Box::new(|t| t.bob_sol.0[0] ^= 1),
            Box::new(|t| t.asset = Asset::Token { mint: SolPubkey([9; 32]), token_program: SolPubkey([8; 32]) }),
            Box::new(|t| t.sol_amount += 1),
            Box::new(|t| t.xmr_amount += 1),
            Box::new(|t| t.xmr_confirmations += 1),
            Box::new(|t| t.lock_window += 1),
            Box::new(|t| t.t0_delay += 1),
            Box::new(|t| t.t1_delay += 1),
            Box::new(|t| t.ready_required ^= true),
            Box::new(|t| t.xmr_restore_height += 1),
            Box::new(|t| t.expires_at += 1),
            Box::new(|t| t.gas_top_up += 1),
            Box::new(|t| t.upfront_fee_xmr += 1),
            Box::new(|t| t.upfront_fee_confirmations += 1),
            Box::new(|t| {
                t.upfront_fee_address = Some(Address {
                    network: Network::Stagenet,
                    kind: AddressKind::Subaddress,
                    spend: crate::keys::SecretKey::from_bytes([1; 32]).unwrap().public_key().to_bytes(),
                    view: crate::keys::SecretKey::from_bytes([2; 32]).unwrap().public_key().to_bytes(),
                })
            }),
            Box::new(|t| t.alice_entropy[31] ^= 1),
            Box::new(|t| t.bob_entropy[31] ^= 1),
        ];
        for (i, m) in mutations.iter().enumerate() {
            let mut t = base.clone();
            m(&mut t);
            assert_ne!(t.digest(), d, "mutation {i} did not change the digest");
        }
    }

    #[test]
    fn chain_tag_follows_the_version() {
        // §4.3: the digest commits to the chain through this byte.
        assert_eq!(sample().encode()[2], crate::chain::Chain::Solana as u8);
    }

    #[test]
    fn json_roundtrip_preserves_digest() {
        let t = sample();
        let json = serde_json::to_string(&t).unwrap();
        let back: SwapTerms = serde_json::from_str(&json).unwrap();
        assert_eq!(back.digest(), t.digest());
    }

    #[test]
    fn sol_pubkey_base58() {
        let k: SolPubkey = "11111111111111111111111111111111".parse().unwrap();
        assert!(k.is_zero());
        let k = SolPubkey([7; 32]);
        assert_eq!(k.to_string().parse::<SolPubkey>().unwrap(), k);
        assert!("abc".parse::<SolPubkey>().is_err());
    }
}
