//! The chain that holds the escrow (PROTOCOL.md §4.3, docs/CHAINS.md).
//!
//! The decision tables of §8 (`alice`, `bob`, `machine`) never name a chain:
//! they read an [`EscrowView`](crate::escrow::EscrowView) and the clock and
//! return actions. Everything chain-specific that the rules depend on lives
//! here, so that adding a chain means adding a [`Chain`] variant with its
//! [`ChainParams`], an escrow with the semantics of §6, and an adapter crate
//! (like `swap-solana`), without touching the rules.
//!
//! The chain is also the first field after the version in the terms, so a
//! terms digest commits to exactly one chain: terms agreed for one chain can
//! never be read as terms for another.

use serde::{Deserialize, Serialize};

use crate::policy::Margins;

/// Registry of escrow chains. The discriminant is the byte in the terms
/// encoding; values are never reused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Chain {
    #[default]
    Solana = 1,
}

impl Chain {
    pub const fn params(self) -> &'static ChainParams {
        match self {
            Chain::Solana => &SOLANA,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Chain::Solana),
            _ => None,
        }
    }
}

/// What the protocol's rules need to know about a chain. Every field is
/// justified by a rule in PROTOCOL.md; a new chain fills all of them from
/// its own escrow and fee model (docs/CHAINS.md §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub name: &'static str,
    /// Escrow-enforced bounds on the timelocks (§6.4 item 2): `t0` at least
    /// `min_t0_lead` after creation, `t1` at least `min_window` after `t0`,
    /// `t1` at most `max_lifetime` after creation.
    pub min_t0_lead: i64,
    pub min_window: i64,
    pub max_lifetime: i64,
    /// Allowed difference between the escrow's stored times and the times the
    /// terms imply (E-rules): the clock may move while `lock` lands.
    pub timing_tolerance: i64,
    /// A transaction signed now either lands or provably can no longer land
    /// within this many seconds (S1, A1: Alice may then retry `lock`).
    pub landing_window: i64,
    /// Smallest native amount the escrow accepts (§6.4 item 3).
    pub min_native_amount: u64,
    /// Gas top-up (§8.1): what a recipient needs to claim and settle from an
    /// empty account, the rent of a token account it may have to create,
    /// and the bounds of a top-up in the terms.
    pub claim_reserve: u64,
    pub token_account_rent: u64,
    pub min_gas_top_up: u32,
    pub max_gas_top_up: u32,
    /// Default safety margins (§8), sized to the chain's inclusion times.
    pub margins: Margins,
}

/// Solana mainnet-beta, devnet and localnet (the cluster is bound by the
/// terms' genesis hash).
pub const SOLANA: ChainParams = ChainParams {
    name: "solana",
    min_t0_lead: 600,
    min_window: 600,
    max_lifetime: 30 * 24 * 60 * 60,
    timing_tolerance: 120,
    // A blockhash stays valid for 150 slots (about 60–90 s).
    landing_window: 180,
    // Above the rent-exempt minimum of an empty account, so the first credit
    // to a fresh recipient always succeeds.
    min_native_amount: 1_000_000,
    // Rent-exempt minimum of an empty account (890 880) plus fees.
    claim_reserve: 1_000_000,
    token_account_rent: 2_039_280,
    min_gas_top_up: 1_000_000,
    max_gas_top_up: 5_000_000,
    margins: Margins { ready: 300, refund: 600, claim: 1_800 },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trips() {
        assert_eq!(Chain::from_u8(Chain::Solana as u8), Some(Chain::Solana));
        assert_eq!(Chain::from_u8(0), None);
        assert_eq!(serde_json::to_string(&Chain::Solana).unwrap(), "\"solana\"");
        assert!(serde_json::from_str::<Chain>("\"ethereum\"").is_err(), "unknown chains are refused");
    }

    #[test]
    fn solana_parameters_are_consistent() {
        let p = Chain::Solana.params();
        // A top-up can always pay what a recipient needs, and never fails
        // the transfer to an empty account.
        assert!(u64::from(p.min_gas_top_up) >= p.claim_reserve);
        assert!(u64::from(p.max_gas_top_up) >= p.claim_reserve + p.token_account_rent);
        assert!(p.min_native_amount >= 890_880);
    }
}
