//! Solana side of the XMR ⇄ SOL swap: escrow instruction builders, account
//! decoding and an RPC client implementing the submission rules of
//! PROTOCOL.md §8.3.
//!
//! `program` and `account` are pure and suitable for wallets with their own
//! Solana stack; `rpc` is the reference networking layer.
//!
//! This crate is the chain adapter for `Chain::Solana`. Another chain adds a
//! sibling crate providing the same operations (docs/CHAINS.md §3); the
//! decision tables in `swap-core` do not change.

pub mod account;
pub mod fault;
pub mod handover;
pub mod history;
pub mod program;
pub mod quorum;
pub mod rpc;
pub mod signer;

pub use solana_pubkey::Pubkey;
pub use solana_signature::Signature;
pub use solana_transaction::Transaction;
pub use swap_core::terms::SolPubkey;

pub fn to_pubkey(k: &SolPubkey) -> Pubkey {
    Pubkey::new_from_array(k.0)
}

pub fn to_sol(k: &Pubkey) -> SolPubkey {
    SolPubkey(k.to_bytes())
}
