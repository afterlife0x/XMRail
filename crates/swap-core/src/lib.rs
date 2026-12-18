//! Sans-io core of the XMR ⇄ SOL atomic swap protocol.
//!
//! The normative description lives in `docs/PROTOCOL.md`; section numbers in
//! comments (e.g. "§3.2") refer to that document.
//!
//! Layout:
//! - [`keys`], [`setup`]: key shares, validation, proofs, joint keys (§3, §5)
//! - [`terms`]: terms and digest (§4)
//! - [`chain`]: the escrow chain's tag and parameters (§4.3, docs/CHAINS.md)
//! - [`escrow`]: mirror of the on-chain escrow and its rules (§6)
//! - [`xmr`], [`monero`]: Monero lock verification and addresses (§7, §3.5)
//! - [`alice`], [`bob`], [`machine`]: decision tables (§8)
//! - [`timing`]: their rules on when a key share may be published (§8, S2, S5)
//! - [`policy`]: timing parameters and terms policy (§9)
//! - [`memo`]: encrypted recovery memos (§14)
//! - [`recovery`]: rebuilding swaps from the seed alone (§14.3)
//! - [`fraud`]: maker lock commitments and fraud proofs (§15)

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod alice;
pub mod bob;
pub mod chain;
pub mod escrow;
pub mod fraud;
pub mod keys;
pub mod machine;
pub mod memo;
pub mod monero;
pub mod policy;
pub mod recovery;
pub mod setup;
pub mod terms;
pub mod timing;
pub mod xmr;
pub mod xmr_scan;
pub mod xmr_tx;

pub(crate) use setup::opt_memo as setup_memo_serde;

use serde::{Deserialize, Serialize};

/// Protocol role. Discriminants are part of the wire format (§3.3, §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Role {
    /// Holds the Solana-side asset and deposits it into the escrow.
    Alice = 0x01,
    /// Holds XMR and receives the Solana-side asset.
    Bob = 0x02,
}
