use anchor_lang::prelude::*;

use crate::{constants::MEMO_LEN, error::EscrowError, logic::Phase};

/// Escrow lifecycle state as stored on-chain (mirrors [`Phase`]).
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq, InitSpace)]
pub enum SwapPhase {
    Locked,
    Ready,
    Claimed,
    Refunded,
}

impl From<SwapPhase> for Phase {
    fn from(p: SwapPhase) -> Phase {
        match p {
            SwapPhase::Locked => Phase::Locked,
            SwapPhase::Ready => Phase::Ready,
            SwapPhase::Claimed => Phase::Claimed,
            SwapPhase::Refunded => Phase::Refunded,
        }
    }
}

/// One atomic swap (PROTOCOL.md §6.1). PDA: `["swap", depositor, swap_id]`.
#[account]
#[derive(InitSpace, Debug)]
pub struct Swap {
    pub version: u8,
    pub bump: u8,
    /// Bump of the token vault PDA; 0 for native SOL swaps.
    pub vault_bump: u8,
    pub phase: SwapPhase,
    pub settled: bool,
    /// Alice: funds the escrow, receives refunds.
    pub depositor: Pubkey,
    /// Bob: receives the escrowed funds on claim.
    pub recipient: Pubkey,
    /// `Pubkey::default()` for native SOL.
    pub mint: Pubkey,
    /// `Pubkey::default()` for native SOL.
    pub token_program: Pubkey,
    pub amount: u64,
    /// Terms digest `D` (PROTOCOL.md §4.2).
    pub swap_id: [u8; 32],
    /// `P_B`: claim requires `s_B` with `s_B·G == claim_point`.
    pub claim_point: [u8; 32],
    /// `P_A`: refund requires `s_A` with `s_A·G == refund_point`.
    pub refund_point: [u8; 32],
    pub t0: i64,
    pub t1: i64,
    pub created_at: i64,
    /// `claim` needs the depositor's `ready`: in `Locked` only a refund is
    /// possible, at any time (§6.3). Fixed at `lock`.
    pub ready_required: bool,
    /// Revealed scalar; all-zero until `claim`/`refund`.
    pub secret: [u8; 32],
    pub revealed_at: i64,
    pub depositor_memo: [u8; MEMO_LEN],
    pub recipient_memo: [u8; MEMO_LEN],
}

/// What `close` leaves of a `Swap` (PROTOCOL.md §6.5): a small account at the
/// same address that keeps the revealed secret readable forever and, because
/// the address stays taken, makes the swap's `swap_id` single-use for its
/// depositor (I9). Most of the rent goes back to the depositor; the rest pays
/// for this record.
#[account]
#[derive(InitSpace, Debug)]
pub struct ClosedSwap {
    pub version: u8,
    /// `Claimed` or `Refunded`.
    pub phase: SwapPhase,
    /// `s_B` after a claim, `s_A` after a refund.
    pub secret: [u8; 32],
    pub revealed_at: i64,
}

impl ClosedSwap {
    pub const LEN: usize = 8 + Self::INIT_SPACE;
}

impl Swap {
    pub fn logic_phase(&self) -> Phase {
        self.phase.into()
    }

    pub fn is_native(&self) -> bool {
        self.mint == Pubkey::default()
    }

    pub fn signer_seeds(&self) -> [&[u8]; 4] {
        [crate::constants::SWAP_SEED, self.depositor.as_ref(), self.swap_id.as_ref(), core::slice::from_ref(&self.bump)]
    }

    /// Key of the party entitled to the funds in the current terminal phase.
    pub fn beneficiary_key(&self) -> Result<Pubkey> {
        match crate::logic::beneficiary(self.logic_phase()) {
            Some(crate::logic::Beneficiary::Recipient) => Ok(self.recipient),
            Some(crate::logic::Beneficiary::Depositor) => Ok(self.depositor),
            None => err!(EscrowError::NotRevealed),
        }
    }
}
