//! `claim` / `refund` (PROTOCOL.md §6.2, §6.3): permissionless, reveal-only.
//!
//! These instructions never move funds. Their only failure causes are the
//! escrow's own state, the on-chain clock and the secret itself, so a
//! counterparty cannot make a secret-bearing transaction fail after broadcast
//! (reveal-then-settle, PROTOCOL §6.2).

use anchor_lang::prelude::*;

use crate::{
    constants::SWAP_SEED,
    curve,
    error::EscrowError,
    events::{SwapClaimed, SwapRefunded},
    logic,
    state::{Swap, SwapPhase},
};

#[derive(Accounts)]
pub struct Reveal<'info> {
    #[account(
        mut,
        seeds = [SWAP_SEED, swap.depositor.as_ref(), swap.swap_id.as_ref()],
        bump = swap.bump,
    )]
    pub swap: Account<'info, Swap>,
}

pub fn handle_claim(ctx: Context<Reveal>, secret: [u8; 32]) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let swap = &mut ctx.accounts.swap;
    require!(
        logic::can_claim(swap.logic_phase(), swap.ready_required, now, swap.t0, swap.t1),
        EscrowError::ClaimNotAllowed
    );
    require!(curve::secret_matches(&secret, &swap.claim_point), EscrowError::SecretMismatch);
    swap.phase = SwapPhase::Claimed;
    swap.secret = secret;
    swap.revealed_at = now;
    emit!(SwapClaimed { swap: swap.key(), secret });
    Ok(())
}

pub fn handle_refund(ctx: Context<Reveal>, secret: [u8; 32]) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let swap = &mut ctx.accounts.swap;
    require!(
        logic::can_refund(swap.logic_phase(), swap.ready_required, now, swap.t0, swap.t1),
        EscrowError::RefundNotAllowed
    );
    require!(curve::secret_matches(&secret, &swap.refund_point), EscrowError::SecretMismatch);
    swap.phase = SwapPhase::Refunded;
    swap.secret = secret;
    swap.revealed_at = now;
    emit!(SwapRefunded { swap: swap.key(), secret });
    Ok(())
}
