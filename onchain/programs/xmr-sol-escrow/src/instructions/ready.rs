//! `ready` (PROTOCOL.md §6.2): the depositor confirms the XMR lock.

use anchor_lang::prelude::*;

use crate::{
    constants::SWAP_SEED,
    error::EscrowError,
    events::SwapReady,
    logic,
    state::{Swap, SwapPhase},
};

#[derive(Accounts)]
pub struct Ready<'info> {
    pub depositor: Signer<'info>,
    #[account(
        mut,
        seeds = [SWAP_SEED, swap.depositor.as_ref(), swap.swap_id.as_ref()],
        bump = swap.bump,
        has_one = depositor,
    )]
    pub swap: Account<'info, Swap>,
}

pub fn handle_ready(ctx: Context<Ready>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let swap = &mut ctx.accounts.swap;
    require!(logic::can_ready(swap.logic_phase(), now, swap.t0), EscrowError::ReadyNotAllowed);
    swap.phase = SwapPhase::Ready;
    swap.t1 = logic::t1_after_ready(now, swap.t0, swap.t1);
    emit!(SwapReady { swap: swap.key() });
    Ok(())
}
