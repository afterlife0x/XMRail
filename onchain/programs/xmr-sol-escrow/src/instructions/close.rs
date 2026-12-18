//! `close` (PROTOCOL.md §6.5): turns a settled swap into a [`ClosedSwap`].

use anchor_lang::{prelude::*, Discriminator};

use crate::{
    constants::{ACCOUNT_VERSION, CLOSE_DELAY},
    error::EscrowError,
    events::SwapClosed,
    logic::{self, Beneficiary},
    state::{ClosedSwap, Swap},
};

#[derive(Accounts)]
pub struct Close<'info> {
    pub closer: Signer<'info>,
    /// CHECK: validated in the handler (owner, `Swap` discriminator, canonical
    /// address). It is rewritten in place as a `ClosedSwap`, so it cannot be an
    /// `Account<Swap>`: Anchor would write the `Swap` back on exit.
    #[account(mut)]
    pub swap: UncheckedAccount<'info>,
    /// CHECK: must be the swap's depositor (checked in the handler); receives
    /// the rent the record does not need.
    #[account(mut)]
    pub depositor: UncheckedAccount<'info>,
}

pub fn handle_close(ctx: Context<Close>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let info = ctx.accounts.swap.to_account_info();
    require_keys_eq!(*info.owner, crate::ID, EscrowError::InvalidSwapAccount);
    // Checks the `Swap` discriminator: a `ClosedSwap` cannot be closed again.
    let swap = Swap::try_deserialize(&mut &info.try_borrow_data()?[..])?;
    let canonical = Pubkey::create_program_address(&swap.signer_seeds(), &crate::ID)
        .map_err(|_| error!(EscrowError::InvalidSwapAccount))?;
    require_keys_eq!(info.key(), canonical, EscrowError::InvalidSwapAccount);
    require_keys_eq!(ctx.accounts.depositor.key(), swap.depositor, EscrowError::InvalidSwapAccount);

    require!(swap.settled, EscrowError::NotSettled);
    let closer = ctx.accounts.closer.key();
    let is_consumer = match logic::secret_consumer(swap.logic_phase()) {
        Some(Beneficiary::Depositor) => closer == swap.depositor,
        Some(Beneficiary::Recipient) => closer == swap.recipient,
        None => return err!(EscrowError::NotRevealed),
    };
    let delay_passed = swap.revealed_at.checked_add(CLOSE_DELAY).is_some_and(|t| now >= t);
    require!(is_consumer || delay_passed, EscrowError::CloseNotAllowed);

    let record =
        ClosedSwap { version: ACCOUNT_VERSION, phase: swap.phase, secret: swap.secret, revealed_at: swap.revealed_at };
    info.resize(ClosedSwap::LEN)?;
    {
        let mut data = info.try_borrow_mut_data()?;
        let mut out: &mut [u8] = &mut data[..];
        record.try_serialize(&mut out)?;
    }
    debug_assert_eq!(ClosedSwap::DISCRIMINATOR.len(), 8);
    let keep = Rent::get()?.minimum_balance(ClosedSwap::LEN);
    let excess = info.lamports().checked_sub(keep).ok_or(error!(EscrowError::InvalidSwapAccount))?;
    info.sub_lamports(excess)?;
    ctx.accounts.depositor.add_lamports(excess)?;
    emit!(SwapClosed { swap: info.key() });
    Ok(())
}
