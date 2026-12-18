//! `settle_native` / `settle_token` / `settle_token_to` (PROTOCOL.md §6.2).

use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token_interface::{
        close_account, transfer_checked, CloseAccount, Mint, TokenAccount, TokenInterface, TransferChecked,
    },
};

use crate::{
    constants::{SWAP_SEED, VAULT_SEED},
    error::EscrowError,
    events::SwapSettled,
    state::Swap,
};

#[derive(Accounts)]
pub struct SettleNative<'info> {
    #[account(
        mut,
        seeds = [SWAP_SEED, swap.depositor.as_ref(), swap.swap_id.as_ref()],
        bump = swap.bump,
        constraint = swap.is_native() @ EscrowError::NotNativeSwap,
    )]
    pub swap: Account<'info, Swap>,
    /// CHECK: must equal the beneficiary of the terminal phase (checked in handler).
    #[account(mut)]
    pub beneficiary: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct SettleToken<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        seeds = [SWAP_SEED, swap.depositor.as_ref(), swap.swap_id.as_ref()],
        bump = swap.bump,
        has_one = mint,
        has_one = depositor,
        has_one = token_program,
        constraint = !swap.is_native() @ EscrowError::NotTokenSwap,
    )]
    pub swap: Account<'info, Swap>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        mut,
        seeds = [VAULT_SEED, swap.key().as_ref()],
        bump = swap.vault_bump,
        token::mint = mint,
        token::authority = swap,
        token::token_program = token_program,
    )]
    pub vault: InterfaceAccount<'info, TokenAccount>,
    /// CHECK: must equal the beneficiary of the terminal phase (checked in handler).
    pub beneficiary: UncheckedAccount<'info>,
    #[account(
        init_if_needed,
        payer = payer,
        associated_token::mint = mint,
        associated_token::authority = beneficiary,
        associated_token::token_program = token_program,
    )]
    pub beneficiary_token: InterfaceAccount<'info, TokenAccount>,
    /// CHECK: address enforced by `has_one`; receives the vault's rent.
    #[account(mut)]
    pub depositor: UncheckedAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SettleTokenTo<'info> {
    /// Escape hatch: only the beneficiary may redirect the payout.
    pub beneficiary: Signer<'info>,
    #[account(
        mut,
        seeds = [SWAP_SEED, swap.depositor.as_ref(), swap.swap_id.as_ref()],
        bump = swap.bump,
        has_one = mint,
        has_one = depositor,
        has_one = token_program,
        constraint = !swap.is_native() @ EscrowError::NotTokenSwap,
    )]
    pub swap: Account<'info, Swap>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        mut,
        seeds = [VAULT_SEED, swap.key().as_ref()],
        bump = swap.vault_bump,
        token::mint = mint,
        token::authority = swap,
        token::token_program = token_program,
    )]
    pub vault: InterfaceAccount<'info, TokenAccount>,
    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
        constraint = destination.key() != vault.key() @ EscrowError::InvalidDestination,
    )]
    pub destination: InterfaceAccount<'info, TokenAccount>,
    /// CHECK: address enforced by `has_one`; receives the vault's rent.
    #[account(mut)]
    pub depositor: UncheckedAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

/// Marks the swap settled and returns the beneficiary (I6: at most once).
fn begin_settle(swap: &mut Swap, claimed_beneficiary: &Pubkey) -> Result<Pubkey> {
    require!(!swap.settled, EscrowError::AlreadySettled);
    let beneficiary = swap.beneficiary_key()?;
    require_keys_eq!(beneficiary, *claimed_beneficiary, EscrowError::WrongBeneficiary);
    swap.settled = true;
    Ok(beneficiary)
}

pub fn handle_settle_native(ctx: Context<SettleNative>) -> Result<()> {
    let beneficiary_key = ctx.accounts.beneficiary.key();
    let swap = &mut ctx.accounts.swap;
    begin_settle(swap, &beneficiary_key)?;
    let amount = swap.amount;
    swap.sub_lamports(amount)?;
    ctx.accounts.beneficiary.add_lamports(amount)?;
    emit!(SwapSettled { swap: swap.key(), beneficiary: beneficiary_key, destination: beneficiary_key, amount });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn payout_vault<'info>(
    swap: &Account<'info, Swap>,
    vault: &InterfaceAccount<'info, TokenAccount>,
    mint: &InterfaceAccount<'info, Mint>,
    destination: AccountInfo<'info>,
    depositor: AccountInfo<'info>,
    token_program: &Interface<'info, TokenInterface>,
) -> Result<u64> {
    // Pay out the whole vault, not `swap.amount`: anyone can send tokens to
    // the vault address, and a vault left with a balance could not be closed,
    // which would block settlement forever. Only the swap PDA can debit the
    // vault, so its balance is at least `swap.amount` (I6).
    let paid = vault.amount;
    let seeds = swap.signer_seeds();
    let signer: &[&[&[u8]]] = &[&seeds];
    transfer_checked(
        CpiContext::new_with_signer(
            token_program.key(),
            TransferChecked {
                from: vault.to_account_info(),
                mint: mint.to_account_info(),
                to: destination,
                authority: swap.to_account_info(),
            },
            signer,
        ),
        paid,
        mint.decimals,
    )?;
    close_account(CpiContext::new_with_signer(
        token_program.key(),
        CloseAccount { account: vault.to_account_info(), destination: depositor, authority: swap.to_account_info() },
        signer,
    ))?;
    Ok(paid)
}

pub fn handle_settle_token(ctx: Context<SettleToken>) -> Result<()> {
    let beneficiary_key = ctx.accounts.beneficiary.key();
    begin_settle(&mut ctx.accounts.swap, &beneficiary_key)?;
    let a = &ctx.accounts;
    let paid = payout_vault(
        &a.swap,
        &a.vault,
        &a.mint,
        a.beneficiary_token.to_account_info(),
        a.depositor.to_account_info(),
        &a.token_program,
    )?;
    emit!(SwapSettled {
        swap: a.swap.key(),
        beneficiary: beneficiary_key,
        destination: a.beneficiary_token.key(),
        amount: paid,
    });
    Ok(())
}

pub fn handle_settle_token_to(ctx: Context<SettleTokenTo>) -> Result<()> {
    let beneficiary_key = ctx.accounts.beneficiary.key();
    begin_settle(&mut ctx.accounts.swap, &beneficiary_key)?;
    let a = &ctx.accounts;
    let paid = payout_vault(
        &a.swap,
        &a.vault,
        &a.mint,
        a.destination.to_account_info(),
        a.depositor.to_account_info(),
        &a.token_program,
    )?;
    emit!(SwapSettled {
        swap: a.swap.key(),
        beneficiary: beneficiary_key,
        destination: a.destination.key(),
        amount: paid,
    });
    Ok(())
}
