//! `lock_native` / `lock_token` (PROTOCOL.md §6.2, §6.4).

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{transfer_checked, Mint, TokenAccount, TokenInterface, TransferChecked};

use crate::{
    constants::*,
    curve,
    error::EscrowError,
    events::SwapLocked,
    logic,
    state::{Swap, SwapPhase},
    token_policy,
};

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct LockParams {
    /// Terms digest `D`.
    pub swap_id: [u8; 32],
    pub recipient: Pubkey,
    pub amount: u64,
    /// `P_B`
    pub claim_point: [u8; 32],
    /// `P_A`
    pub refund_point: [u8; 32],
    pub t0: i64,
    pub t1: i64,
    /// The recipient can claim only after the depositor's `ready` (§6.3).
    pub ready_required: bool,
    pub depositor_memo: [u8; MEMO_LEN],
    pub recipient_memo: [u8; MEMO_LEN],
}

#[derive(Accounts)]
#[instruction(params: LockParams)]
pub struct LockNative<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,
    #[account(
        init,
        payer = depositor,
        space = 8 + Swap::INIT_SPACE,
        seeds = [SWAP_SEED, depositor.key().as_ref(), params.swap_id.as_ref()],
        bump,
    )]
    pub swap: Account<'info, Swap>,
    /// CHECK: only listed, never read or written. It puts the lock in the
    /// recipient's transaction history, so a recipient restoring from its
    /// seed finds every swap addressed to it even after the escrow account
    /// is closed (PROTOCOL.md §14.3).
    #[account(address = params.recipient @ EscrowError::InvalidRecipient)]
    pub recipient: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(params: LockParams)]
pub struct LockToken<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,
    #[account(
        init,
        payer = depositor,
        space = 8 + Swap::INIT_SPACE,
        seeds = [SWAP_SEED, depositor.key().as_ref(), params.swap_id.as_ref()],
        bump,
    )]
    pub swap: Account<'info, Swap>,
    /// CHECK: only listed, never read or written. It puts the lock in the
    /// recipient's transaction history, so a recipient restoring from its
    /// seed finds every swap addressed to it even after the escrow account
    /// is closed (PROTOCOL.md §14.3).
    #[account(address = params.recipient @ EscrowError::InvalidRecipient)]
    pub recipient: UncheckedAccount<'info>,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        mut,
        token::mint = mint,
        token::authority = depositor,
        token::token_program = token_program,
    )]
    pub depositor_token: InterfaceAccount<'info, TokenAccount>,
    #[account(
        init,
        payer = depositor,
        seeds = [VAULT_SEED, swap.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = swap,
        token::token_program = token_program,
    )]
    pub vault: InterfaceAccount<'info, TokenAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

/// §6.4 checks shared by both lock variants.
fn validate(params: &LockParams, depositor: &Pubkey, now: i64, min_amount: u64) -> Result<()> {
    require!(curve::is_valid_public_point(&params.claim_point), EscrowError::InvalidClaimPoint);
    require!(curve::is_valid_public_point(&params.refund_point), EscrowError::InvalidRefundPoint);
    require!(params.claim_point != params.refund_point, EscrowError::IdenticalPoints);
    require!(
        logic::timelocks_valid(now, params.t0, params.t1, MIN_T0_LEAD, MIN_CLAIM_WINDOW, MAX_SWAP_LIFETIME),
        EscrowError::InvalidTimelocks
    );
    require!(params.amount >= min_amount, EscrowError::AmountTooSmall);
    require!(params.recipient != Pubkey::default() && params.recipient != *depositor, EscrowError::InvalidRecipient);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_swap(
    swap: &mut Swap,
    params: &LockParams,
    depositor: Pubkey,
    mint: Pubkey,
    token_program: Pubkey,
    bump: u8,
    vault_bump: u8,
    now: i64,
) {
    swap.version = ACCOUNT_VERSION;
    swap.bump = bump;
    swap.vault_bump = vault_bump;
    swap.phase = SwapPhase::Locked;
    swap.settled = false;
    swap.depositor = depositor;
    swap.recipient = params.recipient;
    swap.mint = mint;
    swap.token_program = token_program;
    swap.amount = params.amount;
    swap.swap_id = params.swap_id;
    swap.claim_point = params.claim_point;
    swap.refund_point = params.refund_point;
    swap.t0 = params.t0;
    swap.t1 = params.t1;
    swap.created_at = now;
    swap.ready_required = params.ready_required;
    swap.secret = [0u8; 32];
    swap.revealed_at = 0;
    swap.depositor_memo = params.depositor_memo;
    swap.recipient_memo = params.recipient_memo;
}

fn emit_locked(swap: &Swap, key: Pubkey) {
    emit!(SwapLocked {
        swap: key,
        swap_id: swap.swap_id,
        depositor: swap.depositor,
        recipient: swap.recipient,
        mint: swap.mint,
        amount: swap.amount,
        t0: swap.t0,
        t1: swap.t1,
        ready_required: swap.ready_required,
    });
}

pub fn handle_lock_native(ctx: Context<LockNative>, params: LockParams) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let depositor = ctx.accounts.depositor.key();
    validate(&params, &depositor, now, MIN_NATIVE_AMOUNT)?;

    anchor_lang::system_program::transfer(
        CpiContext::new(
            anchor_lang::system_program::ID,
            anchor_lang::system_program::Transfer {
                from: ctx.accounts.depositor.to_account_info(),
                to: ctx.accounts.swap.to_account_info(),
            },
        ),
        params.amount,
    )?;

    let key = ctx.accounts.swap.key();
    let swap = &mut ctx.accounts.swap;
    write_swap(swap, &params, depositor, Pubkey::default(), Pubkey::default(), ctx.bumps.swap, 0, now);
    emit_locked(swap, key);
    Ok(())
}

pub fn handle_lock_token(ctx: Context<LockToken>, params: LockParams) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let depositor = ctx.accounts.depositor.key();
    validate(&params, &depositor, now, 1)?;
    token_policy::check_mint(&ctx.accounts.mint.to_account_info())?;

    transfer_checked(
        CpiContext::new(
            ctx.accounts.token_program.key(),
            TransferChecked {
                from: ctx.accounts.depositor_token.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.vault.to_account_info(),
                authority: ctx.accounts.depositor.to_account_info(),
            },
        ),
        params.amount,
        ctx.accounts.mint.decimals,
    )?;
    ctx.accounts.vault.reload()?;
    require!(ctx.accounts.vault.amount == params.amount, EscrowError::VaultAmountMismatch);

    let key = ctx.accounts.swap.key();
    let mint = ctx.accounts.mint.key();
    let token_program = ctx.accounts.token_program.key();
    let swap = &mut ctx.accounts.swap;
    write_swap(swap, &params, depositor, mint, token_program, ctx.bumps.swap, ctx.bumps.vault, now);
    emit_locked(swap, key);
    Ok(())
}
