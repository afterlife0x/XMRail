//! Trustless escrow for XMR ⇄ SOL atomic swaps.
//!
//! Normative specification: `docs/PROTOCOL.md` (section numbers in comments
//! refer to it). The program has no admin, no fees and no upgrade path once
//! deployed immutable (§6.8).

#![allow(unexpected_cfgs)]

pub mod constants;
pub mod curve;
pub mod error;
pub mod events;
pub mod instructions;
pub mod logic;
pub mod state;
pub mod token_policy;

use anchor_lang::prelude::*;

pub use instructions::*;
pub use state::*;

declare_id!("3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU");

#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "xmr-sol-escrow",
    project_url: "https://github.com/afterlife0x/XMRail",
    contacts: "link:https://github.com/afterlife0x/XMRail/security/advisories/new",
    policy: "https://github.com/afterlife0x/XMRail/blob/main/SECURITY.md",
    source_code: "https://github.com/afterlife0x/XMRail"
}

#[program]
pub mod xmr_sol_escrow {
    use super::*;

    /// Alice escrows native SOL (§6.2).
    pub fn lock_native(ctx: Context<LockNative>, params: LockParams) -> Result<()> {
        instructions::lock::handle_lock_native(ctx, params)
    }

    /// Alice escrows an SPL / Token-2022 token that passes the mint policy (§6.6).
    pub fn lock_token(ctx: Context<LockToken>, params: LockParams) -> Result<()> {
        instructions::lock::handle_lock_token(ctx, params)
    }

    /// Alice confirms Bob's XMR lock; enables an early claim.
    pub fn ready(ctx: Context<Ready>) -> Result<()> {
        instructions::ready::handle_ready(ctx)
    }

    /// Anyone reveals `s_B`; the swap becomes Claimed (no funds move).
    pub fn claim(ctx: Context<Reveal>, secret: [u8; 32]) -> Result<()> {
        instructions::reveal::handle_claim(ctx, secret)
    }

    /// Anyone reveals `s_A`; the swap becomes Refunded (no funds move).
    pub fn refund(ctx: Context<Reveal>, secret: [u8; 32]) -> Result<()> {
        instructions::reveal::handle_refund(ctx, secret)
    }

    /// Anyone pays a native swap out to its beneficiary.
    pub fn settle_native(ctx: Context<SettleNative>) -> Result<()> {
        instructions::settle::handle_settle_native(ctx)
    }

    /// Anyone pays a token swap out to the beneficiary's associated token account.
    pub fn settle_token(ctx: Context<SettleToken>) -> Result<()> {
        instructions::settle::handle_settle_token(ctx)
    }

    /// The beneficiary pays a token swap out to any account of the same mint.
    pub fn settle_token_to(ctx: Context<SettleTokenTo>) -> Result<()> {
        instructions::settle::handle_settle_token_to(ctx)
    }

    /// Reclaims rent after settlement (§6.5).
    pub fn close(ctx: Context<Close>) -> Result<()> {
        instructions::close::handle_close(ctx)
    }
}
