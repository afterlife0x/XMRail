//! Mint admission policy (PROTOCOL.md §6.6).
//!
//! Token-2022 mints must use only allowlisted extensions. Unknown or future
//! extensions are rejected by construction (allowlist, not denylist).

use anchor_lang::prelude::*;
use anchor_spl::token_2022::spl_token_2022::{
    extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions},
    state::Mint as Mint2022,
};

use crate::error::EscrowError;

/// Extensions that cannot move, freeze, fee, hook or pause escrowed funds.
pub const ALLOWED_MINT_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::MetadataPointer,
    ExtensionType::TokenMetadata,
    ExtensionType::GroupPointer,
    ExtensionType::TokenGroup,
    ExtensionType::GroupMemberPointer,
    ExtensionType::TokenGroupMember,
    ExtensionType::MintCloseAuthority,
    ExtensionType::InterestBearingConfig,
    ExtensionType::ScaledUiAmount,
];

pub fn check_mint(mint: &AccountInfo) -> Result<()> {
    // Wrapped SOL: its token balance follows the vault's lamports, so lamports
    // sent to the vault address before `lock` would break the amount check.
    // Native SOL has its own instructions.
    require!(
        mint.key() != anchor_spl::token::spl_token::native_mint::ID
            && mint.key() != anchor_spl::token_2022::spl_token_2022::native_mint::ID,
        EscrowError::NativeMintNotAllowed
    );
    if *mint.owner == anchor_spl::token::ID {
        // Legacy SPL Token has no extensions. A freeze authority is disclosed
        // to users off-chain (§6.6).
        return Ok(());
    }
    require_keys_eq!(*mint.owner, anchor_spl::token_2022::ID, EscrowError::UnsupportedTokenProgram);
    let data = mint.try_borrow_data()?;
    let state = StateWithExtensions::<Mint2022>::unpack(&data).map_err(|_| error!(EscrowError::InvalidMint))?;
    let extensions = state.get_extension_types().map_err(|_| error!(EscrowError::InvalidMint))?;
    for ext in extensions {
        require!(ALLOWED_MINT_EXTENSIONS.contains(&ext), EscrowError::DisallowedMintExtension);
    }
    Ok(())
}
