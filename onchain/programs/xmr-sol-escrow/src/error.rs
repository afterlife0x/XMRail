use anchor_lang::prelude::*;

#[error_code]
pub enum EscrowError {
    #[msg("claim point is not a valid prime-order ed25519 point")]
    InvalidClaimPoint,
    #[msg("refund point is not a valid prime-order ed25519 point")]
    InvalidRefundPoint,
    #[msg("claim and refund points must differ")]
    IdenticalPoints,
    #[msg("timelocks violate the on-chain bounds")]
    InvalidTimelocks,
    #[msg("amount is below the minimum")]
    AmountTooSmall,
    #[msg("recipient must be a non-default key different from the depositor")]
    InvalidRecipient,
    #[msg("ready is only allowed in Locked before t0")]
    ReadyNotAllowed,
    #[msg("claim is not admissible at this time/state")]
    ClaimNotAllowed,
    #[msg("refund is not admissible at this time/state")]
    RefundNotAllowed,
    #[msg("secret does not match the stored point")]
    SecretMismatch,
    #[msg("swap has not reached a terminal phase")]
    NotRevealed,
    #[msg("swap already settled")]
    AlreadySettled,
    #[msg("account is not the beneficiary of this swap")]
    WrongBeneficiary,
    #[msg("swap must be settled first")]
    NotSettled,
    #[msg("close not allowed yet")]
    CloseNotAllowed,
    #[msg("instruction requires a native SOL swap")]
    NotNativeSwap,
    #[msg("instruction requires a token swap")]
    NotTokenSwap,
    #[msg("token program must be SPL Token or Token-2022")]
    UnsupportedTokenProgram,
    #[msg("mint account could not be parsed")]
    InvalidMint,
    #[msg("mint has an extension outside the allowlist")]
    DisallowedMintExtension,
    #[msg("vault did not receive exactly the escrowed amount")]
    VaultAmountMismatch,
    #[msg("destination must not be the vault")]
    InvalidDestination,
    #[msg("stored phase is invalid")]
    InvalidPhase,
    #[msg("account is not an open swap of this program at its canonical address")]
    InvalidSwapAccount,
    #[msg("wrapped SOL is not accepted as a token: use a native swap")]
    NativeMintNotAllowed,
}
