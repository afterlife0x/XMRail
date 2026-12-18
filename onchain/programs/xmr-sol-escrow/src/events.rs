use anchor_lang::prelude::*;

#[event]
pub struct SwapLocked {
    pub swap: Pubkey,
    pub swap_id: [u8; 32],
    pub depositor: Pubkey,
    pub recipient: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
    pub t0: i64,
    pub t1: i64,
    pub ready_required: bool,
}

#[event]
pub struct SwapReady {
    pub swap: Pubkey,
}

#[event]
pub struct SwapClaimed {
    pub swap: Pubkey,
    /// `s_B`: lets the depositor sweep the joint Monero output.
    pub secret: [u8; 32],
}

#[event]
pub struct SwapRefunded {
    pub swap: Pubkey,
    /// `s_A`: lets the recipient sweep their Monero back.
    pub secret: [u8; 32],
}

#[event]
pub struct SwapSettled {
    pub swap: Pubkey,
    pub beneficiary: Pubkey,
    pub destination: Pubkey,
    pub amount: u64,
}

#[event]
pub struct SwapClosed {
    pub swap: Pubkey,
}
