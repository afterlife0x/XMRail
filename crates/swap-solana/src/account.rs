//! Decoding of the on-chain `Swap` account into the core's `EscrowView`.

use solana_pubkey::Pubkey;
use swap_core::{
    escrow::{EscrowPhase, EscrowView},
    memo::MEMO_LEN,
    terms::SolPubkey,
};

use crate::program::account_discriminator;

/// Serialized size of `Swap` including the 8-byte discriminator.
pub const SWAP_ACCOUNT_LEN: usize = 8 + 5 + 32 * 4 + 8 + 32 * 3 + 8 * 3 + 1 + 32 + 8 + MEMO_LEN * 2;
/// Serialized size of `ClosedSwap`, what `close` leaves at the swap's address.
pub const CLOSED_SWAP_ACCOUNT_LEN: usize = 8 + 1 + 1 + 32 + 8;

/// The account at a swap's address: open, or closed (§6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscrowAccount {
    Open(Box<EscrowView>),
    Closed(ClosedSwap),
}

/// What `close` keeps: the terminal phase and the revealed secret, forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedSwap {
    /// `Claimed` or `Refunded`.
    pub phase: EscrowPhase,
    pub secret: [u8; 32],
    pub revealed_at: i64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("account data too short")]
    Length,
    #[error("not a Swap account (discriminator mismatch)")]
    Discriminator,
    #[error("invalid phase byte {0}")]
    Phase(u8),
    #[error("invalid boolean byte {0}")]
    Bool(u8),
    #[error("unsupported account version {0}")]
    Version(u8),
    #[error("a time no cluster can have reached")]
    Time,
}

/// Whether `t` can be an on-chain time: unix seconds, for the next 34 000
/// years. Only an endpoint that lies says anything else, and what computes
/// deadlines from it must never overflow.
pub(crate) fn plausible_time(t: i64) -> bool {
    (0..1 << 40).contains(&t)
}

/// Raw fields that are not part of `EscrowView`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapMeta {
    pub version: u8,
    pub bump: u8,
    pub vault_bump: u8,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let out: [u8; N] = self.data[self.pos..self.pos + N].try_into().expect("length checked");
        self.pos += N;
        out
    }
    fn u8(&mut self) -> u8 {
        self.take::<1>()[0]
    }
    /// Borsh: 0 or 1, nothing else. The program cannot load any other value.
    fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8() {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(DecodeError::Bool(b)),
        }
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }
    fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.take())
    }
    fn key(&mut self) -> SolPubkey {
        SolPubkey(self.take())
    }
}

/// Decodes a `ClosedSwap` record.
pub fn decode_closed_swap(data: &[u8]) -> Result<ClosedSwap, DecodeError> {
    if data.len() < CLOSED_SWAP_ACCOUNT_LEN {
        return Err(DecodeError::Length);
    }
    if data[..8] != account_discriminator("ClosedSwap") {
        return Err(DecodeError::Discriminator);
    }
    let mut r = Reader { data, pos: 8 };
    let version = r.u8();
    if version != 1 {
        return Err(DecodeError::Version(version));
    }
    let phase = match r.u8() {
        2 => EscrowPhase::Claimed,
        3 => EscrowPhase::Refunded,
        p => return Err(DecodeError::Phase(p)),
    };
    let closed = ClosedSwap { phase, secret: r.take(), revealed_at: r.i64() };
    if !plausible_time(closed.revealed_at) {
        return Err(DecodeError::Time);
    }
    Ok(closed)
}

/// Decodes either account type found at a swap's address.
pub fn decode_escrow_account(address: &Pubkey, data: &[u8]) -> Result<EscrowAccount, DecodeError> {
    if data.len() >= 8 && data[..8] == account_discriminator("ClosedSwap") {
        return decode_closed_swap(data).map(EscrowAccount::Closed);
    }
    decode_swap(address, data).map(|(view, _)| EscrowAccount::Open(Box::new(view)))
}

/// Decodes account data. `escrowed_balance` is filled in by the caller.
pub fn decode_swap(address: &Pubkey, data: &[u8]) -> Result<(EscrowView, SwapMeta), DecodeError> {
    if data.len() < SWAP_ACCOUNT_LEN {
        return Err(DecodeError::Length);
    }
    if data[..8] != account_discriminator("Swap") {
        return Err(DecodeError::Discriminator);
    }
    let mut r = Reader { data, pos: 8 };
    let meta = SwapMeta { version: r.u8(), bump: r.u8(), vault_bump: r.u8() };
    if meta.version != 1 {
        return Err(DecodeError::Version(meta.version));
    }
    let phase = match r.u8() {
        0 => EscrowPhase::Locked,
        1 => EscrowPhase::Ready,
        2 => EscrowPhase::Claimed,
        3 => EscrowPhase::Refunded,
        p => return Err(DecodeError::Phase(p)),
    };
    let settled = r.bool()?;
    let view = EscrowView {
        address: SolPubkey(address.to_bytes()),
        depositor: r.key(),
        recipient: r.key(),
        mint: r.key(),
        token_program: r.key(),
        amount: r.u64(),
        swap_id: r.take(),
        claim_point: r.take(),
        refund_point: r.take(),
        t0: r.i64(),
        t1: r.i64(),
        created_at: r.i64(),
        ready_required: r.bool()?,
        phase,
        settled,
        secret: r.take(),
        revealed_at: r.i64(),
        depositor_memo: r.take(),
        recipient_memo: r.take(),
        escrowed_balance: None,
    };
    if ![view.t0, view.t1, view.created_at, view.revealed_at].into_iter().all(plausible_time) {
        return Err(DecodeError::Time);
    }
    Ok((view, meta))
}

/// Reads `amount` from an SPL Token / Token-2022 account.
pub fn token_account_amount(data: &[u8]) -> Option<u64> {
    data.get(64..72).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// Length of the base SPL token account layout, shared by Token-2022.
pub const TOKEN_ACCOUNT_LEN: usize = 165;
/// Length of the base SPL mint layout, shared by Token-2022.
pub const MINT_LEN: usize = 82;

/// `decimals` of an initialized mint. A Token-2022 mint with extensions is
/// padded to the length of a token account and then names its type (1, a
/// mint), so a token account is never read as one.
pub fn mint_decimals(data: &[u8]) -> Option<u8> {
    let is_mint = data.len() == MINT_LEN || data.get(TOKEN_ACCOUNT_LEN) == Some(&1);
    (is_mint && data[45] == 1).then(|| data[44])
}

/// Offset of the account state: 1 initialized, 2 frozen.
const TOKEN_STATE_OFFSET: usize = 108;
const TOKEN_STATE_INITIALIZED: u8 = 1;

/// What a token escrow's vault can pay out (E3). The balance counts only for
/// an initialized, unfrozen account of the escrow's token program and mint,
/// held by the escrow. Anything else, including a missing vault, counts as
/// zero: a vault that cannot pay the swap must not look funded.
pub fn vault_payable(
    owner: &Pubkey,
    data: &[u8],
    token_program: &SolPubkey,
    mint: &SolPubkey,
    escrow: &SolPubkey,
) -> u64 {
    let sound = owner.to_bytes() == token_program.0
        && data.len() >= TOKEN_ACCOUNT_LEN
        && data[0..32] == mint.0
        && data[32..64] == escrow.0
        && data[TOKEN_STATE_OFFSET] == TOKEN_STATE_INITIALIZED;
    if sound {
        token_account_amount(data).unwrap_or(0)
    } else {
        0
    }
}

/// Reads `unix_timestamp` from the Clock sysvar.
pub fn clock_unix_timestamp(data: &[u8]) -> Option<i64> {
    data.get(32..40).map(|b| i64::from_le_bytes(b.try_into().expect("8 bytes"))).filter(|t| plausible_time(*t))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: SolPubkey = SolPubkey([7; 32]);
    const MINT: SolPubkey = SolPubkey([8; 32]);
    const ESCROW: SolPubkey = SolPubkey([9; 32]);

    #[test]
    fn only_an_initialized_mint_has_decimals() {
        let mut mint = vec![0u8; MINT_LEN];
        assert_eq!(mint_decimals(&mint), None, "not initialized");
        (mint[44], mint[45]) = (6, 1);
        assert_eq!(mint_decimals(&mint), Some(6));
        // A Token-2022 mint with extensions, and a token account.
        let mut extended = mint.clone();
        extended.resize(TOKEN_ACCOUNT_LEN + 40, 0);
        assert_eq!(mint_decimals(&extended), None);
        extended[TOKEN_ACCOUNT_LEN] = 2;
        assert_eq!(mint_decimals(&extended), None, "an account with extensions");
        extended[TOKEN_ACCOUNT_LEN] = 1;
        assert_eq!(mint_decimals(&extended), Some(6));
        let mut account = vault(5);
        (account[44], account[45]) = (6, 1);
        assert_eq!(mint_decimals(&account), None);
        assert_eq!(mint_decimals(&[]), None);
    }

    fn vault(amount: u64) -> Vec<u8> {
        let mut d = vec![0u8; TOKEN_ACCOUNT_LEN];
        d[0..32].copy_from_slice(&MINT.0);
        d[32..64].copy_from_slice(&ESCROW.0);
        d[64..72].copy_from_slice(&amount.to_le_bytes());
        d[TOKEN_STATE_OFFSET] = TOKEN_STATE_INITIALIZED;
        d
    }

    #[test]
    fn only_a_sound_vault_counts_as_funded() {
        let owner = Pubkey::new_from_array(PROGRAM.0);
        let payable = |owner: &Pubkey, data: &[u8]| vault_payable(owner, data, &PROGRAM, &MINT, &ESCROW);
        assert_eq!(payable(&owner, &vault(500)), 500);
        // Token-2022 extensions follow the base layout.
        let mut extended = vault(500);
        extended.extend_from_slice(&[2, 0, 0]);
        assert_eq!(payable(&owner, &extended), 500);

        assert_eq!(payable(&Pubkey::new_from_array([1; 32]), &vault(500)), 0, "another program's account");
        assert_eq!(payable(&owner, &vault(500)[..100]), 0, "truncated");
        let mut d = vault(500);
        d[0] ^= 1;
        assert_eq!(payable(&owner, &d), 0, "another mint");
        let mut d = vault(500);
        d[40] ^= 1;
        assert_eq!(payable(&owner, &d), 0, "held by someone else");
        let mut d = vault(500);
        d[TOKEN_STATE_OFFSET] = 2;
        assert_eq!(payable(&owner, &d), 0, "frozen");
        d[TOKEN_STATE_OFFSET] = 0;
        assert_eq!(payable(&owner, &d), 0, "uninitialized");
    }
}
