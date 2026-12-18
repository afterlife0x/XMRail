//! Claims and refunds recovered from transaction history (PROTOCOL.md §8.4
//! R7, §15). Needed once the escrow account is closed, and to locate the
//! claim a fraud proof points at.

use solana_pubkey::Pubkey;
use solana_transaction_status_client_types::{
    option_serializer::OptionSerializer, EncodedConfirmedTransactionWithStatusMeta, UiInstruction,
};
use swap_core::{
    escrow::{EscrowPhase, EscrowView},
    memo::MEMO_LEN,
    terms::SolPubkey,
};

use crate::{account::plausible_time, program::ix_discriminator};

/// One executed instruction with its accounts resolved.
struct Executed {
    program: Pubkey,
    accounts: Vec<Pubkey>,
    data: Vec<u8>,
}

/// Every instruction of a successful transaction fetched with base64
/// encoding, top-level and inner (CPI). A failed transaction yields none.
fn executed(tx: &EncodedConfirmedTransactionWithStatusMeta) -> Result<Vec<Executed>, String> {
    let meta = tx.transaction.meta.as_ref().ok_or("transaction has no status meta")?;
    if meta.err.is_some() {
        return Ok(vec![]);
    }
    let decoded = tx.transaction.transaction.decode().ok_or("cannot decode the transaction (fetch it as base64)")?;
    let mut keys = decoded.message.static_account_keys().to_vec();
    if let OptionSerializer::Some(loaded) = &meta.loaded_addresses {
        for k in loaded.writable.iter().chain(&loaded.readonly) {
            keys.push(k.parse().map_err(|_| format!("bad loaded address {k}"))?);
        }
    }
    let mut raw: Vec<(u8, Vec<u8>, Vec<u8>)> = decoded
        .message
        .instructions()
        .iter()
        .map(|ix| (ix.program_id_index, ix.accounts.clone(), ix.data.clone()))
        .collect();
    if let OptionSerializer::Some(groups) = &meta.inner_instructions {
        for ix in groups.iter().flat_map(|g| &g.instructions) {
            let UiInstruction::Compiled(c) = ix else {
                return Err("parsed inner instructions (fetch as base64)".into());
            };
            let data = bs58::decode(&c.data).into_vec().map_err(|e| format!("inner instruction data: {e}"))?;
            raw.push((c.program_id_index, c.accounts.clone(), data));
        }
    }
    let key = |i: u8| keys.get(usize::from(i)).copied().ok_or_else(|| "account index out of range".to_string());
    raw.into_iter()
        .map(|(p, accounts, data)| {
            Ok(Executed { program: key(p)?, accounts: accounts.into_iter().map(key).collect::<Result<_, _>>()?, data })
        })
        .collect()
}

/// A claim or refund in a successful, finalized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevealTx {
    /// Base58 transaction signature.
    pub signature: String,
    pub slot: u64,
    pub block_time: Option<i64>,
    /// `Claimed` or `Refunded`.
    pub phase: EscrowPhase,
    pub secret: [u8; 32],
}

/// Claim and refund instructions of `program` on the account `swap` in a
/// transaction fetched with base64 encoding, whether top-level or invoked
/// through CPI. A failed transaction reveals nothing.
pub fn reveals_in(
    tx: &EncodedConfirmedTransactionWithStatusMeta,
    program: &Pubkey,
    swap: &Pubkey,
) -> Result<Vec<(EscrowPhase, [u8; 32])>, String> {
    let (claim, refund) = (ix_discriminator("claim"), ix_discriminator("refund"));
    Ok(executed(tx)?
        .into_iter()
        // Anchor reads arguments as a prefix and ignores trailing bytes, so a
        // padded instruction executes like an exact one: parse it the same way.
        .filter(|ix| ix.program == *program && ix.accounts.first() == Some(swap) && ix.data.len() >= 40)
        .filter_map(|ix| {
            let phase = match &ix.data[..8] {
                d if d == claim => EscrowPhase::Claimed,
                d if d == refund => EscrowPhase::Refunded,
                _ => return None,
            };
            Some((phase, ix.data[8..40].try_into().expect("at least 40 bytes")))
        })
        .collect())
}

/// `lock_native` / `lock_token` instructions of `program` in a successful
/// transaction, as the escrow they created (phase `Locked`, `created_at`
/// from the block time). This is what survives in history once the account
/// is closed (§14.3).
pub fn locks_in(tx: &EncodedConfirmedTransactionWithStatusMeta, program: &Pubkey) -> Result<Vec<EscrowView>, String> {
    const PARAMS_LEN: usize = 32 + 32 + 8 + 32 + 32 + 8 + 8 + 1 + MEMO_LEN * 2;
    let created_at = tx.block_time.ok_or("transaction has no block time")?;
    let (native, token) = (ix_discriminator("lock_native"), ix_discriminator("lock_token"));
    let mut out = vec![];
    // `>=`: Anchor ignores trailing bytes (see `reveals_in`).
    for ix in executed(tx)?.into_iter().filter(|ix| ix.program == *program && ix.data.len() >= 8 + PARAMS_LEN) {
        let (mint, token_program) = match &ix.data[..8] {
            d if d == native && ix.accounts.len() >= 3 => (SolPubkey::ZERO, SolPubkey::ZERO),
            d if d == token && ix.accounts.len() >= 7 => (sol(&ix.accounts[3]), sol(&ix.accounts[6])),
            _ => continue,
        };
        let p = &ix.data[8..];
        let at = |o: usize| -> [u8; 32] { p[o..o + 32].try_into().expect("in bounds") };
        let num = |o: usize| -> [u8; 8] { p[o..o + 8].try_into().expect("in bounds") };
        let memo = |o: usize| -> [u8; MEMO_LEN] { p[o..o + MEMO_LEN].try_into().expect("in bounds") };
        let (t0, t1) = (i64::from_le_bytes(num(136)), i64::from_le_bytes(num(144)));
        if ![t0, t1, created_at].into_iter().all(plausible_time) {
            return Err("a time no cluster can have reached".into());
        }
        out.push(EscrowView {
            address: sol(&ix.accounts[1]),
            depositor: sol(&ix.accounts[0]),
            recipient: SolPubkey(at(32)),
            mint,
            token_program,
            amount: u64::from_le_bytes(num(64)),
            swap_id: at(0),
            claim_point: at(72),
            refund_point: at(104),
            t0,
            t1,
            created_at,
            // The program refuses any byte but 0 and 1.
            ready_required: p[152] == 1,
            phase: EscrowPhase::Locked,
            settled: false,
            secret: [0; 32],
            revealed_at: 0,
            depositor_memo: memo(153),
            recipient_memo: memo(153 + MEMO_LEN),
            escrowed_balance: None,
        });
    }
    Ok(out)
}

fn sol(k: &Pubkey) -> SolPubkey {
    SolPubkey(k.to_bytes())
}
