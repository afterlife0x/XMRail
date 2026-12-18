//! The buyer's signed `lock`, handed to the maker instead of being sent
//! (PROTOCOL.md §8.5, C4).
//!
//! The maker sends it to the cluster itself, so it must be exactly the lock
//! that the two agreed on, and nothing else that could make it fail, wait or
//! do more than that.

use anyhow::{bail, ensure, Context, Result};
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::Transaction;

use crate::{
    program::{Escrow, LockParams, COMPUTE_BUDGET_PROGRAM, MEMO_LEN},
    signer::Message,
};

/// Most bytes a Solana transaction has.
pub const MAX_TRANSACTION: usize = 1_232;

/// Where the fields that the buyer chooses stand after the discriminator.
const T0: usize = 32 + 32 + 8 + 32 + 32;
const DEPOSITOR_MEMO: usize = T0 + 8 + 8 + 1;

/// A lock whose every byte was checked. Whether it can succeed is for the
/// chain to say.
#[derive(Clone, Debug)]
pub struct SignedLock {
    pub tx: Transaction,
    pub t0: i64,
    pub t1: i64,
}

/// The transaction as it goes over the wire.
pub fn encode(tx: &Transaction) -> Result<Vec<u8>> {
    let bytes = bincode::serialize(tx).context("serializing the transaction")?;
    ensure!(bytes.len() <= MAX_TRANSACTION, "the transaction is too long");
    Ok(bytes)
}

/// Opens a lock signed by `depositor`. `agreed` holds everything both know;
/// its `t0`, `t1` and `depositor_memo` are the buyer's to choose and are
/// ignored. `token` is the mint and its program, `None` for SOL.
pub fn open_lock(
    bytes: &[u8],
    escrow: &Escrow,
    depositor: &Pubkey,
    token: Option<(Pubkey, Pubkey)>,
    agreed: &LockParams,
) -> Result<SignedLock> {
    ensure!(bytes.len() <= MAX_TRANSACTION, "the transaction is too long");
    let signed = bytes.strip_prefix(&[1]).context("a lock has one signature")?;
    let (signature, message) = signed.split_at_checked(64).context("the transaction is cut short")?;
    let signature = Signature::from(<[u8; 64]>::try_from(signature).expect("64 bytes"));
    ensure!(signature.verify(depositor.as_ref(), message), "the buyer did not sign this transaction");

    let m = Message::parse(message)?;
    ensure!(m.signers == 1 && m.keys.first() == Some(depositor), "the buyer alone must pay for and sign the lock");
    let mut found = None;
    for ix in &m.instructions {
        let program = m.keys[usize::from(ix.program)];
        if program == COMPUTE_BUDGET_PROGRAM {
            // Its limit and its price, nothing else.
            ensure!(matches!((ix.data.first(), ix.data.len()), (Some(2), 5) | (Some(3), 9)), "unexpected instruction");
        } else if program == escrow.program_id && found.is_none() {
            found = Some(ix);
        } else {
            bail!("a lock travels alone");
        }
    }
    let ix = found.context("the transaction holds no lock")?;
    let args = ix.data.get(8..).context("not a lock")?;
    let time = |at: usize| -> Result<i64> {
        let v = args.get(at..at + 8).context("the lock is cut short")?;
        Ok(i64::from_le_bytes(v.try_into().expect("8 bytes")))
    };
    let memo = args.get(DEPOSITOR_MEMO..DEPOSITOR_MEMO + MEMO_LEN).context("the lock is cut short")?;
    let (t0, t1) = (time(T0)?, time(T0 + 8)?);
    let params = LockParams { t0, t1, depositor_memo: memo.try_into().expect("MEMO_LEN bytes"), ..agreed.clone() };
    let accounts: Vec<Pubkey> = ix.accounts.iter().map(|i| m.keys[usize::from(*i)]).collect();
    let expected = match token {
        None => escrow.lock_native(depositor, &params),
        Some((mint, token_program)) => {
            // Any of the buyer's token accounts will do.
            let source = accounts.get(4).context("the lock lacks accounts")?;
            escrow.lock_token(depositor, &mint, &token_program, source, &params)
        }
    };
    ensure!(ix.data == expected.data, "the lock differs from the agreed terms");
    ensure!(accounts.iter().eq(expected.accounts.iter().map(|a| &a.pubkey)), "the lock names other accounts");

    // What was checked is what will be sent, byte for byte.
    let tx: Transaction = bincode::deserialize(bytes).context("the transaction cannot be read")?;
    ensure!(bincode::serialize(&tx).is_ok_and(|again| again == bytes), "the transaction cannot be read");
    Ok(SignedLock { tx, t0, t1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{set_compute_unit_limit, set_compute_unit_price, system_transfer, Instruction, TOKEN_PROGRAM};
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    const PROGRAM: Pubkey = Pubkey::new_from_array([7; 32]);
    const MINT: Pubkey = Pubkey::new_from_array([8; 32]);

    fn agreed() -> LockParams {
        LockParams {
            swap_id: [1; 32],
            recipient: Pubkey::new_from_array([2; 32]),
            amount: 1_000,
            claim_point: [3; 32],
            refund_point: [4; 32],
            t0: 0,
            t1: 0,
            ready_required: true,
            depositor_memo: [0; MEMO_LEN],
            recipient_memo: [5; MEMO_LEN],
        }
    }

    fn chosen() -> LockParams {
        LockParams { t0: 100, t1: 200, depositor_memo: [6; MEMO_LEN], ..agreed() }
    }

    fn signed(who: &Keypair, ixs: &[Instruction]) -> Vec<u8> {
        let mut tx = Transaction::new_with_payer(ixs, Some(&who.pubkey()));
        tx.signatures = vec![who.sign_message(&tx.message.serialize())];
        encode(&tx).unwrap()
    }

    #[test]
    fn the_agreed_lock_is_accepted_in_both_kinds() {
        let (who, e) = (Keypair::new(), Escrow::new(PROGRAM));
        let budget = [set_compute_unit_limit(200_000), set_compute_unit_price(1_000)];
        let native = [budget.to_vec(), vec![e.lock_native(&who.pubkey(), &chosen())]].concat();
        let lock = open_lock(&signed(&who, &native), &e, &who.pubkey(), None, &agreed()).unwrap();
        assert_eq!((lock.t0, lock.t1), (100, 200));
        assert_eq!(encode(&lock.tx).unwrap(), signed(&who, &native));

        let account = Pubkey::new_unique();
        let token = [e.lock_token(&who.pubkey(), &MINT, &TOKEN_PROGRAM, &account, &chosen())];
        let bytes = signed(&who, &token);
        open_lock(&bytes, &e, &who.pubkey(), Some((MINT, TOKEN_PROGRAM)), &agreed()).unwrap();
        // Neither kind passes for the other, nor one token for another.
        assert!(open_lock(&bytes, &e, &who.pubkey(), None, &agreed()).is_err());
        assert!(open_lock(&bytes, &e, &who.pubkey(), Some((PROGRAM, TOKEN_PROGRAM)), &agreed()).is_err());
        assert!(open_lock(&signed(&who, &native), &e, &who.pubkey(), Some((MINT, TOKEN_PROGRAM)), &agreed()).is_err());
    }

    #[test]
    fn anything_else_is_refused() {
        let (who, e) = (Keypair::new(), Escrow::new(PROGRAM));
        let me = who.pubkey();
        let open = |bytes: &[u8]| open_lock(bytes, &e, &me, None, &agreed());
        type Change = fn(&mut LockParams);
        let changes: [Change; 7] = [
            |p| p.swap_id = [9; 32],
            |p| p.recipient = Pubkey::new_from_array([9; 32]),
            |p| p.amount -= 1,
            |p| p.claim_point = [9; 32],
            |p| p.refund_point = [9; 32],
            |p| p.ready_required = false,
            |p| p.recipient_memo = [9; MEMO_LEN],
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut p = chosen();
            change(&mut p);
            assert!(open(&signed(&who, &[e.lock_native(&me, &p)])).is_err(), "change {i}");
        }
        let lock = || e.lock_native(&me, &chosen());
        let good = signed(&who, &[lock()]);
        open(&good).unwrap();
        assert!(open(&signed(&who, &[])).is_err(), "no lock");
        assert!(open(&signed(&who, &[lock(), lock()])).is_err(), "two locks");
        // What could take the funds away first, or wait for another day.
        assert!(open(&signed(&who, &[system_transfer(&me, &PROGRAM, 1), lock()])).is_err(), "a transfer");
        let mut nonce = system_transfer(&me, &PROGRAM, 1);
        nonce.data = 4u32.to_le_bytes().to_vec();
        assert!(open(&signed(&who, &[nonce, lock()])).is_err(), "a durable nonce");
        assert!(open(&signed(&who, &[Escrow::new(MINT).lock_native(&me, &chosen())])).is_err(), "another program");
        // Another's signature, or address.
        let other = Keypair::new();
        assert!(open(&signed(&other, &[e.lock_native(&other.pubkey(), &chosen())])).is_err(), "another buyer");
        let mut forged = good.clone();
        forged[1..65].copy_from_slice(other.sign_message(&good[65..]).as_ref());
        assert!(open(&forged).is_err(), "a forged signature");
        // Every byte counts.
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open(&bad).is_err(), "byte {i}");
            assert!(open(&good[..i]).is_err(), "cut at {i}");
        }
        assert!(open(&[good, vec![0]].concat()).is_err(), "a byte too many");
    }
}
