//! Pins the hand-written client encoding to the Anchor program: discriminators,
//! argument bytes, account metas and the `Swap` account layout must match the
//! program's own generated types exactly.

use anchor_lang::{AccountDeserialize, AccountSerialize, Discriminator, InstructionData, Space, ToAccountMetas};
use swap_core::escrow::EscrowPhase;
use swap_solana::{
    account::{
        decode_closed_swap, decode_escrow_account, decode_swap, DecodeError, EscrowAccount, CLOSED_SWAP_ACCOUNT_LEN,
        SWAP_ACCOUNT_LEN,
    },
    program::{self, Escrow, LockParams, MEMO_LEN},
    Pubkey,
};
use xmr_sol_escrow as onchain;

type APubkey = anchor_lang::prelude::Pubkey;

fn a(k: &Pubkey) -> APubkey {
    APubkey::new_from_array(k.to_bytes())
}

fn k(n: u8) -> Pubkey {
    Pubkey::new_from_array([n; 32])
}

fn params() -> LockParams {
    LockParams {
        swap_id: [1; 32],
        recipient: k(2),
        amount: 123_456_789,
        claim_point: [3; 32],
        refund_point: [4; 32],
        t0: 1_800_000_000,
        t1: 1_800_010_000,
        ready_required: true,
        depositor_memo: [5; MEMO_LEN],
        recipient_memo: [6; MEMO_LEN],
    }
}

fn onchain_params(p: &LockParams) -> onchain::LockParams {
    onchain::LockParams {
        swap_id: p.swap_id,
        recipient: a(&p.recipient),
        amount: p.amount,
        claim_point: p.claim_point,
        refund_point: p.refund_point,
        t0: p.t0,
        t1: p.t1,
        ready_required: p.ready_required,
        depositor_memo: p.depositor_memo,
        recipient_memo: p.recipient_memo,
    }
}

fn metas(m: Vec<anchor_lang::prelude::AccountMeta>) -> Vec<([u8; 32], bool, bool)> {
    m.into_iter().map(|m| (m.pubkey.to_bytes(), m.is_signer, m.is_writable)).collect()
}

fn ours(m: &[solana_instruction::AccountMeta]) -> Vec<([u8; 32], bool, bool)> {
    m.iter().map(|m| (m.pubkey.to_bytes(), m.is_signer, m.is_writable)).collect()
}

fn escrow() -> Escrow {
    Escrow::new(Pubkey::new_from_array(onchain::ID.to_bytes()))
}

#[test]
fn program_id_and_discriminators() {
    assert_eq!(program::ix_discriminator("lock_native"), onchain::instruction::LockNative::DISCRIMINATOR);
    assert_eq!(program::ix_discriminator("claim"), onchain::instruction::Claim::DISCRIMINATOR);
    assert_eq!(program::ix_discriminator("settle_token_to"), onchain::instruction::SettleTokenTo::DISCRIMINATOR);
    assert_eq!(program::account_discriminator("Swap"), onchain::Swap::DISCRIMINATOR);
    assert_eq!(SWAP_ACCOUNT_LEN, 8 + onchain::Swap::INIT_SPACE);
}

#[test]
fn lock_instructions_match() {
    let e = escrow();
    let p = params();
    let depositor = k(9);
    let classic = LockParams { ready_required: false, ..p.clone() };
    assert_eq!(
        e.lock_native(&depositor, &classic).data,
        onchain::instruction::LockNative { params: onchain_params(&classic) }.data()
    );
    let ix = e.lock_native(&depositor, &p);
    assert_eq!(ix.data, onchain::instruction::LockNative { params: onchain_params(&p) }.data());
    let expected = onchain::accounts::LockNative {
        depositor: a(&depositor),
        swap: a(&e.swap(&depositor, &p.swap_id)),
        recipient: a(&p.recipient),
        system_program: a(&program::SYSTEM_PROGRAM),
    };
    assert_eq!(ours(&ix.accounts), metas(expected.to_account_metas(None)));

    let (mint, tp, dt) = (k(10), program::TOKEN_PROGRAM, k(11));
    let ix = e.lock_token(&depositor, &mint, &tp, &dt, &p);
    assert_eq!(ix.data, onchain::instruction::LockToken { params: onchain_params(&p) }.data());
    let swap = e.swap(&depositor, &p.swap_id);
    let expected = onchain::accounts::LockToken {
        depositor: a(&depositor),
        swap: a(&swap),
        recipient: a(&p.recipient),
        mint: a(&mint),
        depositor_token: a(&dt),
        vault: a(&e.vault(&swap)),
        token_program: a(&tp),
        system_program: a(&program::SYSTEM_PROGRAM),
    };
    assert_eq!(ours(&ix.accounts), metas(expected.to_account_metas(None)));
}

#[test]
fn other_instructions_match() {
    let e = escrow();
    let (swap, depositor, bene, payer, mint, dest) = (k(1), k(2), k(3), k(4), k(5), k(6));
    let tp = program::TOKEN_2022_PROGRAM;
    let secret = [7u8; 32];

    let ix = e.ready(&depositor, &swap);
    assert_eq!(ix.data, onchain::instruction::Ready {}.data());
    assert_eq!(
        ours(&ix.accounts),
        metas(onchain::accounts::Ready { depositor: a(&depositor), swap: a(&swap) }.to_account_metas(None))
    );

    // Gas top-up: System `Transfer` (bincode enum index 2, then u64 lamports)
    // before `lock`, and nothing extra when there is no top-up.
    let ix = e.lock_native(&depositor, &params());
    let ixs = program::lock_with_top_up(&depositor, &bene, 1_000_000, ix.clone());
    assert_eq!(ixs.len(), 2);
    assert_eq!(ixs[0].program_id, program::SYSTEM_PROGRAM);
    assert_eq!(ixs[0].data, [&[2, 0, 0, 0][..], &1_000_000u64.to_le_bytes()].concat());
    assert_eq!(
        ixs[0].accounts.iter().map(|m| (m.pubkey, m.is_signer, m.is_writable)).collect::<Vec<_>>(),
        vec![(depositor, true, true), (bene, false, true)]
    );
    assert_eq!(ixs[1], ix);
    assert_eq!(program::lock_with_top_up(&depositor, &bene, 0, ix.clone()), vec![ix]);

    for (ix, data) in [
        (e.claim(&swap, &secret), onchain::instruction::Claim { secret }.data()),
        (e.refund(&swap, &secret), onchain::instruction::Refund { secret }.data()),
    ] {
        assert_eq!(ix.data, data);
        assert_eq!(ours(&ix.accounts), metas(onchain::accounts::Reveal { swap: a(&swap) }.to_account_metas(None)));
    }

    let ix = e.settle_native(&swap, &bene);
    assert_eq!(ix.data, onchain::instruction::SettleNative {}.data());
    assert_eq!(
        ours(&ix.accounts),
        metas(onchain::accounts::SettleNative { swap: a(&swap), beneficiary: a(&bene) }.to_account_metas(None))
    );

    let ix = e.settle_token(&payer, &swap, &mint, &tp, &bene, &depositor);
    assert_eq!(ix.data, onchain::instruction::SettleToken {}.data());
    let expected = onchain::accounts::SettleToken {
        payer: a(&payer),
        swap: a(&swap),
        mint: a(&mint),
        vault: a(&e.vault(&swap)),
        beneficiary: a(&bene),
        beneficiary_token: anchor_spl_ata(&bene, &mint, &tp),
        depositor: a(&depositor),
        token_program: a(&tp),
        associated_token_program: a(&program::ASSOCIATED_TOKEN_PROGRAM),
        system_program: a(&program::SYSTEM_PROGRAM),
    };
    assert_eq!(ours(&ix.accounts), metas(expected.to_account_metas(None)));

    let ix = e.settle_token_to(&bene, &swap, &mint, &tp, &dest, &depositor);
    assert_eq!(ix.data, onchain::instruction::SettleTokenTo {}.data());
    let expected = onchain::accounts::SettleTokenTo {
        beneficiary: a(&bene),
        swap: a(&swap),
        mint: a(&mint),
        vault: a(&e.vault(&swap)),
        destination: a(&dest),
        depositor: a(&depositor),
        token_program: a(&tp),
    };
    assert_eq!(ours(&ix.accounts), metas(expected.to_account_metas(None)));

    let ix = e.close(&bene, &swap, &depositor);
    assert_eq!(ix.data, onchain::instruction::Close {}.data());
    let expected = onchain::accounts::Close { closer: a(&bene), swap: a(&swap), depositor: a(&depositor) };
    assert_eq!(ours(&ix.accounts), metas(expected.to_account_metas(None)));
}

fn anchor_spl_ata(owner: &Pubkey, mint: &Pubkey, tp: &Pubkey) -> APubkey {
    a(&program::associated_token_address(owner, mint, tp))
}

#[test]
fn swap_account_decodes() {
    let s = onchain::Swap {
        version: 1,
        bump: 254,
        vault_bump: 253,
        phase: onchain::SwapPhase::Refunded,
        settled: true,
        depositor: a(&k(1)),
        recipient: a(&k(2)),
        mint: a(&k(3)),
        token_program: a(&k(4)),
        amount: 42,
        swap_id: [5; 32],
        claim_point: [6; 32],
        refund_point: [7; 32],
        t0: 100,
        t1: 200,
        created_at: 50,
        ready_required: true,
        secret: [8; 32],
        revealed_at: 150,
        depositor_memo: [9; MEMO_LEN],
        recipient_memo: [10; MEMO_LEN],
    };
    let mut data = Vec::new();
    s.try_serialize(&mut data).unwrap();
    assert_eq!(data.len(), SWAP_ACCOUNT_LEN);
    let (v, meta) = decode_swap(&k(99), &data).unwrap();
    assert_eq!((meta.version, meta.bump, meta.vault_bump), (1, 254, 253));
    assert_eq!(v.phase, EscrowPhase::Refunded);
    assert!(v.settled);
    assert_eq!((v.depositor.0, v.recipient.0, v.mint.0, v.token_program.0), ([1; 32], [2; 32], [3; 32], [4; 32]));
    assert_eq!((v.amount, v.t0, v.t1, v.created_at, v.revealed_at), (42, 100, 200, 50, 150));
    assert_eq!((v.swap_id, v.claim_point, v.refund_point, v.secret), ([5; 32], [6; 32], [7; 32], [8; 32]));
    assert_eq!((v.depositor_memo, v.recipient_memo), ([9; MEMO_LEN], [10; MEMO_LEN]));
    assert!(v.ready_required);

    // The client looks for a wallet's swaps by these offsets (§14.3).
    assert_eq!((&data[13..45], &data[45..77]), (&[1; 32][..], &[2; 32][..]));
    // The rule sits between `created_at` and `secret`, and only 0 and 1 are
    // values of it: a client never guesses what the program enforces.
    let at = 8 + 5 + 32 * 4 + 8 + 32 * 3 + 8 * 3;
    for (byte, want) in
        [(0, Ok(false)), (1, Ok(true)), (2, Err(DecodeError::Bool(2))), (255, Err(DecodeError::Bool(255)))]
    {
        let mut d = data.clone();
        d[at] = byte;
        assert_eq!(decode_swap(&k(99), &d).map(|(v, _)| v.ready_required), want);
        assert_eq!(onchain::Swap::try_deserialize(&mut &d[..]).map(|s| s.ready_required).ok(), want.ok());
    }

    let mut wrong = data.clone();
    wrong[0] ^= 1;
    assert!(decode_swap(&k(99), &wrong).is_err());
}

#[test]
fn closed_swap_layout_matches_the_program() {
    let record =
        onchain::ClosedSwap { version: 1, phase: onchain::SwapPhase::Refunded, secret: [7; 32], revealed_at: 1_234 };
    let mut data = Vec::new();
    record.try_serialize(&mut data).unwrap();
    assert_eq!(data.len(), CLOSED_SWAP_ACCOUNT_LEN);
    assert_eq!(data.len(), onchain::ClosedSwap::LEN);
    assert_eq!(&data[..8], onchain::ClosedSwap::DISCRIMINATOR);
    let c = decode_closed_swap(&data).unwrap();
    assert_eq!((c.phase, c.secret, c.revealed_at), (EscrowPhase::Refunded, [7; 32], 1_234));
    assert!(matches!(decode_escrow_account(&k(1), &data), Ok(EscrowAccount::Closed(_))));

    // Only terminal phases can be closed.
    let mut open = data.clone();
    open[9] = 1;
    assert!(decode_closed_swap(&open).is_err());
    // A record is never mistaken for an open swap, nor the reverse.
    assert!(decode_swap(&k(1), &data).is_err());
}

#[test]
fn compute_budget_instructions_match_the_runtime_encoding() {
    // Borsh: enum variant index, then the little-endian value.
    let limit = program::set_compute_unit_limit(200_000);
    assert_eq!(limit.program_id.to_string(), "ComputeBudget111111111111111111111111111111");
    assert_eq!(limit.data, vec![2, 0x40, 0x0d, 0x03, 0x00]);
    assert!(limit.accounts.is_empty());
    let price = program::set_compute_unit_price(1);
    assert_eq!(price.data, vec![3, 1, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn mainnet_genesis_is_recognized() {
    let mainnet: [u8; 32] = bs58::decode(swap_solana::program::MAINNET_GENESIS).into_vec().unwrap().try_into().unwrap();
    assert!(swap_solana::program::is_mainnet(&mainnet));
    assert!(!swap_solana::program::is_mainnet(&[0; 32]));
}

/// The client's view of the escrow's bounds (`swap_core::chain::SOLANA`)
/// must be the program's own: terms the client accepts must never fail
/// `lock`, and the recovery memos must fit.
#[test]
fn chain_parameters_match_the_program() {
    use onchain::constants as c;
    let p = swap_core::chain::SOLANA;
    assert_eq!(p.min_t0_lead, c::MIN_T0_LEAD);
    assert_eq!(p.min_window, c::MIN_CLAIM_WINDOW);
    assert_eq!(p.max_lifetime, c::MAX_SWAP_LIFETIME);
    assert_eq!(p.min_native_amount, c::MIN_NATIVE_AMOUNT);
    assert_eq!(MEMO_LEN, c::MEMO_LEN);
    assert_eq!(swap_core::memo::MEMO_LEN, c::MEMO_LEN);
}

/// A recipient that starts with no SOL gets `claim_reserve` with the lock
/// (§8.1). After paying for its claim and its settle at the highest priority
/// fees the client bids, its account must still be rent-exempt, or the
/// runtime refuses its transactions.
#[test]
fn a_gas_top_up_pays_for_claim_and_settle() {
    use swap_solana::rpc::SubmitOpts;
    const SIGNATURE_FEE: u64 = 5_000;
    // (128 bytes of account overhead) × 3 480 lamports per byte-year × 2 years.
    const RENT_EXEMPT_EMPTY_ACCOUNT: u64 = 890_880;
    let claim = SIGNATURE_FEE + SubmitOpts::secret_bearing(0).max_priority_lamports;
    let settle = SIGNATURE_FEE + SubmitOpts::patient().max_priority_lamports;
    let p = swap_core::chain::SOLANA;
    assert!(p.claim_reserve >= RENT_EXEMPT_EMPTY_ACCOUNT + claim + settle);
    assert!(u64::from(p.min_gas_top_up) >= p.claim_reserve);
}
