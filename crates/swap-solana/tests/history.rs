//! `reveals_in` against transactions encoded the way RPC nodes return them.

use base64::Engine;
use serde_json::json;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use swap_core::escrow::EscrowPhase;
use swap_core::{memo::MEMO_LEN, terms::SolPubkey};
use swap_solana::{
    history::{locks_in, reveals_in},
    program::{Escrow, LockParams, TOKEN_PROGRAM},
};

const SECRET: [u8; 32] = [7; 32];

fn encoded(tx: &Transaction, failed: bool, inner: serde_json::Value) -> EncodedConfirmedTransactionWithStatusMeta {
    let blob = base64::engine::general_purpose::STANDARD.encode(bincode::serialize(tx).unwrap());
    let err = if failed { json!({"InstructionError": [0, {"Custom": 6000}]}) } else { json!(null) };
    let status = if failed { json!({"Err": err}) } else { json!({"Ok": null}) };
    serde_json::from_value(json!({
        "slot": 42,
        "blockTime": 1_800_000_000,
        "transaction": [blob, "base64"],
        "meta": {
            "err": err,
            "status": status,
            "fee": 5000,
            "preBalances": [],
            "postBalances": [],
            "innerInstructions": inner,
        },
    }))
    .unwrap()
}

fn tx(ixs: &[Instruction]) -> Transaction {
    let payer = Keypair::new();
    Transaction::new_with_payer(ixs, Some(&payer.pubkey()))
}

#[test]
fn finds_top_level_claim_and_refund() {
    let program = Pubkey::new_unique();
    let escrow = Escrow { program_id: program };
    let swap = Pubkey::new_unique();

    let claim = encoded(&tx(&[escrow.claim(&swap, &SECRET)]), false, json!([]));
    assert_eq!(reveals_in(&claim, &program, &swap).unwrap(), vec![(EscrowPhase::Claimed, SECRET)]);

    let refund = encoded(&tx(&[escrow.refund(&swap, &SECRET)]), false, json!([]));
    assert_eq!(reveals_in(&refund, &program, &swap).unwrap(), vec![(EscrowPhase::Refunded, SECRET)]);
}

#[test]
fn ignores_other_accounts_programs_and_failures() {
    let program = Pubkey::new_unique();
    let escrow = Escrow { program_id: program };
    let swap = Pubkey::new_unique();
    let other = Pubkey::new_unique();

    let elsewhere = encoded(&tx(&[escrow.claim(&other, &SECRET)]), false, json!([]));
    assert!(reveals_in(&elsewhere, &program, &swap).unwrap().is_empty());

    // Same bytes sent to an impostor program.
    let impostor = Escrow { program_id: Pubkey::new_unique() };
    let fake = encoded(&tx(&[impostor.claim(&swap, &SECRET)]), false, json!([]));
    assert!(reveals_in(&fake, &program, &swap).unwrap().is_empty());

    let failed = encoded(&tx(&[escrow.claim(&swap, &SECRET)]), true, json!([]));
    assert!(reveals_in(&failed, &program, &swap).unwrap().is_empty());

    // Other escrow instructions on the same account reveal nothing.
    let ready = encoded(&tx(&[escrow.ready(&Pubkey::new_unique(), &swap)]), false, json!([]));
    assert!(reveals_in(&ready, &program, &swap).unwrap().is_empty());
}

#[test]
fn finds_a_claim_made_through_cpi() {
    let program = Pubkey::new_unique();
    let escrow = Escrow { program_id: program };
    let swap = Pubkey::new_unique();
    let wrapper = Pubkey::new_unique();
    // A wrapper program whose accounts include the escrow program and the swap.
    let outer = Instruction {
        program_id: wrapper,
        accounts: vec![AccountMeta::new(swap, false), AccountMeta::new_readonly(program, false)],
        data: vec![1, 2, 3],
    };
    let t = tx(&[outer]);
    let keys = &t.message.account_keys;
    let index = |k: &Pubkey| keys.iter().position(|x| x == k).unwrap() as u8;
    let data = escrow.claim(&swap, &SECRET).data;
    let inner = json!([{
        "index": 0,
        "instructions": [{
            "programIdIndex": index(&program),
            "accounts": [index(&swap)],
            "data": bs58::encode(&data).into_string(),
            "stackHeight": 2,
        }],
    }]);
    let found = reveals_in(&encoded(&t, false, inner), &program, &swap).unwrap();
    assert_eq!(found, vec![(EscrowPhase::Claimed, SECRET)]);
}

fn params(recipient: Pubkey) -> LockParams {
    LockParams {
        swap_id: [3; 32],
        recipient,
        amount: 123_456_789,
        claim_point: [4; 32],
        refund_point: [5; 32],
        t0: 1_800_005_400,
        t1: 1_800_016_200,
        ready_required: true,
        depositor_memo: [6; MEMO_LEN],
        recipient_memo: [7; MEMO_LEN],
    }
}

#[test]
fn rebuilds_the_escrow_from_its_lock_transaction() {
    let program = Pubkey::new_unique();
    let escrow = Escrow { program_id: program };
    let (depositor, recipient) = (Pubkey::new_unique(), Pubkey::new_unique());
    let p = params(recipient);

    let views = locks_in(&encoded(&tx(&[escrow.lock_native(&depositor, &p)]), false, json!([])), &program).unwrap();
    assert_eq!(views.len(), 1);
    let v = &views[0];
    assert_eq!(v.address, SolPubkey(escrow.swap(&depositor, &p.swap_id).to_bytes()));
    assert_eq!((v.depositor, v.recipient), (SolPubkey(depositor.to_bytes()), SolPubkey(recipient.to_bytes())));
    assert_eq!((v.mint, v.amount, v.swap_id), (SolPubkey::ZERO, p.amount, p.swap_id));
    assert_eq!((v.claim_point, v.refund_point, v.t0, v.t1), (p.claim_point, p.refund_point, p.t0, p.t1));
    assert_eq!((v.depositor_memo, v.recipient_memo), (p.depositor_memo, p.recipient_memo));
    assert!(v.ready_required);
    let classic = LockParams { ready_required: false, ..p.clone() };
    let ix = escrow.lock_native(&depositor, &classic);
    let views = locks_in(&encoded(&tx(&[ix]), false, json!([])), &program).unwrap();
    assert!(!views[0].ready_required);
    assert_eq!((views[0].depositor_memo, views[0].recipient_memo), (p.depositor_memo, p.recipient_memo));
    assert_eq!(v.created_at, 1_800_000_000);

    let mint = Pubkey::new_unique();
    let ix = escrow.lock_token(&depositor, &mint, &TOKEN_PROGRAM, &Pubkey::new_unique(), &p);
    let views = locks_in(&encoded(&tx(&[ix]), false, json!([])), &program).unwrap();
    assert_eq!(
        (views[0].mint, views[0].token_program),
        (SolPubkey(mint.to_bytes()), SolPubkey(TOKEN_PROGRAM.to_bytes()))
    );

    // Failed locks and other programs' instructions are ignored.
    assert!(locks_in(&encoded(&tx(&[escrow.lock_native(&depositor, &p)]), true, json!([])), &program)
        .unwrap()
        .is_empty());
    let other = Escrow { program_id: Pubkey::new_unique() };
    assert!(locks_in(&encoded(&tx(&[other.lock_native(&depositor, &p)]), false, json!([])), &program)
        .unwrap()
        .is_empty());
}

/// RPC data is untrusted: random accounts and instruction data with the right
/// discriminators but wrong sizes or account lists must be rejected or
/// ignored, never panic.
#[test]
fn malformed_rpc_data_never_panics() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
    use swap_solana::{
        account::{clock_unix_timestamp, decode_swap, token_account_amount, SWAP_ACCOUNT_LEN},
        program::{account_discriminator, ix_discriminator},
    };
    let mut r = StdRng::seed_from_u64(7);
    let address = Pubkey::new_unique();
    let disc = account_discriminator("Swap");
    for _ in 0..5_000 {
        let mut data = vec![0u8; r.gen_range(0..SWAP_ACCOUNT_LEN + 64)];
        r.fill_bytes(&mut data);
        if r.gen_bool(0.5) && data.len() >= 8 {
            data[..8].copy_from_slice(&disc);
        }
        let _ = decode_swap(&address, &data);
        let _ = token_account_amount(&data);
        let _ = clock_unix_timestamp(&data);
    }

    let program = Pubkey::new_unique();
    let names = ["lock_native", "lock_token", "claim", "refund", "ready"];
    for _ in 0..500 {
        let mut data = ix_discriminator(names[r.gen_range(0..names.len())]).to_vec();
        let extra = r.gen_range(0..400);
        data.extend((0..extra).map(|_| r.gen::<u8>()));
        let accounts = (0..r.gen_range(0..9)).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        let ix = Instruction { program_id: program, accounts, data };
        let tx = encoded(&tx(&[ix]), false, json!([]));
        let _ = locks_in(&tx, &program);
        let _ = reveals_in(&tx, &program, &Pubkey::new_unique());
    }
}
