//! Integration tests: the compiled SBF program running inside LiteSVM, with the
//! real curve25519 syscalls and a controllable clock.
//!
//! Build the program first: `anchor build` (from `onchain/`).

use anchor_lang::{prelude::Clock, AccountDeserialize, InstructionData, ToAccountMetas};
use anchor_spl::{
    associated_token::{
        get_associated_token_address_with_program_id as ata, spl_associated_token_account::instruction as ata_ix,
    },
    token::spl_token,
    token_2022::spl_token_2022,
};
use curve25519_dalek::{constants::EIGHT_TORSION, edwards::EdwardsPoint, scalar::Scalar};
use litesvm::LiteSVM;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_program_pack::Pack;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use xmr_sol_escrow::{
    constants::{CLOSE_DELAY, MEMO_LEN, SWAP_SEED, VAULT_SEED},
    curve::{GROUP_ORDER, IDENTITY},
    ClosedSwap, LockParams, Swap, SwapPhase,
};

/// `t1` after a `ready` at `at` (§6.3).
fn t1_after_ready(at: i64) -> i64 {
    T1.min(at + (T1 - T0))
}

const PROGRAM_SO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/deploy/xmr_sol_escrow.so");
const START: i64 = 1_800_000_000;
const T0: i64 = START + 5_400; // 90 min
const T1: i64 = T0 + 10_800; // +3 h
const AMOUNT: u64 = 2_000_000_000; // 2 SOL
const SYSTEM_PROGRAM: Pubkey = solana_pubkey::pubkey!("11111111111111111111111111111111");

// ----------------------------------------------------------------- harness

struct Env {
    svm: LiteSVM,
    alice: Keypair,
    bob: Keypair,
    relayer: Keypair,
    s_a: Scalar,
    s_b: Scalar,
}

fn scalar(seed: u64) -> Scalar {
    let mut wide = [0u8; 64];
    for (i, b) in wide.iter_mut().enumerate() {
        *b = (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(i as u32) >> 3) as u8 ^ i as u8;
    }
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn point(s: &Scalar) -> [u8; 32] {
    EdwardsPoint::mul_base(s).compress().to_bytes()
}

impl Env {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(xmr_sol_escrow::ID, PROGRAM_SO)
            .expect("run `anchor build` before the integration tests");
        let (alice, bob, relayer) = (Keypair::new(), Keypair::new(), Keypair::new());
        for k in [&alice, &bob, &relayer] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        let mut env = Env { svm, alice, bob, relayer, s_a: scalar(1), s_b: scalar(2) };
        env.set_time(START);
        env
    }

    fn set_time(&mut self, t: i64) {
        let mut clock: Clock = self.svm.get_sysvar();
        clock.unix_timestamp = t;
        self.svm.set_sysvar(&clock);
    }

    fn send(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![payer];
        signers.extend_from_slice(extra);
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, self.svm.latest_blockhash());
        self.svm
            .send_transaction(tx)
            .map(|m| m.compute_units_consumed)
            .map_err(|e| format!("{:?}\n{}", e.err, e.meta.logs.join("\n")))
    }

    fn params(&self, swap_id: [u8; 32]) -> LockParams {
        LockParams {
            swap_id,
            recipient: self.bob.pubkey(),
            amount: AMOUNT,
            claim_point: point(&self.s_b),
            refund_point: point(&self.s_a),
            t0: T0,
            t1: T1,
            ready_required: false,
            depositor_memo: [0xAA; MEMO_LEN],
            recipient_memo: [0xBB; MEMO_LEN],
        }
    }

    fn swap_pda(&self, swap_id: &[u8; 32]) -> Pubkey {
        Pubkey::find_program_address(&[SWAP_SEED, self.alice.pubkey().as_ref(), swap_id], &xmr_sol_escrow::ID).0
    }

    fn lock_native_ix(&self, params: LockParams) -> Instruction {
        Instruction {
            program_id: xmr_sol_escrow::ID,
            accounts: xmr_sol_escrow::accounts::LockNative {
                depositor: self.alice.pubkey(),
                swap: self.swap_pda(&params.swap_id),
                recipient: params.recipient,
                system_program: SYSTEM_PROGRAM,
            }
            .to_account_metas(None),
            data: xmr_sol_escrow::instruction::LockNative { params }.data(),
        }
    }

    fn lock_native(&mut self, params: LockParams) -> Result<u64, String> {
        let ix = self.lock_native_ix(params);
        let alice = self.alice.insecure_clone();
        self.send(&[ix], &alice, &[])
    }

    fn ready(&mut self, swap: Pubkey, signer: &Keypair) -> Result<u64, String> {
        let ix = Instruction {
            program_id: xmr_sol_escrow::ID,
            accounts: xmr_sol_escrow::accounts::Ready { depositor: signer.pubkey(), swap }.to_account_metas(None),
            data: xmr_sol_escrow::instruction::Ready {}.data(),
        };
        let signer = signer.insecure_clone();
        self.send(&[ix], &signer, &[])
    }

    fn reveal(&mut self, swap: Pubkey, secret: [u8; 32], claim: bool) -> Result<u64, String> {
        let data = if claim {
            xmr_sol_escrow::instruction::Claim { secret }.data()
        } else {
            xmr_sol_escrow::instruction::Refund { secret }.data()
        };
        let ix = Instruction {
            program_id: xmr_sol_escrow::ID,
            accounts: xmr_sol_escrow::accounts::Reveal { swap }.to_account_metas(None),
            data,
        };
        // Permissionless: a third party pays the fee.
        let relayer = self.relayer.insecure_clone();
        self.send(&[ix], &relayer, &[])
    }

    fn claim(&mut self, swap: Pubkey, secret: [u8; 32]) -> Result<u64, String> {
        self.reveal(swap, secret, true)
    }

    fn refund(&mut self, swap: Pubkey, secret: [u8; 32]) -> Result<u64, String> {
        self.reveal(swap, secret, false)
    }

    fn settle_native(&mut self, swap: Pubkey, beneficiary: Pubkey) -> Result<u64, String> {
        let ix = Instruction {
            program_id: xmr_sol_escrow::ID,
            accounts: xmr_sol_escrow::accounts::SettleNative { swap, beneficiary }.to_account_metas(None),
            data: xmr_sol_escrow::instruction::SettleNative {}.data(),
        };
        let relayer = self.relayer.insecure_clone();
        self.send(&[ix], &relayer, &[])
    }

    fn close(&mut self, swap: Pubkey, closer: &Keypair) -> Result<u64, String> {
        let ix = Instruction {
            program_id: xmr_sol_escrow::ID,
            accounts: xmr_sol_escrow::accounts::Close { closer: closer.pubkey(), swap, depositor: self.alice.pubkey() }
                .to_account_metas(None),
            data: xmr_sol_escrow::instruction::Close {}.data(),
        };
        let closer = closer.insecure_clone();
        self.send(&[ix], &closer, &[])
    }

    fn swap(&self, key: &Pubkey) -> Swap {
        let acc = self.svm.get_account(key).expect("swap account exists");
        Swap::try_deserialize(&mut acc.data.as_slice()).unwrap()
    }

    fn closed_swap(&self, key: &Pubkey) -> ClosedSwap {
        let acc = self.svm.get_account(key).expect("closed swap account exists");
        assert_eq!(acc.data.len(), ClosedSwap::LEN);
        assert_eq!(acc.lamports, self.svm.minimum_balance_for_rent_exemption(ClosedSwap::LEN));
        assert_eq!(acc.owner, xmr_sol_escrow::ID);
        ClosedSwap::try_deserialize(&mut acc.data.as_slice()).unwrap()
    }

    fn lamports(&self, key: &Pubkey) -> u64 {
        self.svm.get_account(key).map(|a| a.lamports).unwrap_or(0)
    }

    fn locked_native(&mut self) -> Pubkey {
        let params = self.params([7u8; 32]);
        self.lock_native(params).expect("lock");
        self.swap_pda(&[7u8; 32])
    }

    /// A swap in which Bob can claim only after Alice's `ready`.
    fn locked_ready_required(&mut self) -> Pubkey {
        let params = LockParams { ready_required: true, ..self.params([8u8; 32]) };
        self.lock_native(params).expect("lock");
        self.swap_pda(&[8u8; 32])
    }
}

fn assert_err<T>(r: Result<T, String>, needle: &str) {
    match r {
        Ok(_) => panic!("expected failure containing {needle:?}"),
        Err(e) => assert!(e.contains(needle), "expected {needle:?} in:\n{e}"),
    }
}

// ------------------------------------------------------------ native paths

#[test]
fn happy_path_ready_claim_settle_close() {
    let mut env = Env::new();
    let bob_before = env.lamports(&env.bob.pubkey());
    let cu_lock = env.lock_native(env.params([1u8; 32])).unwrap();
    let swap = env.swap_pda(&[1u8; 32]);

    let s = env.swap(&swap);
    assert_eq!(s.phase, SwapPhase::Locked);
    assert_eq!((s.amount, s.t0, s.t1, s.created_at), (AMOUNT, T0, T1, START));
    assert_eq!(s.depositor_memo, [0xAA; MEMO_LEN]);
    assert_eq!(s.recipient_memo, [0xBB; MEMO_LEN]);
    assert!(!s.ready_required);

    env.set_time(START + 1_200);
    let alice = env.alice.insecure_clone();
    env.ready(swap, &alice).unwrap();
    let s = env.swap(&swap);
    assert_eq!(s.phase, SwapPhase::Ready);
    assert_eq!(s.t1, t1_after_ready(START + 1_200), "ready starts Bob's claim window");

    let s_b = env.s_b.to_bytes();
    let cu_claim = env.claim(swap, s_b).unwrap();
    let s = env.swap(&swap);
    assert_eq!(s.phase, SwapPhase::Claimed);
    assert_eq!(s.secret, s_b, "secret must stay readable in account state");
    assert_eq!(env.lamports(&env.bob.pubkey()), bob_before, "claim must not move funds");

    let bob = env.bob.pubkey();
    env.settle_native(swap, bob).unwrap();
    assert_eq!(env.lamports(&bob), bob_before + AMOUNT);
    assert!(env.swap(&swap).settled);
    assert_err(env.settle_native(swap, bob), "AlreadySettled");

    // Alice (the secret consumer after a claim) may close immediately. The
    // account shrinks to a record that keeps the secret; the rest of the rent
    // goes back to her.
    let alice_before = env.lamports(&alice.pubkey());
    let swap_lamports = env.lamports(&swap);
    env.close(swap, &alice).unwrap();
    let closed = env.closed_swap(&swap);
    assert_eq!((closed.phase, closed.secret, closed.revealed_at), (SwapPhase::Claimed, s_b, START + 1_200));
    assert_eq!(
        env.lamports(&alice.pubkey()),
        alice_before + swap_lamports - env.lamports(&swap) - 5_000,
        "everything but the record's rent (and the fee) returns to the depositor"
    );
    assert!(env.svm.get_account(&swap).is_some_and(|a| a.lamports > 0));

    println!("compute units: lock_native={cu_lock} claim={cu_claim}");
    assert!(cu_lock < 60_000 && cu_claim < 20_000);
}

#[test]
fn claim_without_ready_only_in_t0_t1_window() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let s_b = env.s_b.to_bytes();

    env.set_time(T0 - 1);
    assert_err(env.claim(swap, s_b), "ClaimNotAllowed");
    env.set_time(T1);
    assert_err(env.claim(swap, s_b), "ClaimNotAllowed");
    env.set_time(T0);
    env.claim(swap, s_b).unwrap();
    assert_eq!(env.swap(&swap).phase, SwapPhase::Claimed);
}

#[test]
fn claim_in_ready_rejected_at_t1() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let alice = env.alice.insecure_clone();
    env.ready(swap, &alice).unwrap();
    let t1 = t1_after_ready(START);
    assert!(t1 < T1);
    env.set_time(t1);
    assert_err(env.claim(swap, env.s_b.to_bytes()), "ClaimNotAllowed");
    env.set_time(t1 - 1);
    env.claim(swap, env.s_b.to_bytes()).unwrap();
}

#[test]
fn a_late_ready_leaves_almost_the_original_t1() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let alice = env.alice.insecure_clone();
    env.set_time(T0 - 1);
    env.ready(swap, &alice).unwrap();
    assert_eq!(env.swap(&swap).t1, T1 - 1);
}

#[test]
fn early_refund_then_settle_to_depositor() {
    let mut env = Env::new();
    let alice_key = env.alice.pubkey();
    let swap = env.locked_native();
    let before = env.lamports(&alice_key);

    env.set_time(T0 - 1);
    let s_a = env.s_a.to_bytes();
    env.refund(swap, s_a).unwrap();
    let s = env.swap(&swap);
    assert_eq!((s.phase, s.secret), (SwapPhase::Refunded, s_a));

    let bob = env.bob.pubkey();
    assert_err(env.settle_native(swap, bob), "WrongBeneficiary");
    env.settle_native(swap, alice_key).unwrap();
    assert_eq!(env.lamports(&alice_key), before + AMOUNT);

    // After a refund only Bob (secret consumer) may close early; Alice must wait.
    let alice = env.alice.insecure_clone();
    assert_err(env.close(swap, &alice), "CloseNotAllowed");
    let bob_kp = env.bob.insecure_clone();
    env.close(swap, &bob_kp).unwrap();
}

/// With `ready_required`, the recipient can never claim while `Locked`, at no
/// time, so a depositor who disappears loses nothing (§6.3).
#[test]
fn ready_required_blocks_every_claim_without_ready() {
    let mut env = Env::new();
    let swap = env.locked_ready_required();
    assert!(env.swap(&swap).ready_required);
    let s_b = env.s_b.to_bytes();
    for now in [START, T0 - 1, T0, T0 + 1, T1 - 1, T1, T1 + 30 * 86_400] {
        env.set_time(now);
        assert_err(env.claim(swap, s_b), "ClaimNotAllowed");
        assert_eq!(env.swap(&swap).phase, SwapPhase::Locked);
        assert_eq!(env.swap(&swap).secret, [0; 32], "a rejected claim stores nothing");
    }
    // `ready` still ends at t0, so a late one cannot reopen the claim.
    let alice = env.alice.insecure_clone();
    assert_err(env.ready(swap, &alice), "ReadyNotAllowed");
}

/// With `ready_required`, the depositor can take her funds back at any time
/// while `Locked`, also in what is otherwise the recipient's window.
#[test]
fn ready_required_refund_at_any_time_while_locked() {
    for now in [START, T0 - 1, T0, T1 - 1, T1, T1 + 30 * 86_400] {
        let mut env = Env::new();
        let swap = env.locked_ready_required();
        let (alice, s_a) = (env.alice.pubkey(), env.s_a.to_bytes());
        env.set_time(now);
        env.refund(swap, s_a).unwrap();
        assert_eq!((env.swap(&swap).phase, env.swap(&swap).secret), (SwapPhase::Refunded, s_a), "at {now}");
        let before = env.lamports(&alice);
        env.settle_native(swap, alice).unwrap();
        assert_eq!(env.lamports(&alice), before + AMOUNT);
        assert_err(env.claim(swap, env.s_b.to_bytes()), "ClaimNotAllowed");
    }
}

/// After `ready` the flag changes nothing: the recipient has his window, and
/// the depositor cannot refund inside it.
#[test]
fn ready_required_claim_window_after_ready() {
    let mut env = Env::new();
    let swap = env.locked_ready_required();
    let alice = env.alice.insecure_clone();
    env.set_time(START + 1_200);
    env.ready(swap, &alice).unwrap();
    let t1 = t1_after_ready(START + 1_200);
    let s = env.swap(&swap);
    assert_eq!((s.phase, s.t1, s.ready_required), (SwapPhase::Ready, t1, true));
    assert_err(env.refund(swap, env.s_a.to_bytes()), "RefundNotAllowed");
    env.set_time(t1 - 1);
    assert_err(env.refund(swap, env.s_a.to_bytes()), "RefundNotAllowed");
    env.claim(swap, env.s_b.to_bytes()).unwrap();

    let mut env = Env::new();
    let swap = env.locked_ready_required();
    env.ready(swap, &env.alice.insecure_clone()).unwrap();
    env.set_time(t1_after_ready(START));
    assert_err(env.claim(swap, env.s_b.to_bytes()), "ClaimNotAllowed");
    env.refund(swap, env.s_a.to_bytes()).unwrap();
}

#[test]
fn refund_windows() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let s_a = env.s_a.to_bytes();
    // Locked: [t0, t1) is Bob's exclusive window.
    env.set_time(T0);
    assert_err(env.refund(swap, s_a), "RefundNotAllowed");
    env.set_time(T1 - 1);
    assert_err(env.refund(swap, s_a), "RefundNotAllowed");
    env.set_time(T1);
    env.refund(swap, s_a).unwrap();

    // Ready: refund only from the (shortened) t1, even before t0.
    let mut env = Env::new();
    let swap = env.locked_native();
    let alice = env.alice.insecure_clone();
    env.ready(swap, &alice).unwrap();
    let t1 = t1_after_ready(START);
    env.set_time(t1 - 1);
    assert_err(env.refund(swap, s_a), "RefundNotAllowed");
    env.set_time(t1);
    env.refund(swap, s_a).unwrap();
}

#[test]
fn terminal_phases_are_absorbing() {
    let mut env = Env::new();
    let swap = env.locked_native();
    env.set_time(T0);
    env.claim(swap, env.s_b.to_bytes()).unwrap();
    env.set_time(T1 + 10);
    assert_err(env.refund(swap, env.s_a.to_bytes()), "RefundNotAllowed");
    assert_err(env.claim(swap, env.s_b.to_bytes()), "ClaimNotAllowed");
    let alice = env.alice.insecure_clone();
    assert_err(env.ready(swap, &alice), "ReadyNotAllowed");
}

#[test]
fn secrets_must_match_exactly() {
    let mut env = Env::new();
    let swap = env.locked_native();
    env.set_time(T0);
    // Refund secret cannot claim, random secret cannot claim.
    assert_err(env.claim(swap, env.s_a.to_bytes()), "SecretMismatch");
    assert_err(env.claim(swap, scalar(99).to_bytes()), "SecretMismatch");
    // Non-canonical alias s_b + ℓ (when it fits in 256 bits) is rejected.
    let mut alias = [0u8; 32];
    let (b, mut carry) = (env.s_b.to_bytes(), 0u16);
    for i in 0..32 {
        let v = b[i] as u16 + GROUP_ORDER[i] as u16 + carry;
        alias[i] = v as u8;
        carry = v >> 8;
    }
    if carry == 0 {
        assert_err(env.claim(swap, alias), "SecretMismatch");
    }
    assert_err(env.claim(swap, [0u8; 32]), "SecretMismatch");
    assert_err(env.claim(swap, [0xff; 32]), "SecretMismatch");
    env.claim(swap, env.s_b.to_bytes()).unwrap();
}

#[test]
fn ready_only_by_depositor_before_t0() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let bob = env.bob.insecure_clone();
    assert!(env.ready(swap, &bob).is_err(), "only the depositor may send ready");
    env.set_time(T0);
    let alice = env.alice.insecure_clone();
    assert_err(env.ready(swap, &alice), "ReadyNotAllowed");
}

#[test]
fn settle_and_close_preconditions() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let bob = env.bob.pubkey();
    assert_err(env.settle_native(swap, bob), "NotRevealed");
    let alice = env.alice.insecure_clone();
    assert_err(env.close(swap, &alice), "NotSettled");

    env.set_time(T0);
    env.claim(swap, env.s_b.to_bytes()).unwrap();
    assert_err(env.close(swap, &alice), "NotSettled");
    env.settle_native(swap, bob).unwrap();

    // A stranger may close only after the delay; rent always goes to the depositor.
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert_err(env.close(swap, &stranger), "CloseNotAllowed");
    env.set_time(T0 + CLOSE_DELAY - 1);
    assert_err(env.close(swap, &stranger), "CloseNotAllowed");
    env.set_time(T0 + CLOSE_DELAY);
    let alice_before = env.lamports(&env.alice.pubkey());
    env.close(swap, &stranger).unwrap();
    assert!(env.lamports(&env.alice.pubkey()) > alice_before);

    // The record is final: no instruction accepts it as a swap.
    assert_err(env.close(swap, &stranger), "AccountDiscriminatorMismatch");
    assert_err(env.settle_native(swap, bob), "AccountDiscriminatorMismatch");
    assert_err(env.refund(swap, env.s_a.to_bytes()), "AccountDiscriminatorMismatch");
}

/// I9: a swap id is single-use per depositor. Re-creating a closed escrow
/// (same address, same points, copied memos) would let a depositor trick an
/// absent recipient into claiming, revealing `s_B` (audit ONC-2 / PRO-1).
#[test]
fn closed_swap_cannot_be_relocked() {
    let mut env = Env::new();
    let swap = env.locked_native();
    let s_a = env.s_a.to_bytes();
    env.refund(swap, s_a).unwrap();
    let alice = env.alice.pubkey();
    env.settle_native(swap, alice).unwrap();
    env.set_time(START + CLOSE_DELAY);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    env.close(swap, &stranger).unwrap();
    assert_eq!(env.closed_swap(&swap).secret, s_a, "the refund secret stays readable");

    let mut params = env.params([7u8; 32]);
    params.amount = 1_000_000;
    params.t0 = START + CLOSE_DELAY + 600;
    params.t1 = params.t0 + 600;
    let err = env.lock_native(params).unwrap_err();
    assert!(err.contains("already in use"), "{err}");
}

/// Close rejects accounts that are not open swaps at their canonical address.
#[test]
fn close_validates_the_swap_account() {
    let mut env = Env::new();
    let swap = env.locked_native();
    env.set_time(T0);
    env.claim(swap, env.s_b.to_bytes()).unwrap();
    let bob = env.bob.pubkey();
    env.settle_native(swap, bob).unwrap();
    let alice = env.alice.insecure_clone();

    // An account owned by another program.
    let fake = Keypair::new();
    env.svm.airdrop(&fake.pubkey(), 1_000_000_000).unwrap();
    assert_err(env.close(fake.pubkey(), &alice), "InvalidSwapAccount");

    // The right swap with the wrong depositor account.
    let ix = Instruction {
        program_id: xmr_sol_escrow::ID,
        accounts: xmr_sol_escrow::accounts::Close { closer: alice.pubkey(), swap, depositor: bob }
            .to_account_metas(None),
        data: xmr_sol_escrow::instruction::Close {}.data(),
    };
    assert_err(env.send(&[ix], &alice, &[]), "InvalidSwapAccount");
    env.close(swap, &alice).unwrap();
}

// --------------------------------------------------------- lock validation

#[test]
fn lock_rejects_invalid_points() {
    let mut env = Env::new();
    let base = env.params([3u8; 32]);
    let honest = EdwardsPoint::mul_base(&env.s_b);

    let mut bad_points: Vec<[u8; 32]> = vec![IDENTITY, [0u8; 32], [0xff; 32]];
    for t in EIGHT_TORSION.iter() {
        bad_points.push(t.compress().to_bytes());
        bad_points.push((honest + t).compress().to_bytes());
    }
    bad_points.retain(|p| *p != base.claim_point); // EIGHT_TORSION[0] is 𝒪: honest + 𝒪 is valid
    let mut neg_zero = IDENTITY;
    neg_zero[31] |= 0x80;
    bad_points.push(neg_zero);

    for (i, bad) in bad_points.iter().enumerate() {
        let mut p = base.clone();
        p.claim_point = *bad;
        p.swap_id[0] = i as u8;
        assert_err(env.lock_native(p.clone()), "InvalidClaimPoint");
        let mut p = base.clone();
        p.refund_point = *bad;
        p.swap_id[0] = 100 + i as u8;
        assert_err(env.lock_native(p), "InvalidRefundPoint");
    }
}

#[test]
fn lock_rejects_bad_parameters() {
    let mut env = Env::new();
    let base = env.params([4u8; 32]);
    type Mutation = Box<dyn Fn(&mut LockParams)>;
    let cases: Vec<(Mutation, &str)> = vec![
        (Box::new(|p| p.refund_point = p.claim_point), "IdenticalPoints"),
        (Box::new(|p| p.t0 = START + 599), "InvalidTimelocks"),
        (Box::new(|p| p.t1 = p.t0 + 599), "InvalidTimelocks"),
        (Box::new(|p| p.t1 = START + 30 * 86_400 + 1), "InvalidTimelocks"),
        (Box::new(|p| p.t0 = i64::MAX), "InvalidTimelocks"),
        (Box::new(|p| p.amount = 999_999), "AmountTooSmall"),
        (Box::new(|p| p.recipient = Pubkey::default()), "InvalidRecipient"),
    ];
    for (i, (mutate, expect)) in cases.iter().enumerate() {
        let mut p = base.clone();
        p.swap_id[0] = i as u8;
        mutate(&mut p);
        assert_err(env.lock_native(p), expect);
    }
    let mut p = base.clone();
    p.recipient = env.alice.pubkey();
    assert_err(env.lock_native(p), "InvalidRecipient");
    // The listed recipient account must be the one in the parameters (§14.3).
    let mut p = base.clone();
    p.swap_id[0] = 0xEE;
    let mut ix = env.lock_native_ix(p);
    ix.accounts[2].pubkey = Pubkey::new_unique();
    let alice = env.alice.insecure_clone();
    assert_err(env.send(&[ix], &alice, &[]), "InvalidRecipient");
    // Same swap id twice is impossible (PDA already exists).
    env.lock_native(base.clone()).unwrap();
    assert!(env.lock_native(base).is_err());
}

// ------------------------------------------------------------ token paths

struct TokenSetup {
    mint: Pubkey,
    program: Pubkey,
    alice_ata: Pubkey,
}

fn create_mint(env: &mut Env, program: Pubkey, extension: Option<&str>) -> Result<TokenSetup, String> {
    use spl_token_2022::extension::ExtensionType;
    let mint = Keypair::new();
    let alice = env.alice.insecure_clone();
    let exts: Vec<ExtensionType> = match extension {
        Some("close_authority") => vec![ExtensionType::MintCloseAuthority],
        Some("permanent_delegate") => vec![ExtensionType::PermanentDelegate],
        _ => vec![],
    };
    let space = if program == spl_token::ID {
        82
    } else {
        ExtensionType::try_calculate_account_len::<spl_token_2022::state::Mint>(&exts).unwrap()
    };
    let rent = env.svm.minimum_balance_for_rent_exemption(space);
    let mut ixs = vec![solana_system_interface::instruction::create_account(
        &alice.pubkey(),
        &mint.pubkey(),
        rent,
        space as u64,
        &program,
    )];
    match extension {
        Some("close_authority") => ixs.push(
            spl_token_2022::instruction::initialize_mint_close_authority(
                &program,
                &mint.pubkey(),
                Some(&alice.pubkey()),
            )
            .unwrap(),
        ),
        Some("permanent_delegate") => ixs.push(
            spl_token_2022::instruction::initialize_permanent_delegate(&program, &mint.pubkey(), &alice.pubkey())
                .unwrap(),
        ),
        _ => {}
    }
    ixs.push(if program == spl_token::ID {
        spl_token::instruction::initialize_mint2(&program, &mint.pubkey(), &alice.pubkey(), Some(&alice.pubkey()), 6)
            .unwrap()
    } else {
        spl_token_2022::instruction::initialize_mint2(
            &program,
            &mint.pubkey(),
            &alice.pubkey(),
            Some(&alice.pubkey()),
            6,
        )
        .unwrap()
    });
    let alice_ata = ata(&alice.pubkey(), &mint.pubkey(), &program);
    ixs.push(ata_ix::create_associated_token_account(&alice.pubkey(), &alice.pubkey(), &mint.pubkey(), &program));
    ixs.push(if program == spl_token::ID {
        spl_token::instruction::mint_to(&program, &mint.pubkey(), &alice_ata, &alice.pubkey(), &[], 10_000_000).unwrap()
    } else {
        spl_token_2022::instruction::mint_to(&program, &mint.pubkey(), &alice_ata, &alice.pubkey(), &[], 10_000_000)
            .unwrap()
    });
    env.send(&ixs, &alice, &[&mint])?;
    Ok(TokenSetup { mint: mint.pubkey(), program, alice_ata })
}

fn vault_pda(swap: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[VAULT_SEED, swap.as_ref()], &xmr_sol_escrow::ID).0
}

fn lock_token(env: &mut Env, t: &TokenSetup, swap_id: [u8; 32], amount: u64) -> Result<Pubkey, String> {
    let mut params = env.params(swap_id);
    params.amount = amount;
    let swap = env.swap_pda(&swap_id);
    let ix = Instruction {
        program_id: xmr_sol_escrow::ID,
        accounts: xmr_sol_escrow::accounts::LockToken {
            depositor: env.alice.pubkey(),
            swap,
            recipient: params.recipient,
            mint: t.mint,
            depositor_token: t.alice_ata,
            vault: vault_pda(&swap),
            token_program: t.program,
            system_program: SYSTEM_PROGRAM,
        }
        .to_account_metas(None),
        data: xmr_sol_escrow::instruction::LockToken { params }.data(),
    };
    let alice = env.alice.insecure_clone();
    env.send(&[ix], &alice, &[]).map(|_| swap)
}

fn settle_token(env: &mut Env, t: &TokenSetup, swap: Pubkey, beneficiary: Pubkey) -> Result<u64, String> {
    let ix = Instruction {
        program_id: xmr_sol_escrow::ID,
        accounts: xmr_sol_escrow::accounts::SettleToken {
            payer: env.relayer.pubkey(),
            swap,
            mint: t.mint,
            vault: vault_pda(&swap),
            beneficiary,
            beneficiary_token: ata(&beneficiary, &t.mint, &t.program),
            depositor: env.alice.pubkey(),
            token_program: t.program,
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: SYSTEM_PROGRAM,
        }
        .to_account_metas(None),
        data: xmr_sol_escrow::instruction::SettleToken {}.data(),
    };
    let relayer = env.relayer.insecure_clone();
    env.send(&[ix], &relayer, &[])
}

fn token_balance(env: &Env, account: &Pubkey) -> u64 {
    let acc = env.svm.get_account(account).expect("token account");
    u64::from_le_bytes(acc.data[64..72].try_into().unwrap())
}

#[test]
fn spl_token_claim_creates_recipient_ata() {
    let mut env = Env::new();
    let t = create_mint(&mut env, spl_token::ID, None).unwrap();
    let swap = lock_token(&mut env, &t, [5u8; 32], 2_500_000).unwrap();
    assert_eq!(token_balance(&env, &vault_pda(&swap)), 2_500_000);

    env.set_time(T0);
    env.claim(swap, env.s_b.to_bytes()).unwrap();
    // Bob has no SOL-funded ATA: the relayer creates it during settle (gasless for Bob).
    let bob = env.bob.pubkey();
    settle_token(&mut env, &t, swap, bob).unwrap();
    assert_eq!(token_balance(&env, &ata(&bob, &t.mint, &t.program)), 2_500_000);
    assert!(env.svm.get_account(&vault_pda(&swap)).map(|a| a.lamports == 0).unwrap_or(true), "vault closed");
}

#[test]
fn token_2022_refund_with_allowed_extension() {
    let mut env = Env::new();
    let t = create_mint(&mut env, spl_token_2022::ID, Some("close_authority")).unwrap();
    let swap = lock_token(&mut env, &t, [6u8; 32], 1_000).unwrap();
    env.refund(swap, env.s_a.to_bytes()).unwrap();
    let (alice, bob) = (env.alice.pubkey(), env.bob.pubkey());
    assert_err(settle_token(&mut env, &t, swap, bob), "WrongBeneficiary");
    settle_token(&mut env, &t, swap, alice).unwrap();
    assert_eq!(token_balance(&env, &t.alice_ata), 10_000_000);
}

#[test]
fn token_2022_disallowed_extension_rejected() {
    let mut env = Env::new();
    let t = create_mint(&mut env, spl_token_2022::ID, Some("permanent_delegate")).unwrap();
    assert_err(lock_token(&mut env, &t, [8u8; 32], 1_000), "DisallowedMintExtension");
}

#[test]
fn settle_token_to_escape_hatch() {
    let mut env = Env::new();
    let t = create_mint(&mut env, spl_token::ID, None).unwrap();
    let swap = lock_token(&mut env, &t, [9u8; 32], 777).unwrap();
    env.set_time(T0);
    env.claim(swap, env.s_b.to_bytes()).unwrap();

    // Bob redirects to a token account he owns at a non-ATA address.
    let bob = env.bob.insecure_clone();
    let dest = Keypair::new();
    let rent = env.svm.minimum_balance_for_rent_exemption(165);
    let setup = [
        solana_system_interface::instruction::create_account(&bob.pubkey(), &dest.pubkey(), rent, 165, &t.program),
        spl_token::instruction::initialize_account3(&t.program, &dest.pubkey(), &t.mint, &bob.pubkey()).unwrap(),
    ];
    env.send(&setup, &bob, &[&dest]).unwrap();

    let depositor = env.alice.pubkey();
    let make_ix = |signer: Pubkey, destination: Pubkey| Instruction {
        program_id: xmr_sol_escrow::ID,
        accounts: xmr_sol_escrow::accounts::SettleTokenTo {
            beneficiary: signer,
            swap,
            mint: t.mint,
            vault: vault_pda(&swap),
            destination,
            depositor,
            token_program: t.program,
        }
        .to_account_metas(None),
        data: xmr_sol_escrow::instruction::SettleTokenTo {}.data(),
    };
    // Only the beneficiary can redirect.
    let alice = env.alice.insecure_clone();
    assert_err(env.send(&[make_ix(alice.pubkey(), t.alice_ata)], &alice, &[]), "WrongBeneficiary");
    // The vault itself is not a valid destination (rejected by Anchor's duplicate-
    // mutable-account guard before our explicit `InvalidDestination` constraint).
    assert_err(env.send(&[make_ix(bob.pubkey(), vault_pda(&swap))], &bob, &[]), "ConstraintDuplicateMutableAccount");
    env.send(&[make_ix(bob.pubkey(), dest.pubkey())], &bob, &[]).unwrap();
    assert_eq!(token_balance(&env, &dest.pubkey()), 777);
}

#[test]
fn native_settle_rejected_for_token_swap_and_vice_versa() {
    let mut env = Env::new();
    let t = create_mint(&mut env, spl_token::ID, None).unwrap();
    let token_swap = lock_token(&mut env, &t, [10u8; 32], 5).unwrap();
    env.refund(token_swap, env.s_a.to_bytes()).unwrap();
    let alice = env.alice.pubkey();
    assert_err(env.settle_native(token_swap, alice), "NotNativeSwap");

    let native = env.locked_native();
    env.refund(native, env.s_a.to_bytes()).unwrap();
    assert!(settle_token(&mut env, &t, native, alice).is_err());
}

/// Anyone can send tokens to the vault. Settlement pays the whole vault out, so
/// a donation can never leave it unclosable and block the payout (audit ONC-1).
#[test]
fn vault_donation_does_not_block_settlement() {
    for program in [spl_token::ID, spl_token_2022::ID] {
        for claim in [true, false] {
            for donate_after_reveal in [false, true] {
                let mut env = Env::new();
                let t = create_mint(&mut env, program, None).unwrap();
                let swap = lock_token(&mut env, &t, [11u8; 32], 1_000).unwrap();
                let vault = vault_pda(&swap);
                let alice = env.alice.insecure_clone();
                let donate = |env: &mut Env| {
                    let ix = if program == spl_token::ID {
                        spl_token::instruction::transfer(&program, &t.alice_ata, &vault, &alice.pubkey(), &[], 1)
                            .unwrap()
                    } else {
                        spl_token_2022::instruction::transfer_checked(
                            &program,
                            &t.alice_ata,
                            &t.mint,
                            &vault,
                            &alice.pubkey(),
                            &[],
                            1,
                            6,
                        )
                        .unwrap()
                    };
                    env.send(&[ix], &alice, &[]).unwrap();
                };
                if !donate_after_reveal {
                    donate(&mut env);
                }
                let beneficiary = if claim {
                    env.set_time(T0);
                    env.claim(swap, env.s_b.to_bytes()).unwrap();
                    env.bob.pubkey()
                } else {
                    env.refund(swap, env.s_a.to_bytes()).unwrap();
                    env.alice.pubkey()
                };
                if donate_after_reveal {
                    donate(&mut env);
                }
                let before = env
                    .svm
                    .get_account(&ata(&beneficiary, &t.mint, &program))
                    .map(|_| token_balance(&env, &ata(&beneficiary, &t.mint, &program)))
                    .unwrap_or(0);
                settle_token(&mut env, &t, swap, beneficiary).unwrap();
                let after = token_balance(&env, &ata(&beneficiary, &t.mint, &program));
                assert_eq!(after - before, 1_001, "the beneficiary receives the amount and the donation");
                assert!(env.svm.get_account(&vault).map(|a| a.lamports == 0).unwrap_or(true), "vault closed");
            }
        }
    }
}

/// Wrapped SOL is refused: native SOL has its own instructions (audit ONC-4).
#[test]
fn wrapped_sol_is_not_a_token_swap() {
    for (program, native_mint) in
        [(spl_token::ID, spl_token::native_mint::ID), (spl_token_2022::ID, spl_token_2022::native_mint::ID)]
    {
        let mut env = Env::new();
        let alice = env.alice.insecure_clone();
        // The native mint and Alice's wrapped-SOL account, as they exist on chain.
        let mut mint_data = vec![0u8; 82];
        spl_token::state::Mint { decimals: 9, is_initialized: true, ..Default::default() }
            .pack_into_slice(&mut mint_data);
        env.svm
            .set_account(
                native_mint,
                solana_account::Account {
                    lamports: env.svm.minimum_balance_for_rent_exemption(82),
                    data: mint_data,
                    owner: program,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let alice_ata = ata(&alice.pubkey(), &native_mint, &program);
        env.send(
            &[ata_ix::create_associated_token_account(&alice.pubkey(), &alice.pubkey(), &native_mint, &program)],
            &alice,
            &[],
        )
        .unwrap();
        let t = TokenSetup { mint: native_mint, program, alice_ata };
        assert_err(lock_token(&mut env, &t, [12u8; 32], 1), "NativeMintNotAllowed");
    }
}
