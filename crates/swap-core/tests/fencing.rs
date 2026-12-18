//! S5 in isolation: Alice never has a `ready` and a `refund` in flight
//! together. In `Locked` before `t0` both are admissible, and whichever
//! lands second fails in public. A failed refund publishes `s_A`, after
//! which Bob can take back his XMR and still claim the SOL.

use rand::rngs::OsRng;
use swap_core::{
    alice::{self, AliceAction, AliceState},
    bob::{self, BobAction, BobProgress, BobState, PreparedXmr},
    escrow::{EscrowPhase, EscrowView},
    keys::MasterSecret,
    machine::{Observation, Outcome, TIME_MAX, TIME_MIN},
    memo::{MemoContext, RecoveryMemo},
    monero::Network,
    policy::{
        min_confirmations_for, validate_terms, xmr_lock_deadline, Margins, Mobility, Profile, EXTRA_CONFIRMATIONS_MAX,
        FEE_RELAY_MARGIN, SCAN_LATENCY,
    },
    setup::{KeySetup, OwnKeys},
    terms::{Asset, SolPubkey, SwapTerms, PROTOCOL_VERSION},
    xmr::XmrOutput,
    Role,
};

const START: i64 = 1_800_000_000;
const XMR: u64 = 1_000_000_000_000;

/// Alice right after her lock landed, and the escrow it created.
fn locked_swap() -> (AliceState, EscrowView, Margins) {
    locked(Mobility::default())
}

fn locked(mobility: Mobility) -> (AliceState, EscrowView, Margins) {
    let margins = Margins::default();
    let p = Profile::new(min_confirmations_for(XMR), mobility, &margins);
    let t = SwapTerms {
        version: PROTOCOL_VERSION,
        chain: swap_core::chain::Chain::Solana,
        solana_genesis: [1; 32],
        program_id: SolPubkey([2; 32]),
        monero_network: Network::Stagenet,
        alice_sol: SolPubkey([3; 32]),
        bob_sol: SolPubkey([4; 32]),
        asset: Asset::Native,
        sol_amount: 10_000_000_000,
        xmr_amount: XMR,
        xmr_confirmations: p.confirmations,
        lock_window: p.lock_window,
        t0_delay: p.t0_delay,
        t1_delay: p.t1_delay,
        ready_required: p.ready_required,
        expires_at: START + 600,
        xmr_restore_height: 1,
        alice_entropy: [5; 32],
        bob_entropy: [6; 32],
        gas_top_up: 0,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
    };
    validate_terms(&t, START, &margins).unwrap();
    let d = t.digest();
    let (ma, mb) = (MasterSecret::generate(&mut OsRng), MasterSecret::generate(&mut OsRng));
    let (ka, kb) = (OwnKeys::derive(&ma, &d, Role::Alice), OwnKeys::derive(&mb, &d, Role::Bob));
    let memo = |master: &MasterSecret, role: Role, view: &swap_core::keys::SecretKey| {
        RecoveryMemo {
            counterparty_view: view.clone(),
            xmr_amount: t.xmr_amount,
            xmr_restore_height: t.xmr_restore_height,
            xmr_confirmations: t.xmr_confirmations,
            monero_network: t.monero_network,
        }
        .seal(master, &MemoContext::for_terms(&t, role, &ka.spend_public(), &kb.spend_public()))
    };
    let (alice_memo, bob_memo) = (memo(&ma, Role::Alice, &kb.view), memo(&mb, Role::Bob, &ka.view));
    let m6 = KeySetup::new(&kb, &d, Role::Bob, Some(bob_memo), &mut OsRng);
    let peer = m6.verify(&d, Role::Bob, &ka).unwrap();
    let t0 = START + i64::from(t.t0_delay);
    let ready_required = t.ready_required;
    let escrow = EscrowView {
        address: SolPubkey([9; 32]),
        depositor: t.alice_sol,
        recipient: t.bob_sol,
        mint: SolPubkey::ZERO,
        token_program: SolPubkey::ZERO,
        amount: t.sol_amount,
        swap_id: d,
        claim_point: kb.spend_public().to_bytes(),
        refund_point: ka.spend_public().to_bytes(),
        t0,
        t1: t0 + i64::from(t.t1_delay),
        created_at: START,
        ready_required,
        phase: EscrowPhase::Locked,
        settled: false,
        secret: [0; 32],
        revealed_at: 0,
        depositor_memo: alice_memo,
        recipient_memo: bob_memo,
        escrowed_balance: Some(t.sol_amount),
    };
    let alice = AliceState {
        terms: t,
        keys: ka,
        peer: Some(peer),
        depositor_memo: Some(alice_memo),
        recipient_memo: m6.recipient_memo,
        commitment: None,
        privacy: Default::default(),
        restored: None,
        progress: Default::default(),
    };
    (alice, escrow, margins)
}

fn observe(now: i64, escrow: &EscrowView, xmr_outputs: Vec<XmrOutput>) -> Observation {
    Observation {
        now,
        escrow: Some(escrow.clone()),
        xmr_outputs,
        closed_reveal: None,
        fee_outputs: vec![],
        xmr_unavailable: false,
    }
}

fn confirmed_lock(confirmations: u64) -> Vec<XmrOutput> {
    vec![XmrOutput { txid: "lock".into(), amount: XMR, one_time_key: Some([7; 32]), confirmations, unlock_time: 0 }]
}

#[test]
fn a_pending_ready_holds_back_a_refund() {
    let (mut a, e, margins) = locked_swap();
    let landing = a.terms.chain.params().landing_window;
    // Deep enough for any privacy delay of `ready` (PRIV-2).
    let n = u64::from(a.terms.xmr_confirmations) + EXTRA_CONFIRMATIONS_MAX;
    // Bob's lock was verified and `ready` signed; then the lock vanished
    // from view (a reorg) after Bob's deadline, which alone would trigger A5.
    let sent = xmr_lock_deadline(e.created_at, e.t0, &a.terms, &margins) + SCAN_LATENCY + 60;
    assert!(matches!(alice::decide(&a, &observe(sent - 1, &e, confirmed_lock(n)), &margins), AliceAction::Ready));
    a.progress.ready_submitted_at = Some(sent);
    assert!(sent + landing < e.t0 - margins.refund, "the scenario must fit before t0");

    for now in [sent + 1, sent + landing - 1] {
        match alice::decide(&a, &observe(now, &e, vec![]), &margins) {
            AliceAction::Wait { until, .. } => assert_eq!(until, Some(sent + landing), "at {now}"),
            other => panic!("refund raced a pending ready at {now}: {other:?}"),
        }
    }
    // Once the ready provably cannot land, the refund is safe.
    assert!(matches!(alice::decide(&a, &observe(sent + landing, &e, vec![]), &margins), AliceAction::Refund { .. }));
    // And if it did land, the escrow is Ready: no refund before t1.
    let mut ready = e.clone();
    ready.phase = EscrowPhase::Ready;
    assert!(matches!(alice::decide(&a, &observe(sent + 1, &ready, vec![]), &margins), AliceAction::Wait { .. }));
}

#[test]
fn a_pending_refund_holds_back_ready() {
    let (mut a, e, margins) = locked_swap();
    let landing = a.terms.chain.params().landing_window;
    // Deep enough for any privacy delay of `ready` (PRIV-2).
    let n = u64::from(a.terms.xmr_confirmations) + EXTRA_CONFIRMATIONS_MAX;
    // A5 refund signed after Bob's deadline; then his lock shows up confirmed.
    let sent = xmr_lock_deadline(e.created_at, e.t0, &a.terms, &margins) + SCAN_LATENCY + 60;
    assert!(matches!(alice::decide(&a, &observe(sent, &e, vec![]), &margins), AliceAction::Refund { .. }));
    a.progress.refund_submitted_at = Some(sent);

    for now in [sent + 1, sent + landing - 1] {
        match alice::decide(&a, &observe(now, &e, confirmed_lock(n)), &margins) {
            AliceAction::Wait { until, .. } => assert_eq!(until, Some(sent + landing), "at {now}"),
            other => panic!("ready raced a pending refund at {now}: {other:?}"),
        }
    }
    // The refund provably did not land: `ready` is safe again.
    assert!(matches!(alice::decide(&a, &observe(sent + landing, &e, confirmed_lock(n)), &margins), AliceAction::Ready));
}

/// S5 where `ready` is required (§6.3): the refund is admissible at any time
/// in `Locked`, so a late `ready` of our own is the only thing it can race.
#[test]
fn a_late_ready_holds_back_the_refund_of_a_buyer() {
    let (mut a, e, margins) = locked(Mobility { alice: true, bob: false });
    let landing = a.terms.chain.params().landing_window;
    let n = u64::from(a.terms.xmr_confirmations) + EXTRA_CONFIRMATIONS_MAX;
    // The last moment for `ready`.
    let sent = e.t0 - margins.ready - 1;
    assert!(matches!(alice::decide(&a, &observe(sent, &e, confirmed_lock(n)), &margins), AliceAction::Ready));
    // Without a ready in flight she gives up right after it, and may do so
    // at any later time, with no deadline to sign it (S2).
    for now in [sent + 1, e.t0, e.t1 - 1, e.t1, e.t1 + 30 * 86_400] {
        for outputs in [vec![], confirmed_lock(n)] {
            match alice::decide(&a, &observe(now, &e, outputs), &margins) {
                AliceAction::Refund { sign_before: None, .. } => {}
                other => panic!("no refund at {now}: {other:?}"),
            }
        }
    }
    a.progress.ready_submitted_at = Some(sent);
    for now in [sent + 1, sent + landing - 1] {
        match alice::decide(&a, &observe(now, &e, confirmed_lock(n)), &margins) {
            AliceAction::Wait { until, .. } => assert_eq!(until, Some(sent + landing), "at {now}"),
            other => panic!("refund raced a pending ready at {now}: {other:?}"),
        }
    }
    let after = observe(sent + landing, &e, confirmed_lock(n));
    assert!(matches!(alice::decide(&a, &after, &margins), AliceAction::Refund { sign_before: None, .. }));
}

/// The rule is the agreed one or nothing: an escrow that shows another is
/// either a client bug or a lying RPC, and following it could publish `s_A`
/// in a refund that fails.
#[test]
fn an_escrow_with_another_ready_rule_is_never_acted_on() {
    for mobility in [Mobility::default(), Mobility { alice: true, bob: false }] {
        let (a, mut e, margins) = locked(mobility);
        e.ready_required ^= true;
        for now in [e.created_at + 60, e.t0 + 60, e.t1 + 60] {
            let action = alice::decide(&a, &observe(now, &e, vec![]), &margins);
            assert!(matches!(action, AliceAction::Alert(_)), "acted at {now}: {action:?}");
        }
    }
}

/// A lying or broken RPC majority can report any time. The decision tables
/// refuse to act on implausible ones instead of overflowing or refunding.
#[test]
fn implausible_times_are_never_acted_on() {
    let (a, e, margins) = locked_swap();
    for now in [i64::MIN, -1, 0, TIME_MIN - 1, TIME_MAX + 1, i64::MAX] {
        assert!(
            matches!(alice::decide(&a, &observe(now, &e, vec![]), &margins), AliceAction::Alert(_)),
            "acted at now = {now}"
        );
    }
    for bad in [i64::MIN, 0, i64::MAX] {
        let mut odd = e.clone();
        odd.t1 = bad;
        let action = alice::decide(&a, &observe(e.t0 + 1, &odd, vec![]), &margins);
        assert!(matches!(action, AliceAction::Alert(_)), "acted on t1 = {bad}: {action:?}");
    }
    // A plausible observation is still decided on.
    assert!(!matches!(alice::decide(&a, &observe(e.created_at + 60, &e, vec![]), &margins), AliceAction::Alert(_)));
}

/// R2 for the upfront fee: one is signed, during setup. Without the maker's
/// acknowledgement Bob never sends it, but the maker may have: he looks for it
/// until no honest maker could. Once given up, nothing revives it, even if the
/// clock steps back over the deadline.
#[test]
fn only_one_fee_is_ever_signed() {
    let (a, _, margins) = locked_swap();
    let mut terms = a.terms.clone();
    (terms.upfront_fee_xmr, terms.upfront_fee_confirmations) = (XMR / 1_000, 10);
    let fee_to = a.keys.spend_public();
    terms.upfront_fee_address = Some(swap_core::monero::Address::standard(Network::Stagenet, &fee_to, &fee_to));
    let d = terms.digest();
    let (ka, kb) = (OwnKeys::random(&mut OsRng), OwnKeys::random(&mut OsRng));
    let peer = KeySetup::new(&ka, &d, Role::Alice, None, &mut OsRng).verify(&d, Role::Alice, &kb).unwrap();
    let maker = swap_core::fraud::MakerCommitment { maker: terms.alice_sol, signature: [0; 64] };
    let mut b = BobState {
        keys: kb,
        peer: Some(peer),
        recipient_memo: a.recipient_memo,
        privacy: Default::default(),
        restored: None,
        progress: BobProgress { setup_ack: Some(maker), ..Default::default() },
        terms,
    };
    let last = b.terms.expires_at - FEE_RELAY_MARGIN;
    let at = |now| Observation {
        now,
        escrow: None,
        xmr_outputs: vec![],
        closed_reveal: None,
        fee_outputs: vec![],
        xmr_unavailable: false,
    };
    let next = |b: &BobState, now| bob::decide(b, &at(now), &margins);
    // Nothing was signed: nothing will be.
    assert!(matches!(next(&b, START), BobAction::Done(Outcome::Aborted)));
    b.progress.fee_prepared = Some(PreparedXmr { txid: "fee".into(), fee: 1, metadata: "00".into(), inputs: vec![] });
    let end = b.terms.expires_at;
    assert!(matches!(next(&b, last - 1), BobAction::ReconcileFee { may_relay: true, may_drop: false }));
    assert!(matches!(next(&b, last), BobAction::ReconcileFee { may_relay: false, may_drop: false }));
    assert!(matches!(next(&b, end), BobAction::ReconcileFee { may_relay: false, may_drop: true }));
    let ack = b.progress.setup_ack.take();
    assert!(matches!(next(&b, START), BobAction::ReconcileFee { may_relay: false, may_drop: false }));
    assert!(matches!(next(&b, end), BobAction::ReconcileFee { may_relay: false, may_drop: true }));
    b.progress.setup_ack = ack;
    b.progress.fee_given_up = true;
    for now in [last, last - 1, START] {
        assert!(matches!(next(&b, now), BobAction::Done(Outcome::Aborted)), "at {now}");
    }
}

/// §8.1: the maker sends the fee it was handed until it sees it, and frees its
/// funds at once when a node refuses it.
#[test]
fn a_refused_fee_frees_the_makers_funds_at_once() {
    let (mut a, _, margins) = locked_swap();
    a.progress = Default::default();
    (a.terms.upfront_fee_xmr, a.terms.upfront_fee_confirmations) = (XMR / 1_000, 1);
    let at = |fee_outputs| Observation {
        now: START,
        escrow: None,
        xmr_outputs: vec![],
        closed_reveal: None,
        fee_outputs,
        xmr_unavailable: false,
    };
    let paid = XmrOutput {
        txid: "fee".into(),
        amount: a.terms.upfront_fee_xmr,
        one_time_key: None,
        confirmations: 0,
        unlock_time: 0,
    };
    assert!(matches!(alice::decide(&a, &at(vec![]), &margins), AliceAction::Wait { .. }));
    a.progress.fee_transaction = Some("00".into());
    assert!(matches!(alice::decide(&a, &at(vec![]), &margins), AliceAction::SendFee { .. }));
    assert!(matches!(alice::decide(&a, &at(vec![paid.clone()]), &margins), AliceAction::Wait { .. }));
    // Not once Bob may have given it up.
    let late = Observation { now: a.terms.expires_at - FEE_RELAY_MARGIN, ..at(vec![]) };
    assert!(matches!(alice::decide(&a, &late, &margins), AliceAction::Wait { .. }));
    a.progress.fee_refused = true;
    assert!(matches!(alice::decide(&a, &at(vec![]), &margins), AliceAction::Done(Outcome::Aborted)));
    // One that is there all the same was paid.
    assert!(matches!(alice::decide(&a, &at(vec![paid]), &margins), AliceAction::Wait { .. }));
}
