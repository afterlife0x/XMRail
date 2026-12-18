//! End-to-end protocol simulation: both decision tables run against a mock
//! Solana escrow that enforces the on-chain admissibility rules (§6.3) and a
//! mock Monero chain (one block every 120 s). Adversarial behaviours are
//! injected per scenario. Atomicity (G1) is asserted for the honest party.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use swap_core::{
    alice::{self, AliceAction, AliceState},
    bob::{self, BobAction, BobProgress, BobState},
    escrow::{t1_after_ready, EscrowPhase, EscrowView},
    fraud::{MakerCommitment, SetupAck},
    keys::{MasterSecret, PublicKey, SecretKey},
    machine::{Observation, Outcome, Reveal},
    memo::{MemoContext, RecoveryMemo},
    monero::{Address, AddressKind, Network},
    policy::{
        min_confirmations_for, validate_terms, Margins, Mobility, Privacy, Profile, FAST_FEE_CONFIRMATIONS,
        FEE_RELAY_MARGIN, SAFE_FEE_CONFIRMATIONS,
    },
    recovery::{restore, RecoveryError, RestoredState},
    setup::{JointKeys, KeySetup, OwnKeys},
    terms::{Asset, SolPubkey, SwapTerms, PROTOCOL_VERSION},
    xmr::{PreparedXmr, XmrOutput},
    Role,
};

const START: i64 = 1_800_000_000;
const STEP: i64 = 60;
const XMR: u64 = 2_000_000_000_000;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum BobMode {
    #[default]
    Honest,
    NeverLocks,
    LocksTooLittle,
    OfflineAfterLock, // locks, then disappears until `bob_back_at`
    /// Malicious maker: never locks XMR and claims as soon as the program allows.
    Thief,
    /// Never pays the upfront fee (§8.1), and so never sees an escrow.
    SkipsUpfrontFee,
    /// Honest, but the lock transaction stays in the pool and is never mined
    /// (too low a fee, or later dropped).
    LockStuckInPool,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum AliceMode {
    #[default]
    Honest,
    OfflineAfterLock, // locks, then disappears until `alice_back_at`
    WrongAmountEscrow,
}

/// What happens to Bob's lock when he relays it.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Relay {
    /// It goes out and his wallet records it.
    #[default]
    Clean,
    /// His node broadcasts it but answers with an error, and shows nothing of
    /// it for this many seconds.
    Hidden(i64),
    /// His node refuses it, every time.
    Refused,
}

#[derive(Default, Debug, Clone, Copy)]
struct Scenario {
    relay: Relay,
    /// Bob's process is down for this long after a relay that failed.
    relay_crash: i64,
    bob: BobMode,
    alice: AliceMode,
    alice_back_at: Option<i64>,
    bob_back_at: Option<i64>,
    /// Extra seconds per Monero block (slow chain).
    block_delay: i64,
    /// Which party is an intermittently online user (timing profile). Alice
    /// being one makes the escrow require her `ready`.
    mobility: Mobility,
    /// Privacy delays on (PRIV-2).
    privacy: Privacy,
    /// The upfront fee needs one confirmation instead of ten (§8.1).
    fast_fee: bool,
    /// Simulated days (default 2).
    days: i64,
    /// Device lost: the party's state is rebuilt from its seed at this time.
    alice_restore_at: Option<i64>,
    bob_restore_at: Option<i64>,
    /// Bob has no SOL: the terms carry a gas top-up, priced into the upfront fee.
    gas: bool,
    /// The terms carry an upfront fee (implied by `gas`).
    upfront_fee: bool,
    /// The Monero node is unreachable 30 minutes out of every 2 hours.
    monero_outages: bool,
    /// The thief also sends 1 piconero to the joint address when it claims.
    thief_dust: bool,
    /// The maker (Alice) failed before saving the swap, so the taker never
    /// got its M7 acknowledgement.
    no_setup_ack: bool,
    /// The maker sent the upfront fee it was handed (§8.1).
    maker_relays_fee: bool,
}

struct Chain {
    now: i64,
    escrow: Option<EscrowView>,
    xmr_outputs: Vec<(XmrOutput, i64)>, // output, block time at which it was mined
    block_time: i64,
    alice_sol_returned: bool,
    bob_sol_received: bool,
    alice_swept: bool,
    bob_swept_back: bool,
    /// Bob claimed without ever locking XMR.
    alice_robbed: bool,
    /// The claim or refund, as the record left by `close` keeps it (§6.5).
    history: Option<Reveal>,
    /// The escrow as created, as the `lock` transaction keeps it after close.
    lock_view: Option<EscrowView>,
    /// Outputs received at Alice's upfront fee address.
    fee_outputs: Vec<(XmrOutput, i64)>,
    /// Alice paid the gas top-up (with `lock`).
    bob_topped_up: bool,
    monero_outages: bool,
}

impl Chain {
    fn monero_down(&self) -> bool {
        self.monero_outages && (self.now / 1_800) % 4 == 1
    }

    fn observation(&self) -> Observation {
        let aged = |list: &[(XmrOutput, i64)]| -> Vec<XmrOutput> {
            list.iter()
                .map(|(o, mined_at)| {
                    let mut o = o.clone();
                    o.confirmations =
                        if self.now >= *mined_at { ((self.now - mined_at) / self.block_time + 1) as u64 } else { 0 };
                    o
                })
                .collect()
        };
        let closed_reveal = if self.escrow.is_none() { self.history.clone() } else { None };
        let down = self.monero_down();
        Observation {
            now: self.now,
            escrow: self.escrow.clone(),
            xmr_outputs: if down { vec![] } else { aged(&self.xmr_outputs) },
            closed_reveal,
            fee_outputs: if down { vec![] } else { aged(&self.fee_outputs) },
            xmr_unavailable: down,
        }
    }
}

struct Outcomes {
    alice: Option<Outcome>,
    bob: Option<Outcome>,
    chain: Chain,
}

fn terms(alice_sol: SolPubkey, bob_sol: SolPubkey, p: Profile) -> SwapTerms {
    SwapTerms {
        version: PROTOCOL_VERSION,
        chain: swap_core::chain::Chain::Solana,
        solana_genesis: [1; 32],
        program_id: SolPubkey([2; 32]),
        monero_network: Network::Stagenet,
        alice_sol,
        bob_sol,
        asset: Asset::Native,
        sol_amount: 10_000_000_000,
        xmr_amount: XMR,
        xmr_confirmations: p.confirmations,
        lock_window: p.lock_window,
        t0_delay: p.t0_delay,
        t1_delay: p.t1_delay,
        ready_required: p.ready_required,
        xmr_restore_height: 100,
        expires_at: START + 600,
        gas_top_up: 0,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
        alice_entropy: [7; 32],
        bob_entropy: [8; 32],
    }
}

fn run(sc: Scenario) -> Outcomes {
    let margins = Margins::default();
    let mut t =
        terms(SolPubkey([3; 32]), SolPubkey([4; 32]), Profile::new(min_confirmations_for(XMR), sc.mobility, &margins));
    if sc.gas || sc.upfront_fee {
        let point = |b: u8| SecretKey::from_bytes([b; 32]).unwrap().public_key().to_bytes();
        t.gas_top_up = if sc.gas { 1_000_000 } else { 0 };
        t.upfront_fee_xmr = XMR / 1_000;
        t.upfront_fee_confirmations = if sc.fast_fee { FAST_FEE_CONFIRMATIONS } else { SAFE_FEE_CONFIRMATIONS };
        t.upfront_fee_address =
            Some(Address { network: t.monero_network, kind: AddressKind::Subaddress, spend: point(1), view: point(2) });
    }
    validate_terms(&t, START, &margins).unwrap();
    let d = t.digest();
    let landing = t.chain.params().landing_window;

    // --- setup (M5/M6) with recoverable keys and memos
    let (ma, mb) = (MasterSecret::generate(&mut OsRng), MasterSecret::generate(&mut OsRng));
    let (ka, kb) = (OwnKeys::derive(&ma, &d, Role::Alice), OwnKeys::derive(&mb, &d, Role::Bob));
    let bob_memo = RecoveryMemo {
        counterparty_view: ka.view.clone(),
        xmr_amount: t.xmr_amount,
        xmr_restore_height: t.xmr_restore_height,
        xmr_confirmations: t.xmr_confirmations,
        monero_network: t.monero_network,
    }
    .seal(&mb, &MemoContext::for_terms(&t, Role::Bob, &ka.spend_public(), &kb.spend_public()));
    let alice_memo = RecoveryMemo {
        counterparty_view: kb.view.clone(),
        xmr_amount: t.xmr_amount,
        xmr_restore_height: t.xmr_restore_height,
        xmr_confirmations: t.xmr_confirmations,
        monero_network: t.monero_network,
    }
    .seal(&ma, &MemoContext::for_terms(&t, Role::Alice, &ka.spend_public(), &kb.spend_public()));
    let m5 = KeySetup::new(&ka, &d, Role::Alice, None, &mut OsRng);
    let m6 = KeySetup::new(&kb, &d, Role::Bob, Some(bob_memo), &mut OsRng);
    let peer_for_bob = m5.verify(&d, Role::Alice, &kb).unwrap();
    let peer_for_alice = m6.verify(&d, Role::Bob, &ka).unwrap();
    let joint = JointKeys::combine(&ka, &peer_for_alice).unwrap();

    let mut a = AliceState {
        terms: t.clone(),
        keys: ka.clone(),
        peer: Some(peer_for_alice),
        depositor_memo: Some(alice_memo),
        recipient_memo: m6.recipient_memo,
        commitment: None,
        privacy: sc.privacy,
        restored: None,
        progress: Default::default(),
    };
    // M7 when the maker is Alice: verified by Bob before he keeps it.
    let maker = SigningKey::generate(&mut OsRng);
    let ack = SetupAck { swap_id: d };
    let signature = ack.sign(&maker);
    let maker = SolPubkey(maker.verifying_key().to_bytes());
    ack.verify(&maker, &signature).unwrap();
    let mut b = BobState {
        terms: t.clone(),
        keys: kb.clone(),
        peer: Some(peer_for_bob),
        recipient_memo: Some(bob_memo),
        privacy: sc.privacy,
        restored: None,
        progress: BobProgress {
            setup_ack: (!sc.no_setup_ack).then_some(MakerCommitment { maker, signature }),
            // M6a (§8.1): the fee is signed during setup, and a fast one only
            // after the XMR lock.
            fee_prepared: (t.upfront_fee_xmr > 0 && sc.bob != BobMode::SkipsUpfrontFee).then(|| PreparedXmr {
                txid: "fee".into(),
                fee: 1,
                metadata: "00".into(),
                inputs: vec!["11".into()],
            }),
            lock_set_aside: sc.fast_fee && t.upfront_fee_xmr > 0,
            ..Default::default()
        },
    };
    let the_fee = XmrOutput {
        txid: "fee".into(),
        amount: t.upfront_fee_xmr,
        one_time_key: Some([6; 32]),
        confirmations: 0,
        unlock_time: 0,
    };

    let mut chain = Chain {
        now: START,
        escrow: None,
        xmr_outputs: vec![],
        block_time: 120 + sc.block_delay,
        alice_sol_returned: false,
        bob_sol_received: false,
        alice_swept: false,
        bob_swept_back: false,
        alice_robbed: false,
        history: None,
        lock_view: None,
        fee_outputs: vec![],
        bob_topped_up: false,
        monero_outages: sc.monero_outages,
    };
    // M6a: the maker holds the fee Bob handed in, unless it failed before the
    // swap was on its disk (no M7, and it never sent the fee).
    let handed_in = t.upfront_fee_xmr > 0 && sc.bob != BobMode::SkipsUpfrontFee;
    if handed_in && (!sc.no_setup_ack || sc.maker_relays_fee) {
        a.progress.fee_transaction = Some("00".into());
    }
    // The maker sends the fee as well, and its M7 may get lost after that.
    if sc.maker_relays_fee {
        chain.fee_outputs.push((the_fee.clone(), chain.now + chain.block_time));
    }
    let (mut a_done, mut b_done) = (None, None);
    let mut alice_locked = false;
    let (mut bob_locked, mut bob_signed) = (false, false);
    // When Bob's node starts showing the lock he relayed, and when he is back.
    let (mut shown_at, mut bob_up_at) = (i64::MIN, i64::MIN);

    let horizon = START + 86_400 * if sc.days > 0 { sc.days } else { 2 };
    let (mut alice_restored, mut bob_restored) = (false, false);
    while chain.now < horizon && (a_done.is_none() || b_done.is_none()) {
        // Seed-only restore: the live account, or the lock transaction (§14.3).
        let source = chain.escrow.clone().or_else(|| chain.lock_view.clone());
        if let (Some(at), Some(e), false) = (sc.alice_restore_at, &source, alice_restored) {
            if chain.now >= at && a_done.is_none() {
                match restore(&ma, &t.alice_sol, e, t.solana_genesis, t.program_id, chain.now) {
                    Ok(RestoredState::Alice(state)) => a = state,
                    Ok(RestoredState::Bob(_)) => panic!("depositor restored as Bob"),
                    // Her memo is bound to the agreed amount (§14.2): an escrow
                    // that deviates from the terms is not restorable as the swap.
                    Err(RecoveryError::Memo) if sc.alice == AliceMode::WrongAmountEscrow => {}
                    Err(err) => panic!("Alice could not restore: {err}"),
                }
                alice_restored = true;
            }
        }
        // Anyone may close a settled escrow once CLOSE_DELAY has passed.
        if let Some(e) = &chain.escrow {
            if e.settled && chain.now >= e.revealed_at + CLOSE_DELAY {
                chain.escrow = None;
            }
        }
        // ---------------- Alice
        let alice_offline =
            sc.alice == AliceMode::OfflineAfterLock && alice_locked && sc.alice_back_at.is_none_or(|t| chain.now < t);
        if a_done.is_none() && !alice_offline {
            let obs = chain.observation();
            a.absorb(&obs);
            match alice::decide(&a, &obs, &margins) {
                AliceAction::Lock { t0, t1 } => {
                    if t.upfront_fee_xmr > 0 {
                        // §8.1: nothing is committed before the fee has the
                        // confirmations of the terms.
                        let depth = (i64::from(t.upfront_fee_confirmations) - 1) * chain.block_time;
                        let paid: u64 = chain
                            .fee_outputs
                            .iter()
                            .filter(|(_, mined_at)| chain.now >= mined_at.saturating_add(depth))
                            .map(|(o, _)| o.amount)
                            .sum();
                        assert!(paid >= t.upfront_fee_xmr, "Alice locked before the upfront fee was final");
                    }
                    // The top-up rides on the lock transaction (A1).
                    chain.bob_topped_up |= t.gas_top_up > 0;
                    let amount = if sc.alice == AliceMode::WrongAmountEscrow { t.sol_amount - 1 } else { t.sol_amount };
                    chain.escrow = Some(EscrowView {
                        address: SolPubkey([9; 32]),
                        depositor: t.alice_sol,
                        recipient: t.bob_sol,
                        mint: SolPubkey::ZERO,
                        token_program: SolPubkey::ZERO,
                        amount,
                        swap_id: d,
                        claim_point: kb.spend_public().to_bytes(),
                        refund_point: ka.spend_public().to_bytes(),
                        t0,
                        t1,
                        created_at: chain.now,
                        ready_required: t.ready_required,
                        phase: EscrowPhase::Locked,
                        settled: false,
                        secret: [0; 32],
                        revealed_at: 0,
                        depositor_memo: alice_memo,
                        recipient_memo: a.recipient_memo.unwrap(),
                        escrowed_balance: Some(amount),
                    });
                    a.progress.lock_submitted = true;
                    alice_locked = true;
                    chain.lock_view = chain.escrow.clone();
                }
                AliceAction::Ready => {
                    let e = chain.escrow.as_mut().unwrap();
                    assert!(e.can_ready(chain.now), "Alice sent an inadmissible ready");
                    e.phase = EscrowPhase::Ready;
                    e.t1 = t1_after_ready(chain.now, e.t0, e.t1);
                }
                AliceAction::Refund { secret, sign_before } => {
                    let e = chain.escrow.as_mut().unwrap();
                    // S2: admissible now and whenever it may still land, also
                    // if it is signed again at the last allowed moment.
                    let last = sign_before.unwrap_or(chain.now).max(chain.now) + landing;
                    for at in (chain.now..=last).step_by(30).chain([last]) {
                        assert!(e.can_refund(at), "Alice's refund of {} would be inadmissible at {at}", chain.now);
                    }
                    assert!(PublicKey::from_bytes(e.refund_point).unwrap().matches_secret(&secret));
                    e.phase = EscrowPhase::Refunded;
                    e.secret = *secret.to_bytes();
                    e.revealed_at = chain.now;
                }
                AliceAction::Settle => {
                    let e = chain.escrow.as_mut().unwrap();
                    assert!(!e.settled);
                    e.settled = true;
                    match e.phase {
                        EscrowPhase::Refunded => chain.alice_sol_returned = true,
                        EscrowPhase::Claimed => chain.bob_sol_received = true,
                        _ => panic!("settle before reveal"),
                    }
                }
                AliceAction::SweepXmr(k) => {
                    assert_eq!(k.spend.public_key(), joint.spend_public, "Alice rebuilt a wrong key");
                    // Not yet spendable (< 10 blocks): the driver retries.
                    let funded =
                        chain.observation().xmr_outputs.iter().any(|o| o.amount >= XMR && o.confirmations >= 10);
                    if funded {
                        chain.alice_swept = true;
                        a.progress.xmr_swept = Some("sweep".into());
                    }
                }
                AliceAction::Close => {
                    chain.escrow = None;
                    a.progress.closed = true;
                }
                AliceAction::Done(o) => a_done = Some(o),
                AliceAction::Alert(m) => panic!("alice alert: {m}"),
                AliceAction::SendFee { transaction } => {
                    assert_eq!(transaction, "00");
                    assert!(chain.now < t.expires_at - FEE_RELAY_MARGIN, "the maker sent a fee Bob may have given up");
                    if chain.fee_outputs.is_empty() {
                        chain.fee_outputs.push((the_fee.clone(), chain.now + chain.block_time));
                    }
                }
                AliceAction::AwaitPeerKeys => unreachable!(),
                AliceAction::Wait { .. } => {}
            }
        }

        // ---------------- Bob
        let source = chain.escrow.clone().or_else(|| chain.lock_view.clone());
        if let (Some(at), Some(e), false) = (sc.bob_restore_at, &source, bob_restored) {
            if chain.now >= at && b_done.is_none() {
                match restore(&mb, &t.bob_sol, e, t.solana_genesis, t.program_id, chain.now) {
                    Ok(RestoredState::Bob(state)) => b = state,
                    Ok(RestoredState::Alice(_)) => panic!("recipient restored as Alice"),
                    // CRY-1: an escrow that deviates from the agreed terms does
                    // not open Bob's memo, so a restored Bob never treats it as
                    // his swap (and never sent XMR to it: B3 aborts first).
                    Err(RecoveryError::Memo) if sc.alice == AliceMode::WrongAmountEscrow => {}
                    Err(err) => panic!("Bob could not restore: {err}"),
                }
                bob_restored = true;
            }
        }
        let bob_offline =
            sc.bob == BobMode::OfflineAfterLock && bob_locked && sc.bob_back_at.is_none_or(|t| chain.now < t)
                || chain.now < bob_up_at;
        if b_done.is_none() && sc.bob == BobMode::Thief {
            match chain.escrow.as_mut() {
                Some(e) if e.phase == EscrowPhase::Locked && e.can_claim(chain.now) => {
                    e.phase = EscrowPhase::Claimed;
                    e.secret = *kb.spend.to_bytes();
                    e.revealed_at = chain.now;
                    e.settled = true;
                    chain.bob_sol_received = true;
                    chain.alice_robbed = true;
                    b_done = Some(Outcome::Swapped);
                    if sc.thief_dust {
                        let dust = XmrOutput {
                            txid: "dust".into(),
                            amount: 1,
                            one_time_key: Some([7; 32]),
                            confirmations: 0,
                            unlock_time: 0,
                        };
                        chain.xmr_outputs.push((dust, chain.now + chain.block_time));
                    }
                }
                Some(e) if e.phase == EscrowPhase::Refunded => b_done = Some(Outcome::Aborted),
                _ => {}
            }
        } else if b_done.is_none() && !bob_offline {
            let mut obs = chain.observation();
            if chain.now < shown_at {
                obs.xmr_outputs.clear();
            }
            b.absorb(&obs);
            match bob::decide(&b, &obs, &margins) {
                BobAction::ReconcileFee { may_relay, may_drop } => {
                    assert!(chain.escrow.is_none(), "Alice locked before Bob knew of his fee");
                    assert!(!may_relay || b.progress.setup_ack.is_some(), "Bob sent a fee nobody acknowledged");
                    if !chain.fee_outputs.is_empty() {
                        b.progress.fee_txid = Some("fee".into());
                    } else if may_relay {
                        chain.fee_outputs.push((the_fee.clone(), chain.now + chain.block_time));
                        b.progress.fee_txid = Some("fee".into());
                    } else if may_drop {
                        b.progress.fee_given_up = true;
                    }
                }
                BobAction::SendXmr { address, amount } => {
                    assert_eq!(address, joint.address(Network::Stagenet));
                    // B4: never lock without SOL to claim with.
                    assert!(t.gas_top_up == 0 || chain.bob_topped_up, "Bob locked XMR without SOL to claim");
                    b.progress.xmr_send_started = true;
                    // R2: whatever the nodes say about the first.
                    assert!(!std::mem::replace(&mut bob_signed, true), "Bob signed a second XMR lock");
                    match sc.bob {
                        BobMode::NeverLocks => {
                            b.progress.xmr_send_started = false;
                            b_done = Some(Outcome::Aborted); // silently walks away
                        }
                        _ if sc.relay == Relay::Refused => bob_up_at = chain.now + sc.relay_crash,
                        mode => {
                            let amount = if mode == BobMode::LocksTooLittle { amount / 2 } else { amount };
                            let stuck = mode == BobMode::LockStuckInPool;
                            chain.xmr_outputs.push((
                                XmrOutput {
                                    txid: "lock".into(),
                                    amount,
                                    // Wallets learn the output key only once mined.
                                    one_time_key: (!stuck).then_some([5; 32]),
                                    confirmations: 0,
                                    unlock_time: 0,
                                },
                                if stuck { i64::MAX } else { chain.now + chain.block_time },
                            ));
                            bob_locked = true;
                            if let Relay::Hidden(secs) = sc.relay {
                                (shown_at, bob_up_at) = (chain.now + secs, chain.now + sc.relay_crash);
                            } else {
                                b.progress.xmr_lock_txid = Some("lock".into());
                            }
                        }
                    }
                }
                BobAction::Claim { secret, sign_before } => {
                    let e = chain.escrow.as_mut().unwrap();
                    assert!(chain.now < sign_before && sign_before <= e.t1 - margins.claim, "claim too close to t1");
                    for at in [chain.now, sign_before, sign_before + landing] {
                        assert!(e.can_claim(at), "Bob's claim would be inadmissible at {at}");
                    }
                    assert!(e.phase == EscrowPhase::Ready || !t.ready_required, "claimed without the required ready");
                    e.phase = EscrowPhase::Claimed;
                    e.secret = *secret.to_bytes();
                    e.revealed_at = chain.now;
                }
                BobAction::Settle => {
                    let e = chain.escrow.as_mut().unwrap();
                    assert_eq!(e.phase, EscrowPhase::Claimed);
                    if !e.settled {
                        e.settled = true;
                        chain.bob_sol_received = true;
                    }
                }
                BobAction::SweepXmr(k) => {
                    assert_eq!(k.spend.public_key(), joint.spend_public, "Bob rebuilt a wrong key");
                    chain.bob_swept_back = true;
                    b.progress.xmr_swept = Some("sweep-back".into());
                }
                BobAction::Done(o) => b_done = Some(o),
                BobAction::Abort(_) => b_done = Some(Outcome::Aborted),
                BobAction::Alert(m) => panic!("bob alert: {m}"),
                BobAction::ReconcileXmrSend { may_relay, may_drop } => {
                    assert!(sc.relay != Relay::Clean, "nothing to reconcile");
                    assert!(!(may_relay && may_drop));
                    if may_relay {
                        // Relaying again is safe only while Alice still waits.
                        let e = chain.escrow.as_ref().expect("relays into an open escrow");
                        assert!(e.phase == EscrowPhase::Locked && chain.now < e.t0, "relayed a lock too late");
                    }
                    if bob_locked && chain.now >= shown_at {
                        b.progress.xmr_lock_txid = Some("lock".into());
                    } else if may_drop {
                        b.progress.xmr_send_started = false;
                    }
                }
                BobAction::AwaitPeerKeys => unreachable!(),
                BobAction::Wait { .. } => {}
            }
        }
        if let Some(e) = &chain.escrow {
            if matches!(e.phase, EscrowPhase::Claimed | EscrowPhase::Refunded) {
                chain.history = Some(Reveal { phase: e.phase, secret: e.secret, at: e.revealed_at });
            }
        }
        chain.now += STEP;
    }
    Outcomes { alice: a_done, bob: b_done, chain }
}

#[test]
fn happy_path() {
    let o = run(Scenario::default());
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.alice_swept && o.chain.bob_sol_received);
}

/// A node that answers with an error may have broadcast the lock: Bob never
/// forgets it, whenever his process is back, and never sends it late.
#[test]
fn a_lock_whose_relay_failed_is_never_forgotten() {
    for mobility in [Mobility::default(), mobile_alice(), Mobility { bob: true, ..Default::default() }] {
        for relay_crash in [0, 1_200, 3_600, 5 * 3_600, 14 * 3_600] {
            for hidden in [0, 600, 1_799] {
                let o = run(Scenario { mobility, relay: Relay::Hidden(hidden), relay_crash, ..Default::default() });
                let c = &o.chain;
                assert!(!c.xmr_outputs.is_empty(), "the lock went out");
                assert!(c.bob_sol_received || c.bob_swept_back, "lost: {relay_crash} {hidden} {:?}", o.bob);
                assert_eq!(c.alice_swept, c.bob_sol_received);
            }
            // One that never went out ends the swap once Alice has refunded.
            let o = run(Scenario { mobility, relay: Relay::Refused, relay_crash, ..Default::default() });
            assert!(o.chain.xmr_outputs.is_empty());
            assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Aborted)), "{relay_crash}");
        }
    }
}

#[test]
fn bob_never_locks_alice_refunds_before_t0() {
    let o = run(Scenario { bob: BobMode::NeverLocks, ..Default::default() });
    assert_eq!(o.alice, Some(Outcome::Refunded));
    assert!(o.chain.alice_sol_returned && !o.chain.bob_sol_received);
}

#[test]
fn bob_locks_too_little_alice_refunds_bob_recovers() {
    let o = run(Scenario { bob: BobMode::LocksTooLittle, ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Refunded)));
    assert!(o.chain.alice_sol_returned && o.chain.bob_swept_back && !o.chain.bob_sol_received);
}

#[test]
fn alice_disappears_bob_claims_at_t0_alice_sweeps_later() {
    let o =
        run(Scenario { alice: AliceMode::OfflineAfterLock, alice_back_at: Some(START + 30_000), ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.bob_sol_received && o.chain.alice_swept);
}

#[test]
fn bob_misses_claim_window_alice_refunds_after_t1_bob_recovers() {
    let o = run(Scenario { bob: BobMode::OfflineAfterLock, bob_back_at: Some(START + 86_400), ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Refunded)));
    assert!(o.chain.alice_sol_returned && o.chain.bob_swept_back && !o.chain.bob_sol_received);
}

#[test]
fn bob_aborts_on_escrow_mismatch() {
    let o = run(Scenario { alice: AliceMode::WrongAmountEscrow, ..Default::default() });
    assert_eq!(o.bob, Some(Outcome::Aborted));
    assert!(o.chain.xmr_outputs.is_empty(), "Bob must never lock into a mismatching escrow");
    assert_eq!(o.alice, Some(Outcome::Refunded));
}

#[test]
fn very_slow_monero_blocks_refund_safely() {
    // 6-minute blocks: 10 confirmations take ~1 h, beyond Alice's verification window.
    let o = run(Scenario { block_delay: 240, ..Default::default() });
    let alice_ok = matches!(o.alice, Some(Outcome::Swapped | Outcome::Refunded));
    assert!(alice_ok);
    if o.alice == Some(Outcome::Refunded) {
        assert!(o.chain.bob_swept_back, "Bob must recover his XMR after the refund");
    }
}

/// Seeded random sweep over behaviours, return times and block times.
/// Asserts the invariants that must hold in every execution (§10), and
/// recovery whenever the liveness assumptions of §11 are met.
#[test]
fn randomized_schedules_preserve_atomicity() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let seed = std::env::var("SIM_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5eed_a70c);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    let margins = Margins::default();
    // SIM_ROUNDS=20000 (and SIM_SEED) for a longer search than the default.
    let rounds: u64 = std::env::var("SIM_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(250);
    for i in 0..rounds {
        let bob = match rng.gen_range(0..6) {
            0 => BobMode::Honest,
            1 => BobMode::NeverLocks,
            2 => BobMode::LocksTooLittle,
            3 => BobMode::OfflineAfterLock,
            4 => BobMode::SkipsUpfrontFee,
            _ => BobMode::Thief,
        };
        let alice = match rng.gen_range(0..3) {
            0 => AliceMode::Honest,
            1 => AliceMode::OfflineAfterLock,
            _ => AliceMode::WrongAmountEscrow,
        };
        let back = |rng: &mut StdRng| {
            if rng.gen_bool(0.85) {
                Some(START + rng.gen_range(0..2 * 86_400 - 7_200))
            } else {
                None
            }
        };
        let sc = Scenario {
            bob,
            alice,
            alice_back_at: back(&mut rng),
            bob_back_at: back(&mut rng),
            block_delay: if rng.gen_bool(0.7) { rng.gen_range(0..60) } else { rng.gen_range(60..400) },
            mobility: Mobility { alice: rng.gen_bool(0.5), bob: rng.gen_bool(0.5) },
            privacy: if rng.gen_bool(0.5) { Privacy::Private } else { Privacy::Fast },
            fast_fee: rng.gen_bool(0.5),
            days: 0,
            alice_restore_at: rng.gen_bool(0.2).then(|| START + rng.gen_range(0..86_400)),
            bob_restore_at: rng.gen_bool(0.2).then(|| START + rng.gen_range(0..86_400)),
            gas: rng.gen_bool(0.4),
            upfront_fee: rng.gen_bool(0.4),
            monero_outages: rng.gen_bool(0.3),
            thief_dust: rng.gen_bool(0.5),
            no_setup_ack: rng.gen_bool(0.1),
            maker_relays_fee: rng.gen_bool(0.5),
            relay: match rng.gen_range(0..4) {
                0 => Relay::Hidden(rng.gen_range(0..1_800)),
                1 => Relay::Refused,
                _ => Relay::Clean,
            },
            relay_crash: if rng.gen_bool(0.5) { 0 } else { rng.gen_range(0..3 * 3_600) },
        };
        eprintln!("scenario #{i}: {sc:?}");
        let p = Profile::new(min_confirmations_for(XMR), sc.mobility, &margins);
        let t1_latest = START + 600 + i64::from(p.t0_delay) + i64::from(p.t1_delay);
        // Alice locks at START; she is safe from a thief if she is back before this.
        let alice_safe_until = START + i64::from(p.t0_delay) - margins.refund / 2 - 2 * STEP;
        let o = run(sc);
        let c = &o.chain;
        *seen.entry(format!("alice {:?} / bob {:?}", o.alice, o.bob)).or_default() += 1;
        if sc.bob == BobMode::Thief && sc.alice != AliceMode::WrongAmountEscrow {
            *seen.entry(format!("thief {}", if c.alice_robbed { "succeeded" } else { "thwarted" })).or_default() += 1;
        }
        // Where her `ready` is required, no absence lets a thief succeed, and
        // whenever she comes back she ends with one of the two assets (§6.3).
        let ready_required = p.ready_required;
        if ready_required {
            assert!(!c.alice_robbed, "robbed although her ready was required");
            let returns = sc.alice == AliceMode::OfflineAfterLock && sc.alice_back_at.is_some();
            if returns && c.lock_view.is_some() {
                assert!(c.alice_sol_returned || c.alice_swept, "a returning buyer ended with nothing");
                assert!(matches!(o.alice, Some(Outcome::Swapped | Outcome::Refunded)), "{:?}", o.alice);
            }
        }
        // The price of it (§11): Bob's XMR waits for a buyer who never returns.
        let alice_gone = sc.alice == AliceMode::OfflineAfterLock && sc.alice_back_at.is_none();
        let frozen = ready_required && alice_gone;

        // A robbed Alice who came back knows it, and only a robbed one says so.
        if o.alice == Some(Outcome::Defrauded) {
            assert!(c.alice_robbed, "Alice reports fraud without a theft");
        }
        if c.alice_robbed && o.alice.is_some() {
            assert_eq!(o.alice, Some(Outcome::Defrauded), "robbed Alice did not detect it");
        }
        // Theft is possible only by a thief, and only against an absent Alice.
        if c.alice_robbed {
            assert_eq!(sc.bob, BobMode::Thief);
            assert_eq!(sc.alice, AliceMode::OfflineAfterLock, "an online Alice was robbed");
            assert!(
                sc.alice_back_at.is_none_or(|b| b >= alice_safe_until),
                "Alice came back inside her window ({:?} < {alice_safe_until}) and was still robbed",
                sc.alice_back_at
            );
        }

        // Safety: nobody ends up with both assets.
        assert!(!(c.bob_sol_received && c.bob_swept_back), "Bob got both the SOL and his XMR back");
        assert!(!(c.alice_sol_returned && c.alice_swept), "Alice got both her SOL back and the XMR");
        // A claim implies the full XMR amount was locked (Bob only claims a valid lock).
        if c.bob_sol_received && sc.bob != BobMode::Thief {
            assert!(c.xmr_outputs.iter().any(|(x, _)| x.amount >= XMR), "SOL released without a full XMR lock");
        }

        // An honest, always-online Alice always finishes and never loses.
        if sc.alice == AliceMode::Honest {
            match o.alice {
                Some(Outcome::Swapped) => assert!(c.alice_swept, "Alice reports Swapped without the XMR"),
                Some(Outcome::Refunded) => assert!(c.alice_sol_returned, "Alice reports Refunded without her SOL"),
                Some(Outcome::Aborted) => {
                    assert!(c.escrow.is_none() && !c.bob_sol_received, "Alice aborted although her SOL was locked")
                }
                Some(Outcome::Defrauded) => panic!("an online Alice was defrauded"),
                None => panic!("honest online Alice did not finish within two days"),
            }
        }
        // An honest, always-online Bob who locked never loses.
        if sc.bob == BobMode::Honest && !c.xmr_outputs.is_empty() && !frozen {
            assert!(c.bob_sol_received || c.bob_swept_back, "honest online Bob lost his XMR");
        }
        // An offline Bob who is back before his claim deadline still gets paid,
        // provided Alice did not refund earlier (she may, if XMR looked unconfirmed).
        if sc.bob == BobMode::OfflineAfterLock && !c.xmr_outputs.is_empty() && !frozen {
            if let Some(back) = sc.bob_back_at {
                if back < t1_latest - 7_200 || c.alice_sol_returned {
                    assert!(c.bob_sol_received || c.bob_swept_back, "returning Bob did not recover");
                }
            }
        }
        // An Alice who returns always ends with one of the two assets once Bob claimed.
        if sc.alice == AliceMode::OfflineAfterLock
            && sc.alice_back_at.is_some()
            && c.bob_sol_received
            && sc.bob != BobMode::Thief
        {
            assert!(c.alice_swept, "returning Alice did not sweep after Bob's claim");
        }
    }
    eprintln!("coverage: {seen:#?}");
    for needed in [
        "alice Some(Swapped) / bob Some(Swapped)",
        "alice Some(Refunded) / bob Some(Refunded)",
        "alice Some(Refunded) / bob Some(Aborted)",
        "thief thwarted",
        "thief succeeded",
    ] {
        assert!(seen.contains_key(needed), "random sweep never produced `{needed}`");
    }
}

fn mobile_alice() -> Mobility {
    Mobility { alice: true, bob: false }
}

fn refund_time(o: &Outcomes) -> i64 {
    let e = o.chain.escrow.as_ref().expect("refunded escrow stays open until close");
    assert_eq!(e.phase, EscrowPhase::Refunded);
    e.revealed_at
}

#[test]
fn mobile_alice_back_before_t0_swaps() {
    // She closes the app right after locking and opens it once: 2 h later, or
    // at the last moment at which `ready` is still sent.
    let margins = Margins::default();
    let p = Profile::new(min_confirmations_for(XMR), mobile_alice(), &margins);
    for back in [2 * 3_600, i64::from(p.t0_delay) - margins.ready - STEP] {
        let o = run(Scenario {
            alice: AliceMode::OfflineAfterLock,
            alice_back_at: Some(START + back),
            mobility: mobile_alice(),
            ..Default::default()
        });
        assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)), "back after {back} s");
        assert!(o.chain.alice_swept && o.chain.bob_sol_received);
    }
}

#[test]
fn mobile_alice_back_too_late_is_refunded_and_so_is_bob() {
    // Too late for `ready`, past t0, past t1, and days later: the trade is
    // off, and both get their own asset back.
    let margins = Margins::default();
    let p = Profile::new(min_confirmations_for(XMR), mobile_alice(), &margins);
    let (t0, t1) = (i64::from(p.t0_delay), i64::from(p.t0_delay + p.t1_delay));
    for back in [t0 - margins.ready, t0, t1 - 60, t1, 5 * 86_400] {
        let o = run(Scenario {
            alice: AliceMode::OfflineAfterLock,
            alice_back_at: Some(START + back),
            mobility: mobile_alice(),
            days: 6,
            ..Default::default()
        });
        assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Refunded)), "back after {back} s");
        assert!(o.chain.alice_sol_returned && o.chain.bob_swept_back && !o.chain.bob_sol_received);
    }
}

/// The cost of the rule, which makers price and cap (§11): while a buyer
/// stays away, the maker's XMR is out of reach.
#[test]
fn a_buyer_who_never_returns_freezes_the_makers_xmr() {
    let o =
        run(Scenario { alice: AliceMode::OfflineAfterLock, mobility: mobile_alice(), days: 10, ..Default::default() });
    assert_eq!((o.alice, o.bob), (None, None));
    assert!(!o.chain.bob_sol_received && !o.chain.bob_swept_back);
    assert_eq!(o.chain.escrow.unwrap().phase, EscrowPhase::Locked);
}

#[test]
fn long_window_does_not_slow_down_aborts_for_an_online_alice() {
    for bob in [BobMode::NeverLocks, BobMode::LocksTooLittle] {
        let o = run(Scenario { bob, mobility: mobile_alice(), ..Default::default() });
        assert_eq!(o.alice, Some(Outcome::Refunded), "{bob:?}");
        // Lock window (20 min) + scan allowance, not her 3 h window.
        assert!(refund_time(&o) < START + 30 * 60, "{bob:?}: refund at +{} s", refund_time(&o) - START);
    }
}

#[test]
fn a_thief_never_robs_a_buyer_however_long_they_are_away() {
    for back in [Some(3_600), Some(13 * 3_600), Some(9 * 86_400), None] {
        let o = run(Scenario {
            bob: BobMode::Thief,
            alice: AliceMode::OfflineAfterLock,
            alice_back_at: back.map(|b| START + b),
            mobility: mobile_alice(),
            days: 10,
            ..Default::default()
        });
        assert!(!o.chain.alice_robbed && !o.chain.bob_sol_received, "robbed after {back:?}");
        assert_eq!(o.alice, back.map(|_| Outcome::Refunded));
        assert_eq!(o.chain.alice_sol_returned, back.is_some());
    }
}

#[test]
fn a_thief_robs_only_an_always_online_alice_who_is_not() {
    // Without the rule (Alice is the maker, §9) her safety rests on being
    // online before t0 (§11): an absence of 2 h is enough.
    let o = run(Scenario {
        bob: BobMode::Thief,
        alice: AliceMode::OfflineAfterLock,
        alice_back_at: Some(START + 2 * 3_600),
        ..Default::default()
    });
    assert!(o.chain.alice_robbed);
}

/// The program's CLOSE_DELAY: after it anyone may close a settled escrow.
const CLOSE_DELAY: i64 = 7 * 86_400;

#[test]
fn alice_away_for_a_week_recovers_the_claim_from_history() {
    // Bob claims at t0; the account is closed by a third party after 7 days;
    // Alice comes back on day 9 and must still sweep her XMR.
    let o = run(Scenario {
        alice: AliceMode::OfflineAfterLock,
        alice_back_at: Some(START + 9 * 86_400),
        days: 10,
        ..Default::default()
    });
    assert!(o.chain.escrow.is_none(), "the scenario must close the account before Alice returns");
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.alice_swept);
}

#[test]
fn robbed_alice_detects_fraud_even_after_the_account_is_closed() {
    for back in [13 * 3_600, 9 * 86_400] {
        let o = run(Scenario {
            bob: BobMode::Thief,
            alice: AliceMode::OfflineAfterLock,
            alice_back_at: Some(START + back),
            days: 10,
            ..Default::default()
        });
        assert!(o.chain.alice_robbed);
        assert_eq!(o.alice, Some(Outcome::Defrauded), "back after {back} s");
    }
}

#[test]
fn bob_never_claims_against_a_lock_that_is_not_mined() {
    // PRO-13: Alice is away, so no `ready`; at t0 Bob's lock is still in the
    // pool. Claiming would leave him both assets if it were dropped.
    let o = run(Scenario {
        bob: BobMode::LockStuckInPool,
        alice: AliceMode::OfflineAfterLock,
        alice_back_at: Some(START + 6 * 3_600),
        ..Default::default()
    });
    assert!(!o.chain.bob_sol_received, "Bob claimed against an unmined lock");
    assert!(o.chain.alice_sol_returned, "Alice refunds after t1");
    assert_eq!(o.alice, Some(Outcome::Refunded));
}

#[test]
fn dust_from_a_thief_does_not_hide_the_fraud() {
    // PRO-11: the thief pays 1 piconero, which no sweep can move (the fee is
    // larger). Alice must still reach Defrauded and export the proof.
    let o = run(Scenario {
        bob: BobMode::Thief,
        alice: AliceMode::OfflineAfterLock,
        alice_back_at: Some(START + 13 * 3_600),
        thief_dust: true,
        ..Default::default()
    });
    assert!(o.chain.alice_robbed);
    assert_eq!(o.alice, Some(Outcome::Defrauded));
    assert!(!o.chain.alice_swept, "dust is never swept");
}

#[test]
fn restored_alice_finishes_the_swap() {
    // Phone lost right after locking; restored from the seed 10 minutes later.
    let o = run(Scenario { alice_restore_at: Some(START + 600), ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.alice_swept);
}

#[test]
fn restored_bob_claims_with_the_lock_he_sees() {
    let o = run(Scenario { bob_restore_at: Some(START + 1_800), ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.bob_sol_received);
}

#[test]
fn restored_bob_never_sends_xmr() {
    // Restored before his first action: he cannot know whether he sent, so
    // he does not; Alice refunds and nobody loses anything.
    let o = run(Scenario { bob_restore_at: Some(START), ..Default::default() });
    assert!(o.chain.xmr_outputs.is_empty(), "a restored Bob sent XMR");
    assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Aborted)));
}

#[test]
fn restored_bob_recovers_his_xmr_after_a_refund() {
    // Bob locks, vanishes past his claim window; Alice refunds at t1. Bob
    // restores on day 9, after the account was closed, and sweeps back.
    let o = run(Scenario {
        bob: BobMode::OfflineAfterLock,
        bob_back_at: Some(START + 9 * 86_400),
        bob_restore_at: Some(START + 9 * 86_400),
        days: 10,
        ..Default::default()
    });
    assert!(o.chain.escrow.is_none(), "the account must be closed before Bob returns");
    assert_eq!((o.alice, o.bob), (Some(Outcome::Refunded), Some(Outcome::Refunded)));
    assert!(o.chain.bob_swept_back);
}

#[test]
fn restored_alice_sweeps_after_the_account_was_closed() {
    let o = run(Scenario {
        alice: AliceMode::OfflineAfterLock,
        alice_back_at: Some(START + 9 * 86_400),
        alice_restore_at: Some(START + 9 * 86_400),
        days: 10,
        ..Default::default()
    });
    assert!(o.chain.escrow.is_none());
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.alice_swept);
}

#[test]
fn a_seller_without_sol_gets_the_top_up_with_the_lock_once_the_fee_is_final() {
    let o = run(Scenario { gas: true, ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    assert!(o.chain.bob_topped_up && o.chain.bob_sol_received);
}

/// T18: a taker who never pays the upfront fee never gets the maker to lock.
#[test]
fn a_taker_who_skips_the_upfront_fee_gets_no_lock() {
    for gas in [false, true] {
        let o = run(Scenario { gas, upfront_fee: true, bob: BobMode::SkipsUpfrontFee, ..Default::default() });
        assert!(o.chain.lock_view.is_none() && o.chain.escrow.is_none(), "Alice locked without the fee");
        assert!(!o.chain.bob_topped_up);
        assert_eq!((o.alice, o.bob), (Some(Outcome::Aborted), Some(Outcome::Aborted)));
    }
}

/// RACE-14: a maker that failed before its swap was on disk never sent M7,
/// so the taker pays no fee for a lock that will never come.
#[test]
fn no_fee_is_paid_without_the_makers_acknowledgement() {
    for gas in [false, true] {
        let o = run(Scenario { gas, upfront_fee: true, no_setup_ack: true, ..Default::default() });
        assert!(o.chain.fee_outputs.is_empty(), "Bob paid a fee the maker never acknowledged");
        assert!(o.chain.lock_view.is_none() && o.chain.xmr_outputs.is_empty());
        assert_eq!((o.alice, o.bob), (Some(Outcome::Aborted), Some(Outcome::Aborted)));
    }
    // The maker sent the fee and then lost the connection: it is paid, so the
    // swap goes on.
    for fast_fee in [false, true] {
        let sc =
            Scenario { upfront_fee: true, fast_fee, no_setup_ack: true, maker_relays_fee: true, ..Default::default() };
        let o = run(sc);
        assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    }
    // Without a fee the acknowledgement gates nothing: the swap completes.
    let o = run(Scenario { no_setup_ack: true, ..Default::default() });
    assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
}

/// A taker who pays the fee and then never locks has paid for the maker's
/// lock and refund, and for the top-up it keeps.
#[test]
fn a_taker_who_pays_and_walks_away_leaves_the_maker_whole() {
    let o = run(Scenario { gas: true, bob: BobMode::NeverLocks, ..Default::default() });
    assert!(o.chain.fee_outputs.iter().any(|(f, _)| f.amount == XMR / 1_000));
    assert!(o.chain.alice_sol_returned && o.chain.xmr_outputs.is_empty());
    assert_eq!(o.alice, Some(Outcome::Refunded));
}

/// §8.1: with one fee confirmation the maker locks within a few minutes; with
/// ten, only after about twenty.
#[test]
fn a_fast_fee_shortens_the_wait_for_the_lock() {
    let locked_after = |fast_fee| {
        let o = run(Scenario { gas: true, fast_fee, ..Default::default() });
        assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
        o.chain.lock_view.unwrap().created_at - START
    };
    assert!(locked_after(true) <= 4 * 60, "{} s", locked_after(true));
    assert!(locked_after(false) >= 20 * 60);
}

/// A fee that cannot reach its confirmations by the lock deadline aborts the
/// swap on both sides before anything is locked.
#[test]
fn a_fee_too_slow_to_confirm_aborts_before_any_lock() {
    let o = run(Scenario { upfront_fee: true, block_delay: 400, ..Default::default() });
    assert!(o.chain.lock_view.is_none() && o.chain.xmr_outputs.is_empty());
    assert_eq!((o.alice, o.bob), (Some(Outcome::Aborted), Some(Outcome::Aborted)));
}

/// A Monero outage never produces a false outcome: an honest swap still
/// completes, and Alice never reports fraud because she could not see XMR.
#[test]
fn monero_outages_never_cause_a_false_outcome() {
    for mobility in [Mobility { alice: false, bob: false }, mobile_alice()] {
        let o = run(Scenario { monero_outages: true, mobility, ..Default::default() });
        assert_eq!((o.alice, o.bob), (Some(Outcome::Swapped), Some(Outcome::Swapped)));
    }
    // A restored Bob during outages still finds his lock and finishes.
    let o = run(Scenario { monero_outages: true, bob_restore_at: Some(START + 1_800), ..Default::default() });
    assert_eq!(o.bob, Some(Outcome::Swapped));
}
