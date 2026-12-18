//! Properties of the pure rules on which the swap's atomicity rests
//! (PROTOCOL.md §17.5).
//!
//! The rules under test are the real ones: the escrow program's own
//! `logic.rs`, compiled here from its source file, the client's mirror of it
//! (`swap_core::escrow`), and the timing rules both decision tables use
//! (`swap_core::timing`).
//!
//! Each property is a plain function over one [`Case`], so it is checked in
//! two ways:
//! - `cargo kani -p swap-proofs` proves it for every possible input;
//! - `cargo test -p swap-proofs` runs it on a grid around every deadline, so
//!   that a change that breaks one fails without Kani too.

#![forbid(unsafe_code)]

use swap_core::{
    chain::{Chain, ChainParams},
    escrow::{self, EscrowPhase},
    machine::{TIME_MAX, TIME_MIN},
    timing::{alice_step, bob_step, AliceStep, AliceView, BobStep, BobView, Clock},
};

/// The escrow program's rules, from the program's own source.
#[path = "../../../onchain/programs/xmr-sol-escrow/src/logic.rs"]
pub mod program;

use program::{Beneficiary, Phase};

/// One arbitrary situation. Times that a property needs besides `now` are
/// offsets from it.
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub phase: EscrowPhase,
    pub ready_required: bool,
    pub now: i64,
    pub t0: i64,
    pub t1: i64,
    pub alice: AliceView,
    pub bob: BobView,
    /// Seconds from the decision until the transaction is signed.
    pub signed_after: i64,
    /// Seconds from signing until it lands, at most the landing window.
    pub landed_after: i64,
}

const PARAMS: &ChainParams = Chain::Solana.params();

impl Case {
    fn clock(&self) -> Clock {
        Clock { phase: self.phase, ready_required: self.ready_required, now: self.now, t0: self.t0, t1: self.t1 }
    }

    /// What the decision tables guarantee before they apply these rules:
    /// plausible times (`Observation::is_plausible`), and a transaction that
    /// "may still land" only while that time is ahead.
    fn decidable(&self) -> bool {
        let plausible = |t: i64| (TIME_MIN..=TIME_MAX).contains(&t);
        let ahead = |t: Option<i64>| t.is_none_or(|t| t > self.now && t <= self.now + PARAMS.landing_window);
        plausible(self.now)
            && plausible(self.t0)
            && plausible(self.t1)
            && plausible(self.alice.bob_late)
            && (0..=86_400).contains(&self.alice.extra_reserve)
            && ahead(self.alice.ready_lands_until)
            && ahead(self.alice.refund_lands_until)
            && (0..=TIME_MAX).contains(&self.signed_after)
            && (0..=PARAMS.landing_window).contains(&self.landed_after)
    }
}

/// The program's phase for the client's.
fn onchain(p: EscrowPhase) -> Phase {
    match p {
        EscrowPhase::Locked => Phase::Locked,
        EscrowPhase::Ready => Phase::Ready,
        EscrowPhase::Claimed => Phase::Claimed,
        EscrowPhase::Refunded => Phase::Refunded,
    }
}

// ------------------------------------------------------------- the program

/// I2 and I4 (§6.7): in a live phase exactly one of `claim` and `refund` is
/// admissible at every time, so both secrets are never revealed and the funds
/// are never stuck; in a terminal phase nothing is admissible any more (I3).
pub fn exactly_one_exit(c: &Case) {
    let p = onchain(c.phase);
    let claim = program::can_claim(p, c.ready_required, c.now, c.t0, c.t1);
    let refund = program::can_refund(p, c.ready_required, c.now, c.t0, c.t1);
    match p {
        Phase::Locked | Phase::Ready => {
            assert!(claim != refund);
            assert!(program::beneficiary(p).is_none() && program::secret_consumer(p).is_none());
        }
        Phase::Claimed | Phase::Refunded => {
            assert!(!claim && !refund && !program::can_ready(p, c.now, c.t0));
            // The funds go to one party, and the other one needs the secret.
            let pays = program::beneficiary(p).expect("a terminal phase pays someone");
            assert!(pays == if p == Phase::Claimed { Beneficiary::Recipient } else { Beneficiary::Depositor });
            assert!(program::secret_consumer(p).expect("and reveals to the other") != pays);
        }
    }
}

/// §6.3 with `ready_required`: no claim without the depositor's `ready`, and
/// until it lands she can always take the funds back.
pub fn required_ready_protects_the_depositor(c: &Case) {
    if c.ready_required && c.phase == EscrowPhase::Locked {
        assert!(!program::can_claim(Phase::Locked, true, c.now, c.t0, c.t1));
        assert!(program::can_refund(Phase::Locked, true, c.now, c.t0, c.t1));
    }
}

/// §6.3: an admissible `ready` opens a claim window at once, as long as the
/// agreed one, and never moves `t1` back.
pub fn ready_opens_the_agreed_window(c: &Case) {
    // `lock` accepts only t0 < t1 (§6.4), both in representable time.
    if !(0 <= c.now && c.t0 < c.t1 && program::can_ready(onchain(c.phase), c.now, c.t0)) {
        return;
    }
    let t1 = program::t1_after_ready(c.now, c.t0, c.t1);
    assert!(t1 < c.t1 && t1 - c.now == c.t1 - c.t0);
    assert!(program::can_claim(Phase::Ready, c.ready_required, c.now, c.t0, t1));
    assert!(!program::can_refund(Phase::Ready, c.ready_required, c.now, c.t0, t1));
}

/// §6.4: accepted timelocks leave the depositor time for `ready` and the
/// recipient a claim window, and end within the maximum lifetime.
pub fn accepted_timelocks_are_ordered(c: &Case) {
    let (lead, window, life) = (PARAMS.min_t0_lead, PARAMS.min_window, PARAMS.max_lifetime);
    if program::timelocks_valid(c.now, c.t0, c.t1, lead, window, life) {
        assert!(c.now < c.t0 && c.t0 < c.t1);
        assert!(c.t0 - c.now >= lead && c.t1 - c.t0 >= window && c.t1 - c.now <= life);
        assert!(program::can_ready(Phase::Locked, c.now, c.t0));
    }
}

/// The client decides with exactly the program's rules.
pub fn client_mirrors_the_program(c: &Case) {
    let p = onchain(c.phase);
    assert!(escrow::can_ready(c.phase, c.now, c.t0) == program::can_ready(p, c.now, c.t0));
    assert!(
        escrow::can_claim(c.phase, c.ready_required, c.now, c.t0, c.t1)
            == program::can_claim(p, c.ready_required, c.now, c.t0, c.t1)
    );
    assert!(
        escrow::can_refund(c.phase, c.ready_required, c.now, c.t0, c.t1)
            == program::can_refund(p, c.ready_required, c.now, c.t0, c.t1)
    );
    assert!(escrow::t1_after_ready(c.now, c.t0, c.t1) == program::t1_after_ready(c.now, c.t0, c.t1));
}

// ------------------------------------------------------------- the clients

/// S2 and S5 for Alice: a refund is admissible at every moment at which it
/// can land, and no `ready` of hers can change the phase under it. So `s_A`
/// is never published by a refund that fails.
pub fn alices_refund_cannot_fail(c: &Case) {
    if !c.decidable() {
        return;
    }
    let AliceStep::Refund { sign_before } = alice_step(&c.clock(), &c.alice, &PARAMS.margins) else { return };
    let signed = c.now + c.signed_after;
    if sign_before.is_some_and(|limit| signed >= limit) {
        assert!(sign_before > Some(c.now), "a refund that may not even be signed now");
        return; // the driver never signs it (S2)
    }
    assert!(c.phase != EscrowPhase::Locked || c.alice.ready_lands_until.is_none());
    let landed = signed + c.landed_after;
    assert!(program::can_refund(onchain(c.phase), c.ready_required, landed, c.t0, c.t1));
}

/// A3 and S5: `ready` is sent only for a confirmed lock, in time to land
/// before `t0`, and never while a refund of hers may land.
pub fn alices_ready_is_safe(c: &Case) {
    if !c.decidable() || alice_step(&c.clock(), &c.alice, &PARAMS.margins) != AliceStep::Ready {
        return;
    }
    assert!(c.alice.confirmed && c.alice.refund_lands_until.is_none());
    assert!(program::can_ready(onchain(c.phase), c.now + c.landed_after, c.t0));
}

/// S2 for Bob: a claim is admissible at every moment at which it can land, so
/// `s_B` is never published by a claim that fails. And he claims only against
/// an XMR lock he can see (B6).
pub fn bobs_claim_cannot_fail(c: &Case) {
    if !c.decidable() {
        return;
    }
    let BobStep::Claim { sign_before } = bob_step(&c.clock(), &c.bob, &PARAMS.margins) else { return };
    assert!(c.now < sign_before);
    assert!(if c.phase == EscrowPhase::Ready { c.bob.seen } else { c.bob.confirmed && !c.ready_required });
    let signed = c.now + c.signed_after;
    if signed < sign_before {
        let landed = signed + c.landed_after;
        assert!(program::can_claim(onchain(c.phase), c.ready_required, landed, c.t0, c.t1));
    }
}

/// Nobody is stuck: Alice refunds at any time from `t1` on, and from her
/// last chance to send `ready` on where it is required, unless a `ready` may
/// still land; Bob claims whenever he can do so safely. And a wait always
/// ends in the future, so a driver never spins.
pub fn both_make_progress(c: &Case) {
    if !c.decidable() || matches!(c.phase, EscrowPhase::Claimed | EscrowPhase::Refunded) {
        return;
    }
    let step = alice_step(&c.clock(), &c.alice, &PARAMS.margins);
    let too_late_for_ready = c.now >= c.t0 - PARAMS.margins.ready;
    let over = if c.phase == EscrowPhase::Locked && c.ready_required { too_late_for_ready } else { c.now >= c.t1 };
    // In `Ready` a pending `ready` is the one that already landed.
    let pending = c.phase == EscrowPhase::Locked && c.alice.ready_lands_until.is_some();
    // The escrow program orders the deadlines (§6.4).
    if over && !pending && (c.phase == EscrowPhase::Ready || c.t0 <= c.t1) {
        assert!(step == AliceStep::Refund { sign_before: None });
    }
    if let AliceStep::Wait { until, .. } = step {
        assert!(until.is_some_and(|u| u > c.now));
    }
    let step = bob_step(&c.clock(), &c.bob, &PARAMS.margins);
    let safe = escrow::can_claim(c.phase, c.ready_required, c.now, c.t0, c.t1) && c.now < c.t1 - PARAMS.margins.claim;
    if safe && c.bob.seen && c.bob.confirmed {
        assert!(matches!(step, BobStep::Claim { .. }));
    }
    if let BobStep::Wait { until: Some(until), .. } = step {
        assert!(until > c.now || c.now >= c.t1);
    }
}

/// A property of the rules; it panics on a case that breaks it.
pub type Property = fn(&Case);

/// Every property, by name.
pub const PROPERTIES: &[(&str, Property)] = &[
    ("exactly_one_exit", exactly_one_exit),
    ("required_ready_protects_the_depositor", required_ready_protects_the_depositor),
    ("ready_opens_the_agreed_window", ready_opens_the_agreed_window),
    ("accepted_timelocks_are_ordered", accepted_timelocks_are_ordered),
    ("client_mirrors_the_program", client_mirrors_the_program),
    ("alices_refund_cannot_fail", alices_refund_cannot_fail),
    ("alices_ready_is_safe", alices_ready_is_safe),
    ("bobs_claim_cannot_fail", bobs_claim_cannot_fail),
    ("both_make_progress", both_make_progress),
];

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_case() -> Case {
        let phase = match kani::any::<u8>() {
            0 => EscrowPhase::Locked,
            1 => EscrowPhase::Ready,
            2 => EscrowPhase::Claimed,
            _ => EscrowPhase::Refunded,
        };
        Case {
            phase,
            ready_required: kani::any(),
            now: kani::any(),
            t0: kani::any(),
            t1: kani::any(),
            alice: AliceView {
                confirmed: kani::any(),
                deep_enough: kani::any(),
                nothing_valid: kani::any(),
                bob_late: kani::any(),
                ready_lands_until: kani::any(),
                refund_lands_until: kani::any(),
                extra_reserve: kani::any(),
            },
            bob: BobView { seen: kani::any(), confirmed: kani::any(), xmr_unavailable: kani::any() },
            signed_after: kani::any(),
            landed_after: kani::any(),
        }
    }

    macro_rules! prove {
        ($($property:ident),* $(,)?) => { $(
            #[kani::proof]
            fn $property() {
                super::$property(&any_case());
            }
        )* };
    }

    prove!(
        exactly_one_exit,
        required_ready_protects_the_depositor,
        ready_opens_the_agreed_window,
        accepted_timelocks_are_ordered,
        client_mirrors_the_program,
        alices_refund_cannot_fail,
        alices_ready_is_safe,
        bobs_claim_cannot_fail,
        both_make_progress,
    );

    /// The proofs above are not vacuous: every step is reachable from a case
    /// that they consider.
    #[kani::proof]
    fn every_step_is_reachable() {
        let c = any_case();
        if c.decidable() {
            let alice = alice_step(&c.clock(), &c.alice, &PARAMS.margins);
            kani::cover!(alice == AliceStep::Ready, "Alice sends ready");
            kani::cover!(alice == AliceStep::Refund { sign_before: None } && c.ready_required && c.now < c.t1);
            kani::cover!(matches!(alice, AliceStep::Refund { sign_before: Some(_) }), "early refund, S2 deadline");
            kani::cover!(matches!(alice, AliceStep::Refund { .. }) && c.phase == EscrowPhase::Ready);
            let bob = bob_step(&c.clock(), &c.bob, &PARAMS.margins);
            kani::cover!(matches!(bob, BobStep::Claim { .. }) && c.phase == EscrowPhase::Locked, "claim from t0");
            kani::cover!(matches!(bob, BobStep::Claim { .. }) && c.phase == EscrowPhase::Ready, "claim after ready");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every property on a grid of times around every deadline, with every
    /// combination of the flags.
    #[test]
    fn properties_hold_around_every_deadline() {
        let m = PARAMS.margins;
        let landing = PARAMS.landing_window;
        let start = 1_800_000_000i64;
        let mut steps = std::collections::BTreeMap::<String, u64>::new();
        for (t0_delay, t1_delay) in [(5_400i64, 10_800i64), (10_800, 10_800), (600, 600)] {
            let (t0, t1) = (start + t0_delay, start + t0_delay + t1_delay);
            let bob_late = start + 1_380;
            let deadlines =
                [start, bob_late, t0 - m.refund, t0 - m.ready, t0 - m.refund / 2, t0, t1 - m.claim, t1, t1 + 86_400];
            let times = deadlines.iter().flat_map(|d| [-landing - 1, -landing, -1, 0, 1].map(|o| d + o));
            for now in times {
                for bits in 0u32..1 << 12 {
                    let bit = |i: u32| bits >> i & 1 == 1;
                    let phase = [EscrowPhase::Locked, EscrowPhase::Ready, EscrowPhase::Claimed, EscrowPhase::Refunded]
                        [(bits & 3) as usize];
                    let case = Case {
                        phase,
                        ready_required: bit(2),
                        now,
                        t0,
                        t1,
                        alice: AliceView {
                            confirmed: bit(3),
                            deep_enough: bit(4),
                            nothing_valid: bit(5),
                            bob_late,
                            ready_lands_until: bit(6).then_some(now + 1),
                            refund_lands_until: bit(7).then_some(now + landing),
                            extra_reserve: 1_800,
                        },
                        bob: BobView { seen: bit(3), confirmed: bit(4), xmr_unavailable: bit(8) },
                        signed_after: if bit(9) { m.refund / 2 - 1 } else { 0 } + if bit(10) { 1 } else { 0 },
                        landed_after: if bit(11) { landing } else { 0 },
                    };
                    for (_, property) in PROPERTIES {
                        property(&case);
                    }
                    let name = |s: String| s.split([' ', '{']).next().unwrap_or_default().to_owned();
                    let alice = name(format!("{:?}", alice_step(&case.clock(), &case.alice, &m)));
                    let bob = name(format!("{:?}", bob_step(&case.clock(), &case.bob, &m)));
                    *steps.entry(format!("alice {alice}")).or_default() += 1;
                    *steps.entry(format!("bob {bob}")).or_default() += 1;
                }
            }
        }
        for step in ["alice Ready", "alice Refund", "alice Wait", "bob Claim", "bob Wait"] {
            assert!(steps.get(step).is_some_and(|n| *n > 100), "{step} barely reached: {steps:?}");
        }
    }
}
