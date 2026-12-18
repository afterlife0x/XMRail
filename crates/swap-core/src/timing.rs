//! When to send `ready`, `refund` and `claim` on a live escrow (PROTOCOL.md
//! §8: A3–A8, B6, B7).
//!
//! These are the rules under which a key share is published, so they are kept
//! apart from everything else the decision tables do: integers and booleans
//! in, one step out, no keys, no I/O. `crates/swap-proofs` proves over all
//! inputs that every step is admissible on chain for as long as its
//! transaction can land (§17.5).

use crate::{
    escrow::{can_claim, can_refund, EscrowPhase},
    policy::Margins,
};

/// What the rules read from the escrow, and the on-chain time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub phase: EscrowPhase,
    pub ready_required: bool,
    pub now: i64,
    pub t0: i64,
    pub t1: i64,
}

/// What Alice knows about Bob's XMR lock and her own transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AliceView {
    /// The lock holds with the `N` confirmations of the terms (L1–L6).
    pub confirmed: bool,
    /// It also has the extra confirmations of her privacy delay (PRIV-2).
    pub deep_enough: bool,
    /// Monero was observed and holds no lock that could still qualify.
    pub nothing_valid: bool,
    /// After this time a lock that Bob sent in time would have shown up.
    pub bob_late: i64,
    /// Until when a `ready` she signed may still land (S5).
    pub ready_lands_until: Option<i64>,
    /// Until when a `refund` she signed may still land (S5).
    pub refund_lands_until: Option<i64>,
    /// How long before her last chance to send `ready` she stops waiting for
    /// the extra confirmations.
    pub extra_reserve: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliceStep {
    Ready,
    /// Reveal `s_A`. With `sign_before`, never sign the refund at or after
    /// that time (S2): it would stop being admissible soon after.
    Refund {
        sign_before: Option<i64>,
    },
    Wait {
        until: Option<i64>,
        reason: &'static str,
    },
}

/// Alice's step in a live phase. In a terminal phase there is none to take.
pub fn alice_step(c: &Clock, v: &AliceView, margins: &Margins) -> AliceStep {
    let wait = |until: i64, reason| AliceStep::Wait { until: Some(until), reason };
    let refund = |sign_before| match v.ready_lands_until {
        // A refund racing our own `ready` could fail after `ready` lands and
        // publish `s_A` (S5). In `Ready` the refund is admissible anyway.
        Some(until) if c.phase == EscrowPhase::Locked => {
            wait(until, "ready may still land; not refunding until it provably cannot")
        }
        _ => AliceStep::Refund { sign_before },
    };
    match c.phase {
        EscrowPhase::Claimed | EscrowPhase::Refunded => AliceStep::Wait { until: None, reason: "the escrow has ended" },
        EscrowPhase::Ready if c.now >= c.t1 => refund(None), // A7
        EscrowPhase::Ready => wait(c.t1, "ready sent; waiting for Bob's claim"), // A8
        EscrowPhase::Locked => {
            let last_ready = c.t0 - margins.ready;
            if v.confirmed && c.now < last_ready {
                // A3, unless a refund may still land (S5), or the privacy
                // delay asks for a few more blocks while time allows.
                return match v.refund_lands_until {
                    Some(until) => wait(until, "a refund may still land; no ready"),
                    None if !v.deep_enough && c.now < last_ready - v.extra_reserve => {
                        wait(last_ready - v.extra_reserve, "privacy delay: a few more confirmations")
                    }
                    None => AliceStep::Ready,
                };
            }
            // A5: Bob's deadline passed with no valid lock. With a long mobile
            // window it keeps the abort as fast as in the short profile.
            let bob_failed = v.nothing_valid && c.now > v.bob_late;
            if c.ready_required {
                // Bob has no claim without `ready`, so the refund stays
                // admissible however late it lands. Once it is too late for
                // `ready`, nothing else can happen: A4, at any time.
                return if bob_failed || c.now >= last_ready {
                    refund(None)
                } else {
                    let until = if v.nothing_valid { (v.bob_late + 1).min(last_ready) } else { last_ready };
                    wait(until, "waiting for XMR lock confirmations")
                };
            }
            if c.now >= c.t1 {
                return refund(None); // A7
            }
            if c.now >= c.t0 {
                // A6: Bob's exclusive window. If XMR was never verified this is
                // the liveness failure described in §11.
                return wait(
                    c.t1,
                    if v.confirmed {
                        "t0 passed; waiting for Bob's claim"
                    } else {
                        "t0 passed without verified XMR; refund possible only after t1"
                    },
                );
            }
            if v.confirmed {
                return wait(c.t0, "XMR verified close to t0; Bob may claim from t0");
            }
            let close_to_t0 = c.t0 - margins.refund;
            if bob_failed || c.now >= close_to_t0 {
                // A4 or A5. S2: a refund signed later could land after t0.
                let sign_before = c.t0 - margins.refund / 2;
                return if c.now < sign_before {
                    refund(Some(sign_before))
                } else {
                    wait(c.t1, "too close to t0 to refund safely; refund after t1")
                };
            }
            wait(if v.nothing_valid { v.bob_late + 1 } else { close_to_t0 }, "waiting for XMR lock confirmations")
        }
    }
}

/// What Bob, who has sent his XMR lock, sees of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BobView {
    /// A qualifying lock is visible at any depth, the pool included.
    pub seen: bool,
    /// It has the `N` confirmations of the terms.
    pub confirmed: bool,
    pub xmr_unavailable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BobStep {
    /// Reveal `s_B`, never signing at or after `sign_before` (S2).
    Claim {
        sign_before: i64,
    },
    Wait {
        until: Option<i64>,
        reason: &'static str,
    },
}

/// Bob's step in a live phase, once his XMR is locked.
pub fn bob_step(c: &Clock, v: &BobView, margins: &Margins) -> BobStep {
    let wait = |until: i64, reason| BobStep::Wait { until: Some(until), reason };
    let sign_before = c.t1 - margins.claim;
    match c.phase {
        EscrowPhase::Claimed | EscrowPhase::Refunded => {
            return BobStep::Wait { until: None, reason: "the escrow has ended" }
        }
        EscrowPhase::Locked if c.ready_required => {
            return if c.now < c.t0 {
                wait(c.t0, "XMR locked; waiting for Alice's ready")
            } else {
                BobStep::Wait { until: None, reason: "no ready before t0; waiting for Alice's refund" }
            }
        }
        _ if c.now >= sign_before => {
            // B7: a claim signed now could land late and publish s_B after t1.
            return wait(c.t1, "claim window missed; waiting for Alice's refund");
        }
        EscrowPhase::Locked if c.now < c.t0 => return wait(c.t0, "XMR locked; waiting for ready or t0"),
        EscrowPhase::Locked | EscrowPhase::Ready => {}
    }
    // Honest-Bob guard (B6). After `ready`, Alice has verified our lock at
    // depth N; seeing it is enough. Without `ready`, we claim at `t0` only
    // once the lock has N confirmations ourselves: a lock still in the pool
    // could be dropped, leaving us with both assets and an honest maker accused.
    let ours = if c.phase == EscrowPhase::Ready { v.seen } else { v.confirmed };
    if ours {
        BobStep::Claim { sign_before }
    } else if v.xmr_unavailable {
        wait(sign_before, "Monero unavailable; cannot check our lock")
    } else {
        wait(sign_before, "waiting for our XMR lock to confirm before claiming")
    }
}

/// The admissibility table on a [`Clock`] (§6.3), for checks of the steps.
impl Clock {
    pub fn at(self, now: i64) -> Self {
        Self { now, ..self }
    }

    pub fn can_claim(&self) -> bool {
        can_claim(self.phase, self.ready_required, self.now, self.t0, self.t1)
    }

    pub fn can_refund(&self) -> bool {
        can_refund(self.phase, self.ready_required, self.now, self.t0, self.t1)
    }
}
