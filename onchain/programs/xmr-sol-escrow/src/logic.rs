//! Pure state-transition rules (PROTOCOL.md §6.3, §6.5).
//!
//! This module has no Anchor or Solana dependencies so that it can be checked
//! exhaustively (unit tests, property tests, Kani) and mirrored byte-for-byte
//! by off-chain clients. Every instruction handler consults these functions
//! and nothing else to decide admissibility.

/// Escrow lifecycle state. Discriminants are part of the account layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Locked = 0,
    Ready = 1,
    Claimed = 2,
    Refunded = 3,
}

/// `ready` is admissible only from `Locked`, strictly before `t0`.
pub fn can_ready(phase: Phase, now: i64, t0: i64) -> bool {
    phase == Phase::Locked && now < t0
}

/// `t1` once `ready` lands at `now` (§6.3): the recipient keeps a claim window
/// as long as the negotiated one (`t1 − t0`), starting at `ready` instead of at
/// `t0`, and never longer than the original `t1`. Without it, an early `ready`
/// would leave the recipient a free option until the original `t1`, with the
/// depositor's funds locked meanwhile.
pub fn t1_after_ready(now: i64, t0: i64, t1: i64) -> i64 {
    t1.min(now.saturating_add(t1.saturating_sub(t0)))
}

/// `claim` is admissible in `Ready` before `t1`. In `Locked` it is admissible
/// during `[t0, t1)`, unless the swap requires the depositor's `ready`.
pub fn can_claim(phase: Phase, ready_required: bool, now: i64, t0: i64, t1: i64) -> bool {
    match phase {
        Phase::Locked => !ready_required && now >= t0 && now < t1,
        Phase::Ready => now < t1,
        Phase::Claimed | Phase::Refunded => false,
    }
}

/// `refund` is admissible in `Ready` from `t1` on. In `Locked` it is
/// admissible before `t0` and from `t1` on, or at any time when the swap
/// requires `ready`: the recipient then has no claim to protect.
pub fn can_refund(phase: Phase, ready_required: bool, now: i64, t0: i64, t1: i64) -> bool {
    match phase {
        Phase::Locked => ready_required || now < t0 || now >= t1,
        Phase::Ready => now >= t1,
        Phase::Claimed | Phase::Refunded => false,
    }
}

/// Who receives the escrowed funds once the swap reached a terminal phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Beneficiary {
    Recipient,
    Depositor,
}

pub fn beneficiary(phase: Phase) -> Option<Beneficiary> {
    match phase {
        Phase::Claimed => Some(Beneficiary::Recipient),
        Phase::Refunded => Some(Beneficiary::Depositor),
        Phase::Locked | Phase::Ready => None,
    }
}

/// Party that needs the revealed secret (and may therefore close early):
/// the depositor reads the claim secret, the recipient reads the refund secret.
pub fn secret_consumer(phase: Phase) -> Option<Beneficiary> {
    match phase {
        Phase::Claimed => Some(Beneficiary::Depositor),
        Phase::Refunded => Some(Beneficiary::Recipient),
        Phase::Locked | Phase::Ready => None,
    }
}

/// Sanity bounds on deadlines enforced at `lock` (§6.4 item 2).
pub fn timelocks_valid(now: i64, t0: i64, t1: i64, min_lead: i64, min_window: i64, max_life: i64) -> bool {
    let (Some(earliest_t0), Some(earliest_t1), Some(latest_t1)) =
        (now.checked_add(min_lead), t0.checked_add(min_window), now.checked_add(max_life))
    else {
        return false;
    };
    t0 >= earliest_t0 && t1 >= earliest_t1 && t1 <= latest_t1
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHASES: [Phase; 4] = [Phase::Locked, Phase::Ready, Phase::Claimed, Phase::Refunded];

    #[test]
    fn ready_keeps_the_claim_window_but_never_extends_t1() {
        let (t0, t1) = (10_000i64, 13_000i64);
        // Early ready: the window starts at ready.
        assert_eq!(t1_after_ready(1_000, t0, t1), 4_000);
        // `ready` is only admissible before t0, so the window always ends before t1.
        assert_eq!(t1_after_ready(t0 - 1, t0, t1), t1 - 1);
        // Never past the original t1, whatever the input.
        assert_eq!(t1_after_ready(t0 + 5, t0, t1), t1);
        for now in [i64::MIN, 0, t0 - 1] {
            let t = t1_after_ready(now, t0, t1);
            assert!(t <= t1);
            assert!(t >= now.saturating_add(t1 - t0) || t == t1);
        }
    }

    /// I2: claim and refund are never simultaneously admissible.
    /// Checked exhaustively around every boundary.
    #[test]
    fn claim_and_refund_are_disjoint() {
        let (t0, t1) = (1_000i64, 2_000i64);
        for phase in PHASES {
            for now in (t0 - 3..=t0 + 3).chain(t1 - 3..=t1 + 3).chain([i64::MIN, 0, i64::MAX]) {
                for rr in [false, true] {
                    assert!(
                        !(can_claim(phase, rr, now, t0, t1) && can_refund(phase, rr, now, t0, t1)),
                        "overlap at {phase:?} ready_required={rr} now={now}"
                    );
                }
            }
        }
    }

    /// The exact tables of PROTOCOL.md §6.3, with and without `ready_required`.
    #[test]
    fn admissibility_table() {
        let (t0, t1) = (100, 200);
        let claim = |p, rr, now| can_claim(p, rr, now, t0, t1);
        let refund = |p, rr, now| can_refund(p, rr, now, t0, t1);
        // Locked, classic: refund, claim, refund.
        for (now, claims) in [(99, false), (100, true), (199, true), (200, false)] {
            assert_eq!((claim(Phase::Locked, false, now), refund(Phase::Locked, false, now)), (claims, !claims));
        }
        // Locked, ready required: refund at any time, claim never.
        for now in [i64::MIN, 0, 99, 100, 199, 200, i64::MAX] {
            assert!(refund(Phase::Locked, true, now) && !claim(Phase::Locked, true, now), "now={now}");
        }
        for rr in [false, true] {
            // Ready: the flag changes nothing.
            for (now, claims) in [(0, true), (199, true), (200, false)] {
                assert_eq!((claim(Phase::Ready, rr, now), refund(Phase::Ready, rr, now)), (claims, !claims));
            }
            // Terminal phases
            for p in [Phase::Claimed, Phase::Refunded] {
                for now in [0, 100, 200, 300] {
                    assert!(!claim(p, rr, now) && !refund(p, rr, now) && !can_ready(p, now, t0));
                }
            }
        }
        // Ready only from Locked before t0
        assert!(can_ready(Phase::Locked, 99, t0));
        assert!(!can_ready(Phase::Locked, 100, t0));
        assert!(!can_ready(Phase::Ready, 0, t0));
    }

    /// Liveness of the table: in Locked/Ready, at every instant exactly one of
    /// claim/refund is admissible, so funds can never be stuck by the rules.
    #[test]
    fn exactly_one_exit_in_live_phases() {
        let (t0, t1) = (100, 200);
        for phase in [Phase::Locked, Phase::Ready] {
            for rr in [false, true] {
                for now in 0..300 {
                    let c = can_claim(phase, rr, now, t0, t1);
                    let r = can_refund(phase, rr, now, t0, t1);
                    assert!(c ^ r, "{phase:?} ready_required={rr} at {now}: claim={c} refund={r}");
                }
            }
        }
    }

    #[test]
    fn timelock_bounds() {
        let now = 1_000;
        assert!(timelocks_valid(now, now + 600, now + 1200, 600, 600, 86_400));
        assert!(!timelocks_valid(now, now + 599, now + 1200, 600, 600, 86_400));
        assert!(!timelocks_valid(now, now + 600, now + 1199, 600, 600, 86_400));
        assert!(!timelocks_valid(now, now + 600, now + 86_401, 600, 600, 86_400));
        assert!(!timelocks_valid(i64::MAX - 10, i64::MAX, i64::MAX, 600, 600, 86_400));
    }

    #[test]
    fn beneficiaries() {
        assert_eq!(beneficiary(Phase::Claimed), Some(Beneficiary::Recipient));
        assert_eq!(beneficiary(Phase::Refunded), Some(Beneficiary::Depositor));
        assert_eq!(secret_consumer(Phase::Claimed), Some(Beneficiary::Depositor));
        assert_eq!(secret_consumer(Phase::Refunded), Some(Beneficiary::Recipient));
        assert_eq!(beneficiary(Phase::Locked), None);
        assert_eq!(beneficiary(Phase::Ready), None);
    }
}
