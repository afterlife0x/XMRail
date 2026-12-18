//! Alice's decision table (PROTOCOL.md §8.1).
//!
//! `decide` is pure: given persistent state and a fresh observation it returns
//! the single next action. The driver persists any intent before executing it
//! (write-ahead) and re-evaluates after every chain update.

use serde::{Deserialize, Serialize};

use crate::{
    escrow::EscrowPhase,
    fraud::MakerCommitment,
    keys::SecretKey,
    machine::{EscrowMemory, Observation, Outcome, SweepKeys},
    memo::MEMO_LEN,
    policy::{
        lock_deadline, privacy_delay, xmr_lock_deadline, Margins, Privacy, EXTRA_CONFIRMATIONS_MAX,
        EXTRA_CONFIRMATIONS_RESERVE, FEE_RELAY_MARGIN, SCAN_LATENCY, SWEEP_DELAY_MAX,
    },
    recovery::Restored,
    setup::{JointKeys, OwnKeys, PeerKeys},
    terms::SwapTerms,
    timing::{alice_step, AliceStep, AliceView, Clock},
    xmr::{evaluate_lock, fee_status, LockStatus, DUST_SWEEP_MIN},
};

/// Persistent state of Alice's side of one swap. Contains secrets: store
/// encrypted at rest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AliceState {
    pub terms: SwapTerms,
    pub keys: OwnKeys,
    pub peer: Option<PeerKeys>,
    #[serde(default, with = "crate::setup_memo_serde")]
    pub depositor_memo: Option<[u8; MEMO_LEN]>,
    #[serde(default, with = "crate::setup_memo_serde")]
    pub recipient_memo: Option<[u8; MEMO_LEN]>,
    /// The maker's signed lock commitment, when Bob is a maker (§15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<MakerCommitment>,
    /// Speed or timing privacy, the taker's choice (§12.1, PRIV-2).
    #[serde(default)]
    pub privacy: Privacy,
    /// Set when rebuilt from the seed (§14.3); `terms` are then placeholders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored: Option<Restored>,
    #[serde(default)]
    pub progress: AliceProgress,
}

/// Facts recorded by the driver (write-ahead).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliceProgress {
    /// The signed transaction (hex) with which Bob pays the upfront fee, as he
    /// handed it in (§8.1). She sends it until she sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_transaction: Option<String>,
    /// A Monero node refused it: it is invalid, or its inputs were spent.
    #[serde(default)]
    pub fee_refused: bool,
    /// The lock transaction was submitted at least once.
    pub lock_submitted: bool,
    /// Set once the sweep after a claim is final: its transactions are
    /// `SWEEP_CONFIRMATIONS` deep and nothing worth sweeping is left (§7.2).
    /// Holds the last sweep's txid.
    pub xmr_swept: Option<String>,
    /// This swap's own payout subaddress in our wallet, chosen before the
    /// first sweep so that every sweep of the swap pays it (PRIV-12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmr_payout: Option<crate::monero::Address>,
    /// What the user wants paid straight from the joint output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<crate::xmr::Payment>,
    /// On-chain time at which the lock was signed (S1 bounds its landing).
    #[serde(default)]
    pub lock_submitted_at: Option<i64>,
    /// The escrow account was closed by us.
    pub closed: bool,
    /// On-chain time at which `ready` was last signed. While it may still
    /// land, a refund is never signed: if `ready` landed first, the refund
    /// would fail in public and reveal `s_A` (§8.3, S5).
    #[serde(default)]
    pub ready_submitted_at: Option<i64>,
    /// On-chain time at which a refund was last signed. While it may still
    /// land, `ready` is never sent (the same race, the other way round).
    #[serde(default)]
    pub refund_submitted_at: Option<i64>,
    /// Terminal phase and revealed secret, once observed.
    #[serde(default)]
    pub escrow: EscrowMemory,
    pub outcome: Option<Outcome>,
}

impl AliceState {
    /// The swap id (`D`): the escrow's PDA seed and the key-derivation input.
    pub fn swap_id(&self) -> [u8; 32] {
        self.restored.as_ref().map_or_else(|| self.terms.digest(), |r| r.swap_id)
    }

    /// Records durable facts from an observation. Call before `decide`.
    pub fn absorb(&mut self, obs: &Observation) {
        self.progress.escrow.absorb(obs);
        if let (None, Some(reveal), Some(peer)) = (&obs.escrow, &obs.closed_reveal, &self.peer) {
            let own = self.keys.spend_public();
            let point = if reveal.phase == EscrowPhase::Claimed { &peer.spend_public } else { &own };
            self.progress.escrow.absorb_reveal(reveal, point);
        }
    }
}

#[derive(Clone, Debug)]
pub enum AliceAction {
    /// The upfront fee that Bob handed in is not in sight: send it, again
    /// after a restart, while Bob may send it too. If a node refuses it,
    /// nothing was committed, and the funds kept for the swap are free at once
    /// (`fee_refused`).
    SendFee {
        transaction: String,
    },
    /// Waiting for Bob's `KeySetup` (M6).
    AwaitPeerKeys,
    /// Create the escrow with these absolute deadlines, paying the terms'
    /// gas top-up in the same transaction (A1).
    Lock {
        t0: i64,
        t1: i64,
    },
    /// XMR verified: call `ready`.
    Ready,
    /// Reveal `s_A` via `refund`, never signing it at or after `sign_before`
    /// (S2).
    Refund {
        secret: SecretKey,
        sign_before: Option<i64>,
    },
    /// Pay out the terminal state (permissionless).
    Settle,
    /// Sweep the joint XMR with the full key.
    SweepXmr(SweepKeys),
    /// Reclaim the escrow rent (allowed after claim + settle).
    Close,
    Wait {
        until: Option<i64>,
        reason: &'static str,
    },
    Done(Outcome),
    /// Invariant violated; requires operator attention. Never auto-resolved.
    Alert(String),
}

pub fn decide(state: &AliceState, obs: &Observation, margins: &Margins) -> AliceAction {
    use AliceAction::*;
    match state.progress.outcome {
        // Re-evaluated: Bob may still pay after being reported.
        Some(Outcome::Defrauded) | None => {}
        Some(outcome) => return Done(outcome),
    }
    if !obs.is_plausible() {
        return Alert("implausible times from the Solana RPCs: not acting on them".into());
    }
    let Some(peer) = &state.peer else { return AwaitPeerKeys };
    let joint = match JointKeys::combine(&state.keys, peer) {
        Ok(j) => j,
        Err(e) => return Alert(format!("joint keys invalid: {e}")),
    };
    let terms = &state.terms;
    let now = obs.now;

    let sweep = |s_b: &SecretKey| match JointKeys::full_spend_key(&state.keys.spend, s_b) {
        Ok(spend) => SweepXmr(SweepKeys { spend, view: joint.view.clone(), restore_height: terms.xmr_restore_height }),
        Err(err) => Alert(format!("cannot rebuild joint spend key: {err}")),
    };

    let lock = evaluate_lock(&obs.xmr_outputs, terms.xmr_amount, u64::from(terms.xmr_confirmations));
    // PRIV-2: this swap's privacy delays, the same on every evaluation.
    let swap_id = state.swap_id();
    let extra_confirmations =
        |action: &[u8]| privacy_delay(&state.keys.spend, &swap_id, action, EXTRA_CONFIRMATIONS_MAX + 1, state.privacy);
    let sweep_at = |revealed_at: i64| {
        revealed_at + privacy_delay(&state.keys.spend, &swap_id, b"sweep", SWEEP_DELAY_MAX as u64, state.privacy) as i64
    };

    // A9/A11: after a claim, sweep whatever Bob delivered. A claim without
    // the full amount is fraud (§15); a shortfall is still swept.
    let delivered = lock.is_seen_valid();
    let claim_outcome = if delivered { Outcome::Swapped } else { Outcome::Defrauded };
    // The outcome of a claim rests on what Bob delivered: never settle it
    // while Monero cannot be observed, or a short outage reads as fraud.
    let claimed_done = || {
        if obs.xmr_unavailable {
            Wait { until: None, reason: "claimed: Monero unavailable, outcome not settled yet" }
        } else {
            Done(claim_outcome)
        }
    };
    let after_claim = |s_b: &SecretKey, revealed_at: i64| -> Option<AliceAction> {
        if state.progress.xmr_swept.is_some() {
            return None;
        }
        if obs.xmr_unavailable {
            // Never conclude fraud (or anything else) from a Monero outage.
            return Some(Wait { until: None, reason: "claimed: Monero unavailable, waiting to check Bob's XMR" });
        }
        if delivered {
            // PRIV-2: a sweep right after the public claim points at its block.
            if now < sweep_at(revealed_at) {
                return Some(Wait { until: Some(sweep_at(revealed_at)), reason: "privacy delay before the sweep" });
            }
            return Some(sweep(s_b));
        }
        // Not delivered: the verdict comes first, so dust or a sweep that
        // cannot pay its fee never holds back the fraud report (§15). What
        // did arrive is swept on a later pass: a Defrauded swap is
        // re-evaluated, and a late full payment still turns it into Swapped.
        let give_up = revealed_at + SCAN_LATENCY;
        if now < give_up {
            return Some(Wait { until: Some(give_up), reason: "claimed: waiting for Bob's XMR to show up" });
        }
        let arrived: u64 = obs
            .xmr_outputs
            .iter()
            .filter(|o| o.confirmations > 0 && o.unlock_time == 0)
            .fold(0, |sum, o| sum.saturating_add(o.amount));
        (state.progress.outcome == Some(Outcome::Defrauded) && arrived >= DUST_SWEEP_MIN).then(|| sweep(s_b))
    };

    let Some(e) = &obs.escrow else {
        // The account only disappears after settlement, so a remembered (or
        // recovered, R7) terminal phase fully determines the outcome.
        let memory = &state.progress.escrow;
        if let Some(Err(m)) = obs.closed_reveal.as_ref().map(|r| memory.check_closed(r)) {
            return Alert(m);
        }
        match (memory.terminal, &memory.revealed) {
            (Some(EscrowPhase::Claimed), Some(s_b)) => {
                return after_claim(s_b, memory.revealed_at.unwrap_or(0)).unwrap_or_else(claimed_done)
            }
            (Some(EscrowPhase::Claimed), None) => return claimed_done(),
            (Some(EscrowPhase::Refunded), _) => return Done(Outcome::Refunded),
            _ => {}
        }
        if state.progress.lock_submitted {
            match state.progress.lock_submitted_at {
                // Provably dropped (recent blockhash expired): a retry is safe,
                // and a duplicate could not land anyway (the PDA exists once).
                Some(at) if now >= at + terms.chain.params().landing_window => {}
                Some(at) => {
                    return Wait {
                        until: Some(at + terms.chain.params().landing_window),
                        reason: "lock submitted, waiting for it to land",
                    }
                }
                None => return Wait { until: None, reason: "lock submitted, waiting for it to land" },
            }
        }
        let deadline = lock_deadline(terms);
        if now >= deadline {
            return Done(Outcome::Aborted); // A2
        }
        if terms.upfront_fee_xmr > 0 {
            // A1: nothing is committed before Bob's upfront fee has the
            // confirmations of the terms (§8.1).
            if obs.xmr_unavailable {
                return Wait { until: None, reason: "Monero unavailable; cannot check the upfront fee" };
            }
            let required = u64::from(terms.upfront_fee_confirmations.max(1));
            let fee = fee_status(&obs.fee_outputs, terms.upfront_fee_xmr, required);
            if !fee.confirmed {
                // Bob relays the fee only before `expires_at − FEE_RELAY_MARGIN`:
                // nothing in sight, pool included, shortly after expiry means
                // he never paid (A2).
                let give_up = terms.expires_at + SCAN_LATENCY;
                if !fee.seen && (now >= give_up || state.progress.fee_refused) {
                    return Done(Outcome::Aborted);
                }
                // Never later than Bob would: he gives the fee up at
                // `expires_at`, and one sent after that would be lost.
                if let (false, Some(tx)) = (fee.seen, &state.progress.fee_transaction) {
                    if now < terms.expires_at - FEE_RELAY_MARGIN {
                        return SendFee { transaction: tx.clone() };
                    }
                }
                let until = if fee.seen { deadline } else { give_up };
                return Wait { until: Some(until), reason: "waiting for the upfront fee to confirm" };
            }
            // PRIV-2: a lock right at the fee's last needed confirmation points
            // at the fee's block. A few more blocks, while time allows.
            let extra = extra_confirmations(b"lock");
            let stop_waiting = deadline - EXTRA_CONFIRMATIONS_RESERVE;
            let deeper = fee_status(&obs.fee_outputs, terms.upfront_fee_xmr, required + extra);
            if now < stop_waiting && !deeper.confirmed {
                return Wait { until: Some(stop_waiting), reason: "privacy delay: a few more fee confirmations" };
            }
        }
        let t0 = now + i64::from(terms.t0_delay);
        return Lock { t0, t1: t0 + i64::from(terms.t1_delay) };
    };

    if let Err(m) = state.progress.escrow.check(e) {
        return Alert(m);
    }
    // Our own escrow must reflect the agreed keys (defence against client bugs).
    if e.refund_point != state.keys.spend_public().to_bytes() || e.claim_point != peer.spend_public.to_bytes() {
        return Alert("escrow points do not match the exchanged keys".into());
    }
    // She set the rule herself at `lock`. The decisions follow the escrow's
    // own flag, which is what the program enforces.
    if e.ready_required != terms.ready_required {
        return Alert("escrow rule on `ready` does not match the agreed terms".into());
    }

    match e.phase {
        EscrowPhase::Claimed => {
            let Some(s_b) = e.revealed_secret() else {
                return Alert("escrow is Claimed but the stored secret does not open the claim point".into());
            };
            if let Some(action) = after_claim(&s_b, e.revealed_at) {
                return action;
            }
            if !e.settled {
                return Settle;
            }
            if state.progress.closed {
                return claimed_done();
            }
            Close
        }
        EscrowPhase::Refunded => {
            // A10
            if !e.settled {
                Settle
            } else {
                Done(Outcome::Refunded)
            }
        }
        EscrowPhase::Locked | EscrowPhase::Ready => {
            let landing = terms.chain.params().landing_window;
            // A transaction signed at `at` may land until `at + landing` (S1, R3).
            let lands_until = |at: Option<i64>| at.map(|a| a + landing).filter(|until| now < *until);
            // PRIV-2: `ready` right at the N-th confirmation points at Bob's
            // lock block.
            let deeper = u64::from(terms.xmr_confirmations) + extra_confirmations(b"ready");
            let view = AliceView {
                confirmed: lock.is_confirmed(),
                deep_enough: evaluate_lock(&obs.xmr_outputs, terms.xmr_amount, deeper).is_confirmed(),
                // Absence is evidence only when Monero was actually observed.
                nothing_valid: !obs.xmr_unavailable && matches!(lock, LockStatus::NotSeen | LockStatus::Invalid { .. }),
                // Bob's deadline to send, plus time for his transaction to show up.
                bob_late: xmr_lock_deadline(e.created_at, e.t0, terms, margins) + SCAN_LATENCY,
                ready_lands_until: lands_until(state.progress.ready_submitted_at),
                refund_lands_until: lands_until(state.progress.refund_submitted_at),
                extra_reserve: EXTRA_CONFIRMATIONS_RESERVE,
            };
            let clock = Clock { phase: e.phase, ready_required: e.ready_required, now, t0: e.t0, t1: e.t1 };
            match alice_step(&clock, &view, margins) {
                AliceStep::Ready => Ready,
                AliceStep::Refund { sign_before } => Refund { secret: state.keys.spend.clone(), sign_before },
                AliceStep::Wait { until, reason } => Wait { until, reason },
            }
        }
    }
}
