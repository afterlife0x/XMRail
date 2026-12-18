//! Bob's decision table (PROTOCOL.md §8.2).

use serde::{Deserialize, Serialize};

use crate::{
    escrow::{EscrowMismatch, EscrowPhase},
    fraud::MakerCommitment,
    keys::SecretKey,
    machine::{EscrowMemory, Observation, Outcome, SweepKeys},
    memo::MEMO_LEN,
    monero::Address,
    policy::{
        lock_deadline, privacy_delay, xmr_lock_deadline, Margins, Privacy, FEE_RELAY_MARGIN, LOST_SEND_WATCH,
        SWEEP_DELAY_MAX, XMR_LOCK_DELAY_MAX,
    },
    recovery::Restored,
    setup::{JointKeys, OwnKeys, PeerKeys},
    terms::SwapTerms,
    timing::{bob_step, BobStep, BobView, Clock},
    xmr::evaluate_lock,
};

pub use crate::xmr::PreparedXmr;

/// How long after Alice's lock deadline Bob keeps waiting for the escrow to
/// appear (Solana inclusion latency), in seconds.
pub const ESCROW_GRACE: i64 = 120;

/// Persistent state of Bob's side of one swap. Contains secrets.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BobState {
    pub terms: SwapTerms,
    pub keys: OwnKeys,
    pub peer: Option<PeerKeys>,
    /// The memo Bob sent in M6; the escrow must carry it verbatim (E8).
    #[serde(with = "crate::setup_memo_serde")]
    pub recipient_memo: Option<[u8; MEMO_LEN]>,
    /// Speed or timing privacy, the taker's choice (§12.1, PRIV-2).
    #[serde(default)]
    pub privacy: Privacy,
    /// Set when rebuilt from the seed (§14.3); `terms` are then placeholders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored: Option<Restored>,
    #[serde(default)]
    pub progress: BobProgress,
}

/// A message exactly as its author signed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPayload {
    pub payload: String,
    pub signature: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BobProgress {
    /// The maker's M7 acknowledgement when the maker is Alice: the swap is on
    /// its disk, its SOL is reserved, and it is sending Bob's upfront fee
    /// (§5.1). Bob relays the fee himself only once he holds it (RACE-14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_ack: Option<MakerCommitment>,
    /// The maker's signature on the terms (M4), when it is Alice. With a
    /// payment proof of the fee it shows a maker that took the fee and never
    /// locked (T27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_accept: Option<SignedPayload>,
    /// The signed upfront-fee transaction, persisted before it is handed to
    /// the maker (§8.1, R2): whoever relays it, and however often, it pays
    /// once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_prepared: Option<PreparedXmr>,
    /// The maker refused the prepared fee, or nobody relayed it and it is too
    /// late for it. It stays on record, so that no other is ever signed for
    /// this swap (R2).
    #[serde(default)]
    pub fee_given_up: bool,
    /// Txid of the upfront fee once relayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_txid: Option<String>,
    /// Write-ahead marker set *before* asking the wallet to send XMR.
    pub xmr_send_started: bool,
    /// The signed XMR lock transaction, persisted before it is relayed (R2).
    /// It is the only lock this swap ever sends: relaying it again cannot pay
    /// twice, and a second one could, whatever the wallet's node says about
    /// the first. With a fast upfront
    /// fee it is signed before the fee is paid (§8.1); it commits nothing
    /// until `xmr_send_started`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmr_lock_prepared: Option<PreparedXmr>,
    /// The prepared lock's inputs (key images), recorded before the wallet is
    /// told to set them aside, until it has released them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reserved_inputs: Vec<String>,
    /// The wallet confirmed that nothing else can spend those inputs.
    #[serde(default)]
    pub lock_set_aside: bool,
    /// Txid returned by the wallet after the lock was relayed.
    pub xmr_lock_txid: Option<String>,
    /// Set once the sweep back after a refund is final (see
    /// `AliceProgress::xmr_swept`).
    pub xmr_swept: Option<String>,
    /// This swap's own payout subaddress in our wallet, chosen before the
    /// first sweep so that every sweep of the swap pays it (PRIV-12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmr_payout: Option<crate::monero::Address>,
    /// Terminal phase and revealed secret, once observed.
    #[serde(default)]
    pub escrow: EscrowMemory,
    pub outcome: Option<Outcome>,
}

impl BobState {
    /// The swap id (`D`): the escrow's PDA seed and the key-derivation input.
    pub fn swap_id(&self) -> [u8; 32] {
        self.restored.as_ref().map_or_else(|| self.terms.digest(), |r| r.swap_id)
    }

    /// Records durable facts from an observation. Call before `decide`.
    pub fn absorb(&mut self, obs: &Observation) {
        self.progress.escrow.absorb(obs);
        if let (None, Some(reveal), Some(peer)) = (&obs.escrow, &obs.closed_reveal, &self.peer) {
            let own = self.keys.spend_public();
            let point = if reveal.phase == EscrowPhase::Claimed { &own } else { &peer.spend_public };
            self.progress.escrow.absorb_reveal(reveal, point);
        }
    }
}

#[derive(Clone, Debug)]
pub enum BobAction {
    AwaitPeerKeys,
    /// B0: the fee was signed and handed to the maker (§8.1), and is not known
    /// to be relayed. With `may_relay` the driver relays it, which is
    /// idempotent: the maker does the same. Without the maker's
    /// acknowledgement, or past the relay deadline, it only asks whether the
    /// fee went out: the maker may have sent it and then lost the connection.
    /// With `may_drop` it has not, and the swap is given up (`fee_given_up`).
    ReconcileFee {
        may_relay: bool,
        may_drop: bool,
    },
    /// Escrow verified (E1–E9 done by caller + E2–E8 here): send XMR.
    SendXmr {
        address: Address,
        amount: u64,
    },
    /// A send was started but not confirmed relayed. The driver re-relays the
    /// prepared transaction, which is idempotent, while `may_relay`. A lock
    /// sent later would wait in the joint address for Alice's refund, for as
    /// long as she stays away: then it only looks for the transaction, in the
    /// wallet, at the joint address and at the independent nodes. A node that
    /// answered with an error may still have broadcast it, so it is given up
    /// only with `may_drop`, long after the escrow was refunded.
    ReconcileXmrSend {
        may_relay: bool,
        may_drop: bool,
    },
    /// Reveal `s_B` via `claim`, never signing it at or after `sign_before`
    /// (S2).
    Claim {
        secret: SecretKey,
        sign_before: i64,
    },
    Settle,
    /// Sweep the XMR back after a refund.
    SweepXmr(SweepKeys),
    Wait {
        until: Option<i64>,
        reason: &'static str,
    },
    Done(Outcome),
    /// Never lock XMR into this escrow.
    Abort(String),
    Alert(String),
}

pub fn decide(state: &BobState, obs: &Observation, margins: &Margins) -> BobAction {
    use BobAction::*;
    if let Some(outcome) = state.progress.outcome {
        return Done(outcome);
    }
    if !obs.is_plausible() {
        return Alert("implausible times from the Solana RPCs: not acting on them".into());
    }
    let Some(peer) = &state.peer else { return AwaitPeerKeys };
    let Some(recipient_memo) = &state.recipient_memo else {
        return Alert("missing recipient memo".into());
    };
    let joint = match JointKeys::combine(&state.keys, peer) {
        Ok(j) => j,
        Err(e) => return Alert(format!("joint keys invalid: {e}")),
    };
    let terms = &state.terms;
    let now = obs.now;
    // A restored Bob cannot know whether he sent XMR except by looking at
    // the joint address; he never sends, and treats what he sees as his lock.
    let restored = state.restored.is_some();
    if restored && obs.xmr_unavailable && state.progress.outcome.is_none() {
        // A restored Bob learns whether he locked XMR only from the joint address.
        return Wait { until: None, reason: "restored: Monero unavailable, cannot tell whether XMR was locked" };
    }
    let seen_lock = restored && !obs.xmr_outputs.is_empty();
    let xmr_committed = state.progress.xmr_send_started || state.progress.xmr_lock_txid.is_some() || seen_lock;

    // Started, and not known to have gone out.
    let send_unresolved = state.progress.xmr_send_started && state.progress.xmr_lock_txid.is_none() && !seen_lock;
    let reconcile_send = |may_relay: bool, refunded_at: Option<i64>| ReconcileXmrSend {
        may_relay,
        may_drop: refunded_at.is_some_and(|at| now >= at + LOST_SEND_WATCH),
    };

    let sweep_back = |s_a: &SecretKey, revealed_at: i64| {
        // PRIV-2: a sweep right after the public refund points at its block.
        let bound = SWEEP_DELAY_MAX as u64;
        let at =
            revealed_at + privacy_delay(&state.keys.spend, &state.swap_id(), b"sweep", bound, state.privacy) as i64;
        if now < at {
            return Wait { until: Some(at), reason: "privacy delay before the sweep" };
        }
        match JointKeys::full_spend_key(&state.keys.spend, s_a) {
            Ok(spend) => {
                SweepXmr(SweepKeys { spend, view: joint.view.clone(), restore_height: terms.xmr_restore_height })
            }
            Err(err) => Alert(format!("cannot rebuild joint spend key: {err}")),
        }
    };

    let Some(e) = &obs.escrow else {
        if let Some(Err(m)) = obs.closed_reveal.as_ref().map(|r| state.progress.escrow.check_closed(r)) {
            return Alert(m);
        }
        // Closing requires settlement and terminal phases are absorbing.
        match (state.progress.escrow.terminal, &state.progress.escrow.revealed) {
            (Some(EscrowPhase::Claimed), _) => return Done(Outcome::Swapped),
            (Some(EscrowPhase::Refunded), _) if send_unresolved => {
                return reconcile_send(false, state.progress.escrow.revealed_at)
            }
            (Some(EscrowPhase::Refunded), Some(s_a)) if xmr_committed && state.progress.xmr_swept.is_none() => {
                return sweep_back(s_a, state.progress.escrow.revealed_at.unwrap_or(0))
            }
            (Some(EscrowPhase::Refunded), _) => {
                return Done(if xmr_committed { Outcome::Refunded } else { Outcome::Aborted })
            }
            _ => {}
        }
        if xmr_committed {
            return Alert("XMR was locked but the escrow account is not visible".into());
        }
        if !restored && terms.upfront_fee_xmr > 0 && state.progress.fee_txid.is_none() {
            // B0: the fee goes first; Alice commits nothing before it is final.
            // It is signed and handed to the maker during setup (§8.1). One
            // that was never signed, or was refused, is not signed later.
            if state.progress.fee_given_up || state.progress.fee_prepared.is_none() {
                return Done(Outcome::Aborted);
            }
            return ReconcileFee {
                may_relay: state.progress.setup_ack.is_some() && now < terms.expires_at - FEE_RELAY_MARGIN,
                may_drop: now >= terms.expires_at,
            };
        }
        // B1/B2. If the fee was paid and no escrow comes, the maker kept it (T27).
        let give_up = lock_deadline(terms) + ESCROW_GRACE;
        return if now < give_up {
            Wait { until: Some(give_up), reason: "waiting for Alice's escrow" }
        } else {
            Done(Outcome::Aborted)
        };
    };

    if let Err(m) = state.progress.escrow.check(e) {
        return Alert(m);
    }
    if !xmr_committed && restored {
        return match e.phase {
            EscrowPhase::Locked | EscrowPhase::Ready => Wait {
                until: Some(e.t1),
                reason: "restored: no XMR lock seen, so none is sent; waiting for the escrow to end",
            },
            EscrowPhase::Refunded => Done(Outcome::Aborted),
            EscrowPhase::Claimed => Alert("escrow claimed although Bob never revealed s_B".into()),
        };
    }
    if !xmr_committed {
        if e.phase == EscrowPhase::Ready {
            // Honest Alice sends `ready` only after verifying our lock, and
            // `ready` has already moved `t1` forward: never lock into it.
            return Abort("escrow is already Ready although we never locked XMR".into());
        }
        if let Err(m) = e.check_against_terms(terms, &peer.spend_public, &state.keys.spend_public(), recipient_memo) {
            return abort_mismatch(m); // B3
        }
        return match e.phase {
            EscrowPhase::Locked | EscrowPhase::Ready => {
                let deadline = xmr_lock_deadline(e.created_at, e.t0, terms, margins);
                if now > deadline {
                    return Abort("XMR lock deadline passed".into()); // B5
                }
                // PRIV-2: a lock right after the public escrow points at its
                // block. A delay within the first half of our time to send.
                let bound = XMR_LOCK_DELAY_MAX.min((deadline - e.created_at) / 2).max(0) as u64;
                let send_at = e.created_at
                    + privacy_delay(&state.keys.spend, &state.swap_id(), b"xmr-lock", bound, state.privacy) as i64;
                if now < send_at {
                    return Wait { until: Some(send_at), reason: "privacy delay before the XMR lock" };
                }
                SendXmr { address: joint.address(terms.monero_network), amount: terms.xmr_amount }
                // B4
            }
            EscrowPhase::Refunded => Done(Outcome::Aborted),
            EscrowPhase::Claimed => Alert("escrow claimed although Bob never revealed s_B".into()),
        };
    }

    if send_unresolved {
        let deadline = xmr_lock_deadline(e.created_at, e.t0, terms, margins);
        let may_relay = e.phase == EscrowPhase::Locked && now <= deadline;
        return reconcile_send(may_relay, (e.phase == EscrowPhase::Refunded).then_some(e.revealed_at));
    }

    match e.phase {
        EscrowPhase::Locked | EscrowPhase::Ready => {
            let lock = |n| evaluate_lock(&obs.xmr_outputs, terms.xmr_amount, n);
            let view = BobView {
                seen: lock(0).is_seen_valid(),
                confirmed: lock(u64::from(terms.xmr_confirmations)).is_confirmed(),
                xmr_unavailable: obs.xmr_unavailable,
            };
            let clock = Clock { phase: e.phase, ready_required: e.ready_required, now, t0: e.t0, t1: e.t1 };
            match bob_step(&clock, &view, margins) {
                BobStep::Claim { sign_before } => Claim { secret: state.keys.spend.clone(), sign_before }, // B6
                BobStep::Wait { until, reason } => Wait { until, reason },
            }
        }
        EscrowPhase::Claimed => {
            if e.settled {
                Done(Outcome::Swapped)
            } else {
                Settle // B8
            }
        }
        EscrowPhase::Refunded => {
            if state.progress.xmr_swept.is_some() {
                return Done(Outcome::Refunded);
            }
            // B9
            let Some(s_a) = e.revealed_secret() else {
                return Alert("escrow is Refunded but the stored secret does not open the refund point".into());
            };
            sweep_back(&s_a, e.revealed_at)
        }
    }
}

fn abort_mismatch(m: EscrowMismatch) -> BobAction {
    BobAction::Abort(format!("escrow does not match the agreed terms: {m}"))
}
