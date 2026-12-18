//! Types shared by the Alice and Bob decision tables (PROTOCOL.md §8).

use serde::{Deserialize, Serialize};

use crate::{
    escrow::{EscrowPhase, EscrowView},
    keys::{PublicKey, SecretKey},
    xmr::XmrOutput,
};

/// Everything a party observes before deciding. `now` MUST be the Solana
/// on-chain clock (Clock sysvar of a recent slot), never local time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub now: i64,
    /// `None` if the escrow account does not exist (yet, or any more).
    pub escrow: Option<EscrowView>,
    /// Outputs seen by the joint view-only wallet.
    pub xmr_outputs: Vec<XmrOutput>,
    /// When the swap is closed: its claim or refund, from the `ClosedSwap`
    /// record left at the escrow address (R7). An account can only be closed
    /// after one of them, and the record is permanent.
    #[serde(default)]
    pub closed_reveal: Option<Reveal>,
    /// Alice only: transfers received at the terms' `upfront_fee_address`.
    #[serde(default)]
    pub fee_outputs: Vec<XmrOutput>,
    /// The Monero side could not be observed this time (node down, timeout).
    /// `xmr_outputs` and `fee_outputs` are then empty and mean nothing:
    /// no decision may rest on the absence of a Monero transfer. Solana-side
    /// decisions (refunds, settlement) go on regardless.
    #[serde(default)]
    pub xmr_unavailable: bool,
}

/// Earliest and latest times a decision accepts: 2020-01-01 and 2100-01-01.
/// Real clocks and escrows lie far inside. Values outside come only from
/// faulty or lying RPCs, and deadline arithmetic on them could overflow.
pub const TIME_MIN: i64 = 1_577_836_800;
pub const TIME_MAX: i64 = 4_102_444_800;

impl Observation {
    /// Whether every time in the observation is plausible. The decision
    /// tables act only on plausible observations (CLI-17).
    pub fn is_plausible(&self) -> bool {
        let ok = |t: i64| (TIME_MIN..=TIME_MAX).contains(&t);
        ok(self.now)
            && self
                .escrow
                .as_ref()
                .is_none_or(|e| ok(e.t0) && ok(e.t1) && ok(e.created_at) && (e.revealed_at == 0 || ok(e.revealed_at)))
            && self.closed_reveal.as_ref().is_none_or(|r| ok(r.at))
    }
}

/// A claim or refund read from a closed swap's record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reveal {
    /// `Claimed` or `Refunded`.
    pub phase: EscrowPhase,
    pub secret: [u8; 32],
    /// Block time of the revealing transaction.
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Assets were exchanged.
    Swapped,
    /// Each party got its own asset back.
    Refunded,
    /// Nothing was locked by this party (or it was returned before exchange).
    Aborted,
    /// The counterparty claimed our asset without delivering its own in
    /// full; whatever it did deliver was swept. A fraud proof is available
    /// (§15). Re-evaluated on resume, in case it pays late.
    Defrauded,
}

/// Inputs for sweeping the joint Monero output.
#[derive(Clone, Debug)]
pub struct SweepKeys {
    pub spend: SecretKey,
    pub view: SecretKey,
    pub restore_height: u64,
}

/// What a party has durably learned from the escrow. Recorded by `absorb`
/// so that decisions stay correct after the account is closed (closing is
/// only possible once settled, and terminal phases are absorbing).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowMemory {
    pub terminal: Option<EscrowPhase>,
    pub revealed: Option<SecretKey>,
    pub settled: bool,
    #[serde(default)]
    pub revealed_at: Option<i64>,
    /// The escrow as first seen at our address.
    #[serde(default)]
    pub identity: Option<EscrowIdentity>,
}

/// The fields of an escrow that never change after `lock` (I5; `t1` is left
/// out because `ready` moves it). An address hosts one swap ever (I9), so
/// a different identity at the same address can only come from a faulty RPC
/// or program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowIdentity {
    pub created_at: i64,
    pub t0: i64,
    pub ready_required: bool,
    pub amount: u64,
    pub mint: crate::terms::SolPubkey,
    pub refund_point: [u8; 32],
    pub claim_point: [u8; 32],
}

impl EscrowIdentity {
    pub fn of(e: &EscrowView) -> Self {
        Self {
            created_at: e.created_at,
            t0: e.t0,
            ready_required: e.ready_required,
            amount: e.amount,
            mint: e.mint,
            refund_point: e.refund_point,
            claim_point: e.claim_point,
        }
    }
}

impl EscrowMemory {
    /// Records what is durable. Never overwrites: a later observation that
    /// contradicts the record is caught by [`EscrowMemory::check`].
    pub fn absorb(&mut self, obs: &Observation) {
        let Some(e) = &obs.escrow else { return };
        if self.identity.is_none() {
            self.identity = Some(EscrowIdentity::of(e));
        }
        if self.terminal.is_none() && matches!(e.phase, EscrowPhase::Claimed | EscrowPhase::Refunded) {
            self.terminal = Some(e.phase);
            self.revealed = e.revealed_secret();
            self.revealed_at = Some(e.revealed_at);
        }
        self.settled |= e.settled;
    }

    /// Whether `e` is consistent with what was recorded: the same swap, and
    /// never back out of a terminal phase or settlement (I1, I9). Any
    /// contradiction stops the driver with an alert instead of acting on it.
    pub fn check(&self, e: &EscrowView) -> Result<(), String> {
        if self.identity.as_ref().is_some_and(|id| *id != EscrowIdentity::of(e)) {
            return Err("the escrow at our address no longer matches the one first seen".into());
        }
        if self.terminal.is_some_and(|t| t != e.phase) {
            return Err(format!("escrow shows {:?} after {:?} was recorded", e.phase, self.terminal));
        }
        if self.settled && !e.settled {
            return Err("escrow shows unsettled after settlement was recorded".into());
        }
        Ok(())
    }

    /// Whether a closed swap's record agrees with what was recorded.
    pub fn check_closed(&self, reveal: &Reveal) -> Result<(), String> {
        match self.terminal {
            Some(t) if t != reveal.phase => {
                Err(format!("closed record shows {:?} after {t:?} was recorded", reveal.phase))
            }
            Some(_) if self.revealed.as_ref().is_some_and(|s| *s.to_bytes() != reveal.secret) => {
                Err("closed record holds another secret than the one recorded".into())
            }
            _ => Ok(()),
        }
    }

    /// Records the reveal read from a closed swap's record.
    /// `point` is the key the phase's secret must open (the claim point for
    /// `Claimed`, the refund point for `Refunded`); anything else is ignored.
    pub fn absorb_reveal(&mut self, reveal: &Reveal, point: &PublicKey) {
        if self.terminal.is_some() || !matches!(reveal.phase, EscrowPhase::Claimed | EscrowPhase::Refunded) {
            return;
        }
        let Ok(secret) = SecretKey::from_bytes(reveal.secret) else { return };
        if !point.matches_secret(&secret) {
            return;
        }
        self.terminal = Some(reveal.phase);
        self.revealed = Some(secret);
        self.revealed_at = Some(reveal.at);
        self.settled = true; // closing requires settlement
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{memo::MEMO_LEN, terms::SolPubkey};
    use rand_core::OsRng;

    fn view(phase: EscrowPhase, settled: bool) -> EscrowView {
        EscrowView {
            address: SolPubkey([1; 32]),
            depositor: SolPubkey([2; 32]),
            recipient: SolPubkey([3; 32]),
            mint: SolPubkey::ZERO,
            token_program: SolPubkey::ZERO,
            amount: 1_000_000,
            swap_id: [4; 32],
            claim_point: [5; 32],
            refund_point: [6; 32],
            t0: 1_000,
            t1: 2_000,
            created_at: 100,
            ready_required: false,
            phase,
            settled,
            secret: [0; 32],
            revealed_at: 0,
            depositor_memo: [0; MEMO_LEN],
            recipient_memo: [0; MEMO_LEN],
            escrowed_balance: None,
        }
    }

    fn seen(e: &EscrowView) -> EscrowMemory {
        let mut m = EscrowMemory::default();
        m.absorb(&Observation { escrow: Some(e.clone()), ..Default::default() });
        m
    }

    #[test]
    fn ready_keeps_the_identity() {
        let locked = view(EscrowPhase::Locked, false);
        let m = seen(&locked);
        let ready = EscrowView { phase: EscrowPhase::Ready, t1: 1_500, ..locked };
        assert_eq!(m.check(&ready), Ok(()));
    }

    #[test]
    fn a_different_swap_at_the_address_is_refused() {
        let first = view(EscrowPhase::Locked, false);
        let m = seen(&first);
        for other in [
            EscrowView { created_at: 101, ..first.clone() },
            EscrowView { t0: 1_001, ..first.clone() },
            EscrowView { ready_required: true, ..first.clone() },
            EscrowView { amount: 1, ..first.clone() },
            EscrowView { mint: SolPubkey([9; 32]), ..first.clone() },
            EscrowView { claim_point: [9; 32], ..first.clone() },
        ] {
            assert!(m.check(&other).is_err());
        }
    }

    #[test]
    fn terminal_phases_and_settlement_never_regress() {
        let claimed = view(EscrowPhase::Claimed, true);
        let mut m = seen(&claimed);
        assert!(m.check(&view(EscrowPhase::Locked, false)).is_err());
        assert!(m.check(&view(EscrowPhase::Refunded, true)).is_err());
        assert!(m.check(&view(EscrowPhase::Claimed, false)).is_err());
        // A contradicting observation is not absorbed over the record.
        m.absorb(&Observation { escrow: Some(view(EscrowPhase::Refunded, true)), ..Default::default() });
        assert_eq!(m.terminal, Some(EscrowPhase::Claimed));
    }

    #[test]
    fn closed_record_must_agree() {
        let s = SecretKey::generate(&mut OsRng);
        let m = EscrowMemory { terminal: Some(EscrowPhase::Claimed), revealed: Some(s.clone()), ..Default::default() };
        let ok = Reveal { phase: EscrowPhase::Claimed, secret: *s.to_bytes(), at: 5 };
        assert_eq!(m.check_closed(&ok), Ok(()));
        assert!(m.check_closed(&Reveal { phase: EscrowPhase::Refunded, ..ok.clone() }).is_err());
        assert!(m.check_closed(&Reveal { secret: [7; 32], ..ok }).is_err());
    }
}
