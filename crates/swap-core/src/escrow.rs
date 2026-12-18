//! Chain-agnostic view of the on-chain escrow and the admissibility rules
//! (PROTOCOL.md §6.3), mirrored from the program's `logic` module.

use serde::{Deserialize, Serialize};

use crate::{
    keys::{hex32, PublicKey, SecretKey},
    memo::MEMO_LEN,
    terms::{SolPubkey, SwapTerms},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EscrowPhase {
    Locked,
    Ready,
    Claimed,
    Refunded,
}

/// Decoded `Swap` account plus the observed escrowed balance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowView {
    pub address: SolPubkey,
    pub depositor: SolPubkey,
    pub recipient: SolPubkey,
    pub mint: SolPubkey,
    pub token_program: SolPubkey,
    pub amount: u64,
    #[serde(with = "hex32")]
    pub swap_id: [u8; 32],
    #[serde(with = "hex32")]
    pub claim_point: [u8; 32],
    #[serde(with = "hex32")]
    pub refund_point: [u8; 32],
    pub t0: i64,
    pub t1: i64,
    pub created_at: i64,
    /// `claim` needs the depositor's `ready` (§6.3).
    pub ready_required: bool,
    pub phase: EscrowPhase,
    pub settled: bool,
    #[serde(with = "hex32")]
    pub secret: [u8; 32],
    pub revealed_at: i64,
    #[serde(with = "serde_memo")]
    pub depositor_memo: [u8; MEMO_LEN],
    #[serde(with = "serde_memo")]
    pub recipient_memo: [u8; MEMO_LEN],
    /// Funds actually held (lamports above rent, or vault token balance).
    /// `None` when not observed (e.g. after settlement).
    pub escrowed_balance: Option<u64>,
}

/// `t1` once `ready` lands at `now` (§6.3, mirrors the program): the
/// recipient keeps a claim window as long as the negotiated one, starting at
/// `ready` instead of `t0`, and never past the original `t1`. An early
/// `ready` therefore also brings the depositor's refund forward.
pub fn t1_after_ready(now: i64, t0: i64, t1: i64) -> i64 {
    t1.min(now.saturating_add(t1.saturating_sub(t0)))
}

/// Admissibility of `ready` at `now` (§6.3, mirrors the program).
pub fn can_ready(phase: EscrowPhase, now: i64, t0: i64) -> bool {
    phase == EscrowPhase::Locked && now < t0
}

/// Admissibility of `claim` at `now` (§6.3, mirrors the program).
pub fn can_claim(phase: EscrowPhase, ready_required: bool, now: i64, t0: i64, t1: i64) -> bool {
    match phase {
        EscrowPhase::Locked => !ready_required && now >= t0 && now < t1,
        EscrowPhase::Ready => now < t1,
        EscrowPhase::Claimed | EscrowPhase::Refunded => false,
    }
}

/// Admissibility of `refund` at `now` (§6.3, mirrors the program).
pub fn can_refund(phase: EscrowPhase, ready_required: bool, now: i64, t0: i64, t1: i64) -> bool {
    match phase {
        EscrowPhase::Locked => ready_required || now < t0 || now >= t1,
        EscrowPhase::Ready => now >= t1,
        EscrowPhase::Claimed | EscrowPhase::Refunded => false,
    }
}

impl EscrowView {
    pub fn can_ready(&self, now: i64) -> bool {
        can_ready(self.phase, now, self.t0)
    }

    pub fn can_claim(&self, now: i64) -> bool {
        can_claim(self.phase, self.ready_required, now, self.t0, self.t1)
    }

    pub fn can_refund(&self, now: i64) -> bool {
        can_refund(self.phase, self.ready_required, now, self.t0, self.t1)
    }

    /// The revealed scalar, validated against the stored point it opens.
    pub fn revealed_secret(&self) -> Option<SecretKey> {
        let point = match self.phase {
            EscrowPhase::Claimed => self.claim_point,
            EscrowPhase::Refunded => self.refund_point,
            _ => return None,
        };
        let secret = SecretKey::from_bytes(self.secret).ok()?;
        let point = PublicKey::from_bytes(point).ok()?;
        point.matches_secret(&secret).then_some(secret)
    }

    /// Escrow checks E2–E8 (§8.2). E1 (program ownership and PDA) is the
    /// chain client's job; E9 (mint allowlist) is wallet policy.
    pub fn check_against_terms(
        &self,
        terms: &SwapTerms,
        alice_spend: &PublicKey,
        bob_spend: &PublicKey,
        expected_recipient_memo: &[u8; MEMO_LEN],
    ) -> Result<(), EscrowMismatch> {
        use EscrowMismatch::*;
        if self.swap_id != terms.digest() {
            return Err(SwapId);
        }
        if self.depositor != terms.alice_sol {
            return Err(Depositor);
        }
        if self.recipient != terms.bob_sol {
            return Err(Recipient);
        }
        if self.mint != terms.asset.mint() || self.token_program != terms.asset.token_program() {
            return Err(Asset);
        }
        if self.amount != terms.sol_amount {
            return Err(Amount);
        }
        if self.escrowed_balance.is_some_and(|b| b < terms.sol_amount) {
            return Err(Balance);
        }
        if self.refund_point != alice_spend.to_bytes() || self.claim_point != bob_spend.to_bytes() {
            return Err(Points);
        }
        // Not agreed, it would let Alice freeze Bob's XMR for free: he could
        // no longer claim from t0 without her `ready`.
        if self.ready_required != terms.ready_required {
            return Err(ReadyRequired);
        }
        if self.created_at > crate::policy::lock_deadline(terms) {
            return Err(Expired);
        }
        let lead = self.t0.saturating_sub(self.created_at);
        let window = self.t1.saturating_sub(self.t0);
        let tolerance = terms.chain.params().timing_tolerance;
        if lead > i64::from(terms.t0_delay) + tolerance
            || window < i64::from(terms.t1_delay)
            || window > i64::from(terms.t1_delay) + tolerance
        {
            return Err(Timelocks);
        }
        if self.recipient_memo != *expected_recipient_memo {
            return Err(Memo);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EscrowMismatch {
    #[error("escrow swap id differs from the terms digest")]
    SwapId,
    #[error("escrow depositor differs from the agreed Alice address")]
    Depositor,
    #[error("escrow recipient differs from the agreed Bob address")]
    Recipient,
    #[error("escrowed asset differs from the terms")]
    Asset,
    #[error("escrowed amount differs from the terms")]
    Amount,
    #[error("escrow holds less than the agreed amount")]
    Balance,
    #[error("escrow claim/refund points differ from the exchanged keys")]
    Points,
    #[error("escrow was created after the quote expired")]
    Expired,
    #[error("escrow deadlines differ from the negotiated delays")]
    Timelocks,
    #[error("escrow rule on `ready` differs from the terms")]
    ReadyRequired,
    #[error("escrow recipient memo differs from the one Bob provided")]
    Memo,
}

mod serde_memo {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    use super::MEMO_LEN;

    pub fn serialize<S: Serializer>(v: &[u8; MEMO_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; MEMO_LEN], D::Error> {
        let s = String::deserialize(d)?;
        let mut out = [0u8; MEMO_LEN];
        hex::decode_to_slice(s, &mut out).map_err(D::Error::custom)?;
        Ok(out)
    }
}
