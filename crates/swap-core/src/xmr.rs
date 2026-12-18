//! Monero lock verification rules L1–L4 (PROTOCOL.md §7.1).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{keys::opt_hex32, monero::Address};

/// An output received by the joint view-only wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrOutput {
    pub txid: String,
    pub amount: u64,
    /// One-time output public key `K_o`; `None` while only seen in the
    /// mempool (wallets index output keys only once mined). An output
    /// without a key can be Pending but never Confirmed.
    #[serde(with = "opt_hex32", default)]
    pub one_time_key: Option<[u8; 32]>,
    /// 0 while in the mempool.
    pub confirmations: u64,
    pub unlock_time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LockStatus {
    /// Nothing received at the joint address.
    NotSeen,
    /// Outputs exist but none satisfies L1/L2/L4 (wrong amount, duplicate key, locked).
    Invalid { best_amount: u64 },
    /// A qualifying output exists with fewer than `N` confirmations.
    Pending { txid: String, confirmations: u64 },
    /// L1–L4 hold.
    Confirmed { txid: String, confirmations: u64 },
}

impl LockStatus {
    pub fn is_confirmed(&self) -> bool {
        matches!(self, LockStatus::Confirmed { .. })
    }

    /// A qualifying lock exists at any depth (used by Bob to see his own send).
    pub fn is_seen_valid(&self) -> bool {
        matches!(self, LockStatus::Pending { .. } | LockStatus::Confirmed { .. })
    }
}

/// Evaluates the joint wallet's outputs against L1 (single output ≥ amount),
/// L2 (unique one-time key), L3 (≥ `required_confirmations`), L4 (no unlock time).
pub fn evaluate_lock(outputs: &[XmrOutput], required_amount: u64, required_confirmations: u64) -> LockStatus {
    if outputs.is_empty() {
        return LockStatus::NotSeen;
    }
    let mut key_count: HashMap<[u8; 32], usize> = HashMap::new();
    for k in outputs.iter().filter_map(|o| o.one_time_key) {
        *key_count.entry(k).or_default() += 1;
    }
    let confirmable = |o: &XmrOutput| o.one_time_key.is_some() && o.confirmations >= required_confirmations;
    let best = outputs
        .iter()
        .filter(|o| o.one_time_key.is_none_or(|k| key_count[&k] == 1)) // L2: duplicated keys never count
        .filter(|o| o.unlock_time == 0) // L4
        .filter(|o| o.amount >= required_amount) // L1
        .max_by_key(|o| (confirmable(o), o.confirmations));
    match best {
        None => LockStatus::Invalid { best_amount: outputs.iter().map(|o| o.amount).max().unwrap_or(0) },
        Some(o) if confirmable(o) => LockStatus::Confirmed { txid: o.txid.clone(), confirmations: o.confirmations },
        Some(o) => LockStatus::Pending { txid: o.txid.clone(), confirmations: o.confirmations },
    }
}

/// Whether the upfront fee (§8.1) arrived: `seen` at any depth, `confirmed`
/// with `required_confirmations` and no unlock time. Amounts add up across
/// transactions, each transaction counted once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeStatus {
    pub seen: bool,
    pub confirmed: bool,
}

pub fn fee_status(outputs: &[XmrOutput], required: u64, required_confirmations: u64) -> FeeStatus {
    if required == 0 {
        return FeeStatus { seen: true, confirmed: true };
    }
    let mut by_tx: HashMap<&str, &XmrOutput> = HashMap::new();
    for o in outputs {
        // The deepest sighting of a transaction wins (pool, then mined).
        let e = by_tx.entry(o.txid.as_str()).or_insert(o);
        if o.confirmations > e.confirmations {
            *e = o;
        }
    }
    let sum = |f: &dyn Fn(&XmrOutput) -> bool| -> u64 {
        by_tx.values().filter(|o| f(o)).fold(0u64, |acc, o| acc.saturating_add(o.amount))
    };
    FeeStatus {
        seen: sum(&|_| true) >= required,
        confirmed: sum(&|o| o.unlock_time == 0 && o.confirmations >= required_confirmations) >= required,
    }
}

/// Below this many piconero (0.0001 XMR) a sweep costs about as much in
/// fees as it recovers. Such outputs are left alone, so dust sent by a thief
/// can never stall a swap (§7.2).
pub const DUST_SWEEP_MIN: u64 = 100_000_000;

/// Depth at which a sweep counts as final (the consensus spendable age).
pub const SWEEP_CONFIRMATIONS: u64 = 10;

/// The joint wallet as seen with the full spend key, which knows which of
/// its outputs are spent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointFunds {
    /// Every amount the wallet ever received.
    pub received: u64,
    /// Unspent and spendable now.
    pub unlocked: u64,
    /// Unspent but not spendable yet (fewer than 10 blocks deep).
    pub locked: u64,
    /// Transactions spending from the wallet: txid and confirmations
    /// (0 while in the pool). Includes sweeps made by an earlier device.
    pub spends: Vec<(String, u64)>,
}

/// A signed, not yet relayed Monero transfer (opaque wallet metadata).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedXmr {
    pub txid: String,
    pub fee: u64,
    pub metadata: String,
    /// Key images of the outputs it spends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<String>,
}

/// XMR that the user wants paid out of the joint output itself, in the
/// transaction that empties it (§7.2): a purchase can then be spent at the
/// claim, without waiting for the sweep to be mined and unlock. What is left
/// goes to the user's own wallet, never back to the joint address, where the
/// counterparty would see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payment {
    pub to: Address,
    pub amount: u64,
    /// The one transaction that may make it. Saved before it is sent, and
    /// never replaced: no second one can pay again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PreparedXmr>,
    /// It will not be made: everything goes to the user's own wallet.
    #[serde(default)]
    pub given_up: bool,
}

/// Piconero that the joint output must hold beyond a payment, for its fee.
pub const PAYMENT_FEE_RESERVE: u64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentStep {
    /// Nothing to pay, or it is on its way: go on with [`sweep_step`].
    Sweep,
    Wait(&'static str),
    /// Sign it, save it, then send it.
    Build,
    /// Send the one signed before; again, if it was dropped.
    Relay,
    GiveUp(&'static str),
    /// Given up, and yet it went out: say so, or the user may pay again.
    MadeAfterAll,
}

/// Decides about a payment from the joint wallet's real state.
pub fn payment_step(p: &Payment, f: &JointFunds) -> PaymentStep {
    let sent = p.prepared.as_ref().map(|tx| f.spends.iter().any(|(txid, _)| *txid == tx.txid));
    match (p.given_up, sent) {
        (true, Some(true)) => return PaymentStep::MadeAfterAll,
        (true, _) | (false, Some(true)) => return PaymentStep::Sweep,
        (false, Some(false)) => return PaymentStep::Relay,
        (false, None) => {}
    }
    let need = p.amount.saturating_add(PAYMENT_FEE_RESERVE);
    if !f.spends.is_empty() {
        PaymentStep::GiveUp("the joint XMR was spent already")
    } else if f.received == 0 {
        PaymentStep::Wait("the spend wallet does not see the joint outputs yet")
    } else if f.unlocked >= need {
        PaymentStep::Build
    } else if f.unlocked.saturating_add(f.locked) >= need {
        PaymentStep::Wait("joint XMR not spendable yet (10-block rule)")
    } else {
        PaymentStep::GiveUp("the joint output is too small for it")
    }
}

/// What a sweep pass should do next (§7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SweepStep {
    /// Spendable funds worth sweeping: sweep them now.
    Sweep,
    Wait(&'static str),
    /// Nothing left worth sweeping, and every spend is final.
    Done,
}

/// Decides a sweep pass from the wallet's real state, never from a recorded
/// txid: a sweep that is dropped or reorged out puts the outputs back, and
/// a second output that arrives later is swept too.
pub fn sweep_step(f: &JointFunds) -> SweepStep {
    if f.unlocked >= DUST_SWEEP_MIN {
        return SweepStep::Sweep;
    }
    if f.unlocked.saturating_add(f.locked) >= DUST_SWEEP_MIN {
        return SweepStep::Wait("joint XMR not spendable yet (10-block rule)");
    }
    if f.received == 0 {
        // The view-only wallet saw the outputs, so the spend wallet has not
        // caught up yet; never read an empty view as done.
        return SweepStep::Wait("the spend wallet does not see the joint outputs yet");
    }
    if f.spends.iter().any(|(_, c)| *c < SWEEP_CONFIRMATIONS) {
        return SweepStep::Wait("sweep relayed; waiting for it to confirm");
    }
    SweepStep::Done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeps_finish_only_when_confirmed_and_dust_is_left_alone() {
        let xmr = 1_000_000_000_000;
        let f = |received, unlocked, locked, spends: &[u64]| JointFunds {
            received,
            unlocked,
            locked,
            spends: spends.iter().enumerate().map(|(i, c)| (format!("tx{i}"), *c)).collect(),
        };
        assert_eq!(sweep_step(&f(xmr, xmr, 0, &[])), SweepStep::Sweep);
        assert!(matches!(sweep_step(&f(xmr, 0, xmr, &[])), SweepStep::Wait(_)));
        // Relayed, not yet final; then final.
        assert!(matches!(sweep_step(&f(xmr, 0, 0, &[0])), SweepStep::Wait(_)));
        assert!(matches!(sweep_step(&f(xmr, 0, 0, &[SWEEP_CONFIRMATIONS - 1])), SweepStep::Wait(_)));
        assert_eq!(sweep_step(&f(xmr, 0, 0, &[SWEEP_CONFIRMATIONS])), SweepStep::Done);
        // A dropped sweep puts the funds back: sweep again.
        assert_eq!(sweep_step(&f(xmr, xmr, 0, &[])), SweepStep::Sweep);
        // A second output arriving after the first sweep is swept too.
        assert_eq!(sweep_step(&f(2 * xmr, xmr, 0, &[40])), SweepStep::Sweep);
        // Dust alone is never swept and never blocks.
        assert_eq!(sweep_step(&f(1, 1, 0, &[])), SweepStep::Done);
        assert_eq!(sweep_step(&f(xmr + 5, 5, 0, &[SWEEP_CONFIRMATIONS])), SweepStep::Done);
        // An empty view is not "done".
        assert!(matches!(sweep_step(&f(0, 0, 0, &[])), SweepStep::Wait(_)));
    }

    #[test]
    fn a_payment_is_made_once_or_not_at_all() {
        use crate::{keys::SecretKey, monero::Network};
        use PaymentStep::*;
        let xmr = 1_000_000_000_000;
        let key = SecretKey::from_bytes([1; 32]).unwrap().public_key();
        let to = Address::standard(Network::Mainnet, &key, &key);
        let mut p = Payment { to, amount: xmr / 2, prepared: None, given_up: false };
        let f = |received, unlocked, locked, spends: &[&str]| JointFunds {
            received,
            unlocked,
            locked,
            spends: spends.iter().map(|t| (t.to_string(), 0)).collect(),
        };
        assert_eq!(payment_step(&p, &f(xmr, xmr, 0, &[])), Build);
        assert!(matches!(payment_step(&p, &f(xmr, 0, xmr, &[])), Wait(_)));
        assert!(matches!(payment_step(&p, &f(0, 0, 0, &[])), Wait(_)));
        // Never after another spend, even if enough is left: it may be a
        // payment made by an earlier device.
        assert!(matches!(payment_step(&p, &f(3 * xmr, 2 * xmr, 0, &["other"])), GiveUp(_)));
        let tight = p.amount + PAYMENT_FEE_RESERVE;
        assert_eq!(payment_step(&p, &f(tight, tight, 0, &[])), Build);
        assert!(matches!(payment_step(&p, &f(tight - 1, tight - 1, 0, &[])), GiveUp(_)));
        // Once signed, only that transaction, whatever the wallet holds.
        p.prepared = Some(PreparedXmr { txid: "pay".into(), fee: 1, metadata: "m".into(), inputs: vec![] });
        for funds in [f(xmr, xmr, 0, &[]), f(9 * xmr, 9 * xmr, 0, &["other"]), f(0, 0, 0, &[])] {
            assert_eq!(payment_step(&p, &funds), Relay);
        }
        assert_eq!(payment_step(&p, &f(xmr, 0, 0, &["pay"])), Sweep);
        assert_eq!(payment_step(&p, &f(2 * xmr, xmr, 0, &["pay"])), Sweep, "a late output is swept");
        p.given_up = true;
        assert_eq!(payment_step(&p, &f(xmr, xmr, 0, &[])), Sweep);
        assert_eq!(payment_step(&p, &f(xmr, 0, 0, &["sweep"])), Sweep);
        assert_eq!(payment_step(&p, &f(xmr, 0, 0, &["pay"])), MadeAfterAll, "the user must know");
        p.prepared = None;
        assert_eq!(payment_step(&p, &f(xmr, xmr, 0, &[])), Sweep);
    }

    #[test]
    fn gas_fee_adds_up_per_transaction() {
        let o = |txid: &str, amount, confirmations, unlock_time| XmrOutput {
            txid: txid.into(),
            amount,
            one_time_key: None,
            confirmations,
            unlock_time,
        };
        assert_eq!(fee_status(&[], 0, 10), FeeStatus { seen: true, confirmed: true });
        assert_eq!(fee_status(&[], 5, 10), FeeStatus { seen: false, confirmed: false });
        assert_eq!(fee_status(&[o("a", 5, 0, 0)], 5, 10), FeeStatus { seen: true, confirmed: false });
        assert_eq!(fee_status(&[o("a", 5, 10, 0)], 5, 10), FeeStatus { seen: true, confirmed: true });
        // Two payments add up; the same transaction seen twice does not.
        assert!(fee_status(&[o("a", 3, 10, 0), o("b", 2, 12, 0)], 5, 10).confirmed);
        assert!(!fee_status(&[o("a", 3, 0, 0), o("a", 3, 10, 0)], 5, 10).seen);
        // Time-locked payments never count as confirmed.
        assert!(!fee_status(&[o("a", 5, 10, 99)], 5, 10).confirmed);
    }

    fn out(amount: u64, key: u8, conf: u64) -> XmrOutput {
        XmrOutput {
            txid: format!("tx{key}"),
            amount,
            one_time_key: Some([key; 32]),
            confirmations: conf,
            unlock_time: 0,
        }
    }

    #[test]
    fn keyless_outputs_are_never_confirmed() {
        let pool = XmrOutput { txid: "pool".into(), amount: 10, one_time_key: None, confirmations: 99, unlock_time: 0 };
        assert!(matches!(evaluate_lock(std::slice::from_ref(&pool), 10, 10), LockStatus::Pending { .. }));
        // A keyed confirmed output wins over a keyless one.
        let mined = out(10, 7, 10);
        assert!(evaluate_lock(&[pool.clone(), mined], 10, 10).is_confirmed());
        // Keyless outputs are excluded from the L2 duplicate count.
        let other = XmrOutput { txid: "pool2".into(), ..pool.clone() };
        assert!(evaluate_lock(&[pool, other, out(10, 8, 10)], 10, 10).is_confirmed());
    }

    #[test]
    fn rules() {
        assert_eq!(evaluate_lock(&[], 100, 10), LockStatus::NotSeen);
        assert!(evaluate_lock(&[out(100, 1, 10)], 100, 10).is_confirmed());
        assert_eq!(
            evaluate_lock(&[out(100, 1, 9)], 100, 10),
            LockStatus::Pending { txid: "tx1".into(), confirmations: 9 }
        );
        // L1: two halves do not add up.
        assert_eq!(evaluate_lock(&[out(50, 1, 20), out(50, 2, 20)], 100, 10), LockStatus::Invalid { best_amount: 50 });
        // L2: burning bug, duplicated one-time key.
        assert!(matches!(evaluate_lock(&[out(100, 1, 20), out(100, 1, 20)], 100, 10), LockStatus::Invalid { .. }));
        // L4: time-locked output.
        let mut locked = out(100, 3, 20);
        locked.unlock_time = 5;
        assert!(matches!(evaluate_lock(&[locked], 100, 10), LockStatus::Invalid { .. }));
        // The deepest qualifying output wins.
        assert!(evaluate_lock(&[out(100, 1, 3), out(200, 2, 12)], 100, 10).is_confirmed());
    }
}
