//! Circuit breakers (docs/MAKER.md): conditions that stop new quotes. Swaps
//! in progress always go on, whatever trips.
//!
//! What can be a theft or a bug stays tripped until the operator looks at it
//! (`maker-ctl resume`), also across restarts; what is an outage clears by
//! itself.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::{exposure::Flow, price::Millis};
use crate::{ledger::Balances, wire::Direction};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Breaker {
    /// Funds left the wallets and no swap explains it.
    Balance,
    /// Solana transactions keep failing.
    FailedActions,
    /// A swap's state could not be written.
    Persistence,
    /// A swap must act soon and has not.
    Deadline,
    /// The wallets could not be read for a while.
    Wallets,
    /// The task that watches all this has not run for a while.
    Health,
    /// No independent Monero node answers: the maker could not verify the XMR
    /// it would buy.
    Attesters,
}

impl Breaker {
    pub const ALL: [Breaker; 7] = [
        Breaker::Balance,
        Breaker::FailedActions,
        Breaker::Persistence,
        Breaker::Deadline,
        Breaker::Wallets,
        Breaker::Health,
        Breaker::Attesters,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Breaker::Balance => "balance",
            Breaker::FailedActions => "failed_actions",
            Breaker::Persistence => "persistence",
            Breaker::Deadline => "deadline",
            Breaker::Wallets => "wallets",
            Breaker::Health => "health",
            Breaker::Attesters => "attesters",
        }
    }

    /// Only the operator clears it.
    pub fn manual(self) -> bool {
        matches!(self, Breaker::Balance | Breaker::FailedActions | Breaker::Persistence)
    }

    pub fn stops(self, d: Direction) -> bool {
        self != Breaker::Attesters || d == Direction::SellXmr
    }
}

/// The breakers that are tripped, and why.
pub type Tripped = BTreeMap<Breaker, String>;

/// Remembers the holdings of the last hour and notices when some vanish.
#[derive(Debug, Default)]
pub struct BalanceWatch {
    /// Lower bounds of what we held, XMR and asset.
    seen: VecDeque<(Millis, i128, i128)>,
    strikes: u32,
}

/// Losses below these are fees and rent, whatever the size of the maker:
/// 0.01 XMR, and 0.05 SOL (of a token, as much as `drop_bps` allows).
const XMR_SLACK: i128 = 10_000_000_000;
const LAMPORT_SLACK: i128 = 50_000_000;
/// Readings in a row before it counts: Solana and the wallet are read apart.
const STRIKES: u32 = 2;

impl BalanceWatch {
    /// Takes a reading. `Some` is the reason to stop.
    pub fn observe(&mut self, now: Millis, have: &Balances, native: bool, flow: Flow, drop_bps: f64) -> Option<String> {
        let holdings = if native { have.lamports } else { have.tokens };
        let xmr = i128::from(have.piconero_total);
        let asset = i128::from(holdings);
        while self.seen.front().is_some_and(|(at, ..)| now.saturating_sub(*at) > 3_600_000) {
            self.seen.pop_front();
        }
        let before_xmr = self.seen.iter().map(|s| s.1).max();
        let before_asset = self.seen.iter().map(|s| s.2).max();
        let lost = |before: Option<i128>, now_high: i128, slack: i128| -> Option<i128> {
            let before = before?;
            let allowed = slack + (before.max(0) as f64 * drop_bps / 10_000.0) as i128;
            (before - now_high > allowed).then_some(before - now_high)
        };
        let xmr_lost = lost(before_xmr, xmr + flow.xmr.1, XMR_SLACK);
        let asset_lost = lost(before_asset, asset + flow.asset.1, if native { LAMPORT_SLACK } else { 0 });
        if xmr_lost.is_none() && asset_lost.is_none() {
            self.strikes = 0;
            self.seen.push_back((now, xmr + flow.xmr.0, asset + flow.asset.0));
            return None;
        }
        self.strikes += 1;
        if self.strikes < STRIKES {
            return None;
        }
        let what = match (xmr_lost, asset_lost) {
            (Some(x), _) => format!("{:.6} XMR", x as f64 / 1e12),
            (_, Some(a)) => format!("{a} atomic units of the asset"),
            _ => unreachable!("one of them is lost"),
        };
        Some(format!("{what} left the wallets within the hour and no swap explains it"))
    }

    /// The operator accepts what the wallets hold now.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn have(xmr: u64, lamports: u64) -> Balances {
        Balances { piconero_total: xmr * 1_000_000_000_000, lamports: lamports * 1_000_000_000, ..Default::default() }
    }

    fn flow(xmr: (i128, i128), sol: (i128, i128)) -> Flow {
        let k = |v: (i128, i128), unit: i128| (v.0 * unit, v.1 * unit);
        Flow { xmr: k(xmr, 1_000_000_000_000), asset: k(sol, 1_000_000_000) }
    }

    /// A whole buy of 5 XMR for 30 SOL, then a sale of the same: every state
    /// in between is explained.
    #[test]
    fn swaps_explain_their_own_movements() {
        let mut w = BalanceWatch::default();
        let steps = [
            (have(100, 600), flow((0, 0), (0, 0))),
            (have(100, 600), flow((0, 5), (0, 0))),  // about to relay
            (have(95, 600), flow((0, 5), (0, 0))),   // relayed
            (have(95, 600), flow((5, 5), (-30, 0))), // claimed
            (have(95, 630), flow((5, 5), (-30, 0))), // settled
            (have(95, 630), flow((5, 5), (-30, -30))),
            (have(95, 600), flow((5, 5), (-30, 0))), // a sale locks its SOL
            (have(95, 600), flow((0, 5), (0, 0))),   // claimed by the taker
            (have(100, 600), flow((0, 5), (0, 0))),  // swept
            (have(100, 600), flow((0, 0), (0, 0))),
        ];
        for (i, (h, f)) in steps.into_iter().enumerate() {
            for _ in 0..3 {
                assert_eq!(w.observe(i as u64 * 60_000, &h, true, f, 200.0), None, "step {i}");
            }
        }
    }

    #[test]
    fn a_theft_trips_it_on_the_second_reading() {
        for stolen in [have(90, 600), have(100, 500)] {
            let mut w = BalanceWatch::default();
            let none = Flow::default();
            assert_eq!(w.observe(0, &have(100, 600), true, none, 200.0), None);
            assert_eq!(w.observe(60_000, &stolen, true, none, 200.0), None);
            assert!(w.observe(120_000, &stolen, true, none, 200.0).is_some());
            // It stays so while nobody resets it, and then starts afresh.
            assert!(w.observe(180_000, &stolen, true, none, 200.0).is_some());
            w.reset();
            assert_eq!(w.observe(240_000, &stolen, true, none, 200.0), None);
            assert_eq!(w.observe(300_000, &stolen, true, none, 200.0), None);
        }
    }

    #[test]
    fn slow_thefts_add_up_within_the_hour() {
        let mut w = BalanceWatch::default();
        let mut tripped = false;
        for minute in 0..30u64 {
            let h = Balances { piconero_total: 100_000_000_000_000 - minute * 500_000_000_000, ..have(0, 600) };
            tripped |= w.observe(minute * 60_000, &h, true, Flow::default(), 200.0).is_some();
        }
        assert!(tripped, "0.5 % a minute");
    }

    /// A theft hidden behind an open swap shows once the swap is over.
    #[test]
    fn an_open_swap_only_hides_its_own_amount() {
        let mut w = BalanceWatch::default();
        w.observe(0, &have(100, 600), true, Flow::default(), 200.0);
        let open = flow((0, 5), (0, 0));
        assert_eq!(w.observe(60_000, &have(80, 600), true, open, 200.0), None);
        assert!(w.observe(120_000, &have(80, 600), true, open, 200.0).is_some());
    }

    #[test]
    fn deposits_and_fees_do_not_trip_it() {
        let mut w = BalanceWatch::default();
        w.observe(0, &have(100, 600), true, Flow::default(), 200.0);
        w.observe(60_000, &have(150, 700), true, Flow::default(), 200.0);
        let fees = Balances { lamports: 699_970_000_000, ..have(150, 0) };
        assert_eq!(w.observe(120_000, &fees, true, Flow::default(), 200.0), None);
        assert_eq!(w.observe(180_000, &fees, true, Flow::default(), 200.0), None);
    }
}
