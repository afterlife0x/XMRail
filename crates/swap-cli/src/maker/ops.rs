//! What happens inside the maker, counted for `status`, the metrics and the
//! breakers. Counters only: nothing here names a swap or a taker outside this
//! process (PRIV-7).

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use swap_core::machine::Outcome;

use super::spread::Parts;
use crate::wire::Direction;

/// How far back failed transactions count.
const FAILURE_WINDOW: Duration = Duration::from_secs(600);

/// Where one open swap stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub role: &'static str,
    pub phase: &'static str,
    /// On-chain time by which this maker must have acted, or lose by it.
    pub due: Option<i64>,
}

#[derive(Debug, Default)]
struct Inner {
    quotes: BTreeMap<(&'static str, &'static str), u64>,
    parts: BTreeMap<&'static str, Parts>,
    transactions: BTreeMap<(&'static str, &'static str), u64>,
    failed: VecDeque<Instant>,
    persist_failures: u64,
    /// Failures the operator has not seen yet.
    persist_unseen: bool,
    swaps: HashMap<[u8; 32], Standing>,
    finished: BTreeMap<(&'static str, &'static str), u64>,
    refused_connections: u64,
    negotiating: u64,
}

#[derive(Debug, Default)]
pub struct Ops(Mutex<Inner>);

pub fn outcome_label(o: Outcome) -> &'static str {
    match o {
        Outcome::Swapped => "swapped",
        Outcome::Refunded => "refunded",
        Outcome::Aborted => "aborted",
        Outcome::Defrauded => "defrauded",
    }
}

pub fn label(d: Direction) -> &'static str {
    match d {
        Direction::BuyXmr => "buy_xmr",
        Direction::SellXmr => "sell_xmr",
    }
}

impl Ops {
    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        f(&mut crate::lock(&self.0))
    }

    /// A quote was given (`"quoted"`) or refused, and why.
    pub fn quote(&self, d: Direction, result: &'static str) {
        self.with(|i| *i.quotes.entry((label(d), result)).or_default() += 1);
    }

    pub fn parts(&self, d: Direction, parts: Parts) {
        self.with(|i| i.parts.insert(label(d), parts));
    }

    pub fn transaction(&self, action: &'static str, result: &'static str) {
        self.with(|i| {
            *i.transactions.entry((action, result)).or_default() += 1;
            // `settle` and `close` are open to anyone: losing that race is normal.
            if result == "failed" && !matches!(action, "settle" | "close") {
                i.failed.push_back(Instant::now());
            }
        });
    }

    pub fn recent_failures(&self) -> usize {
        self.with(|i| {
            while i.failed.front().is_some_and(|t| t.elapsed() > FAILURE_WINDOW) {
                i.failed.pop_front();
            }
            i.failed.len()
        })
    }

    pub fn persist_failed(&self) {
        self.with(|i| {
            i.persist_failures += 1;
            i.persist_unseen = true;
        });
    }

    /// Whether a write failed since the operator last cleared it.
    pub fn persist_trouble(&self) -> bool {
        self.with(|i| i.persist_unseen)
    }

    /// The operator has dealt with the failures so far.
    pub fn acknowledge(&self) {
        self.with(|i| {
            i.persist_unseen = false;
            i.failed.clear();
        });
    }

    pub fn standing(&self, swap: [u8; 32], s: Standing) {
        self.with(|i| i.swaps.insert(swap, s));
    }

    /// The swap is no longer driven; with its outcome if it has one.
    pub fn ended(&self, swap: &[u8; 32], role: &'static str, outcome: Option<&'static str>) {
        self.with(|i| {
            i.swaps.remove(swap);
            if let Some(o) = outcome {
                *i.finished.entry((role, o)).or_default() += 1;
            }
        });
    }

    pub fn refused_connection(&self) {
        self.with(|i| i.refused_connections += 1);
    }

    pub fn negotiating(&self, started: bool) {
        self.with(|i| i.negotiating = if started { i.negotiating + 1 } else { i.negotiating.saturating_sub(1) });
    }

    /// The nearest time by which an open swap must act.
    pub fn next_due(&self) -> Option<i64> {
        self.with(|i| i.swaps.values().filter_map(|s| s.due).min())
    }

    pub fn snapshot(&self) -> Counts {
        self.with(|i| {
            let mut open: BTreeMap<(&'static str, &'static str), u64> = BTreeMap::new();
            for s in i.swaps.values() {
                *open.entry((s.role, s.phase)).or_default() += 1;
            }
            Counts {
                quotes: i.quotes.clone(),
                parts: i.parts.clone(),
                transactions: i.transactions.clone(),
                persist_failures: i.persist_failures,
                open,
                finished: i.finished.clone(),
                refused_connections: i.refused_connections,
                negotiating: i.negotiating,
            }
        })
    }
}

/// A copy of the counters.
#[derive(Clone, Debug, Default)]
pub struct Counts {
    pub quotes: BTreeMap<(&'static str, &'static str), u64>,
    pub parts: BTreeMap<&'static str, Parts>,
    pub transactions: BTreeMap<(&'static str, &'static str), u64>,
    pub persist_failures: u64,
    pub open: BTreeMap<(&'static str, &'static str), u64>,
    pub finished: BTreeMap<(&'static str, &'static str), u64>,
    pub refused_connections: u64,
    pub negotiating: u64,
}
