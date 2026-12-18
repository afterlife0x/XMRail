//! The maker's commitments (RACE-1, RACE-11).
//!
//! Every swap the maker runs may still spend funds: SOL for the lock, rent
//! and fees, tokens, or XMR. If concurrent takers could over-commit the
//! wallet, a swap could find no SOL left to pay for its refund, and a taker
//! who never locked XMR would claim the SOL at `t0`. So a quote is served
//! only if the current balances cover what every accepted and in-flight swap
//! may still spend plus the new swap. The check and the reservation happen
//! under one lock, and each swap's commitment shrinks as it spends and is
//! released when it ends.
//!
//! The same critical section applies the exposure caps and gives the pricing
//! its view of the inventory, so a price, a cap and a reservation always rest
//! on the same numbers (docs/MAKER.md).

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use anyhow::{bail, ensure, Result};
use swap_core::{
    alice::AliceState,
    bob::BobState,
    escrow::EscrowPhase,
    terms::{Asset, SolPubkey},
};

use crate::{
    maker::exposure::{Cap, Caps, Exposure, Flow, Totals},
    store::SwapRecord,
    wire::Direction,
};

/// SOL a depositor needs beyond the amount and the top-up: rent of the
/// escrow (and vault) accounts, and fees with priority for every step.
pub const LOCK_COSTS: u64 = 10_000_000;
/// SOL kept for the transactions a swap may still send once its funds are
/// locked (refund, settle, close; or claim and settle), priority included.
pub const FEE_RESERVE: u64 = 1_000_000;
/// XMR kept for the Monero network fee of a lock.
pub const XMR_FEE_RESERVE: u64 = 1_000_000_000;

/// What one swap may still spend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Commitment {
    pub lamports: u64,
    /// Units of the maker's token, if it trades one.
    pub tokens: u64,
    pub piconero: u64,
}

impl Commitment {
    fn add(self, o: Commitment) -> Commitment {
        Commitment {
            lamports: self.lamports.saturating_add(o.lamports),
            tokens: self.tokens.saturating_add(o.tokens),
            piconero: self.piconero.saturating_add(o.piconero),
        }
    }

    fn is_zero(&self) -> bool {
        *self == Commitment::default()
    }

    /// A new swap where we lock `amount` of `asset` and pay `gas_top_up`.
    pub fn as_depositor(asset: &Asset, amount: u64, gas_top_up: u32) -> Self {
        let base = LOCK_COSTS + u64::from(gas_top_up);
        match asset {
            Asset::Native => Commitment { lamports: base.saturating_add(amount), ..Default::default() },
            Asset::Token { .. } => Commitment { lamports: base, tokens: amount, ..Default::default() },
        }
    }

    /// A new swap where we lock `xmr_amount`.
    pub fn as_xmr_seller(xmr_amount: u64) -> Self {
        Commitment { lamports: FEE_RESERVE, piconero: xmr_amount.saturating_add(XMR_FEE_RESERVE), ..Default::default() }
    }
}

/// What a swap may still spend, from its persisted state.
pub fn remaining(record: &SwapRecord) -> Commitment {
    match record {
        SwapRecord::Alice(s) => remaining_alice(s),
        SwapRecord::Bob(s) => remaining_bob(s),
    }
}

fn remaining_alice(s: &AliceState) -> Commitment {
    if s.progress.outcome.is_some() {
        return Commitment::default();
    }
    let p = &s.progress;
    // Until the escrow has been seen, the lock may still take everything.
    if p.escrow.identity.is_none() {
        return Commitment::as_depositor(&s.terms.asset, s.terms.sol_amount, s.terms.gas_top_up);
    }
    // The top-up went out with the lock.
    Commitment { lamports: FEE_RESERVE, ..Default::default() }
}

fn remaining_bob(s: &BobState) -> Commitment {
    if s.progress.outcome.is_some() {
        return Commitment::default();
    }
    let p = &s.progress;
    // Outputs set aside are frozen: the spendable balance leaves them out
    // already (§8.1).
    let covered = p.xmr_lock_txid.is_some() || p.lock_set_aside || p.escrow.terminal == Some(EscrowPhase::Refunded);
    let piconero = if covered { 0 } else { s.terms.xmr_amount.saturating_add(XMR_FEE_RESERVE) };
    Commitment { lamports: FEE_RESERVE, piconero, ..Default::default() }
}

/// What the maker's wallets hold now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub lamports: u64,
    pub tokens: u64,
    /// What one transfer can spend: unlocked and not set aside. Change from a
    /// recent transfer is spendable only after 10 blocks, and must not be
    /// counted.
    pub piconero: u64,
    /// All of it, locked change and outputs set aside included.
    pub piconero_total: u64,
}

/// One swap on the book: what it may still spend, and what it puts at risk.
#[derive(Clone, Copy, Debug)]
struct Entry {
    left: Commitment,
    risk: Exposure,
    flow: Flow,
    /// XMR that comes back from a swap, bought or refunded, is already part of
    /// the wallet's balance.
    arrived: bool,
}

#[derive(Debug, Default)]
struct Book {
    swaps: HashMap<[u8; 32], Entry>,
    pending: HashMap<u64, Entry>,
    next: u64,
    /// The flows of swaps no longer on the book, and of our own transfers.
    past: Flow,
    /// Grows with every change that follows a spend.
    version: u64,
}

impl Book {
    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.swaps.values().chain(self.pending.values())
    }

    fn risks(&self) -> impl Iterator<Item = &Exposure> {
        self.entries().map(|e| &e.risk)
    }

    fn total(&self) -> Commitment {
        self.entries().fold(Commitment::default(), |a, e| a.add(e.left))
    }

    /// Forgets the swaps that neither spend nor count any more.
    fn prune(&mut self, now: i64, caps: &Caps) {
        let past = &mut self.past;
        self.swaps.retain(|_, e| {
            let keep = !e.left.is_zero() || e.risk.counts(now, caps);
            if !keep {
                *past = past.plus(e.flow);
            }
            keep
        });
    }

    fn view(&self, have: Balances, basis: Basis) -> View {
        let asset = if basis.native { have.lamports.saturating_sub(basis.keep) } else { have.tokens };
        let mut v = View {
            balances: have,
            owned_xmr: have.piconero_total,
            owned_asset: asset,
            free_xmr: have.piconero_total,
            free_asset: asset,
        };
        for Entry { risk, arrived, .. } in self.entries() {
            match (risk.direction, risk.open, risk.sent) {
                // Reserved: ours, but not free.
                (Direction::BuyXmr, true, false) => v.free_xmr = v.free_xmr.saturating_sub(risk.xmr),
                (Direction::SellXmr, true, false) => v.free_asset = v.free_asset.saturating_sub(risk.asset),
                // Out of the wallet, and ours until the taker's side is done.
                (Direction::BuyXmr, true, true) if !arrived => v.owned_xmr = v.owned_xmr.saturating_add(risk.xmr),
                (Direction::SellXmr, true, true) => v.owned_asset = v.owned_asset.saturating_add(risk.asset),
                // Paid for, on its way.
                (Direction::SellXmr, false, _) if risk.incoming && !arrived => {
                    v.owned_xmr = v.owned_xmr.saturating_add(risk.xmr)
                }
                _ => {}
            }
        }
        v
    }
}

/// What the maker trades, and the lamports it never offers: they pay for its
/// transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Basis {
    /// The asset is SOL itself.
    pub native: bool,
    pub keep: u64,
}

/// The inventory as the book and the balances show it, read together.
/// Amounts in piconero and atomic units of the asset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub balances: Balances,
    /// Everything the maker owns, wherever it is. Open swaps do not change
    /// it: only finished trades do.
    pub owned_xmr: u64,
    pub owned_asset: u64,
    /// What no open swap has taken or may still take.
    pub free_xmr: u64,
    pub free_asset: u64,
}

/// Why the ledger refused a swap. For our log and metrics: the taker learns
/// only that the maker cannot serve it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    Sol,
    Tokens,
    Xmr,
    Cap(Cap),
}

impl Unavailable {
    pub fn name(self) -> &'static str {
        match self {
            Unavailable::Sol => "no_sol",
            Unavailable::Tokens => "no_tokens",
            Unavailable::Xmr => "no_xmr",
            Unavailable::Cap(c) => c.name(),
        }
    }
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unavailable::Sol => f.write_str("not enough SOL for this swap with the ones in progress"),
            Unavailable::Tokens => f.write_str("not enough tokens for this swap with the ones in progress"),
            Unavailable::Xmr => f.write_str("not enough unlocked XMR for this swap with the ones in progress"),
            Unavailable::Cap(c) => write!(f, "the {} cap is reached", c.name()),
        }
    }
}

impl std::error::Error for Unavailable {}

/// What a swap under negotiation asks of the ledger.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub need: Commitment,
    pub risk: Exposure,
}

#[derive(Debug, Default)]
pub struct Ledger {
    book: Mutex<Book>,
    /// One reservation or transfer of our own at a time. Never taken by a
    /// swap in progress: a wallet that hangs while a quote is priced must not
    /// keep a running swap from its next step.
    gate: tokio::sync::Mutex<()>,
    /// Purchases whose funds are reserved and whose escrow is not on chain yet.
    in_doubt: AtomicUsize,
}

/// Held while a purchase is [in doubt](Ledger::in_doubt).
#[derive(Debug)]
pub struct Doubt(Arc<Ledger>);

impl Drop for Doubt {
    fn drop(&mut self) {
        self.0.in_doubt.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Balance readings before giving up, when swaps keep moving funds meanwhile.
const READS: u32 = 5;

impl Ledger {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        crate::lock(&self.book)
    }

    /// Reads the balances while no swap changes the book, and hands both to
    /// `with` together. A check must never pair a balance read before a spend
    /// with a commitment already reduced by it: when the book changed during
    /// the reading, the balances are read again.
    async fn together<F, Fut, T>(&self, balances: F, with: impl FnOnce(Balances, &mut Book) -> T) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Balances>>,
    {
        for _ in 0..READS {
            let before = self.book().version;
            let have = balances().await?;
            let mut book = self.book();
            if book.version == before {
                return Ok(with(have, &mut book));
            }
        }
        bail!("the swaps in progress keep changing the balances; try again")
    }

    /// Reserves what `decide` asks for, if the balances cover it on top of
    /// every existing commitment and it fits the caps. `decide` gets the
    /// inventory at that moment; what it returns besides comes back with the
    /// reservation.
    pub async fn reserve<F, Fut, D, T>(
        self: &Arc<Self>,
        now: i64,
        caps: &Caps,
        basis: Basis,
        balances: F,
        decide: D,
    ) -> Result<(Reservation, T)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Balances>>,
        D: FnOnce(&View) -> Result<(Request, T)>,
    {
        let _gate = self.gate.lock().await;
        let reserved = self.together(balances, |have, book| {
            book.prune(now, caps);
            let (Request { need, risk }, extra) = decide(&book.view(have, basis))?;
            caps.check(book.risks(), &risk, now).map_err(Unavailable::Cap)?;
            let total = book.total().add(need);
            // A sale spends SOL and leaves the reserve alone; in a buy the
            // maker only pays for transactions, which the reserve is for.
            let keep = if risk.direction == Direction::SellXmr { basis.keep } else { 0 };
            ensure!(total.lamports.saturating_add(keep) <= have.lamports, Unavailable::Sol);
            ensure!(total.tokens <= have.tokens, Unavailable::Tokens);
            ensure!(total.piconero <= have.piconero, Unavailable::Xmr);
            let id = book.next;
            book.next += 1;
            book.pending.insert(id, Entry { left: need, risk, flow: Flow::default(), arrived: false });
            Ok((id, extra))
        });
        let (id, extra) = reserved.await??;
        Ok((Reservation { ledger: self.clone(), id: Some(id) }, extra))
    }

    /// Marks a purchase as reserved before its buyer's SOL is on chain. That
    /// lasts seconds, and may come to nothing: another buyer waits for it
    /// rather than being refused.
    pub fn doubt(self: &Arc<Self>) -> Doubt {
        self.in_doubt.fetch_add(1, Ordering::SeqCst);
        Doubt(self.clone())
    }

    pub fn in_doubt(&self) -> bool {
        self.in_doubt.load(Ordering::SeqCst) > 0
    }

    /// Whether this address may start another swap now. Reserves nothing.
    pub fn check_address(&self, taker: &SolPubkey, caps: &Caps, now: i64) -> Result<(), Unavailable> {
        caps.check_address(self.book().risks(), taker, now).map_err(Unavailable::Cap)
    }

    /// Records where a swap stands. Called after every persisted step, and at
    /// startup for every swap on disk. Never waits.
    pub fn update(&self, record: &SwapRecord) {
        self.book().put(record);
    }

    /// The XMR swept from a swap now shows in the wallet's own balance.
    pub fn arrived(&self, swap_id: &[u8; 32]) {
        if let Some(e) = self.book().swaps.get_mut(swap_id) {
            e.arrived = true;
        }
    }

    pub fn committed(&self) -> Commitment {
        self.book().total()
    }

    pub fn totals(&self, now: i64) -> Totals {
        Totals::of(self.book().risks(), now)
    }

    /// The inventory, outside a negotiation: what is committed, and what the
    /// swaps of this run did to it.
    pub async fn inventory<F, Fut>(&self, basis: Basis, balances: F) -> Result<(View, Commitment, Flow)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Balances>>,
    {
        self.together(balances, |have, book| {
            let flow = book.entries().fold(book.past, |sum, e| sum.plus(e.flow));
            (book.view(have, basis), book.total(), flow)
        })
        .await
    }

    /// Runs a transfer of our own that is no swap, such as a cold sweep, while
    /// nothing else reserves funds; and accounts for what it sent.
    ///
    /// A caller that also needs `Env::spending` takes it first, as the swaps
    /// do: the other way round, the two could wait for each other.
    pub async fn transfer<F>(&self, send: F) -> Result<()>
    where
        F: std::future::Future<Output = Result<Flow>>,
    {
        let _gate = self.gate.lock().await;
        let sent = send.await?;
        let mut book = self.book();
        book.past = book.past.plus(sent);
        book.version += 1;
        Ok(())
    }
}

impl Book {
    fn put(&mut self, record: &SwapRecord) {
        self.version += 1;
        let id = record.swap_id();
        let arrived = self.swaps.get(&id).is_some_and(|e| e.arrived);
        let entry = Entry { left: remaining(record), risk: Exposure::of(record), flow: Flow::of(record), arrived };
        // A finished swap stays for the hourly and per-address caps until
        // `prune`; one that did nothing has nothing to remember.
        if entry.left.is_zero() && entry.risk.started.is_none() && !entry.risk.open {
            self.swaps.remove(&id);
        } else {
            self.swaps.insert(id, entry);
        }
    }
}

/// A reservation held during negotiation. Dropping it releases the funds;
/// [`Reservation::bind`] hands them to the agreed swap.
#[derive(Debug)]
pub struct Reservation {
    ledger: Arc<Ledger>,
    id: Option<u64>,
}

impl Reservation {
    /// The taker's address, known once it accepts the quote (PRIV-9): checks
    /// the limits per address and counts this swap towards them.
    pub fn set_taker(&self, taker: SolPubkey, caps: &Caps, now: i64) -> Result<(), Unavailable> {
        let mut book = self.ledger.book();
        caps.check_address(book.risks(), &taker, now).map_err(Unavailable::Cap)?;
        if let Some(e) = self.id.and_then(|id| book.pending.get_mut(&id)) {
            e.risk.taker = Some(taker);
        }
        Ok(())
    }

    pub fn bind(mut self, record: &SwapRecord) {
        let id = self.id.take();
        let mut book = self.ledger.book();
        if let Some(id) = id {
            book.pending.remove(&id);
        }
        book.put(record);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.ledger.book().pending.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    const SOL: Basis = Basis { native: true, keep: 0 };

    fn caps() -> Caps {
        crate::maker::exposure::RiskConfig::default().caps(100_000_000_000_000, false).unwrap()
    }

    fn rich() -> Balances {
        Balances { lamports: 100_000_000, ..Default::default() }
    }

    fn sale(amount: u64) -> Request {
        Request {
            need: Commitment::as_depositor(&Asset::Native, amount, 0),
            risk: Exposure::proposed(Direction::SellXmr, 1_000_000_000_000, amount, false, 10),
        }
    }

    fn buy(piconero: u64) -> Request {
        Request {
            need: Commitment::as_xmr_seller(piconero),
            risk: Exposure::proposed(Direction::BuyXmr, piconero, 1, true, 0),
        }
    }

    async fn reserve(l: &Arc<Ledger>, have: Balances, r: Request) -> Result<Reservation> {
        l.reserve(NOW, &caps(), SOL, || async { Ok(have) }, |_| Ok((r, ()))).await.map(|(r, ())| r)
    }

    fn why(r: Result<Reservation>) -> Unavailable {
        *r.unwrap_err().downcast_ref().unwrap()
    }

    /// The next buyer waits only while some purchase may still come to nothing.
    #[test]
    fn doubts_last_as_long_as_their_purchases() {
        let ledger = Ledger::new();
        assert!(!ledger.in_doubt());
        let (a, b) = (ledger.doubt(), ledger.doubt());
        drop(a);
        assert!(ledger.in_doubt());
        drop(b);
        assert!(!ledger.in_doubt());
    }

    /// A bug in pricing costs that quote, never the swaps in progress.
    #[tokio::test]
    async fn a_panic_while_pricing_hurts_nobody_else() {
        let ledger = Ledger::new();
        let l = ledger.clone();
        let quote = tokio::spawn(async move {
            let boom = |_: &View| -> Result<(Request, ())> { panic!("a bug in pricing") };
            l.reserve(NOW, &caps(), SOL, || async { Ok(rich()) }, boom).await.map(|_| ())
        });
        assert!(quote.await.unwrap_err().is_panic());
        assert_eq!(ledger.committed(), Commitment::default());
        ledger.update(&crate::maker::exposure::tests::record(false, None, true, None));
        assert!(ledger.committed().lamports > 0, "a running swap goes on");
        reserve(&ledger, Balances { lamports: u64::MAX, ..rich() }, sale(1)).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_quotes_cannot_over_commit() {
        let ledger = Ledger::new();
        // Each swap needs 40M + LOCK_COSTS of the 100M lamports: two fit, a third does not.
        let a = reserve(&ledger, rich(), sale(40_000_000)).await.unwrap();
        let b = reserve(&ledger, rich(), sale(40_000_000)).await.unwrap();
        assert_eq!(why(reserve(&ledger, rich(), sale(40_000_000)).await), Unavailable::Sol);
        // A failed negotiation releases its reservation.
        drop(b);
        let c = reserve(&ledger, rich(), sale(40_000_000)).await.unwrap();
        assert_eq!(ledger.committed().lamports, 2 * sale(40_000_000).need.lamports);
        drop((a, c));
        assert_eq!(ledger.committed(), Commitment::default());
    }

    #[tokio::test]
    async fn xmr_is_reserved_until_relayed() {
        let ledger = Ledger::new();
        let have = Balances { lamports: 10_000_000, piconero: 5_000_000_000_000, ..Default::default() };
        let _a = reserve(&ledger, have, buy(3_000_000_000_000)).await.unwrap();
        assert_eq!(why(reserve(&ledger, have, buy(3_000_000_000_000)).await), Unavailable::Xmr);
    }

    /// Quotes racing for the last room of a cap: exactly as many pass as fit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_quotes_never_exceed_a_cap() {
        let ledger = Ledger::new();
        let have = Balances { lamports: u64::MAX / 2, piconero: u64::MAX / 2, ..Default::default() };
        // The freezable cap is 3 × max_xmr = 300 XMR: six swaps of 50.
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..40 {
            let ledger = ledger.clone();
            tasks.spawn(async move {
                let slow = || async {
                    tokio::task::yield_now().await;
                    Ok(have)
                };
                let r = buy(50_000_000_000_000);
                ledger.reserve(NOW, &caps(), SOL, slow, |_| Ok((r, ()))).await.map(|(r, ())| r)
            });
        }
        let results = tasks.join_all().await;
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 6);
        assert_eq!(ledger.totals(NOW).ready_required_xmr, 300_000_000_000_000);
    }

    /// One address cannot open more swaps by negotiating them at once.
    #[tokio::test]
    async fn an_address_counts_while_it_negotiates() {
        let ledger = Ledger::new();
        let taker = SolPubkey([7; 32]);
        let mut held = vec![];
        for _ in 0..2 {
            let r = reserve(&ledger, rich(), sale(1_000_000)).await.unwrap();
            r.set_taker(taker, &caps(), NOW).unwrap();
            held.push(r);
        }
        let r = reserve(&ledger, rich(), sale(1_000_000)).await.unwrap();
        assert_eq!(r.set_taker(taker, &caps(), NOW), Err(Unavailable::Cap(Cap::PerAddress)));
        assert_eq!(r.set_taker(SolPubkey([8; 32]), &caps(), NOW), Ok(()));
        held.pop();
        let r = reserve(&ledger, rich(), sale(1_000_000)).await.unwrap();
        assert_eq!(r.set_taker(taker, &caps(), NOW), Ok(()), "released with its negotiation");
    }

    /// Opening negotiations changes what is free, never what is owned: the
    /// price cannot be tilted by asking for quotes.
    #[tokio::test]
    async fn quotes_do_not_move_what_is_owned() {
        let ledger = Ledger::new();
        let have = Balances { lamports: 900_000_000, tokens: 0, piconero: 9, piconero_total: 10_000_000_000_000 };
        let have = Balances { piconero: 9_000_000_000_000, ..have };
        let _a = reserve(&ledger, have, buy(2_000_000_000_000)).await.unwrap();
        let _b = reserve(&ledger, have, sale(300_000_000)).await.unwrap();
        let basis = Basis { native: true, keep: 100_000_000 };
        let (v, _, _) = ledger.inventory(basis, || async { Ok(have) }).await.unwrap();
        assert_eq!((v.owned_xmr, v.owned_asset), (10_000_000_000_000, 800_000_000));
        assert_eq!((v.free_xmr, v.free_asset), (8_000_000_000_000, 500_000_000));
    }

    /// The SOL kept for transactions is kept once, not per swap; and a buy may
    /// use it, which is what it is for.
    #[tokio::test]
    async fn the_reserve_is_never_offered() {
        let ledger = Ledger::new();
        let have = Balances { lamports: 120_000_000, piconero: 5_000_000_000_000, ..Default::default() };
        let basis = Basis { native: true, keep: 50_000_000 };
        let limits = caps();
        let ask =
            |r: Request| ledger.reserve(NOW, &limits, basis, move || async move { Ok(have) }, move |_| Ok((r, ())));
        let _a = ask(sale(25_000_000)).await.unwrap();
        let _b = ask(sale(25_000_000)).await.unwrap(); // 2 × (25M + LOCK_COSTS) + 50M
        assert!(ask(sale(1)).await.is_err());
        assert!(ask(buy(1_000_000_000_000)).await.is_ok());
    }

    /// A swap that moves funds while a quote reads the balances: the quote
    /// reads them again, and the swap never waits for it.
    #[tokio::test]
    async fn balances_are_read_again_when_a_swap_moves_funds() {
        let ledger = Ledger::new();
        let reads = std::sync::atomic::AtomicU32::new(0);
        let r = sale(1_000_000);
        let balances = || async {
            if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                ledger.book().version += 1; // what `update` does, in the middle of the reading
            }
            Ok(rich())
        };
        ledger.reserve(NOW, &caps(), SOL, balances, |_| Ok((r, ()))).await.unwrap();
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 3);
        let restless = || async {
            ledger.book().version += 1;
            Ok(rich())
        };
        assert!(ledger.reserve(NOW, &caps(), SOL, restless, |_| Ok((r, ()))).await.is_err());
    }
}
