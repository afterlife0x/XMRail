//! What the maker may lose at once, and the caps on it (docs/MAKER.md).
//!
//! Everything comes from the swap records, so a restart counts the same. The
//! ledger applies the caps in the same critical section that reserves the
//! funds: two quotes can never both take the last of a cap.

use serde::{Deserialize, Serialize};
use swap_core::{
    escrow::EscrowPhase, machine::Outcome, monero::format_xmr, policy::SAFE_FEE_CONFIRMATIONS, terms::SolPubkey,
};

use crate::{store::SwapRecord, wire::Direction};

const HOUR: i64 = 3_600;

/// One swap, as the caps see it. In a buy the maker's XMR is at risk, in a
/// sale its SOL or tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exposure {
    pub direction: Direction,
    /// The taker's Solana address, unknown until it commits (PRIV-9).
    pub taker: Option<SolPubkey>,
    pub xmr: u64,
    /// The asset amount; in a sale, with the gas top-up the maker pays.
    pub asset: u64,
    /// The maker's side is in the swap, or may still go there.
    pub open: bool,
    /// The maker's side has left its wallet.
    pub sent: bool,
    /// A claimed sale whose XMR has not finally reached the wallet.
    pub incoming: bool,
    pub ready_required: bool,
    /// A sale the maker locks after fewer fee confirmations than are final.
    pub fast_fee: bool,
    /// From this time on, XMR the maker sent waits for the taker alone: it can
    /// neither claim nor get it back until the taker refunds (§6.3).
    pub frozen_from: Option<i64>,
    /// When the swap began on chain.
    pub started: Option<i64>,
    /// When it ended because the taker did not go on after the maker had sent
    /// its side.
    pub walked_away: Option<i64>,
}

impl Exposure {
    /// A swap under negotiation.
    pub fn proposed(direction: Direction, xmr: u64, asset: u64, ready_required: bool, fee_confirmations: u16) -> Self {
        Self {
            direction,
            taker: None,
            xmr,
            asset,
            open: true,
            sent: false,
            incoming: false,
            ready_required: ready_required && direction == Direction::BuyXmr,
            fast_fee: (1..SAFE_FEE_CONFIRMATIONS).contains(&fee_confirmations),
            frozen_from: None,
            started: None,
            walked_away: None,
        }
    }

    pub fn of(record: &SwapRecord) -> Self {
        match record {
            SwapRecord::Bob(s) => {
                let (t, p) = (&s.terms, &s.progress);
                // A sale we took from another maker holds its signature on the
                // terms. Its counterparty is no taker of ours (MKR-20).
                let ours = p.terms_accept.is_none();
                let sent = p.xmr_lock_txid.is_some() || p.xmr_send_started;
                let ended = p.outcome.is_some() || p.escrow.terminal == Some(EscrowPhase::Claimed);
                let id = p.escrow.identity.as_ref();
                Self {
                    taker: ours.then_some(t.alice_sol),
                    open: !ended,
                    sent,
                    started: id.map(|i| i.created_at),
                    frozen_from: id
                        .filter(|i| i.ready_required && sent && !ended && p.escrow.terminal.is_none())
                        .map(|i| i.t0),
                    walked_away: (ours && sent && p.escrow.terminal == Some(EscrowPhase::Refunded))
                        .then_some(p.escrow.revealed_at)
                        .flatten(),
                    ..Self::proposed(Direction::BuyXmr, t.xmr_amount, t.sol_amount, t.ready_required, 0)
                }
            }
            SwapRecord::Alice(s) => {
                let (t, p) = (&s.terms, &s.progress);
                // A purchase we took from another maker holds its lock
                // commitment. Its counterparty is no taker of ours (MKR-20).
                let ours = s.commitment.is_none();
                let claimed = p.escrow.terminal == Some(EscrowPhase::Claimed);
                let sent = p.lock_submitted || p.escrow.identity.is_some();
                Self {
                    taker: ours.then_some(t.bob_sol),
                    open: p.outcome.is_none() && !claimed,
                    sent,
                    incoming: claimed && p.outcome != Some(Outcome::Swapped) && p.outcome != Some(Outcome::Defrauded),
                    started: p.escrow.identity.as_ref().map(|i| i.created_at).or(p.lock_submitted_at),
                    walked_away: (ours && sent && p.escrow.terminal == Some(EscrowPhase::Refunded))
                        .then_some(p.escrow.revealed_at)
                        .flatten(),
                    ..Self::proposed(
                        Direction::SellXmr,
                        t.xmr_amount,
                        t.sol_amount.saturating_add(u64::from(t.gas_top_up)),
                        false,
                        t.upfront_fee_confirmations,
                    )
                }
            }
        }
    }

    fn frozen(&self, now: i64) -> bool {
        self.frozen_from.is_some_and(|t| now >= t)
    }

    /// Whether the caps may still need this swap at `now`.
    pub fn counts(&self, now: i64, caps: &Caps) -> bool {
        self.open
            || self.incoming
            || self.started.is_some_and(|t| now < t.saturating_add(HOUR))
            || self.walked_away.is_some_and(|t| now < t.saturating_add(caps.walkaway_cooldown))
    }
}

/// What a swap does to the maker's holdings, as bounds: between two steps
/// nobody can tell whether an amount already left, or reached, a wallet.
///
/// Holdings plus these stay the same through any number of swaps, fees aside.
/// When even the upper bound falls below an earlier lower bound, funds went
/// somewhere no swap explains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub xmr: (i128, i128),
    pub asset: (i128, i128),
}

impl Flow {
    pub fn plus(self, o: Flow) -> Flow {
        let sum = |a: (i128, i128), b: (i128, i128)| (a.0 + b.0, a.1 + b.1);
        Flow { xmr: sum(self.xmr, o.xmr), asset: sum(self.asset, o.asset) }
    }

    /// An amount the maker itself sent away.
    pub fn sent(xmr: u64, asset: u64) -> Flow {
        let exact = |v: u64| (i128::from(v), i128::from(v));
        Flow { xmr: exact(xmr), asset: exact(asset) }
    }

    pub fn of(record: &SwapRecord) -> Flow {
        let (outcome, terminal, sent, xmr, asset, buy) = match record {
            SwapRecord::Bob(s) => (
                s.progress.outcome,
                s.progress.escrow.terminal,
                s.progress.xmr_send_started || s.progress.xmr_lock_txid.is_some(),
                s.terms.xmr_amount,
                s.terms.sol_amount,
                true,
            ),
            SwapRecord::Alice(s) => (
                s.progress.outcome,
                s.progress.escrow.terminal,
                s.progress.lock_submitted || s.progress.escrow.identity.is_some(),
                s.terms.xmr_amount,
                s.terms.sol_amount.saturating_add(u64::from(s.terms.gas_top_up)),
                false,
            ),
        };
        let (xmr, asset) = (i128::from(xmr), i128::from(asset));
        let (gives, gets) = if buy { (xmr, asset) } else { (asset, xmr) };
        // What we gave: in between until the swap ends one way or the other.
        let given = match (terminal, outcome) {
            (Some(EscrowPhase::Claimed), _) => (gives, gives),
            (_, Some(_)) => (0, 0),
            _ if sent => (0, gives),
            _ => (0, 0),
        };
        // What we get, once the claim entitles us to it.
        let got = match (terminal, outcome) {
            (Some(EscrowPhase::Claimed), Some(Outcome::Swapped)) => (-gets, -gets),
            (Some(EscrowPhase::Claimed), _) => (-gets, 0),
            _ => (0, 0),
        };
        if buy {
            Flow { xmr: given, asset: got }
        } else {
            Flow { xmr: got, asset: given }
        }
    }
}

/// The caps in force. Amounts in piconero and atomic units of the asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// XMR in open buys.
    pub open_xmr: u64,
    /// SOL or tokens in open sales.
    pub open_asset: u64,
    /// XMR in open buys that only the taker can end (§6.3).
    pub ready_required_xmr: u64,
    /// With this much XMR frozen, no more buys.
    pub frozen_xmr: u64,
    /// XMR of open sales locked on a fee with few confirmations (§8.1).
    pub fast_fee_xmr: u64,
    /// XMR traded in an hour, each way.
    pub hourly_xmr: u64,
    pub hourly_swaps: u32,
    pub per_address: u32,
    /// Seconds an address is refused after it walked away from a swap.
    pub walkaway_cooldown: i64,
}

/// The cap that refused a swap. Never told to the taker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cap {
    OpenXmr,
    OpenAsset,
    ReadyRequired,
    Frozen,
    FastFee,
    HourlyXmr,
    HourlySwaps,
    PerAddress,
    WalkAway,
    FrozenAddress,
}

impl Cap {
    pub fn name(self) -> &'static str {
        match self {
            Cap::OpenXmr => "open_xmr",
            Cap::OpenAsset => "open_asset",
            Cap::ReadyRequired => "ready_required_xmr",
            Cap::Frozen => "frozen_xmr",
            Cap::FastFee => "fast_fee_xmr",
            Cap::HourlyXmr => "hourly_xmr",
            Cap::HourlySwaps => "hourly_swaps",
            Cap::PerAddress => "per_address",
            Cap::WalkAway => "walkaway_cooldown",
            Cap::FrozenAddress => "frozen_address",
        }
    }
}

/// Sums over the swaps on the book.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub open_xmr: u64,
    pub open_asset: u64,
    pub ready_required_xmr: u64,
    pub frozen_xmr: u64,
    pub fast_fee_xmr: u64,
    /// Seconds since the oldest frozen swap froze.
    pub oldest_frozen: i64,
    /// XMR of the swaps begun within the hour, and of those that may begin.
    pub hourly_buy_xmr: u64,
    pub hourly_sell_xmr: u64,
    pub hourly_swaps: u32,
}

impl Totals {
    pub fn of<'a>(swaps: impl Iterator<Item = &'a Exposure>, now: i64) -> Self {
        let mut t = Self::default();
        let add = |sum: &mut u64, v: u64| *sum = sum.saturating_add(v);
        for e in swaps {
            let buy = e.direction == Direction::BuyXmr;
            if e.open {
                if buy {
                    add(&mut t.open_xmr, e.xmr);
                    if e.ready_required {
                        add(&mut t.ready_required_xmr, e.xmr);
                    }
                    if e.frozen(now) {
                        add(&mut t.frozen_xmr, e.xmr);
                        t.oldest_frozen = t.oldest_frozen.max(now - e.frozen_from.unwrap_or(now));
                    }
                } else {
                    add(&mut t.open_asset, e.asset);
                    if e.fast_fee {
                        add(&mut t.fast_fee_xmr, e.xmr);
                    }
                }
            }
            // Only swaps that begin count in the hour. An agreement costs a
            // taker nothing: counting those would let anyone use up the hour.
            // They count while they may still begin.
            let begun = e.started.is_some_and(|s| now < s.saturating_add(HOUR));
            if begun || (e.open && e.started.is_none()) {
                add(if buy { &mut t.hourly_buy_xmr } else { &mut t.hourly_sell_xmr }, e.xmr);
                t.hourly_swaps = t.hourly_swaps.saturating_add(1);
            }
        }
        t
    }
}

impl Caps {
    /// Whether the swap `new` fits beside those on the book.
    pub fn check<'a>(&self, book: impl Iterator<Item = &'a Exposure>, new: &Exposure, now: i64) -> Result<(), Cap> {
        let before = Totals::of(book, now);
        let new = Totals::of(std::iter::once(new), now);
        let over = |have: u64, more: u64, cap: u64| more > 0 && have.saturating_add(more) > cap;
        if over(before.open_xmr, new.open_xmr, self.open_xmr) {
            return Err(Cap::OpenXmr);
        }
        if over(before.ready_required_xmr, new.ready_required_xmr, self.ready_required_xmr) {
            return Err(Cap::ReadyRequired);
        }
        if new.open_xmr > 0 && before.frozen_xmr >= self.frozen_xmr {
            return Err(Cap::Frozen);
        }
        if over(before.open_asset, new.open_asset, self.open_asset) {
            return Err(Cap::OpenAsset);
        }
        if over(before.fast_fee_xmr, new.fast_fee_xmr, self.fast_fee_xmr) {
            return Err(Cap::FastFee);
        }
        if over(before.hourly_buy_xmr, new.hourly_buy_xmr, self.hourly_xmr)
            || over(before.hourly_sell_xmr, new.hourly_sell_xmr, self.hourly_xmr)
        {
            return Err(Cap::HourlyXmr);
        }
        if before.hourly_swaps.saturating_add(new.hourly_swaps) > self.hourly_swaps {
            return Err(Cap::HourlySwaps);
        }
        Ok(())
    }

    /// Whether this taker address may start another swap. Addresses cost
    /// nothing, so this only slows down a careless griefer; the totals are the
    /// real bound.
    pub fn check_address<'a>(
        &self,
        book: impl Iterator<Item = &'a Exposure>,
        taker: &SolPubkey,
        now: i64,
    ) -> Result<(), Cap> {
        let mut open = 0u32;
        for e in book.filter(|e| e.taker.as_ref() == Some(taker)) {
            if e.open && e.frozen(now) {
                return Err(Cap::FrozenAddress);
            }
            if e.walked_away.is_some_and(|t| now < t.saturating_add(self.walkaway_cooldown)) {
                return Err(Cap::WalkAway);
            }
            open += u32::from(e.open);
        }
        if open >= self.per_address {
            return Err(Cap::PerAddress);
        }
        Ok(())
    }
}

/// Configuration of the caps. What is left out follows from `max_xmr`, except
/// that on mainnet the two totals must be written down.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskConfig {
    pub max_open_xmr: Option<super::config::Xmr>,
    /// In atomic units of the asset (lamports for SOL).
    pub max_open_asset: Option<u64>,
    pub max_open_ready_required_xmr: Option<super::config::Xmr>,
    pub max_frozen_xmr: Option<super::config::Xmr>,
    pub max_open_fast_fee_xmr: Option<super::config::Xmr>,
    pub max_new_xmr_per_hour: Option<super::config::Xmr>,
    pub max_new_swaps_per_hour: Option<u32>,
    pub max_open_per_address: Option<u32>,
    pub walkaway_cooldown_secs: Option<u32>,
}

impl RiskConfig {
    pub fn caps(&self, max_xmr: u64, mainnet: bool) -> Result<Caps, String> {
        if mainnet && (self.max_open_xmr.is_none() || self.max_open_asset.is_none()) {
            return Err("on mainnet, risk.max_open_xmr and risk.max_open_asset must be set: \
                        they bound what this maker can lose at once"
                .into());
        }
        let times = |n: u64| max_xmr.saturating_mul(n);
        let or = |v: Option<super::config::Xmr>, default: u64| v.map_or(default, |x| x.0);
        let open_xmr = or(self.max_open_xmr, times(5));
        let caps = Caps {
            open_xmr,
            open_asset: self.max_open_asset.unwrap_or(u64::MAX),
            ready_required_xmr: or(self.max_open_ready_required_xmr, times(3)).min(open_xmr),
            frozen_xmr: or(self.max_frozen_xmr, times(2)),
            fast_fee_xmr: or(self.max_open_fast_fee_xmr, times(2)),
            hourly_xmr: or(self.max_new_xmr_per_hour, times(10)),
            hourly_swaps: self.max_new_swaps_per_hour.unwrap_or(60),
            per_address: self.max_open_per_address.unwrap_or(2),
            walkaway_cooldown: i64::from(self.walkaway_cooldown_secs.unwrap_or(86_400)),
        };
        for (name, cap) in [
            ("max_open_xmr", caps.open_xmr),
            ("max_open_ready_required_xmr", caps.ready_required_xmr),
            ("max_open_fast_fee_xmr", caps.fast_fee_xmr),
            ("max_new_xmr_per_hour", caps.hourly_xmr),
        ] {
            if cap < max_xmr {
                return Err(format!(
                    "risk.{name} ({} XMR) is below max_xmr ({} XMR): the largest swap would never be served",
                    format_xmr(cap),
                    format_xmr(max_xmr)
                ));
            }
        }
        if caps.frozen_xmr == 0 || caps.hourly_swaps == 0 || caps.per_address == 0 {
            return Err("risk: max_frozen_xmr, max_new_swaps_per_hour and max_open_per_address must be above 0".into());
        }
        Ok(caps)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const XMR: u64 = 1_000_000_000_000;
    pub(crate) const NOW: i64 = 1_800_000_000;

    fn caps() -> Caps {
        RiskConfig { max_open_asset: Some(100), ..Default::default() }.caps(10 * XMR, false).unwrap()
    }

    fn buy(xmr: u64) -> Exposure {
        Exposure::proposed(Direction::BuyXmr, xmr * XMR, 5, true, 0)
    }

    fn sell(xmr: u64, asset: u64) -> Exposure {
        Exposure::proposed(Direction::SellXmr, xmr * XMR, asset, false, 1)
    }

    #[test]
    fn each_cap_refuses_only_its_own_kind() {
        let c = caps();
        // 30 XMR of buys fill the freezable cap (3 × max): sales go on.
        let book = [buy(10), buy(10), buy(10)];
        assert_eq!(c.check(book.iter(), &buy(1), NOW), Err(Cap::ReadyRequired));
        assert_eq!(c.check(book.iter(), &sell(1, 10), NOW), Ok(()));
        // The asset cap stops sales, not buys.
        let book = [sell(1, 95)];
        assert_eq!(c.check(book.iter(), &sell(1, 6), NOW), Err(Cap::OpenAsset));
        assert_eq!(c.check(book.iter(), &sell(1, 5), NOW), Ok(()));
        assert_eq!(c.check(book.iter(), &buy(10), NOW), Ok(()));
        // Sales on a fast fee have a cap of their own; a 10-confirmation fee
        // is not in it.
        let book = [sell(10, 1), sell(10, 1)];
        assert_eq!(c.check(book.iter(), &sell(1, 1), NOW), Err(Cap::FastFee));
        assert_eq!(c.check(book.iter(), &Exposure { fast_fee: false, ..sell(1, 1) }, NOW), Ok(()));
        let c = Caps { ready_required_xmr: u64::MAX, ..c };
        assert_eq!(c.check([buy(10); 5].iter(), &buy(1), NOW), Err(Cap::OpenXmr));
    }

    #[test]
    fn frozen_xmr_stops_buys() {
        let c = caps();
        let frozen = Exposure { sent: true, started: Some(NOW - 20_000), frozen_from: Some(NOW), ..buy(10) };
        assert_eq!(c.check([frozen].iter(), &buy(1), NOW), Ok(()));
        assert_eq!(c.check([frozen, frozen].iter(), &buy(1), NOW), Err(Cap::Frozen));
        assert_eq!(c.check([frozen, frozen].iter(), &sell(1, 1), NOW), Ok(()));
        // Not frozen yet a second earlier.
        assert_eq!(c.check([frozen, frozen].iter(), &buy(1), NOW - 1), Ok(()));
    }

    /// Swaps that never begin stop counting in the hour; those that did count
    /// for the whole of it, even when finished.
    #[test]
    fn the_hour_counts_what_began() {
        let c = Caps { hourly_xmr: 10 * XMR, ..caps() };
        let done = |started| Exposure { open: false, started, ..buy(10) };
        assert_eq!(c.check([done(Some(NOW - 3_599))].iter(), &buy(1), NOW), Err(Cap::HourlyXmr));
        assert_eq!(c.check([done(Some(NOW - 3_600))].iter(), &buy(1), NOW), Ok(()));
        assert_eq!(c.check([done(None)].iter(), &buy(1), NOW), Ok(()), "agreed and never locked");
        assert_eq!(c.check([buy(10)].iter(), &buy(1), NOW), Err(Cap::HourlyXmr), "may still begin");
        assert_eq!(c.check([buy(10)].iter(), &sell(1, 1), NOW), Ok(()), "each way on its own");
        let c = Caps { hourly_swaps: 2, ..caps() };
        assert_eq!(c.check([buy(1), sell(1, 1)].iter(), &buy(1), NOW), Err(Cap::HourlySwaps));
    }

    #[test]
    fn addresses() {
        let c = caps();
        let (a, b) = (SolPubkey([1; 32]), SolPubkey([2; 32]));
        let of = |e: Exposure| Exposure { taker: Some(a), ..e };
        let two = [of(buy(1)), of(sell(1, 1))];
        assert_eq!(c.check_address(two.iter(), &a, NOW), Err(Cap::PerAddress));
        assert_eq!(c.check_address(two.iter(), &b, NOW), Ok(()));
        let gone = [of(Exposure { open: false, walked_away: Some(NOW - 86_399), ..buy(1) })];
        assert_eq!(c.check_address(gone.iter(), &a, NOW), Err(Cap::WalkAway));
        assert_eq!(c.check_address(gone.iter(), &a, NOW + 1), Ok(()));
        let frozen = [of(Exposure { frozen_from: Some(NOW), ..buy(1) })];
        assert_eq!(c.check_address(frozen.iter(), &a, NOW), Err(Cap::FrozenAddress));
        assert_eq!(c.check_address(frozen.iter(), &a, NOW - 1), Ok(()));
    }

    const SIZE: u64 = 5 * XMR;
    const PAID: u64 = 30_000_000_000;
    const TOP_UP: u32 = 2_000_000;
    const T0: i64 = NOW + 10_000;
    const ALICE: SolPubkey = SolPubkey([1; 32]);
    const BOB: SolPubkey = SolPubkey([2; 32]);

    fn terms(buy: bool) -> swap_core::terms::SwapTerms {
        swap_core::terms::SwapTerms {
            version: swap_core::terms::PROTOCOL_VERSION,
            chain: Default::default(),
            solana_genesis: [3; 32],
            program_id: SolPubkey([4; 32]),
            monero_network: swap_core::monero::Network::Stagenet,
            alice_sol: ALICE,
            bob_sol: BOB,
            asset: swap_core::terms::Asset::Native,
            sol_amount: PAID,
            xmr_amount: SIZE,
            xmr_confirmations: 15,
            lock_window: 1_200,
            t0_delay: 10_000,
            t1_delay: 32_400,
            ready_required: buy,
            xmr_restore_height: 1,
            expires_at: NOW + 120,
            gas_top_up: if buy { 0 } else { TOP_UP },
            upfront_fee_xmr: if buy { 0 } else { 1_000_000_000 },
            upfront_fee_confirmations: u16::from(!buy),
            upfront_fee_address: None,
            alice_entropy: [5; 32],
            bob_entropy: [6; 32],
        }
    }

    /// The record of one swap as the maker's driver leaves it.
    pub(crate) fn record(buy: bool, escrow: Option<EscrowPhase>, sent: bool, outcome: Option<Outcome>) -> SwapRecord {
        use swap_core::{alice::AliceState, bob::BobState, machine::EscrowMemory, setup::OwnKeys, Role};
        let master = swap_core::keys::MasterSecret::from_bytes([9; 32]);
        let terms = terms(buy);
        let keys = |role| OwnKeys::derive(&master, &terms.digest(), role);
        let memory = EscrowMemory {
            terminal: escrow.filter(|p| matches!(p, EscrowPhase::Claimed | EscrowPhase::Refunded)),
            revealed_at: escrow
                .filter(|p| matches!(p, EscrowPhase::Claimed | EscrowPhase::Refunded))
                .map(|_| NOW + 5_000),
            identity: escrow.map(|_| swap_core::machine::EscrowIdentity {
                created_at: NOW,
                t0: T0,
                ready_required: buy,
                amount: PAID,
                mint: SolPubkey([0; 32]),
                refund_point: [0; 32],
                claim_point: [0; 32],
            }),
            ..Default::default()
        };
        if buy {
            let mut s = BobState {
                keys: keys(Role::Bob),
                terms,
                peer: None,
                recipient_memo: None,
                privacy: Default::default(),
                restored: None,
                progress: Default::default(),
            };
            s.progress.xmr_send_started = sent;
            s.progress.xmr_lock_txid = sent.then(|| "tx".into());
            s.progress.escrow = memory;
            s.progress.outcome = outcome;
            SwapRecord::Bob(s)
        } else {
            let mut s = AliceState {
                keys: keys(Role::Alice),
                terms,
                peer: None,
                depositor_memo: None,
                recipient_memo: None,
                commitment: None,
                privacy: Default::default(),
                restored: None,
                progress: Default::default(),
            };
            s.progress.lock_submitted = sent;
            s.progress.lock_submitted_at = sent.then_some(NOW);
            s.progress.escrow = memory;
            s.progress.outcome = outcome;
            SwapRecord::Alice(s)
        }
    }

    /// What is at risk at every step of a buy, the maker being Bob.
    #[test]
    fn a_buy_step_by_step() {
        use EscrowPhase::*;
        let (x, a) = (i128::from(SIZE), i128::from(PAID));
        // (phase, XMR sent, outcome) → (open, sent, frozen at t0, walked away), flow of XMR and asset
        type Case =
            ((Option<EscrowPhase>, bool, Option<Outcome>), (bool, bool, bool, bool), (i128, i128), (i128, i128));
        let cases: [Case; 8] = [
            ((None, false, None), (true, false, false, false), (0, 0), (0, 0)),
            ((None, false, Some(Outcome::Aborted)), (false, false, false, false), (0, 0), (0, 0)),
            ((Some(Locked), false, None), (true, false, false, false), (0, 0), (0, 0)),
            ((Some(Locked), true, None), (true, true, true, false), (0, x), (0, 0)),
            ((Some(Claimed), true, None), (false, true, false, false), (x, x), (-a, 0)),
            ((Some(Claimed), true, Some(Outcome::Swapped)), (false, true, false, false), (x, x), (-a, -a)),
            ((Some(Refunded), true, None), (true, true, false, true), (0, x), (0, 0)),
            ((Some(Refunded), true, Some(Outcome::Refunded)), (false, true, false, true), (0, 0), (0, 0)),
        ];
        for ((phase, sent, outcome), (open, out, frozen, walked), xmr, asset) in cases {
            let r = record(true, phase, sent, outcome);
            let e = Exposure::of(&r);
            let case = format!("{phase:?} {sent} {outcome:?}");
            assert_eq!((e.direction, e.taker, e.xmr), (Direction::BuyXmr, Some(ALICE), SIZE), "{case}");
            assert_eq!((e.open, e.sent, e.frozen(T0), e.walked_away.is_some()), (open, out, frozen, walked), "{case}");
            assert!(!e.frozen(T0 - 1) && e.ready_required && !e.fast_fee, "{case}");
            assert_eq!(Flow::of(&r), Flow { xmr, asset }, "{case}");
        }
    }

    /// A data directory that also takes from other makers: a swap it took
    /// blames its counterparty for nothing, and keeps no address from
    /// trading with the maker, but its amounts still count (MKR-20).
    #[test]
    fn a_swap_taken_from_another_maker_blames_nobody() {
        use swap_core::{bob::SignedPayload, fraud::MakerCommitment};
        let refunded = |buy| record(buy, Some(EscrowPhase::Refunded), true, Some(Outcome::Refunded));
        let (mine_bought, mine_sold) = (Exposure::of(&refunded(false)), Exposure::of(&refunded(true)));
        assert!(mine_bought.walked_away.is_some() && mine_sold.walked_away.is_some());
        let commitment = MakerCommitment { maker: SolPubkey([1; 32]), signature: [2; 64] };
        for mut taken in [refunded(false), refunded(true)] {
            match &mut taken {
                SwapRecord::Alice(s) => s.commitment = Some(commitment.clone()),
                SwapRecord::Bob(s) => {
                    s.progress.terms_accept = Some(SignedPayload { payload: "00".into(), signature: "00".into() })
                }
            }
            let e = Exposure::of(&taken);
            assert_eq!((e.taker, e.walked_away), (None, None));
            assert!(e.sent && e.xmr == SIZE);
        }
    }

    /// The same for a sale, the maker being Alice.
    #[test]
    fn a_sale_step_by_step() {
        use EscrowPhase::*;
        let (x, a) = (i128::from(SIZE), i128::from(PAID + u64::from(TOP_UP)));
        // (phase, lock sent, outcome) → (open, sent, incoming, walked away), flow of XMR and asset
        type Case =
            ((Option<EscrowPhase>, bool, Option<Outcome>), (bool, bool, bool, bool), (i128, i128), (i128, i128));
        let cases: [Case; 9] = [
            ((None, false, None), (true, false, false, false), (0, 0), (0, 0)),
            ((None, false, Some(Outcome::Aborted)), (false, false, false, false), (0, 0), (0, 0)),
            ((None, true, None), (true, true, false, false), (0, 0), (0, a)),
            ((Some(Locked), true, None), (true, true, false, false), (0, 0), (0, a)),
            ((Some(Ready), true, None), (true, true, false, false), (0, 0), (0, a)),
            ((Some(Claimed), true, None), (false, true, true, false), (-x, 0), (a, a)),
            ((Some(Claimed), true, Some(Outcome::Swapped)), (false, true, false, false), (-x, -x), (a, a)),
            ((Some(Claimed), true, Some(Outcome::Defrauded)), (false, true, false, false), (-x, 0), (a, a)),
            ((Some(Refunded), true, Some(Outcome::Refunded)), (false, true, false, true), (0, 0), (0, 0)),
        ];
        for ((phase, sent, outcome), (open, out, incoming, walked), xmr, asset) in cases {
            let r = record(false, phase, sent, outcome);
            let e = Exposure::of(&r);
            let case = format!("{phase:?} {sent} {outcome:?}");
            assert_eq!((e.direction, e.taker), (Direction::SellXmr, Some(BOB)), "{case}");
            assert_eq!(e.asset, PAID + u64::from(TOP_UP), "{case}");
            assert_eq!((e.open, e.sent, e.incoming, e.walked_away.is_some()), (open, out, incoming, walked), "{case}");
            assert!(!e.frozen(i64::MAX) && e.fast_fee && !e.ready_required, "{case}");
            assert_eq!(Flow::of(&r), Flow { xmr, asset }, "{case}");
        }
    }

    #[test]
    fn nothing_overflows() {
        let c = Caps { open_xmr: u64::MAX, ready_required_xmr: u64::MAX, ..caps() };
        let huge = Exposure { xmr: u64::MAX, ..buy(1) };
        assert_eq!(c.check([huge, huge].iter(), &huge, NOW), Err(Cap::HourlyXmr));
    }

    #[test]
    fn configuration_is_checked() {
        let max = 10 * XMR;
        assert!(RiskConfig::default().caps(max, false).is_ok());
        assert!(RiskConfig::default().caps(max, true).unwrap_err().contains("mainnet"));
        let x = |v: u64| Some(super::super::config::Xmr(v * XMR));
        let set = RiskConfig { max_open_xmr: x(20), max_open_asset: Some(1), ..Default::default() };
        // The freezable cap is never above the total.
        assert_eq!(set.caps(max, true).unwrap().ready_required_xmr, 20 * XMR);
        assert!(RiskConfig { max_open_xmr: x(9), ..Default::default() }.caps(max, false).is_err());
        assert!(RiskConfig { max_new_swaps_per_hour: Some(0), ..Default::default() }.caps(max, false).is_err());
    }
}
