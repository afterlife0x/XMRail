//! The maker: prices, inventory, limits and operation (docs/MAKER.md).
//!
//! The protocol's safety never depends on anything here. This module decides
//! which swaps to offer and at what price; once terms are agreed, the decision
//! tables of `swap-core` run them as they run a taker's.

pub mod breakers;
pub mod config;
pub mod control;
pub mod describe;
pub mod events;
pub mod exposure;
pub mod feeds;
pub mod inventory;
pub mod metrics;
pub mod ops;
pub mod price;
pub mod rebalance;
pub mod run;
pub mod screen;
pub mod spread;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use anyhow::{anyhow, ensure, Context, Result};
use serde_json::{json, Value};
use swap_core::{
    keys::SecretKey,
    monero::{format_xmr, Network},
    policy::{taker_option_secs, Margins, Profile},
    terms::{Asset, SolPubkey},
    Role,
};
use swap_solana::{program::associated_token_address, to_pubkey, to_sol};
use tokio::sync::watch;

use crate::{
    driver::Env,
    ledger::{Balances, Basis, Commitment, Ledger, Request, Reservation, Unavailable, View},
    wire::{Direction, Signed},
};
use breakers::{BalanceWatch, Breaker, Tripped};
use config::{Context_, MakerConfig};
use control::Control;
use events::Events;
use exposure::{Caps, Exposure};
use feeds::Snapshot;
use inventory::{above_floor, skew_bps, Sides};
use ops::label;
use screen::ScreenList;
use spread::{Inputs, Parts, Unpriced};

const PICONERO: u128 = 1_000_000_000_000;
/// Network costs of one swap that the price recovers. A sale leaves a closed
/// swap record behind for ever (1 238 880 lamports of rent, §6.5) and takes
/// four transactions; a buy takes two. Either moves XMR once.
const SALE_LAMPORTS: u64 = 1_400_000;
const BUY_LAMPORTS: u64 = 50_000;
const XMR_FEE: u64 = 100_000_000;

/// The configuration in force and the caps that follow from it.
#[derive(Debug)]
pub struct Active {
    pub config: MakerConfig,
    pub caps: Caps,
    screen: Option<ScreenList>,
}

impl Active {
    /// Checks everything the configuration says and reads what it names.
    fn new(config: MakerConfig, c: &Context_) -> Result<Self> {
        let caps = config.check(c)?;
        let screen = config.screen.file.as_deref().map(ScreenList::read).transpose()?;
        Ok(Self { config, caps, screen })
    }
}

/// Applies the command line on top of the file.
pub type Overrides = Box<dyn Fn(&mut MakerConfig) -> Result<()> + Send + Sync>;

pub struct Maker {
    pub env: Arc<Env>,
    pub ledger: Arc<Ledger>,
    pub asset: Asset,
    /// Decimals of the asset.
    pub decimals: u8,
    pub monero: Network,
    pub mainnet: bool,
    pub control: Control,
    pub events: Events,
    active: RwLock<Arc<Active>>,
    file: Option<PathBuf>,
    overrides: Overrides,
    /// `None` with a fixed price.
    prices: Option<watch::Receiver<Arc<Snapshot>>>,
    /// Breakers that clear by themselves.
    automatic: Mutex<Tripped>,
    health: Mutex<Health>,
    /// When the health check last ran. Apart from `health`, which is held
    /// while the breakers are read.
    beat: Mutex<Option<std::time::Instant>>,
    /// The cluster, as its genesis hash.
    genesis: SolPubkey,
    /// Sellers who handed in their upfront fee wait here for their turn, first
    /// come, first served (§8.5, C5).
    pub paying: tokio::sync::Mutex<()>,
    /// With it this maker recognises what its Monero wallet receives.
    pub view_key: SecretKey,
    /// The last descriptor and when it was signed.
    described: Mutex<Option<(std::time::Instant, Signed)>>,
}

/// What the last health check saw.
#[derive(Debug, Default)]
struct Health {
    watch: BalanceWatch,
    view: Option<(View, Commitment)>,
    /// Amounts of the XMR outputs that can be spent now.
    outputs: Vec<u64>,
    chain_time: i64,
    /// Seconds since the oldest unfinished swap was agreed, about.
    oldest_swap: i64,
}

/// Why no quote is given: a code for the metrics, and what the taker may know.
#[derive(Clone, Debug, PartialEq)]
pub struct Declined {
    pub code: &'static str,
    pub public: &'static str,
}

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.public, self.code)
    }
}

impl std::error::Error for Declined {}

const NOT_NOW: &str = "the maker is not quoting this right now; try again later";
pub(crate) const CANNOT_FUND: &str = "the maker cannot fund this swap now";

/// Prices in atomic units per whole XMR.
#[derive(Clone, Copy, Debug)]
pub struct Mid {
    pub asset: u64,
    pub lamports: u64,
    pub sigma: Option<f64>,
}

/// What a quote offers, with its funds reserved for as long as `reservation`
/// lives.
#[derive(Debug)]
pub struct Offer {
    pub reservation: Reservation,
    /// Atomic units of the asset for the swap.
    pub amount: u64,
    pub parts: Option<Parts>,
    /// The market price it rests on.
    pub mid: Mid,
}

/// A swap a taker asks about.
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    pub direction: Direction,
    pub xmr: u64,
    pub gas_top_up: u32,
    pub profile: &'a Profile,
    pub validity: i64,
    pub fee_confirmations: u16,
}

impl Maker {
    pub fn active(&self) -> Arc<Active> {
        self.active.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn context(&self) -> Context_ {
        Context_ {
            mainnet: self.mainnet,
            monero: self.monero,
            native: self.asset == Asset::Native,
            own: to_sol(&self.env.signer.pubkey()),
            monero_node: !self.env.attesters.is_empty(),
        }
    }

    /// Reads the configuration again. Everything is checked before anything
    /// changes; swaps already agreed keep their terms.
    pub fn reload(&self) -> Result<()> {
        let file = self.file.as_ref().context("this maker was started without --config")?;
        let mut config = MakerConfig::read(file)?;
        (self.overrides)(&mut config)?;
        let new = Active::new(config, &self.context())?;
        if let Some(section) = self.active().config.needs_restart(&new.config) {
            return Err(anyhow!("{section} only changes with a restart; nothing was reloaded"));
        }
        self.events.configure(&new.config.events);
        *self.active.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
        Ok(())
    }

    /// Every breaker tripped now.
    pub fn tripped(&self) -> Tripped {
        let mut all = self.control.tripped();
        all.extend(crate::lock(&self.automatic).clone());
        if !self.alive() {
            all.insert(Breaker::Health, "the maker is not looking after itself (yet)".into());
        }
        all
    }

    /// Whether the health check runs. One round may wait for every timeout it
    /// has.
    fn alive(&self) -> bool {
        crate::lock(&self.beat).is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(300))
    }

    /// Whether this maker serves `d` at all now.
    pub fn open(&self, d: Direction) -> Result<(), Declined> {
        let q = &self.active().config.quotes;
        let (offered, never) = match d {
            Direction::BuyXmr => (q.buy_xmr, "this maker does not sell XMR"),
            Direction::SellXmr => (q.sell_xmr, "this maker does not buy XMR"),
        };
        if !offered {
            return Err(Declined { code: "not_offered", public: never });
        }
        if self.control.draining() {
            return Err(Declined { code: "draining", public: NOT_NOW });
        }
        if self.control.paused(d) {
            return Err(Declined { code: "paused", public: NOT_NOW });
        }
        match self.tripped().keys().find(|b| b.stops(d)) {
            Some(_) => Err(Declined { code: "breaker", public: NOT_NOW }),
            None => Ok(()),
        }
    }

    /// The market price, or the fixed one.
    pub fn mid(&self) -> Result<Mid, Declined> {
        let none = |code| Declined { code, public: NOT_NOW };
        if let Some(f) = &self.active().config.fixed {
            let lamports = f.sol_price.or((self.asset == Asset::Native).then_some(f.price)).unwrap_or(0);
            return Ok(Mid { asset: f.price, lamports, sigma: None });
        }
        let snapshot = self.prices.as_ref().ok_or(none("no_price"))?.borrow().clone();
        let rate = snapshot.current().map_err(|_| none("no_price"))?;
        Ok(Mid {
            asset: price::to_atomic(rate.asset, self.decimals).ok_or(none("no_price"))?,
            lamports: price::to_atomic(rate.sol, 9).ok_or(none("no_price"))?,
            sigma: snapshot.sigma,
        })
    }

    /// What the operator has sent is as good as here for the price, and not for
    /// the floor.
    fn expected(&self, view: &View) -> View {
        let (xmr, asset) = self.control.incoming(events::unix_now());
        View {
            owned_xmr: view.owned_xmr.saturating_add(xmr),
            owned_asset: view.owned_asset.saturating_add(asset),
            ..*view
        }
    }

    /// Prices a swap and reserves its funds, in one step: what is owned, what
    /// is free, the caps and the reservation all come from the same moment.
    pub async fn offer(&self, w: &Wanted<'_>, now: i64) -> Result<Offer> {
        let active = self.active();
        let mid = self.mid()?;
        let decide = |view: &View| -> Result<(Request, (u64, Option<Parts>))> {
            let (amount, parts) = price_swap(&active.config, w, &mid, &self.expected(view))?;
            let need = match w.direction {
                Direction::SellXmr => Commitment::as_depositor(&self.asset, amount, w.gas_top_up),
                Direction::BuyXmr => Commitment::as_xmr_seller(w.xmr),
            };
            let asset = match w.direction {
                Direction::SellXmr => amount.saturating_add(u64::from(w.gas_top_up)),
                Direction::BuyXmr => amount,
            };
            let risk = Exposure::proposed(w.direction, w.xmr, asset, w.profile.ready_required, w.fee_confirmations);
            Ok((Request { need, risk }, (amount, parts)))
        };
        let balances = || self.balances();
        let (reservation, (amount, parts)) =
            self.ledger.reserve(now, &active.caps, self.basis(), balances, decide).await.map_err(|e| {
                match e.downcast_ref::<Unavailable>().map(|u| u.name()) {
                    Some(code) => anyhow::Error::new(Declined { code, public: CANNOT_FUND }),
                    None => e,
                }
            })?;
        Ok(Offer { reservation, amount, parts, mid })
    }

    /// Whether the operator's list names this taker (off by default). The
    /// taker learns nothing more than from any other refusal.
    pub fn screen(&self, taker: &SolPubkey) -> Result<(), Declined> {
        let active = self.active();
        if !active.screen.as_ref().is_some_and(|l| l.contains(taker)) {
            return Ok(());
        }
        let who = active.config.screen.log_matches.then(|| taker.to_string());
        self.events.record("screened", json!({ "result": "refused", "detail": who }));
        Err(Declined { code: "screened", public: NOT_NOW })
    }

    /// Whether a quote given earlier in this negotiation still covers its
    /// cost. Nobody has committed anything yet: a taker that waited for the
    /// market to move asks again.
    pub fn still_good(&self, d: Direction, xmr: u64, amount: u64) -> Result<(), Declined> {
        let moved = Declined { code: "price_moved", public: "the price moved; ask for a new quote" };
        self.open(d)?;
        if self.active().config.fixed.is_some() {
            return Ok(());
        }
        let value = u128::from(xmr) * u128::from(self.mid()?.asset) / PICONERO;
        let good = match d {
            Direction::BuyXmr => u128::from(amount) >= value,
            Direction::SellXmr => u128::from(amount) <= value,
        };
        if good {
            Ok(())
        } else {
            Err(moved)
        }
    }

    /// What the wallets hold.
    pub async fn balances(&self) -> Result<Balances> {
        Ok(self.holdings().await?.0)
    }

    /// Bounded in time: a wallet that hangs must not hold up the next quote.
    async fn holdings(&self) -> Result<(Balances, Vec<u64>)> {
        tokio::time::timeout(std::time::Duration::from_secs(45), self.read_holdings())
            .await
            .context("the wallets did not answer in time")?
    }

    async fn read_holdings(&self) -> Result<(Balances, Vec<u64>)> {
        let me = self.env.signer.pubkey();
        let lamports = self.env.sol.balance(&me).await?;
        let tokens = match &self.asset {
            Asset::Token { mint, token_program } => {
                let account = associated_token_address(&me, &to_pubkey(mint), &to_pubkey(token_program));
                self.env.sol.token_balance(&account).await?
            }
            Asset::Native => 0,
        };
        let funds = self.env.xmr.own_funds().await?;
        let b = Balances { lamports, tokens, piconero: funds.at_once, piconero_total: funds.total };
        Ok((b, funds.spendable))
    }

    /// Why a direction is not quoted now, for `status` and `/readyz`.
    fn reasons(&self, d: Direction) -> Vec<String> {
        let mut out = vec![];
        if let Err(e) = self.open(d) {
            out.push(e.code.to_string());
        }
        out.extend(self.tripped().iter().filter(|(b, _)| b.stops(d)).map(|(b, why)| format!("{}: {why}", b.name())));
        if self.active().config.fixed.is_none() {
            if let Some(Err(e)) = self.prices.as_ref().map(|p| p.borrow().current()) {
                out.push(e);
            }
        }
        out
    }

    /// The operator's view.
    pub fn status(&self) -> Value {
        let active = self.active();
        let h = crate::lock(&self.health);
        let counts = self.env.ops.snapshot();
        let totals = self.ledger.totals(h.chain_time);
        let side = |d: Direction| {
            let why = self.reasons(d);
            json!({ "quoting": why.is_empty(), "reasons": why, "last_quote_bps": counts.parts.get(label(d)) })
        };
        let price = self.prices.as_ref().map(|p| p.borrow().clone());
        let incoming = self.control.incoming(events::unix_now());
        let pairs = |m: &std::collections::BTreeMap<(&'static str, &'static str), u64>| -> Value {
            m.iter().map(|((a, b), n)| (format!("{a}/{b}"), json!(n))).collect::<serde_json::Map<_, _>>().into()
        };
        json!({
            "buy_xmr": side(Direction::BuyXmr),
            "sell_xmr": side(Direction::SellXmr),
            "draining": self.control.draining(),
            "price": price.as_ref().map(|s| json!({
                "asset_per_xmr": s.current().ok().map(|r| r.asset),
                "divergence_bps": s.divergence_bps,
                "sigma": s.sigma,
                "sources": s.sources.iter().map(|f| (f.name.clone(), json!(f.note))).collect::<serde_json::Map<_, _>>(),
            })),
            "inventory": h.view.map(|(v, committed)| json!({
                "xmr_owned": format_xmr(v.owned_xmr),
                "xmr_free": format_xmr(v.free_xmr),
                "xmr_spendable_at_once": format_xmr(v.balances.piconero),
                "xmr_spendable_outputs": h.outputs.len(),
                "asset_owned": v.owned_asset,
                "asset_free": v.free_asset,
                "lamports": v.balances.lamports,
                "committed_lamports": committed.lamports,
            })),
            "exposure": {
                "open_xmr": [format_xmr(totals.open_xmr), format_xmr(active.caps.open_xmr)],
                "ready_required_xmr": [format_xmr(totals.ready_required_xmr), format_xmr(active.caps.ready_required_xmr)],
                "frozen_xmr": [format_xmr(totals.frozen_xmr), format_xmr(active.caps.frozen_xmr)],
                "open_asset": [totals.open_asset, active.caps.open_asset],
                "fast_fee_xmr": [format_xmr(totals.fast_fee_xmr), format_xmr(active.caps.fast_fee_xmr)],
                "hourly_xmr": [format_xmr(totals.hourly_buy_xmr.max(totals.hourly_sell_xmr)), format_xmr(active.caps.hourly_xmr)],
                "hourly_swaps": [totals.hourly_swaps, active.caps.hourly_swaps],
            },
            "incoming": { "piconero": incoming.0, "asset": incoming.1 },
            "swaps_open": pairs(&counts.open),
            "swaps_finished": pairs(&counts.finished),
            "quotes": pairs(&counts.quotes),
            "next_deadline_secs": self.env.ops.next_due().map(|t| t - h.chain_time),
        })
    }

    /// The metrics page.
    pub fn metrics(&self) -> String {
        let mut p = metrics::Page::default();
        let active = self.active();
        let counts = self.env.ops.snapshot();
        let h = crate::lock(&self.health);
        let t = self.ledger.totals(h.chain_time);
        let xmr = |piconero: u64| piconero as f64 / PICONERO as f64;
        let units = |atomic: u64| atomic as f64 / 10f64.powi(i32::from(self.decimals));
        let both = [Direction::BuyXmr, Direction::SellXmr];
        for d in both {
            let on = self.reasons(d).is_empty();
            p.gauge(
                "quoting",
                "Whether this direction is quoted.",
                &[("direction", label(d))],
                f64::from(u8::from(on)),
            );
        }
        let tripped = self.tripped();
        for b in Breaker::ALL {
            let on = f64::from(u8::from(tripped.contains_key(&b)));
            p.gauge("breaker_tripped", "Whether a breaker stops new quotes.", &[("breaker", b.name())], on);
        }
        if let Some(s) = self.prices.as_ref().map(|s| s.borrow().clone()) {
            if let Ok(rate) = s.current() {
                p.gauge("price", "Market price of one XMR in the asset.", &[], rate.asset);
            }
            p.gauge("price_divergence_bps", "Distance between the price sources used.", &[], s.divergence_bps);
            for f in &s.sources {
                let used = f64::from(u8::from(f.used));
                p.gauge("price_source_used", "Whether a source takes part in the price.", &[("source", &f.name)], used);
            }
        }
        for (d, parts) in &counts.parts {
            for (component, v) in [
                ("base", parts.base),
                ("size", parts.size),
                ("option", parts.option),
                ("skew", parts.skew),
                ("total", parts.spread),
                ("cost", parts.cost),
            ] {
                p.gauge("spread_bps", "Parts of the last quote.", &[("direction", d), ("component", component)], v);
            }
        }
        for ((d, result), n) in &counts.quotes {
            p.counter("quotes_total", "Quote requests by result.", &[("direction", d), ("result", result)], *n);
        }
        p.gauge("negotiations_active", "Negotiations in progress.", &[], counts.negotiating as f64);
        p.counter(
            "connections_refused_total",
            "Connections refused before negotiating.",
            &[],
            counts.refused_connections,
        );
        for ((role, phase), n) in &counts.open {
            p.gauge("swaps_open", "Swaps in progress.", &[("role", role), ("phase", phase)], *n as f64);
        }
        for ((role, outcome), n) in &counts.finished {
            p.counter("swaps_finished_total", "Finished swaps.", &[("role", role), ("outcome", outcome)], *n);
        }
        for ((action, result), n) in &counts.transactions {
            p.counter("transactions_total", "Solana transactions.", &[("action", action), ("result", result)], *n);
        }
        p.counter("persist_failures_total", "Swap states that could not be written.", &[], counts.persist_failures);
        if let Some((v, _)) = h.view {
            for (asset, kind, amount) in [
                ("xmr", "owned", xmr(v.owned_xmr)),
                ("xmr", "free", xmr(v.free_xmr)),
                ("xmr", "spendable_at_once", xmr(v.balances.piconero)),
                ("asset", "owned", units(v.owned_asset)),
                ("asset", "free", units(v.free_asset)),
                ("sol", "wallet", v.balances.lamports as f64 / 1e9),
            ] {
                p.gauge("inventory", "Funds in whole units.", &[("asset", asset), ("kind", kind)], amount);
            }
            p.gauge("spendable_outputs", "XMR outputs that can be spent now.", &[], h.outputs.len() as f64);
        }
        let caps = &active.caps;
        let exposure = [
            ("open_xmr", xmr(t.open_xmr), xmr(caps.open_xmr)),
            ("ready_required_xmr", xmr(t.ready_required_xmr), xmr(caps.ready_required_xmr)),
            ("frozen_xmr", xmr(t.frozen_xmr), xmr(caps.frozen_xmr)),
            ("open_asset", units(t.open_asset), units(caps.open_asset)),
            ("fast_fee_xmr", xmr(t.fast_fee_xmr), xmr(caps.fast_fee_xmr)),
            ("hourly_buy_xmr", xmr(t.hourly_buy_xmr), xmr(caps.hourly_xmr)),
            ("hourly_sell_xmr", xmr(t.hourly_sell_xmr), xmr(caps.hourly_xmr)),
            ("hourly_swaps", f64::from(t.hourly_swaps), f64::from(caps.hourly_swaps)),
        ];
        for (cap, v, _) in exposure {
            p.gauge("exposure", "What counts against a cap.", &[("cap", cap)], v);
        }
        for (cap, _, limit) in exposure {
            p.gauge("exposure_limit", "The caps.", &[("cap", cap)], limit);
        }
        if let Some(behind) = self.env.store.mirror_behind() {
            p.gauge("mirror_behind", "Whether a standby would miss something.", &[], f64::from(u8::from(behind)));
        }
        if let Some(list) = &active.screen {
            let stale = f64::from(u8::from(list.stale(active.config.screen.max_age_days)));
            p.gauge("screen_list_stale", "Whether the screening list is too old.", &[], stale);
        }
        p.gauge("frozen_oldest_seconds", "Age of the oldest frozen swap.", &[], t.oldest_frozen as f64);
        let oldest = h.oldest_swap as f64;
        p.gauge("oldest_swap_seconds", "Age of the oldest swap that has not ended.", &[], oldest);
        if let Some(due) = self.env.ops.next_due() {
            p.gauge("next_deadline_seconds", "Time left for the nearest action.", &[], (due - h.chain_time) as f64);
        }
        p.gauge("build_info", "The version running.", &[("version", env!("CARGO_PKG_VERSION"))], 1.0);
        p.finish()
    }

    fn basis(&self) -> Basis {
        Basis { native: self.asset == Asset::Native, keep: self.active().config.float.min_lamports }
    }
}

/// The amount of the asset for a swap, given the inventory.
fn price_swap(c: &MakerConfig, w: &Wanted<'_>, mid: &Mid, view: &View) -> Result<(u64, Option<Parts>), Declined> {
    let too_small = Declined { code: "too_small", public: "the swap is too small for this maker's costs" };
    let overflow = Declined { code: "overflow", public: "amount outside the maker's limits" };
    if c.fixed.is_some() {
        let value = u128::from(w.xmr) * u128::from(mid.asset);
        // In the maker's favour, as everywhere.
        let amount = match w.direction {
            Direction::BuyXmr => value.div_ceil(PICONERO),
            Direction::SellXmr => value / PICONERO,
        };
        let amount = u64::try_from(amount).map_err(|_| overflow)?;
        return if amount == 0 { Err(too_small) } else { Ok((amount, None)) };
    }
    let worth = |piconero: u64| piconero as f64 * mid.asset as f64 / PICONERO as f64;
    let (owned, free) = (
        Sides { xmr: worth(view.owned_xmr), asset: view.owned_asset as f64 },
        Sides { xmr: worth(view.free_xmr), asset: view.free_asset as f64 },
    );
    let value = worth(w.xmr);
    if !above_floor(&c.inventory, owned, free, w.direction, value) {
        return Err(Declined { code: "inventory_floor", public: CANNOT_FUND });
    }
    let taker = if w.direction == Direction::BuyXmr { Role::Alice } else { Role::Bob };
    let lamports = match w.direction {
        Direction::BuyXmr => BUY_LAMPORTS,
        Direction::SellXmr => SALE_LAMPORTS,
    };
    let gas = u128::from(lamports) * u128::from(mid.asset) / u128::from(mid.lamports.max(1));
    let transfer = u128::from(XMR_FEE) * u128::from(mid.asset) / PICONERO;
    let inputs = Inputs {
        direction: w.direction,
        piconero: w.xmr,
        mid: mid.asset,
        option_secs: taker_option_secs(
            w.profile,
            taker,
            w.validity,
            if w.direction == Direction::SellXmr { w.fee_confirmations } else { 0 },
            &Margins::default(),
        ),
        sigma: if c.spread.sigma_auto { mid.sigma.unwrap_or(c.spread.sigma_annual) } else { c.spread.sigma_annual },
        skew_bps: skew_bps(&c.inventory, owned, w.direction, value),
        cost: u64::try_from(gas + transfer).map_err(|_| overflow.clone())?,
    };
    match spread::quote(&c.spread, &inputs) {
        Ok((amount, parts)) => Ok((amount, Some(parts))),
        Err(Unpriced::TooSmall) => Err(too_small),
        Err(Unpriced::TooWide(_)) => Err(Declined { code: "spread_too_wide", public: NOT_NOW }),
        Err(Unpriced::Overflow) => Err(overflow),
    }
}

/// The asset's decimals: SOL has 9, a token says.
pub async fn decimals(env: &Env, asset: &Asset) -> Result<u8> {
    let Asset::Token { mint, token_program } = asset else { return Ok(9) };
    let d = env.sol.mint_decimals(&to_pubkey(mint), &to_pubkey(token_program)).await?;
    ensure!(d <= 12, "a token with {d} decimals is not supported");
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use swap_core::policy::Mobility;

    const XMR: u64 = 1_000_000_000_000;
    /// 6.28 SOL per XMR.
    const MID: Mid = Mid { asset: 6_280_000_000, lamports: 6_280_000_000, sigma: None };

    fn profile(d: Direction) -> Profile {
        let buy = d == Direction::BuyXmr;
        Profile::new(10, Mobility { alice: buy, bob: !buy }, &Margins::default())
    }

    /// `xmr` and `sol`, in whole units, all of it free.
    fn view(xmr: f64, sol: f64) -> View {
        let (x, a) = ((xmr * 1e12) as u64, (sol * 1e9) as u64);
        View { owned_xmr: x, owned_asset: a, free_xmr: x, free_asset: a, ..Default::default() }
    }

    fn ask(c: &MakerConfig, d: Direction, xmr: u64, v: &View) -> Result<(u64, Option<Parts>), Declined> {
        let p = profile(d);
        let validity = c.quotes.validity_secs.get(d);
        let w = Wanted { direction: d, xmr, gas_top_up: 0, profile: &p, validity, fee_confirmations: 1 };
        price_swap(c, &w, &MID, v)
    }

    /// The figures docs/MAKER.md gives for the defaults.
    #[test]
    fn what_the_defaults_charge() {
        let c = MakerConfig::default();
        let v = view(100.0, 628.0);
        let (buy, parts) = ask(&c, Direction::BuyXmr, XMR, &v).unwrap();
        let parts = parts.unwrap();
        assert!((parts.spread - 74.9).abs() < 0.5, "{parts:?}");
        assert!((6.327..6.329).contains(&(buy as f64 / 1e9)), "{buy}");
        let (sell, parts) = ask(&c, Direction::SellXmr, XMR, &v).unwrap();
        let parts = parts.unwrap();
        assert!((parts.spread - 94.8).abs() < 0.5, "{parts:?}");
        assert!((6.217..6.220).contains(&(sell as f64 / 1e9)), "{sell}");
    }

    /// Whatever the inventory, no quote gives up the minimum spread and the
    /// costs; and no taker gains by buying and selling back.
    #[test]
    fn no_inventory_makes_the_maker_sell_under_cost() {
        let c = MakerConfig::default();
        for share in 1..100 {
            let v = view(f64::from(share), f64::from(100 - share) * (MID.asset as f64 / 1e9));
            for xmr in [XMR / 100, XMR / 2, XMR, 3 * XMR, 10 * XMR] {
                let value = xmr as f64 * 6.28e9 / 1e12;
                let (buy, sell) = (ask(&c, Direction::BuyXmr, xmr, &v), ask(&c, Direction::SellXmr, xmr, &v));
                if let Ok((pays, _)) = &buy {
                    assert!(*pays as f64 >= value * 1.003, "{share} {xmr}");
                }
                if let Ok((gets, _)) = &sell {
                    assert!(*gets as f64 <= value * 0.997, "{share} {xmr}");
                }
                for e in [buy.err(), sell.err()].into_iter().flatten() {
                    assert_eq!(e.code, "inventory_floor", "{share} {xmr}");
                }
            }
        }
    }

    /// One-sided demand drives a side to its floor: that direction stops and
    /// the other one gets better, never worse.
    #[test]
    fn one_sided_flow_stops_at_the_floor() {
        let c = MakerConfig::default();
        let (mut xmr, mut sol) = (50.0, 314.0);
        let (mut last_buy, mut last_sell) = (0, 0);
        let mut trades = 0;
        loop {
            let v = view(xmr, sol);
            let (sell, _) = ask(&c, Direction::SellXmr, XMR, &v).unwrap();
            assert!(sell >= last_sell);
            last_sell = sell;
            match ask(&c, Direction::BuyXmr, XMR, &v) {
                Ok((pays, _)) => {
                    assert!(pays >= last_buy, "draining never gets cheaper");
                    last_buy = pays;
                    xmr -= 1.0;
                    sol += pays as f64 / 1e9;
                    trades += 1;
                }
                Err(e) => break assert_eq!(e.code, "inventory_floor"),
            }
            assert!(trades < 50);
        }
        assert!((6.5..8.5).contains(&xmr), "15 % of a target of about 50: {xmr}");
        // Open swaps count against the floor, and not in the price.
        let full = view(50.0, 314.0);
        let busy = View { free_xmr: 8 * XMR, ..full };
        assert_eq!(ask(&c, Direction::BuyXmr, XMR, &busy).unwrap_err().code, "inventory_floor");
        assert_eq!(ask(&c, Direction::SellXmr, XMR, &busy), ask(&c, Direction::SellXmr, XMR, &full));
    }

    #[test]
    fn a_fixed_price_is_the_price() {
        let c = MakerConfig {
            fixed: Some(config::FixedPrice { price: 1_500_000_000, sol_price: None }),
            ..Default::default()
        };
        let p = profile(Direction::BuyXmr);
        let third = 333_333_333_333;
        let w =
            |d| Wanted { direction: d, xmr: third, gas_top_up: 0, profile: &p, validity: 120, fee_confirmations: 0 };
        let mid = Mid { asset: 1_500_000_000, lamports: 1_500_000_000, sigma: None };
        let none = View::default();
        assert_eq!(price_swap(&c, &w(Direction::SellXmr), &mid, &none).unwrap().0, 499_999_999);
        assert_eq!(price_swap(&c, &w(Direction::BuyXmr), &mid, &none).unwrap().0, 500_000_000);
    }
}
