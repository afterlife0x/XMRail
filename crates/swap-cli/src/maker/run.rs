//! Running the maker: the endpoint, the swaps left from the last run, and the
//! tasks that watch over it.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use swap_core::{machine::Outcome, monero::format_xmr, terms::Asset};
use swap_monero::{MoneroBackend, Relayed};
use swap_solana::{program::system_transfer, rpc::SubmitOpts, to_pubkey};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};

use super::{
    breakers::{Breaker, Tripped},
    config::{Context_, MakerConfig},
    control::{self, Command, Control, Incoming, Side},
    decimals,
    events::{self, Events},
    exposure::Flow,
    feeds::{self, Feeds},
    inventory::Sides,
    metrics,
    ops::outcome_label,
    rebalance, Active, Maker, Overrides,
};
use crate::{
    admission::Admission,
    driver::{self, Env},
    ledger::{Ledger, View},
    negotiate,
    store::SwapRecord,
    wire::{identity_to_string, Direction, MakerTransport},
};

/// Concurrent negotiations a maker serves; further connections are refused.
const MAX_NEGOTIATIONS: usize = 32;
/// Pause after a failed `accept`, doubled on each failure in a row.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
/// How often the maker looks after itself.
const HEALTH_EVERY: Duration = Duration::from_secs(30);
/// An outage shorter than this stops nothing by itself: a quote that needs
/// what is down fails anyway.
const OUTAGE: Duration = Duration::from_secs(60);
/// How often a maker re-evaluates swaps it reported as Defrauded.
const DEFRAUDED_RECHECK: Duration = Duration::from_secs(3_600);
/// How often it looks for unfinished swaps that nobody drives, and how long
/// after its quote expired a swap may still be under negotiation.
const ORPHANS_EVERY: Duration = Duration::from_secs(120);
const NEGOTIATION_OVER: i64 = 900;
/// Housekeeping transfers (splitting, cold storage) happen at most this often.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(1_800);

pub struct Options {
    pub asset: Asset,
    pub mainnet: bool,
    pub monero: swap_core::monero::Network,
    pub data_dir: PathBuf,
    pub config: Option<PathBuf>,
    pub overrides: Overrides,
    pub proxy: Option<String>,
    pub listen: String,
    pub metrics_listen: Option<String>,
    pub metrics_public: bool,
    pub descriptor_listen: Option<String>,
    pub start_paused: bool,
    pub max_per_peer: usize,
    pub negotiations_per_minute: u32,
    pub log_peer_addresses: bool,
    /// Swaps to go on with.
    pub unfinished: Vec<SwapRecord>,
}

impl Maker {
    /// Checks the configuration and builds the maker; nothing is served yet.
    async fn new(env: Arc<Env>, ledger: Arc<Ledger>, o: &mut Options) -> Result<(Self, Option<Feeds>)> {
        let mut config = match &o.config {
            Some(path) => MakerConfig::read(path)?,
            None => MakerConfig::default(),
        };
        (o.overrides)(&mut config)?;
        let native = o.asset == Asset::Native;
        let own = swap_solana::to_sol(&env.signer.pubkey());
        let monero_node = !env.attesters.is_empty();
        let active = Active::new(config, &Context_ { mainnet: o.mainnet, monero: o.monero, native, own, monero_node })?;
        let config = &active.config;
        let feeds = match &config.fixed {
            Some(f) => {
                warn!(price = f.price, "fixed price: for test networks only");
                None
            }
            None => {
                let feeds = Feeds::new(&config.feeds, !native, o.proxy.as_deref())?;
                ensure!(
                    feeds.len() >= config.price.min_sources,
                    "{} price sources are configured, and price.min_sources asks for {}",
                    feeds.len(),
                    config.price.min_sources
                );
                Some(feeds)
            }
        };
        let decimals = decimals(&env, &o.asset).await?;
        let genesis = swap_core::terms::SolPubkey(env.sol.genesis_hash().await?);
        let view_key = env.xmr.view_key().await.context("reading the Monero wallet's view key")?;
        let control = Control::open(&o.data_dir, o.start_paused)?;
        let events = Events::new(&env.store, &config.events);
        let overrides = std::mem::replace(&mut o.overrides, Box::new(|_| Ok(())));
        Ok((
            Self {
                env,
                ledger,
                asset: o.asset,
                decimals,
                monero: o.monero,
                mainnet: o.mainnet,
                control,
                events,
                active: std::sync::RwLock::new(Arc::new(active)),
                file: o.config.clone(),
                overrides,
                prices: None,
                automatic: Default::default(),
                health: Default::default(),
                beat: Default::default(),
                genesis,
                paying: Default::default(),
                view_key,
                described: Default::default(),
            },
            feeds,
        ))
    }
}

/// Runs the maker until it is told to exit.
pub async fn run(env: Arc<Env>, ledger: Arc<Ledger>, mut o: Options) -> Result<()> {
    let (mut maker, feeds) = Maker::new(env.clone(), ledger.clone(), &mut o).await?;
    // Every address is bound before any driver starts: a busy port then stops
    // the maker before it acts, never in the middle of a swap.
    let listener = TcpListener::bind(&o.listen).await.with_context(|| format!("listening on {}", o.listen))?;
    let metrics_listener = match &o.metrics_listen {
        Some(at) => {
            let l = TcpListener::bind(at).await.with_context(|| format!("listening on {at} for metrics"))?;
            ensure!(
                o.metrics_public || l.local_addr()?.ip().is_loopback(),
                "the metrics tell what this maker holds: serve them on a loopback address, or pass --metrics-public"
            );
            Some(l)
        }
        None => None,
    };
    let descriptor_listener = match &o.descriptor_listen {
        Some(at) => Some(TcpListener::bind(at).await.with_context(|| format!("listening on {at} for descriptors"))?),
        None => None,
    };
    let socket = match control::listen(&o.data_dir) {
        Ok(s) => Some(s),
        Err(e) if o.mainnet => return Err(e.context("the control socket is needed on mainnet")),
        Err(e) => {
            warn!("no control socket, so `maker-ctl` will not work: {e:#}");
            None
        }
    };

    // What every swap on disk may still spend, and puts at risk, counts before
    // the first quote; finished ones too, for the caps per hour and address.
    for r in &env.store.list()?.records {
        ledger.update(r);
    }

    let mut price_task = None;
    let (snapshots, prices) = watch::channel(Arc::new(feeds::no_snapshot(maker.active().config.price.min_sources)));
    if feeds.is_some() {
        maker.prices = Some(prices);
    }
    let maker = Arc::new(maker);
    if let Some(feeds) = feeds {
        let limits = maker.clone();
        price_task = Some(tokio::spawn(feeds::run(feeds, move || limits.active().config.price.clone(), snapshots)));
    }

    tokio::spawn(resume(maker.clone(), std::mem::take(&mut o.unfinished)));
    tokio::spawn(recheck_defrauded(maker.clone()));
    tokio::spawn(reload_on_hangup(maker.clone()));
    if let Some(l) = metrics_listener {
        let m = maker.clone();
        tokio::spawn(metrics::serve(l, move |path| page(&m, path)));
    }
    if let Some(l) = descriptor_listener {
        let m = maker.clone();
        tokio::spawn(metrics::serve(l, move |path| descriptor_page(&m, path)));
    }
    if let Some(l) = socket {
        tokio::spawn(serve_control(maker.clone(), l));
    }
    info!(
        identity = %identity_to_string(&env.store.identity().verifying_key()),
        solana = %env.signer.pubkey(),
        listen = %o.listen,
        "maker ready"
    );
    tokio::select! {
        r = accept(maker.clone(), listener, &o) => r,
        // It ends when the operator asked for an exit and no swap is left.
        () = look_after_for_ever(maker.clone()) => Ok(()),
        // Without a price there are no quotes, and the swaps in progress do
        // not need one: they go on.
        () = async { if let Some(t) = price_task { error!("ATTENTION: the price task stopped, no more quotes: {:?}", t.await) } std::future::pending().await } => Ok(()),
    }
}

/// A bug in the health check must neither end the swaps in progress nor leave
/// the maker without one. Meanwhile nothing is quoted ([`Breaker::Health`]).
async fn look_after_for_ever(maker: Arc<Maker>) {
    while let Err(e) = tokio::spawn(look_after(maker.clone())).await {
        error!("ATTENTION: the health check stopped and starts again: {e}");
        tokio::time::sleep(HEALTH_EVERY).await;
    }
}

/// SIGHUP reads the configuration again, as `maker-ctl reload` does.
async fn reload_on_hangup(maker: Arc<Maker>) {
    let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => return warn!("SIGHUP will not reload the configuration: {e}"),
    };
    while hangup.recv().await.is_some() {
        match maker.reload() {
            Ok(()) => info!("configuration reloaded"),
            Err(e) => error!("configuration not reloaded: {e:#}"),
        }
    }
}

/// Counts a negotiation while it lasts, however it ends.
struct Negotiating(Arc<Env>);

impl Negotiating {
    fn start(env: &Arc<Env>) -> Self {
        env.ops.negotiating(true);
        Self(env.clone())
    }
}

impl Drop for Negotiating {
    fn drop(&mut self) {
        self.0.ops.negotiating(false);
    }
}

/// Accepts takers for ever.
async fn accept(maker: Arc<Maker>, listener: TcpListener, o: &Options) -> Result<()> {
    let env = maker.env.clone();
    // Negotiations are bounded so that idle connections cannot pile up; a swap
    // that reached the chain no longer holds a slot.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_NEGOTIATIONS));
    let transport = Arc::new(MakerTransport::new(&env.store.identity(), env.store.noise_static()));
    // One peer can hold neither every slot nor every reservation.
    let admission = Admission::new(o.max_per_peer, o.negotiations_per_minute);
    if o.max_per_peer == 0 && o.negotiations_per_minute == 0 {
        warn!("per-peer limits are off: rely on the front end (Tor, proxy) to limit peers");
    } else if listener.local_addr()?.ip().is_loopback() {
        warn!("listening on a loopback address with per-peer limits: behind Tor or a proxy every peer shares one address; consider --max-per-peer 0 --negotiations-per-minute 0");
    }
    let mut backoff = ACCEPT_BACKOFF_MIN;
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => {
                backoff = ACCEPT_BACKOFF_MIN;
                accepted
            }
            // A peer that resets before being accepted, or running out of file
            // descriptors, is transient: no peer can stop the maker, and the
            // swaps it drives go on (CLI-17).
            Err(e) => {
                warn!(error = %e, "accepting a connection failed; retrying");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };
        let peer = if o.log_peer_addresses { address.to_string() } else { admission.pseudonym(address.ip()) };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            env.ops.refused_connection();
            info!(%peer, "busy: refusing connection");
            continue;
        };
        let ticket = match admission.admit(address.ip()) {
            Ok(t) => t,
            Err(why) => {
                // Closed before the handshake: a refusal costs no work.
                env.ops.refused_connection();
                info!(%peer, "refusing connection: {why}");
                continue;
            }
        };
        let (maker, transport) = (maker.clone(), transport.clone());
        tokio::spawn(async move {
            let env = maker.env.clone();
            info!(%peer, "taker connected");
            let counted = Negotiating::start(&env);
            let negotiated = negotiate::serve_taker(&maker, &transport, stream).await;
            drop((slot, ticket, counted));
            match negotiated {
                Ok(record) => match drive(&maker, record).await {
                    Ok(outcome) => info!(?outcome, "swap with {peer} finished"),
                    Err(e) => error!("swap with {peer} stopped: {e:#}"),
                },
                Err(e) => info!("negotiation with {peer} ended: {e:#}"),
            }
        });
    }
}

/// Drives a swap to its outcome and writes that down.
async fn drive(maker: &Maker, record: SwapRecord) -> Result<Outcome> {
    let (swap, before) = (hex::encode(record.swap_id()), record.outcome());
    let outcome = driver::run(&maker.env, record).await?;
    if before != Some(outcome) {
        maker.events.record("finished", json!({ "swap": swap, "result": outcome_label(outcome) }));
    }
    Ok(outcome)
}

/// Goes on with the swaps of earlier runs, all at once: one that waits for
/// hours, or fails, never delays another's deadline.
async fn resume(maker: Arc<Maker>, records: Vec<SwapRecord>) {
    let mut tasks = tokio::task::JoinSet::new();
    for r in records {
        let maker = maker.clone();
        info!(swap = %hex::encode(r.swap_id()), "resuming");
        tasks.spawn(async move { (r.swap_id(), drive(&maker, r).await) });
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((id, Ok(outcome))) => info!(swap = %hex::encode(id), ?outcome, "resumed swap finished"),
            Ok((id, Err(e))) => error!(swap = %hex::encode(id), "swap driver stopped: {e:#}"),
            Err(e) => error!("swap driver panicked: {e}"),
        }
    }
}

/// A Defrauded swap stays open (RACE-9): the counterparty may still pay in
/// full, which turns it into Swapped, and a partial payment is swept.
async fn recheck_defrauded(maker: Arc<Maker>) {
    let env = maker.env.clone();
    loop {
        tokio::time::sleep(DEFRAUDED_RECHECK).await;
        let records = match env.store.list() {
            Ok(l) => l.records,
            Err(e) => {
                warn!("cannot list swaps to re-check: {e:#}");
                continue;
            }
        };
        for r in records {
            if r.outcome() == Some(Outcome::Defrauded) && !env.is_driving(&r.swap_id()) {
                let maker = maker.clone();
                tokio::spawn(async move {
                    if let Err(e) = drive(&maker, r).await {
                        warn!("re-check of a defrauded swap stopped: {e:#}");
                    }
                });
            }
        }
    }
}

/// Swaps on disk that need a driver and have none: a driver never gives up by
/// itself, so one that is gone met a bug. Their deadlines do not wait.
fn orphans(records: Vec<SwapRecord>, driven: impl Fn(&[u8; 32]) -> bool, now: i64) -> Vec<SwapRecord> {
    records
        .into_iter()
        // A swap just agreed is on disk an instant before its driver starts.
        .filter(|r| r.outcome().is_none() && r.terms().expires_at + NEGOTIATION_OVER < now)
        .filter(|r| !driven(&r.swap_id()))
        .collect()
}

/// Seconds since the first of the unfinished swaps was agreed, or rather since
/// its quote expired; 0 without any.
fn oldest(records: &[SwapRecord], now: i64) -> i64 {
    let open = records.iter().filter(|r| r.outcome().is_none());
    open.map(|r| now.saturating_sub(r.terms().expires_at).max(0)).max().unwrap_or(0)
}

/// A condition that must last before it counts.
#[derive(Debug, Default)]
struct Lasting(Option<Instant>);

impl Lasting {
    fn over(&mut self, bad: bool, limit: Duration) -> bool {
        if !bad {
            self.0 = None;
            return false;
        }
        self.0.get_or_insert_with(Instant::now).elapsed() >= limit
    }
}

/// Watches balances, nodes and deadlines, trips and clears the breakers, and
/// keeps the wallet in order. Returns when the maker should exit.
async fn look_after(maker: Arc<Maker>) {
    let start = Instant::now();
    let (mut wallets_down, mut attesters_down) = (Lasting::default(), Lasting::default());
    let (mut housekeeping, mut pruned): (Option<Instant>, Option<Instant>) = (None, None);
    let mut low = rebalance::Watch::default();
    // `resume` starts the drivers of the last run meanwhile.
    let mut looked = Instant::now();
    let mut idle_rounds = 0;
    loop {
        let env = &maker.env;
        let active = maker.active();
        let mut automatic = Tripped::new();

        let spendable = std::sync::Mutex::new(vec![]);
        let read = tokio::time::timeout(
            Duration::from_secs(90),
            maker.ledger.inventory(maker.basis(), || async {
                let (b, outputs) = maker.holdings().await?;
                *crate::lock(&spendable) = outputs;
                Ok(b)
            }),
        )
        .await
        .map_err(|_| anyhow!("no answer in time"))
        .and_then(|r| r);
        let chain_time = env.sol.now().await;
        let readable = read.is_ok() && chain_time.is_ok();
        if let Err(e) = &read {
            warn!("cannot read the wallets: {e:#}");
        }
        if wallets_down.over(!readable, OUTAGE) {
            automatic.insert(Breaker::Wallets, "the wallets or the Solana RPCs do not answer".into());
        }
        // At once: without it, a seller could pay our fee and never see our lock.
        if let Err(e) = env.signer.check().await {
            automatic.insert(Breaker::Wallets, format!("no Solana signature can be had: {e:#}"));
        }
        let now = chain_time.unwrap_or_else(|_| crate::lock(&maker.health).chain_time);
        if let Ok((view, committed, flow)) = read {
            rebalance_if_low(&maker, &active, &view, &mut low);
            let reason = {
                let mut h = crate::lock(&maker.health);
                h.view = Some((view, committed));
                h.outputs = spendable.into_inner().expect("outputs");
                let at = start.elapsed().as_millis() as u64;
                let drop_bps = active.config.breakers.balance_drop_bps;
                h.watch.observe(at, &view.balances, maker.asset == Asset::Native, flow, drop_bps)
            };
            if let Some(why) = reason {
                trip(&maker, Breaker::Balance, &why);
            }
        }
        crate::lock(&maker.health).chain_time = now;
        *crate::lock(&maker.beat) = Some(Instant::now());

        if looked.elapsed() >= ORPHANS_EVERY {
            looked = Instant::now();
            let records = env.store.list().map(|l| l.records);
            if let Ok(records) = &records {
                crate::lock(&maker.health).oldest_swap = oldest(records, now);
            }
            match records.map(|r| orphans(r, |id| env.is_driving(id), now)) {
                Ok(lost) if lost.is_empty() => {}
                Ok(lost) => {
                    error!("ATTENTION: {} unfinished swaps had no driver; going on with them", lost.len());
                    tokio::spawn(resume(maker.clone(), lost));
                }
                Err(e) => warn!("cannot look for swaps without a driver: {e:#}"),
            }
        }

        let mut heard = env.attesters.is_empty();
        for a in &env.attesters {
            heard = heard || matches!(tokio::time::timeout(Duration::from_secs(20), a.height()).await, Ok(Ok(_)));
        }
        if attesters_down.over(!heard, OUTAGE) {
            automatic.insert(Breaker::Attesters, "no independent Monero node answers".into());
        }
        if env.ops.next_due().is_some_and(|due| now >= due) {
            automatic.insert(Breaker::Deadline, "a swap is close to a deadline and has not acted".into());
        }
        let failed = env.ops.recent_failures();
        if failed >= active.config.breakers.failed_actions as usize {
            trip(&maker, Breaker::FailedActions, &format!("{failed} Solana transactions failed within ten minutes"));
        }
        if env.ops.persist_trouble() {
            trip(&maker, Breaker::Persistence, "the state of a swap could not be written");
        }
        {
            let mut current = crate::lock(&maker.automatic);
            for (b, why) in &automatic {
                if !current.contains_key(b) {
                    maker.events.record("breaker", json!({ "result": b.name(), "detail": why }));
                    error!("ATTENTION: no new quotes, {} breaker: {why}", b.name());
                }
            }
            for b in current.keys().filter(|b| !automatic.contains_key(b)) {
                info!("{} breaker cleared", b.name());
            }
            *current = automatic;
        }

        // Transfers of our own only while everything is in order.
        if maker.tripped().is_empty() && housekeeping.is_none_or(|t| t.elapsed() >= HOUSEKEEPING_EVERY) {
            housekeeping = Some(Instant::now());
            if let Err(e) = split_outputs(&maker, false).await {
                warn!("cannot split the XMR outputs: {e:#}");
            }
            if let Err(e) = sweep_cold(&maker).await {
                warn!("cannot move funds to cold storage: {e:#}");
            }
        }
        if pruned.is_none_or(|t| t.elapsed() >= Duration::from_secs(86_400)) {
            pruned = Some(Instant::now());
            maker.events.prune(active.config.events.retention_days);
        }

        // Twice in a row: between its negotiation and its driver, a swap shows
        // in neither list for an instant.
        idle_rounds = if maker.control.exits() && idle(&maker) { idle_rounds + 1 } else { 0 };
        if idle_rounds >= 2 {
            match env.store.list() {
                Ok(l) if l.records.iter().all(|r| r.outcome().is_some()) => {
                    info!("drained: no swap is unfinished; exiting");
                    return;
                }
                Ok(_) => warn!("not exiting yet: a swap is unfinished and has no driver"),
                Err(e) => warn!("not exiting yet: cannot read the swaps: {e:#}"),
            }
        }
        tokio::time::sleep(HEALTH_EVERY).await;
    }
}

/// Tells the operator's systems, once, that a side has run low.
fn rebalance_if_low(maker: &Arc<Maker>, active: &Active, view: &View, watch: &mut rebalance::Watch) {
    let c = &active.config;
    // Without a price nobody can tell which side is low.
    let Ok(mid) = maker.mid() else { return };
    let per_xmr = mid.asset as f64;
    let (xmr, asset) = maker.control.incoming(events::unix_now());
    let owned = Sides {
        xmr: view.owned_xmr.saturating_add(xmr) as f64 / 1e12 * per_xmr,
        asset: view.owned_asset.saturating_add(asset) as f64,
    };
    let Some((side, missing)) = watch.crossed(&c.rebalance, &c.inventory, owned) else { return };
    let (side, amount) = match side {
        rebalance::Low::Xmr => ("xmr", format_xmr((missing / per_xmr * 1e12) as u64)),
        rebalance::Low::Asset => ("asset", (missing as u64).to_string()),
    };
    warn!("{side} runs low: {amount} missing to its target");
    maker.events.record("rebalance", json!({ "result": side, "detail": amount }));
    if !c.rebalance.command.is_empty() {
        let command = c.rebalance.command.clone();
        tokio::spawn(async move {
            match rebalance::run(&command, side, &amount).await {
                Ok(()) => info!("the rebalance command took it: {side} {amount}"),
                Err(e) => error!("the rebalance command failed: {e:#}"),
            }
        });
    }
}

fn idle(maker: &Maker) -> bool {
    let driving = !crate::lock(&maker.env.active).is_empty();
    !driving && maker.env.ops.snapshot().negotiating == 0
}

fn trip(maker: &Maker, b: Breaker, why: &str) {
    if maker.control.trip(b, why) {
        maker.events.record("breaker", json!({ "result": b.name(), "detail": why }));
        error!("ATTENTION: no new quotes, {} breaker: {why}. Look into it, then `maker-ctl resume`", b.name());
    }
}

/// Makes enough spendable outputs of one swap's size, so that swaps at the
/// same time do not wait for each other's change. `asked`: the operator did.
async fn split_outputs(maker: &Maker, asked: bool) -> Result<String> {
    let active = maker.active();
    let float = &active.config.float;
    let want = match (float.outputs as usize, asked) {
        (0, false) => return Ok("splitting is off".into()),
        (0, true) => 4,
        (n, _) => n,
    };
    let size = float.output_xmr.unwrap_or(active.config.quotes.max_xmr).0;
    // Room for the lock's own fee.
    let size = size.saturating_add(crate::ledger::XMR_FEE_RESERVE);
    let mut result = String::new();
    let _spending = maker.env.spending.lock().await;
    maker
        .ledger
        .transfer(async {
            let funds = maker.env.xmr.own_funds().await?;
            let have = funds.spendable.iter().filter(|a| **a >= size).count();
            // What is committed must stay spendable: the split locks its own
            // change for ten blocks.
            let spare = funds.at_once.saturating_sub(maker.ledger.committed().piconero);
            let possible = (spare / size).saturating_sub(1) as usize;
            let count = want.saturating_sub(have).min(possible);
            if count == 0 {
                result = format!("{have} outputs of {} XMR or more; nothing to split", format_xmr(size));
                return Ok(Flow::default());
            }
            let tx = maker.env.xmr.prepare_split(count, size).await?;
            match maker.env.xmr.relay(&tx).await? {
                Relayed::Accepted => {
                    result = format!("split off {count} outputs of {} XMR", format_xmr(size));
                    info!(txid = %tx.txid, "{result}; spendable after 10 blocks");
                    maker.events.record("transfer", json!({ "result": "split", "fee_xmr": tx.fee, "detail": tx.txid }));
                    Ok(Flow::sent(tx.fee, 0))
                }
                Relayed::Conflict => bail!("the split conflicts with another transfer"),
            }
        })
        .await?;
    Ok(result)
}

/// Sends what exceeds the configured float to cold storage.
async fn sweep_cold(maker: &Maker) -> Result<String> {
    let cold = maker.active().config.cold.clone();
    let mut done = vec![];
    if let Some((to, keep)) = cold.xmr() {
        let _spending = maker.env.spending.lock().await;
        maker
            .ledger
            .transfer(async {
                let funds = maker.env.xmr.own_funds().await?;
                let committed = maker.ledger.committed().piconero;
                let spare = funds.at_once.saturating_sub(committed);
                let excess = funds.total.saturating_sub(keep).min(spare).saturating_sub(super::XMR_FEE);
                // Not worth a transaction below a tenth of what is kept.
                if excess == 0 || excess < keep / 10 {
                    return Ok(Flow::default());
                }
                let tx = maker.env.xmr.prepare_send(&[(to, excess)]).await?;
                match maker.env.xmr.relay(&tx).await? {
                    Relayed::Accepted => {
                        info!(txid = %tx.txid, "moved {} XMR to cold storage", format_xmr(excess));
                        let fields = json!({ "result": "cold", "xmr": excess, "fee_xmr": tx.fee, "detail": tx.txid });
                        maker.events.record("transfer", fields);
                        done.push(format!("{} XMR", format_xmr(excess)));
                        Ok(Flow::sent(excess.saturating_add(tx.fee), 0))
                    }
                    Relayed::Conflict => bail!("the cold transfer conflicts with another"),
                }
            })
            .await?;
    }
    if let Some((to, keep)) = cold.sol() {
        maker
            .ledger
            .transfer(async {
                let me = maker.env.signer.pubkey();
                let have = maker.env.sol.balance(&me).await?;
                let spare = have.saturating_sub(maker.ledger.committed().lamports);
                let excess = have.saturating_sub(keep).min(spare.saturating_sub(maker.basis().keep));
                if excess == 0 || excess < keep / 10 {
                    return Ok(Flow::default());
                }
                let ix = system_transfer(&me, &to_pubkey(&to), excess);
                let sent = if maker.asset == Asset::Native { Flow::sent(0, excess) } else { Flow::default() };
                match maker.env.sol.submit_with(&[ix], &*maker.env.signer, &SubmitOpts::default()).await {
                    Ok(sig) => {
                        info!(%sig, lamports = excess, "moved SOL to cold storage");
                        let fields = json!({ "result": "cold", "asset": excess, "detail": sig.to_string() });
                        maker.events.record("transfer", fields);
                        done.push(format!("{excess} lamports"));
                        Ok(sent)
                    }
                    Err(e) if e.provably_not_landed() => Err(anyhow!("{e}")),
                    // It may have landed: count it, so that it is not taken
                    // for a theft. If it did not, the next pass sends it.
                    Err(e) => {
                        warn!("cold transfer: {e:#}; its outcome is unknown");
                        Ok(sent)
                    }
                }
            })
            .await?;
    }
    Ok(if done.is_empty() { "nothing to move".into() } else { format!("moved {}", done.join(" and ")) })
}

async fn serve_control(maker: Arc<Maker>, listener: tokio::net::UnixListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let maker = maker.clone();
                tokio::spawn(async move {
                    if let Err(e) = control::answer(stream, |c| execute(maker, c)).await {
                        warn!("control connection: {e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("control socket: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn execute(maker: Arc<Maker>, command: Command) -> Result<Value> {
    if command != Command::Status {
        info!(?command, "operator command");
        maker.events.record("command", json!({ "detail": format!("{command:?}") }));
    }
    match command {
        Command::Status => Ok(maker.status()),
        Command::Pause { side } => {
            maker.control.pause(side).context("paused, but a restart would forget it")?;
            Ok(json!("paused; swaps in progress go on"))
        }
        Command::Resume { side } => {
            let all = side == Side::All;
            ensure!(
                all || maker.control.tripped().is_empty(),
                "a breaker waits for you: look into it, then `maker-ctl resume` without a side clears it"
            );
            maker.control.resume(side)?;
            if all {
                maker.env.ops.acknowledge();
                crate::lock(&maker.health).watch.reset();
            }
            Ok(json!("resumed"))
        }
        Command::Drain { exit } => {
            maker.control.drain(exit);
            Ok(json!(if exit {
                "draining; the maker exits when no swap is unfinished"
            } else {
                "draining; `resume` undoes it"
            }))
        }
        Command::Reload => {
            maker.reload()?;
            Ok(json!("reloaded; new quotes use it"))
        }
        Command::Incoming { piconero, asset, secs } => {
            ensure!(secs <= 7 * 86_400, "funds on their way count for a week at most");
            let now = events::unix_now();
            maker.control.expect(Incoming { piconero, asset, until: now.saturating_add(secs) }, now)?;
            let (xmr, asset) = maker.control.incoming(now);
            Ok(json!(format!("expecting {} XMR and {asset} atomic units of the asset", format_xmr(xmr))))
        }
        Command::SplitOutputs => Ok(json!(split_outputs(&maker, true).await?)),
        Command::SweepCold => Ok(json!(sweep_cold(&maker).await?)),
    }
}

/// The same signed descriptor as M0, for a service that gathers them.
fn descriptor_page(maker: &Maker, path: &str) -> metrics::Answer {
    let error = |status, what: &str| (status, "application/json", json!({ "error": what }).to_string());
    if path != "/v1/descriptor" {
        return error(404, "only /v1/descriptor is here");
    }
    match maker.descriptor().map(|d| serde_json::to_string(&d)) {
        Ok(Ok(body)) => (200, "application/json", body),
        Ok(Err(_)) => error(503, "internal error"),
        Err(d) => error(503, d.public),
    }
}

fn page(maker: &Maker, path: &str) -> metrics::Answer {
    const TEXT: &str = "text/plain; version=0.0.4";
    match path {
        "/metrics" => (200, TEXT, maker.metrics()),
        "/healthz" => {
            if maker.alive() {
                (200, TEXT, "ok\n".into())
            } else {
                (503, TEXT, "the health task does not run\n".into())
            }
        }
        "/readyz" => {
            let side = |d| maker.reasons(d);
            let (buy, sell) = (side(Direction::BuyXmr), side(Direction::SellXmr));
            let ready = buy.is_empty() || sell.is_empty();
            (if ready { 200 } else { 503 }, "application/json", json!({ "buy_xmr": buy, "sell_xmr": sell }).to_string())
        }
        _ => (404, TEXT, "/metrics, /healthz or /readyz\n".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maker::exposure::tests::{record, NOW};

    #[test]
    fn a_swap_without_a_driver_is_found() {
        let open = || vec![record(true, None, false, None)];
        let nobody = |_: &[u8; 32]| false;
        let late = NOW + 120 + NEGOTIATION_OVER + 1;
        assert_eq!(orphans(open(), nobody, late).len(), 1);
        assert!(orphans(open(), |_| true, late).is_empty(), "it has a driver");
        assert!(orphans(open(), nobody, late - 1).is_empty(), "it may still be under negotiation");
        assert!(orphans(open(), nobody, 0).is_empty(), "the time is not known yet");
        let done = vec![record(true, None, false, Some(Outcome::Aborted))];
        assert!(orphans(done, nobody, late).is_empty());
    }

    #[test]
    fn the_oldest_swap_is_the_oldest_unfinished_one() {
        let swaps = || vec![record(true, None, false, None), record(true, None, false, Some(Outcome::Swapped))];
        let expired = swaps()[0].terms().expires_at;
        assert_eq!(oldest(&swaps(), expired + 50), 50);
        assert_eq!(oldest(&swaps(), expired - 50), 0);
        assert_eq!(oldest(&swaps()[1..], expired + 50), 0);
    }

    #[test]
    fn an_outage_must_last() {
        let mut l = Lasting::default();
        assert!(!l.over(true, Duration::from_millis(30)));
        std::thread::sleep(Duration::from_millis(40));
        assert!(l.over(true, Duration::from_millis(30)));
        assert!(!l.over(false, Duration::ZERO));
        assert!(!l.over(true, Duration::from_millis(30)), "and it starts again");
    }
}
