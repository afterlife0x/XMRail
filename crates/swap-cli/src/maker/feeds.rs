//! Reading the price sources (docs/MAKER.md): public market data only, with
//! no account and no key.
//!
//! Whatever a source answers is untrusted. An adapter yields numbers or an
//! error, never a guess, and [`super::price`] decides whether to believe them.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{sync::watch, time::Instant};
use tracing::{info, warn};

use super::price::{Leg, Millis, NoPrice, PriceEngine, PriceLimits, Rate, Reading, SourceState};

/// One source may take this long; the others do not wait for it.
const TIMEOUT: Duration = Duration::from_secs(8);
const PROXY_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest answer read: real ones are below 2 KiB.
const MAX_BODY: usize = 64 * 1024;
/// Says nothing about what we are: venues need not learn who trades.
const USER_AGENT: &str = "Mozilla/5.0";

/// A source of our own, such as a company's price service: one JSON document
/// and where each number is in it (JSON pointers, RFC 6901).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonSource {
    pub name: String,
    pub url: String,
    pub xmr: JsonLeg,
    pub sol: JsonLeg,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<JsonLeg>,
    /// When the prices were true, in unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
}

/// Either `price`, or both `bid` and `ask`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, untagged)]
pub enum JsonLeg {
    Price { price: String },
    Book { bid: String, ask: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeedConfig {
    /// Built-in sources: `kraken`, `bitfinex`, `coingecko`.
    pub sources: Vec<String>,
    /// Further sources.
    pub json: Vec<JsonSource>,
    /// The traded token, for the built-in sources: `USDC` or `USDT`.
    pub token: Option<String>,
    pub refresh_secs: u64,
    /// Older prices are not used.
    pub max_age_secs: u64,
    /// The same, for aggregators, which publish more slowly.
    pub aggregator_max_age_secs: u64,
    /// Other base URLs for the built-in sources.
    pub endpoints: BTreeMap<String, String>,
    /// Sources reached without `--proxy`: some venues block Tor.
    pub direct: Vec<String>,
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            sources: ["kraken", "bitfinex", "coingecko"].map(String::from).to_vec(),
            json: vec![],
            token: None,
            refresh_secs: 10,
            max_age_secs: 60,
            aggregator_max_age_secs: 180,
            endpoints: BTreeMap::new(),
            direct: vec![],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Usdc,
    Usdt,
}

#[derive(Clone, Debug)]
enum Adapter {
    Kraken,
    Bitfinex,
    Coingecko,
    Json(Box<JsonSource>),
}

#[derive(Debug)]
struct Feed {
    name: String,
    adapter: Adapter,
    url: String,
    max_age: Millis,
    http: reqwest::Client,
}

/// Bid, ask, and how long ago they were true by the source's own clock.
type RawLeg = (f64, f64, Option<u64>);

/// One source's numbers, before they get a local time.
#[derive(Debug, PartialEq)]
struct Raw {
    xmr: RawLeg,
    sol: RawLeg,
    token: Option<RawLeg>,
}

fn number(v: &Value) -> Result<f64> {
    let n = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    };
    n.filter(|n| n.is_finite() && *n > 0.0).ok_or_else(|| anyhow!("not a price: {v}"))
}

fn kraken(body: &Value, token: Option<Token>) -> Result<Raw> {
    ensure!(body["error"].as_array().is_some_and(|e| e.is_empty()), "kraken: {}", body["error"]);
    let leg = |pair: &str| -> Result<RawLeg> {
        let t = &body["result"][pair];
        Ok((number(&t["b"][0]).context(pair.to_string())?, number(&t["a"][0]).context(pair.to_string())?, None))
    };
    let token = token.map(|t| if t == Token::Usdc { "USDCUSD" } else { "USDTZUSD" });
    Ok(Raw { xmr: leg("XXMRZUSD")?, sol: leg("SOLUSD")?, token: token.map(leg).transpose()? })
}

fn bitfinex(body: &Value, token: Option<Token>) -> Result<Raw> {
    let rows = body.as_array().context("bitfinex: not a list")?;
    let leg = |symbol: &str| -> Result<RawLeg> {
        let row = rows.iter().find(|r| r[0] == symbol).with_context(|| format!("bitfinex: no {symbol}"))?;
        Ok((number(&row[1])?, number(&row[3])?, None))
    };
    let token = token.map(|t| if t == Token::Usdc { "tUDCUSD" } else { "tUSTUSD" });
    Ok(Raw { xmr: leg("tXMRUSD")?, sol: leg("tSOLUSD")?, token: token.map(leg).transpose()? })
}

fn coingecko(body: &Value, token: Option<Token>, unix_now: u64) -> Result<Raw> {
    let leg = |id: &str| -> Result<RawLeg> {
        let t = &body[id];
        let price = number(&t["usd"]).context(id.to_string())?;
        let at = t["last_updated_at"].as_u64().with_context(|| format!("coingecko: {id} has no time"))?;
        Ok((price, price, Some(unix_now.saturating_sub(at))))
    };
    let token = token.map(|t| if t == Token::Usdc { "usd-coin" } else { "tether" });
    Ok(Raw { xmr: leg("monero")?, sol: leg("solana")?, token: token.map(leg).transpose()? })
}

fn json(source: &JsonSource, body: &Value, unix_now: u64) -> Result<Raw> {
    let at = |pointer: &str| body.pointer(pointer).with_context(|| format!("nothing at {pointer}"));
    let age = match &source.time {
        Some(p) => {
            let t = at(p)?.as_u64().with_context(|| format!("{p} is not a time in unix seconds"))?;
            Some(unix_now.saturating_sub(t))
        }
        None => None,
    };
    let leg = |l: &JsonLeg| -> Result<RawLeg> {
        let (bid, ask) = match l {
            JsonLeg::Price { price } => (price, price),
            JsonLeg::Book { bid, ask } => (bid, ask),
        };
        Ok((number(at(bid)?)?, number(at(ask)?)?, age))
    };
    Ok(Raw { xmr: leg(&source.xmr)?, sol: leg(&source.sol)?, token: source.token.as_ref().map(leg).transpose()? })
}

/// `https`, or this machine: in the clear, anyone on the way sets the price.
fn check_url(url: &str) -> Result<()> {
    ensure!(
        url.starts_with("https://") || swap_monero::is_loopback_url(url),
        "a price source must be reached over https: {url}"
    );
    Ok(())
}

/// The sources of one configuration.
#[derive(Debug)]
pub struct Feeds {
    feeds: Vec<Feed>,
    token: Option<Token>,
    refresh: Duration,
    max_age: Duration,
}

impl Feeds {
    /// `needs_token`: the maker trades an SPL token, so every source must
    /// price it.
    pub fn new(c: &FeedConfig, needs_token: bool, proxy: Option<&str>) -> Result<Self> {
        ensure!((2..=300).contains(&c.refresh_secs), "feeds.refresh_secs must be between 2 and 300");
        ensure!(
            c.max_age_secs >= 2 * c.refresh_secs && c.max_age_secs <= 600,
            "feeds.max_age_secs must be between twice refresh_secs and 600"
        );
        ensure!(
            (c.max_age_secs..=900).contains(&c.aggregator_max_age_secs),
            "feeds.aggregator_max_age_secs must be between max_age_secs and 900"
        );
        let token = match c.token.as_deref() {
            Some("USDC") => Some(Token::Usdc),
            Some("USDT") => Some(Token::Usdt),
            Some(t) => bail!("feeds.token is USDC or USDT, not {t}; price other tokens with feeds.json sources"),
            None => None,
        };
        ensure!(!(token.is_some() && !needs_token), "feeds.token is set, but this maker trades SOL");
        ensure!(
            !needs_token || token.is_some() || c.sources.is_empty(),
            "the built-in price sources need feeds.token; for other tokens use feeds.json sources alone"
        );
        let mut feeds: Vec<Feed> = vec![];
        let mut add = |name: &str, adapter: Adapter, url: String, max_age_secs: u64| -> Result<()> {
            check_url(&url)?;
            ensure!(!name.is_empty() && !feeds.iter().any(|f| f.name == name), "price source {name:?} is repeated");
            let proxy = proxy.filter(|_| !c.direct.iter().any(|d| d == name) && !swap_monero::is_loopback_url(&url));
            let mut http = reqwest::Client::builder()
                .user_agent(USER_AGENT)
                // A redirect could leave https, or the venue.
                .redirect(reqwest::redirect::Policy::none())
                .timeout(if proxy.is_some() { PROXY_TIMEOUT } else { TIMEOUT });
            if let Some(p) = proxy {
                http = http.proxy(reqwest::Proxy::all(p).context("price source proxy")?);
            }
            let http = http.build().context("price source client")?;
            feeds.push(Feed { name: name.into(), adapter, url, max_age: max_age_secs * 1_000, http });
            Ok(())
        };
        for name in &c.sources {
            let base =
                |default: &str| c.endpoints.get(name).map_or(default, String::as_str).trim_end_matches('/').to_string();
            match name.as_str() {
                "kraken" => {
                    let extra = token.map_or("", |t| if t == Token::Usdc { ",USDCUSD" } else { ",USDTUSD" });
                    let url = format!("{}/0/public/Ticker?pair=XMRUSD,SOLUSD{extra}", base("https://api.kraken.com"));
                    add(name, Adapter::Kraken, url, c.max_age_secs)?;
                }
                "bitfinex" => {
                    let extra = token.map_or("", |t| if t == Token::Usdc { ",tUDCUSD" } else { ",tUSTUSD" });
                    let url =
                        format!("{}/v2/tickers?symbols=tXMRUSD,tSOLUSD{extra}", base("https://api-pub.bitfinex.com"));
                    add(name, Adapter::Bitfinex, url, c.max_age_secs)?;
                }
                "coingecko" => {
                    let extra = token.map_or("", |t| if t == Token::Usdc { ",usd-coin" } else { ",tether" });
                    let url = format!(
                        "{}/api/v3/simple/price?ids=monero,solana{extra}&vs_currencies=usd\
                         &include_last_updated_at=true&precision=full",
                        base("https://api.coingecko.com")
                    );
                    add(name, Adapter::Coingecko, url, c.aggregator_max_age_secs)?;
                }
                other => bail!("unknown price source {other:?}: kraken, bitfinex, coingecko, or a feeds.json source"),
            }
        }
        for s in &c.json {
            ensure!(!needs_token || s.token.is_some(), "price source {:?} does not price the token", s.name);
            add(&s.name, Adapter::Json(Box::new(s.clone())), s.url.clone(), c.max_age_secs)?;
        }
        for name in c.endpoints.keys().chain(&c.direct) {
            ensure!(feeds.iter().any(|f| f.name == *name), "feeds.endpoints or feeds.direct names {name:?}, not used");
        }
        Ok(Self {
            feeds,
            token,
            refresh: Duration::from_secs(c.refresh_secs),
            max_age: Duration::from_secs(c.max_age_secs),
        })
    }

    pub fn len(&self) -> usize {
        self.feeds.len()
    }

    pub fn is_empty(&self) -> bool {
        self.feeds.is_empty()
    }
}

impl Feed {
    /// Reads the source once. `received` is when its answer arrived.
    async fn read(&self, token: Option<Token>) -> Result<(Raw, Instant)> {
        let r = self.http.get(&self.url).send().await.map_err(|e| anyhow!("{}", e.without_url()))?;
        ensure!(r.status().is_success(), "HTTP {}", r.status());
        let body = swap_monero::read_capped(r, MAX_BODY).await?;
        let received = Instant::now();
        let body: Value = serde_json::from_slice(&body).context("not JSON")?;
        let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let raw = match &self.adapter {
            Adapter::Kraken => kraken(&body, token),
            Adapter::Bitfinex => bitfinex(&body, token),
            Adapter::Coingecko => coingecko(&body, token, unix),
            Adapter::Json(s) => json(s, &body, unix),
        }?;
        Ok((raw, received))
    }
}

/// A moment on two clocks. The monotonic one ignores changes of the system
/// time, but stands still while the machine sleeps: a price from before would
/// look new on waking up. What is old on either clock is old.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    running: Instant,
    wall: std::time::SystemTime,
}

impl Moment {
    pub fn now() -> Self {
        Self { running: Instant::now(), wall: std::time::SystemTime::now() }
    }

    pub fn elapsed(&self) -> Duration {
        self.running.elapsed().max(self.wall.elapsed().unwrap_or_default())
    }

    /// Time that passed by the wall clock and not by the monotonic one.
    fn slept(&self) -> Duration {
        self.elapsed().saturating_sub(self.running.elapsed())
    }
}

/// The last word of the price sources.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub rate: Result<Rate, NoPrice>,
    pub at: Moment,
    /// Older than this, the snapshot is no price any more.
    pub max_age: Duration,
    /// Estimated annual volatility, once there is one.
    pub sigma: Option<f64>,
    pub divergence_bps: f64,
    pub sources: Vec<SourceStatus>,
}

#[derive(Clone, Debug)]
pub struct SourceStatus {
    pub name: String,
    pub used: bool,
    pub note: &'static str,
}

impl Snapshot {
    /// The price, if it is recent: should the reading task ever stop, the last
    /// price must not outlive it.
    pub fn current(&self) -> Result<Rate, String> {
        if self.at.elapsed() > self.max_age {
            return Err("the price is out of date".into());
        }
        self.rate.clone().map_err(|e| e.to_string())
    }
}

/// Before the first reading.
pub fn no_snapshot(needed: usize) -> Snapshot {
    Snapshot {
        rate: Err(NoPrice::Sources { usable: 0, needed }),
        at: Moment::now(),
        max_age: Duration::from_secs(3_600),
        sigma: None,
        divergence_bps: 0.0,
        sources: vec![],
    }
}

/// Reads the sources for ever and publishes what they amount to. The limits
/// may change at any time; the sources do not.
pub async fn run(feeds: Feeds, limits: impl Fn() -> PriceLimits, out: watch::Sender<Arc<Snapshot>>) {
    let start = Instant::now();
    let millis = |t: Instant| t.saturating_duration_since(start).as_millis() as Millis;
    let mut engine = PriceEngine::default();
    // The last good answer of each source, used until it is too old.
    let mut last: Vec<Option<Reading>> = feeds.feeds.iter().map(|_| None).collect();
    let mut had_price = None;
    let mut round = Moment::now();
    loop {
        let began = Instant::now();
        let answers = join_all(feeds.feeds.iter().map(|f| f.read(feeds.token))).await;
        if round.slept() > feeds.refresh {
            warn!("the machine slept, or its clock was changed: the prices read before are dropped");
            last.fill(None);
        }
        round = Moment::now();
        for ((feed, slot), answer) in feeds.feeds.iter().zip(&mut last).zip(answers) {
            match answer {
                Ok((raw, received)) => {
                    let leg = |(bid, ask, age): RawLeg| Leg {
                        bid,
                        ask,
                        at: millis(received).saturating_sub(age.unwrap_or(0).saturating_mul(1_000)),
                    };
                    *slot = Some(Reading {
                        source: feed.name.clone(),
                        max_age: feed.max_age,
                        xmr: leg(raw.xmr),
                        sol: leg(raw.sol),
                        token: raw.token.map(leg),
                    });
                }
                Err(e) => warn!(source = %feed.name, "price source failed: {e:#}"),
            }
        }
        let readings: Vec<Reading> = last.iter().flatten().cloned().collect();
        let update = engine.update(millis(Instant::now()), &readings, &limits());
        let quoting = update.rate.is_ok();
        if had_price != Some(quoting) {
            match &update.rate {
                Ok(r) => info!(price = r.asset, divergence_bps = update.divergence_bps, "price available"),
                Err(e) => warn!("no price, so no new quotes: {e}"),
            }
            had_price = Some(quoting);
        }
        let status = |f: &Feed| {
            let state = update.sources.iter().find(|(name, _)| *name == f.name).map(|(_, s)| s);
            let note = match state {
                None => "no answer yet",
                Some(SourceState::Used) => "used",
                Some(SourceState::Outlier) => "left out: far from the others",
                Some(SourceState::Unusable(why)) => why,
            };
            SourceStatus { name: f.name.clone(), used: matches!(state, Some(SourceState::Used)), note }
        };
        out.send_replace(Arc::new(Snapshot {
            rate: update.rate,
            at: Moment::now(),
            max_age: feeds.max_age,
            sigma: engine.sigma(),
            divergence_bps: update.divergence_bps,
            sources: feeds.feeds.iter().map(status).collect(),
        }));
        if out.is_closed() {
            return;
        }
        tokio::time::sleep_until(began + feeds.refresh).await;
    }
}

/// Polls every future to its end at once, and returns their results in order.
async fn join_all<F: std::future::Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.map(|f| (Box::pin(f), None)).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, done) in &mut futures {
            if done.is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => *done = Some(v),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    futures.into_iter().map(|(_, v)| v.expect("every future is ready")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Recorded on 2026-12-17.
    const KRAKEN: &str = include_str!("../../tests/feeds/kraken.json");
    const BITFINEX: &str = include_str!("../../tests/feeds/bitfinex.json");
    const COINGECKO: &str = include_str!("../../tests/feeds/coingecko.json");
    const RECORDED_AT: u64 = 1_797_517_920;

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn recorded_answers() {
        let k = kraken(&parse(KRAKEN), Some(Token::Usdt)).unwrap();
        assert_eq!((k.xmr, k.sol), ((356.63, 356.98, None), (56.74, 56.76, None)));
        assert_eq!(k.token, Some((0.99886, 0.99887, None)));
        assert_eq!(kraken(&parse(KRAKEN), Some(Token::Usdc)).unwrap().token, Some((0.9998, 0.9999, None)));
        let b = bitfinex(&parse(BITFINEX), Some(Token::Usdc)).unwrap();
        assert_eq!((b.xmr, b.sol), ((357.47, 357.89, None), (56.858, 56.91, None)));
        assert_eq!(b.token, Some((1.0012, 1.0016, None)));
        let c = coingecko(&parse(COINGECKO), None, RECORDED_AT).unwrap();
        assert_eq!((c.xmr.2, c.sol.2, c.token), (Some(11), Some(29), None));
        // All three agree on the cross rate, which is what is traded.
        let rates = [k, b, c].map(|r| (r.xmr.0 + r.xmr.1) / (r.sol.0 + r.sol.1));
        assert!(rates.iter().all(|r| (r / rates[0] - 1.0).abs() < 0.003), "{rates:?}");
    }

    #[test]
    fn malformed_answers_are_errors() {
        for body in
            ["null", "[]", "{}", "3", r#"{"error":["EQuery:Unknown asset pair"]}"#, r#"{"error":[],"result":{}}"#]
        {
            assert!(kraken(&parse(body), None).is_err(), "{body}");
            assert!(bitfinex(&parse(body), None).is_err(), "{body}");
            assert!(coingecko(&parse(body), None, 0).is_err(), "{body}");
        }
        for bad in ["\"NaN\"", "\"inf\"", "\"-1\"", "0", "null", "\"\"", "[]"] {
            let body = KRAKEN.replace("\"356.63000000\"", bad);
            assert!(kraken(&parse(&body), None).is_err(), "{bad}");
        }
        // A missing token leg is an error only when the token is traded.
        let body = parse(&BITFINEX.replace("tUDCUSD", "tOTHER"));
        assert!(bitfinex(&body, None).is_ok() && bitfinex(&body, Some(Token::Usdc)).is_err());
    }

    #[test]
    fn a_source_of_our_own() {
        let source: JsonSource = serde_json::from_value(serde_json::json!({
            "name": "desk", "url": "https://prices.example/v1", "time": "/at",
            "xmr": { "bid": "/xmr/0", "ask": "/xmr/1" }, "sol": { "price": "/sol" },
        }))
        .unwrap();
        let body = parse(r#"{"at": 100, "xmr": ["356.1", 356.5], "sol": 56.7}"#);
        let raw = json(&source, &body, 107).unwrap();
        assert_eq!(raw, Raw { xmr: (356.1, 356.5, Some(7)), sol: (56.7, 56.7, Some(7)), token: None });
        assert!(json(&source, &parse(r#"{"xmr": [1, 2], "sol": 1}"#), 107).is_err(), "no time");
        assert!(json(&source, &parse(r#"{"at": 100, "xmr": [1], "sol": 1}"#), 107).is_err(), "no ask");
    }

    #[test]
    fn a_price_is_old_on_either_clock() {
        let ago = |running: u64, wall: u64| Moment {
            running: Instant::now() - Duration::from_secs(running),
            wall: std::time::SystemTime::now() - Duration::from_secs(wall),
        };
        let rate = Ok(Rate { asset: 6.0, sol: 6.0 });
        let at = |at| Snapshot { rate: rate.clone(), at, max_age: Duration::from_secs(60), ..no_snapshot(2) };
        assert!(at(Moment::now()).current().is_ok());
        assert!(at(ago(61, 61)).current().is_err());
        assert!(at(ago(1, 3_600)).current().is_err(), "the machine slept");
        assert!(at(ago(61, 0)).current().is_err(), "the system time was set back");
        assert!(ago(1, 3_600).slept() > Duration::from_secs(3_500) && ago(5, 5).slept() < Duration::from_secs(1));
    }

    #[test]
    fn configuration_is_checked() {
        let d = FeedConfig::default;
        assert_eq!(Feeds::new(&d(), false, None).unwrap().len(), 3);
        let usdc = FeedConfig { token: Some("USDC".into()), ..d() };
        assert!(Feeds::new(&usdc, true, Some("socks5h://127.0.0.1:9050")).is_ok());
        let map = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        let bad = [
            (FeedConfig { sources: vec!["kraken".into(), "kraken".into()], ..d() }, false),
            (FeedConfig { sources: vec!["mtgox".into()], ..d() }, false),
            (FeedConfig { refresh_secs: 0, ..d() }, false),
            (FeedConfig { max_age_secs: 10, ..d() }, false),
            (FeedConfig { endpoints: map("kraken", "http://kraken.example"), ..d() }, false),
            (FeedConfig { endpoints: map("krakn", "https://kraken.example"), ..d() }, false),
            (d(), true),
            (usdc.clone(), false),
            (FeedConfig { token: Some("BONK".into()), ..d() }, true),
        ];
        for (c, token) in bad {
            assert!(Feeds::new(&c, token, None).is_err(), "{c:?}");
        }
        assert!(Feeds::new(&FeedConfig { endpoints: map("kraken", "http://127.0.0.1:1"), ..d() }, false, None).is_ok());
    }
}
