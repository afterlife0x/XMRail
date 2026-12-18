//! The maker's price (docs/MAKER.md): when there is one, and what it is.
//!
//! Pure logic, no I/O: [`super::feeds`] reads the sources and this module
//! decides. A maker that quotes a stale or wrong price gives its inventory
//! away, so every doubt ends in "no price", and no price means no quotes.
//! Swaps in progress never need one.
//!
//! Times are milliseconds of a local monotonic clock, so that a wrong system
//! clock never makes an old price look new.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Milliseconds of a monotonic clock.
pub type Millis = u64;

/// Seconds in a year, for annualised volatility.
pub const YEAR: f64 = 31_536_000.0;

/// The best bid and ask of one asset in one source, in a common currency.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Leg {
    pub bid: f64,
    pub ask: f64,
    /// When it was true: the source's own time when it gives one, otherwise
    /// when we received it.
    pub at: Millis,
}

impl Leg {
    fn mid(&self) -> f64 {
        (self.bid + self.ask) / 2.0
    }

    /// Bid/ask spread, in basis points of the middle.
    fn band_bps(&self) -> f64 {
        (self.ask - self.bid) / self.mid() * 10_000.0
    }
}

/// One source's reading. Its prices are only ever combined with each other.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub source: String,
    /// Older legs of this source are not used.
    pub max_age: Millis,
    pub xmr: Leg,
    pub sol: Leg,
    /// The traded token; `None` when the maker trades SOL.
    pub token: Option<Leg>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PriceLimits {
    /// Widest bid/ask spread of a usable leg.
    pub max_band_bps: f64,
    /// Sources that must agree.
    pub min_sources: usize,
    /// Largest distance between the sources used.
    pub max_divergence_bps: f64,
    /// A move larger than this within `jump_window_secs` stops quoting for
    /// `jump_cooldown_secs`.
    pub jump_bps: f64,
    pub jump_window_secs: u64,
    pub jump_cooldown_secs: u64,
    /// Bounds of the price, in whole units of the asset per XMR. Outside them
    /// nothing is quoted, whatever the sources say.
    pub min_price: Option<f64>,
    pub max_price: Option<f64>,
}

impl Default for PriceLimits {
    fn default() -> Self {
        Self {
            max_band_bps: 100.0,
            min_sources: 2,
            max_divergence_bps: 200.0,
            jump_bps: 500.0,
            jump_window_secs: 60,
            jump_cooldown_secs: 300,
            min_price: None,
            max_price: None,
        }
    }
}

impl PriceLimits {
    pub fn check(&self) -> Result<(), String> {
        let positive = [
            ("max_band_bps", self.max_band_bps),
            ("max_divergence_bps", self.max_divergence_bps),
            ("jump_bps", self.jump_bps),
        ];
        for (name, v) in positive {
            if !(v.is_finite() && v > 0.0) {
                return Err(format!("price.{name} must be above 0"));
            }
        }
        if self.min_sources == 0 {
            return Err("price.min_sources must be at least 1".into());
        }
        let bounds = [self.min_price, self.max_price];
        if bounds.iter().flatten().any(|p| !(p.is_finite() && *p > 0.0)) {
            return Err("price.min_price and price.max_price must be above 0".into());
        }
        if matches!(bounds, [Some(lo), Some(hi)] if lo >= hi) {
            return Err("price.min_price must be below price.max_price".into());
        }
        Ok(())
    }
}

/// An agreed price, in whole units per XMR.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    /// Of the traded asset.
    pub asset: f64,
    /// Of SOL: the same number when the maker trades SOL.
    pub sol: f64,
}

/// Why there is no price.
#[derive(Clone, Debug, PartialEq)]
pub enum NoPrice {
    /// Fewer usable sources than required.
    Sources { usable: usize, needed: usize },
    /// The usable sources are too far apart.
    Divergence { bps: f64 },
    /// The price moved too fast; quoting resumes at this time.
    Jump { bps: f64, until: Millis },
    /// Outside the operator's bounds.
    Bounds { price: f64 },
}

impl std::fmt::Display for NoPrice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoPrice::Sources { usable, needed } => write!(f, "{usable} usable price sources; {needed} needed"),
            NoPrice::Divergence { bps } => write!(f, "the price sources are {bps:.0} bps apart"),
            NoPrice::Jump { bps, .. } => write!(f, "the price moved {bps:.0} bps too fast; waiting for it to settle"),
            NoPrice::Bounds { price } => write!(f, "the price {price:.6} is outside the configured bounds"),
        }
    }
}

/// What a source contributed to the last update.
#[derive(Clone, Debug, PartialEq)]
pub enum SourceState {
    Used,
    /// Far from the others; left out.
    Outlier,
    Unusable(&'static str),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub rate: Result<Rate, NoPrice>,
    pub sources: Vec<(String, SourceState)>,
    /// Distance between the sources used.
    pub divergence_bps: f64,
}

fn distance_bps(a: f64, b: f64) -> f64 {
    (a - b).abs() / a.min(b) * 10_000.0
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// The cross rates of one source, or why it cannot be used.
fn cross(r: &Reading, now: Millis, limits: &PriceLimits) -> Result<Rate, &'static str> {
    for leg in [Some(&r.xmr), Some(&r.sol), r.token.as_ref()].into_iter().flatten() {
        if !(leg.bid.is_finite() && leg.ask.is_finite() && leg.bid > 0.0 && leg.ask >= leg.bid) {
            return Err("invalid prices");
        }
        if now.saturating_sub(leg.at) > r.max_age {
            return Err("stale");
        }
        if leg.band_bps() > limits.max_band_bps {
            return Err("bid and ask too far apart");
        }
    }
    let sol = r.xmr.mid() / r.sol.mid();
    Ok(Rate { asset: r.token.map_or(sol, |t| r.xmr.mid() / t.mid()), sol })
}

/// Turns readings into a price, and remembers what it needs to distrust one.
#[derive(Debug, Default)]
pub struct PriceEngine {
    /// Agreed prices of the last `jump_window_secs`.
    recent: VecDeque<(Millis, f64)>,
    jump: Option<(Millis, f64)>,
    volatility: Volatility,
}

impl PriceEngine {
    pub fn update(&mut self, now: Millis, readings: &[Reading], limits: &PriceLimits) -> Update {
        let mut sources = Vec::with_capacity(readings.len());
        let mut usable: Vec<(usize, Rate)> = Vec::new();
        for (i, r) in readings.iter().enumerate() {
            let state = match cross(r, now, limits) {
                Ok(rate) => {
                    usable.push((i, rate));
                    SourceState::Used
                }
                Err(why) => SourceState::Unusable(why),
            };
            sources.push((r.source.clone(), state));
        }
        usable.sort_by(|a, b| a.1.asset.total_cmp(&b.1.asset));
        let divergence = |usable: &[(usize, Rate)]| match (usable.first(), usable.last()) {
            (Some(lo), Some(hi)) => distance_bps(lo.1.asset, hi.1.asset),
            _ => 0.0,
        };
        // With three or more that do not all agree, the one farthest from the
        // rest is left out; only the two ends can be that source. One wrong
        // source then neither moves the price nor stops the maker.
        if usable.len() >= 3 && divergence(&usable) > limits.max_divergence_bps {
            let from_rest = |skip: usize| {
                let rest: Vec<f64> =
                    usable.iter().enumerate().filter(|(i, _)| *i != skip).map(|(_, (_, r))| r.asset).collect();
                distance_bps(usable[skip].1.asset, median(&rest))
            };
            let last = usable.len() - 1;
            let (low, high) = (from_rest(0), from_rest(last));
            let (i, _) = usable.remove(if low > high { 0 } else { last });
            sources[i].1 = SourceState::Outlier;
        }
        let divergence_bps = divergence(&usable);
        let rate = self.decide(now, &usable, divergence_bps, limits);
        Update { rate, sources, divergence_bps }
    }

    fn decide(
        &mut self,
        now: Millis,
        usable: &[(usize, Rate)],
        divergence_bps: f64,
        limits: &PriceLimits,
    ) -> Result<Rate, NoPrice> {
        if usable.len() < limits.min_sources {
            return Err(NoPrice::Sources { usable: usable.len(), needed: limits.min_sources });
        }
        if divergence_bps > limits.max_divergence_bps {
            return Err(NoPrice::Divergence { bps: divergence_bps });
        }
        let asset = median(&usable.iter().map(|(_, r)| r.asset).collect::<Vec<_>>());
        let mut sols: Vec<f64> = usable.iter().map(|(_, r)| r.sol).collect();
        sols.sort_by(f64::total_cmp);
        let sol = median(&sols);

        // A jump counts against any price of the window, and is judged before
        // the bounds so that an out-of-bounds spike also starts a cooldown.
        let window = limits.jump_window_secs * 1_000;
        while self.recent.front().is_some_and(|(at, _)| now.saturating_sub(*at) > window) {
            self.recent.pop_front();
        }
        let moved = self.recent.iter().map(|(_, p)| distance_bps(*p, asset)).fold(0.0, f64::max);
        self.recent.push_back((now, asset));
        if moved > limits.jump_bps {
            self.jump = Some((now + limits.jump_cooldown_secs * 1_000, moved));
        }
        if let Some((until, bps)) = self.jump {
            if now < until {
                return Err(NoPrice::Jump { bps, until });
            }
            self.jump = None;
        }
        self.volatility.observe(now, asset);
        let out = limits.min_price.is_some_and(|lo| asset < lo) || limits.max_price.is_some_and(|hi| asset > hi);
        if out {
            return Err(NoPrice::Bounds { price: asset });
        }
        Ok(Rate { asset, sol })
    }

    /// Annualised volatility estimated from the prices seen, once there are
    /// enough of them.
    pub fn sigma(&self) -> Option<f64> {
        self.volatility.sigma()
    }
}

/// Bounds of an estimated volatility: a quiet day never makes options cheap,
/// and a glitch never prices the maker out of the market.
const SIGMA_RANGE: (f64, f64) = (0.3, 2.0);
/// Returns needed before an estimate counts, about two hours of them.
const SIGMA_MIN_SAMPLES: u32 = 120;
/// Weight of the past in the average, for a memory of about a day.
const SIGMA_DECAY: f64 = 1.0 - 1.0 / 1_440.0;

/// Exponentially weighted variance of one-minute log returns.
#[derive(Debug, Default)]
struct Volatility {
    last: Option<(Millis, f64)>,
    /// Variance per second.
    variance: f64,
    samples: u32,
}

impl Volatility {
    fn observe(&mut self, now: Millis, price: f64) {
        let Some((at, before)) = self.last else {
            self.last = Some((now, price));
            return;
        };
        let secs = now.saturating_sub(at) as f64 / 1_000.0;
        if secs < 60.0 {
            return;
        }
        self.last = Some((now, price));
        // A gap in the feeds says nothing about the minutes in between.
        if secs > 600.0 {
            return;
        }
        let r = (price / before).ln();
        let sample = r * r / secs;
        // A plain average at first, so that the start does not dominate.
        let weight = (1.0 / f64::from(self.samples + 1)).max(1.0 - SIGMA_DECAY);
        self.variance += weight * (sample - self.variance);
        self.samples = self.samples.saturating_add(1);
    }

    fn sigma(&self) -> Option<f64> {
        (self.samples >= SIGMA_MIN_SAMPLES).then(|| (self.variance * YEAR).sqrt().clamp(SIGMA_RANGE.0, SIGMA_RANGE.1))
    }
}

/// `units` whole units of an asset with `decimals`, in atomic units. `None`
/// when it is not a usable price.
pub fn to_atomic(units: f64, decimals: u8) -> Option<u64> {
    let v = (units * 10f64.powi(i32::from(decimals))).round();
    // Beyond 2^53 a float no longer holds every integer; no real price is there.
    (v.is_finite() && (1.0..=9_007_199_254_740_992.0).contains(&v)).then_some(v as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(mid: f64, band_bps: f64, at: Millis) -> Leg {
        let half = mid * band_bps / 20_000.0;
        Leg { bid: mid - half, ask: mid + half, at }
    }

    /// A source where one XMR is worth `rate` SOL.
    fn reading(source: &str, rate: f64, at: Millis) -> Reading {
        Reading {
            source: source.into(),
            max_age: 60_000,
            xmr: leg(50.0 * rate, 5.0, at),
            sol: leg(50.0, 5.0, at),
            token: None,
        }
    }

    fn near(a: f64, b: f64) -> bool {
        distance_bps(a, b) < 0.01
    }

    fn price(u: &Update) -> f64 {
        u.rate.clone().unwrap().asset
    }

    #[test]
    fn the_median_of_agreeing_sources() {
        let mut e = PriceEngine::default();
        let l = PriceLimits::default();
        let u = e.update(1_000, &[reading("a", 6.00, 1_000), reading("b", 6.03, 1_000), reading("c", 6.01, 900)], &l);
        assert!(near(price(&u), 6.01), "{u:?}");
        assert!(u.divergence_bps > 49.0 && u.divergence_bps < 51.0);
        let u = e.update(2_000, &[reading("a", 6.00, 2_000), reading("b", 6.02, 2_000)], &l);
        assert!(near(price(&u), 6.01));
    }

    #[test]
    fn one_source_is_not_enough() {
        let mut e = PriceEngine::default();
        let l = PriceLimits::default();
        let u = e.update(0, &[reading("a", 6.0, 0)], &l);
        assert_eq!(u.rate, Err(NoPrice::Sources { usable: 1, needed: 2 }));
        assert_eq!(e.update(0, &[], &l).rate, Err(NoPrice::Sources { usable: 0, needed: 2 }));
    }

    #[test]
    fn stale_wide_and_broken_readings_do_not_count() {
        let mut e = PriceEngine::default();
        let l = PriceLimits::default();
        let good = reading("good", 6.0, 100_000);
        type Spoil = fn(&mut Reading);
        let cases: Vec<(&str, Spoil)> = vec![
            ("stale", |r| r.sol.at = 30_000),
            ("bid and ask too far apart", |r| r.xmr = leg(300.0, 101.0, 100_000)),
            ("invalid prices", |r| r.xmr.bid = f64::NAN),
            ("invalid prices", |r| r.sol.bid = 0.0),
            ("invalid prices", |r| r.sol.bid = -1.0),
            ("invalid prices", |r| r.xmr.ask = f64::INFINITY),
            ("invalid prices", |r| std::mem::swap(&mut r.xmr.bid, &mut r.xmr.ask)),
            ("invalid prices", |r| r.token = Some(Leg { bid: 0.0, ask: 0.0, at: 100_000 })),
        ];
        for (why, spoil) in cases {
            let mut bad = reading("bad", 6.0, 100_000);
            spoil(&mut bad);
            let u = e.update(100_000, &[good.clone(), bad], &l);
            assert_eq!(u.sources[1].1, SourceState::Unusable(why));
            assert_eq!(u.rate, Err(NoPrice::Sources { usable: 1, needed: 2 }));
        }
    }

    #[test]
    fn a_single_outlier_is_left_out_but_two_camps_are_not_resolved() {
        let mut e = PriceEngine::default();
        let l = PriceLimits::default();
        for wrong in [3.0, 5.5, 6.5, 60.0] {
            let u = e.update(0, &[reading("a", 6.0, 0), reading("wrong", wrong, 0), reading("c", 6.02, 0)], &l);
            assert!(near(price(&u), 6.01), "{wrong}: {u:?}");
            assert_eq!(u.sources[1].1, SourceState::Outlier);
        }
        // Two against two: nobody can tell who is right.
        let camps = [reading("a", 6.0, 0), reading("b", 6.0, 0), reading("c", 7.0, 0), reading("d", 7.0, 0)];
        assert!(matches!(e.update(0, &camps, &l).rate, Err(NoPrice::Divergence { .. })));
        // Two sources that disagree are not a majority either.
        let u = e.update(0, &[reading("a", 6.0, 0), reading("b", 6.2, 0)], &l);
        assert!(matches!(u.rate, Err(NoPrice::Divergence { bps }) if bps > 300.0));
    }

    /// Whatever a single lying source says, two honest ones keep the price
    /// within their own range, and the maker keeps quoting. Against one honest
    /// source it can move the price by half the divergence limit at most.
    #[test]
    fn one_source_moves_the_price_only_within_the_limit() {
        let l = PriceLimits { jump_bps: 1e9, ..Default::default() };
        for i in 1..4_000 {
            let lie = f64::from(i) * 0.005;
            let mut e = PriceEngine::default();
            let u = e.update(0, &[reading("a", 6.0, 0), reading("b", 6.01, 0), reading("liar", lie, 0)], &l);
            assert!((5.999..=6.011).contains(&price(&u)), "{lie}: {u:?}");
            let mut e = PriceEngine::default();
            if let Ok(r) = e.update(0, &[reading("a", 6.0, 0), reading("liar", lie, 0)], &l).rate {
                assert!(distance_bps(r.asset, 6.0) <= l.max_divergence_bps / 2.0 + 1.0, "{lie}");
            }
        }
    }

    #[test]
    fn a_jump_stops_quoting_for_the_cooldown() {
        let mut e = PriceEngine::default();
        let l = PriceLimits::default();
        let at =
            |e: &mut PriceEngine, t: Millis, p: f64| e.update(t, &[reading("a", p, t), reading("b", p, t)], &l).rate;
        assert!(at(&mut e, 0, 6.0).is_ok());
        assert!(at(&mut e, 10_000, 6.2).is_ok(), "3 % is not a jump");
        let Err(NoPrice::Jump { until, .. }) = at(&mut e, 20_000, 6.36) else { panic!("6 % within a minute") };
        assert_eq!(until, 320_000);
        assert!(at(&mut e, 200_000, 6.36).is_err());
        assert!(at(&mut e, 319_000, 6.36).is_err());
        assert!(at(&mut e, 320_000, 6.36).is_ok());
        // The same move over a longer time is not a jump.
        assert!(at(&mut e, 400_000, 6.8).is_ok());
        // Another jump during the cooldown extends it.
        assert!(at(&mut e, 410_000, 7.6).is_err());
        assert!(at(&mut e, 600_000, 7.6).is_err());
        assert!(at(&mut e, 610_000, 6.0).is_err());
        assert!(at(&mut e, 800_000, 6.0).is_err(), "extended to 910 s");
        assert!(at(&mut e, 911_000, 6.0).is_ok());
    }

    #[test]
    fn bounds_stop_a_price_that_every_source_agrees_on() {
        let mut e = PriceEngine::default();
        let l = PriceLimits { min_price: Some(2.0), max_price: Some(10.0), ..Default::default() };
        let both = |p| [reading("a", p, 0), reading("b", p, 0)];
        assert!(e.update(0, &both(6.0), &l).rate.is_ok());
        let mut e = PriceEngine::default();
        assert!(matches!(e.update(0, &both(1.9), &l).rate, Err(NoPrice::Bounds { .. })));
        let mut e = PriceEngine::default();
        assert!(matches!(e.update(0, &both(10.1), &l).rate, Err(NoPrice::Bounds { .. })));
    }

    /// For a token, the price is per token and SOL keeps its own, which pays
    /// for gas.
    #[test]
    fn a_token_has_its_own_rate() {
        let token = |s: &str| Reading { token: Some(leg(1.0, 1.0, 0)), ..reading(s, 6.0, 0) };
        let mut e = PriceEngine::default();
        let r = e.update(0, &[token("a"), token("b")], &PriceLimits::default()).rate.unwrap();
        assert!(near(r.asset, 300.0) && near(r.sol, 6.0), "{r:?}");
    }

    #[test]
    fn volatility_is_estimated_from_minute_returns() {
        let mut e = PriceEngine::default();
        let l = PriceLimits { jump_bps: 1e9, ..Default::default() };
        let step: f64 = 0.675 * (60.0 / YEAR).sqrt();
        let mut p = 6.0f64;
        for i in 0..3_000u64 {
            assert!(i > 120 || e.sigma().is_none(), "no estimate from {i} samples");
            p *= if i % 2 == 0 { step.exp() } else { (-step).exp() };
            let t = i * 60_000;
            e.update(t, &[reading("a", p, t), reading("b", p, t)], &l);
        }
        let s = e.sigma().unwrap();
        assert!((s - 0.675).abs() < 0.01, "{s}");
        // Clamped: a flat market is never priced as riskless.
        let mut e = PriceEngine::default();
        for i in 0..200u64 {
            let t = i * 60_000;
            e.update(t, &[reading("a", 6.0, t), reading("b", 6.0, t)], &l);
        }
        assert_eq!(e.sigma(), Some(SIGMA_RANGE.0));
    }

    #[test]
    fn atomic_conversion_refuses_nonsense() {
        assert_eq!(to_atomic(6.25, 9), Some(6_250_000_000));
        assert_eq!(to_atomic(356.01, 6), Some(356_010_000));
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 1e30] {
            assert_eq!(to_atomic(bad, 9), None);
        }
    }

    #[test]
    fn limits_are_checked() {
        PriceLimits::default().check().unwrap();
        let bad = [
            PriceLimits { min_sources: 0, ..Default::default() },
            PriceLimits { jump_bps: 0.0, ..Default::default() },
            PriceLimits { max_band_bps: f64::NAN, ..Default::default() },
            PriceLimits { min_price: Some(3.0), max_price: Some(2.0), ..Default::default() },
            PriceLimits { min_price: Some(-3.0), ..Default::default() },
        ];
        assert!(bad.iter().all(|l| l.check().is_err()));
    }
}
