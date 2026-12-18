//! What the maker adds to the market price, and the amount it quotes
//! (docs/MAKER.md). Pure arithmetic.
//!
//! ```text
//! spread = base + direction + size tier + option + skew     (min ≤ spread ≤ max)
//! quote  = market value ± spread ± fixed costs, rounded in the maker's favour
//! ```
//!
//! The option is the taker's: between the quote and the last moment it can
//! still walk away, the taker trades only if the market did not move against
//! it (PROTOCOL.md §9, T17). Its value grows with the square root of that time.

use serde::{Deserialize, Serialize};

use super::price::YEAR;
use crate::wire::Direction;

const PICONERO: u128 = 1_000_000_000_000;
/// Spreads are applied in millionths: a hundredth of a basis point.
const PPM: u128 = 1_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PerDirection {
    /// The taker buys XMR.
    pub buy_xmr: f64,
    /// The taker sells XMR.
    pub sell_xmr: f64,
}

impl PerDirection {
    pub fn get(&self, d: Direction) -> f64 {
        match d {
            Direction::BuyXmr => self.buy_xmr,
            Direction::SellXmr => self.sell_xmr,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier {
    pub up_to_xmr: f64,
    pub bps: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpreadConfig {
    pub base_bps: f64,
    pub direction_bps: PerDirection,
    /// Extra for larger swaps, by increasing size. Larger than the last one
    /// pays the last one's.
    pub size_tiers: Vec<Tier>,
    /// Share of the taker's option that is charged: most takers never walk
    /// away for it.
    pub option_weight: f64,
    /// Never less than this, whatever the inventory skew says.
    pub min_spread_bps: f64,
    /// A quote that would need more is refused.
    pub max_spread_bps: f64,
    /// Annual volatility of the price that values the option.
    pub sigma_annual: f64,
    /// Estimate it from the prices seen, starting from `sigma_annual`.
    pub sigma_auto: bool,
}

impl Default for SpreadConfig {
    fn default() -> Self {
        let tier = |up_to_xmr, bps| Tier { up_to_xmr, bps };
        Self {
            base_bps: 50.0,
            direction_bps: PerDirection::default(),
            size_tiers: vec![tier(1.0, 0.0), tier(5.0, 15.0), tier(25.0, 40.0)],
            option_weight: 0.5,
            min_spread_bps: 30.0,
            max_spread_bps: 400.0,
            sigma_annual: 0.675,
            sigma_auto: false,
        }
    }
}

impl SpreadConfig {
    pub fn check(&self) -> Result<(), String> {
        let ok = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
        if !ok(self.min_spread_bps, 0.0, 5_000.0) || !ok(self.max_spread_bps, self.min_spread_bps, 5_000.0) {
            return Err("spread: 0 ≤ min_spread_bps ≤ max_spread_bps ≤ 5000".into());
        }
        let d = self.direction_bps;
        if ![self.base_bps, d.buy_xmr, d.sell_xmr].iter().all(|v| ok(*v, -1_000.0, 5_000.0)) {
            return Err("spread.base_bps and direction_bps must be between -1000 and 5000".into());
        }
        if !ok(self.option_weight, 0.0, 2.0) {
            return Err("spread.option_weight must be between 0 and 2".into());
        }
        if !ok(self.sigma_annual, 0.05, 5.0) {
            return Err("spread.sigma_annual must be between 0.05 and 5".into());
        }
        let mut last = 0.0;
        for t in &self.size_tiers {
            if !(t.up_to_xmr.is_finite() && t.up_to_xmr > last && ok(t.bps, 0.0, 5_000.0)) {
                return Err("spread.size_tiers must have increasing up_to_xmr and bps of at least 0".into());
            }
            last = t.up_to_xmr;
        }
        Ok(())
    }

    fn size_bps(&self, piconero: u64) -> f64 {
        let xmr = piconero as f64 / PICONERO as f64;
        self.size_tiers.iter().find(|t| xmr <= t.up_to_xmr).or(self.size_tiers.last()).map_or(0.0, |t| t.bps)
    }
}

/// Value of the right to walk away at any time in the next `secs`, in basis
/// points of the amount: the at-the-money approximation `0.4·σ·√T`.
pub fn option_bps(sigma: f64, secs: i64) -> f64 {
    0.4 * sigma * (secs.max(0) as f64 / YEAR).sqrt() * 10_000.0
}

/// What one quote depends on besides the configuration.
#[derive(Clone, Copy, Debug)]
pub struct Inputs {
    pub direction: Direction,
    pub piconero: u64,
    /// Market price: atomic units of the asset per whole XMR.
    pub mid: u64,
    /// How long the taker can still walk away, from the quote on.
    pub option_secs: i64,
    pub sigma: f64,
    /// From the inventory: above 0 when the trade drains a side that is low.
    pub skew_bps: f64,
    /// What the swap costs the maker in network fees and rent, in atomic
    /// units of the asset.
    pub cost: u64,
}

/// The parts of a quote, for logs and metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Parts {
    pub base: f64,
    pub size: f64,
    pub option: f64,
    pub skew: f64,
    /// The sum above, within its limits.
    pub spread: f64,
    /// Fixed costs, in basis points of this amount.
    pub cost: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Unpriced {
    /// The spread would exceed its maximum.
    TooWide(Parts),
    /// Fixed costs leave nothing to pay.
    TooSmall,
    Overflow,
}

/// The amount of the asset for this swap, and its parts.
pub fn quote(c: &SpreadConfig, i: &Inputs) -> Result<(u64, Parts), Unpriced> {
    let value = u128::from(i.piconero) * u128::from(i.mid); // in 10^-12 units
    if value == 0 {
        return Err(Unpriced::TooSmall);
    }
    let mut p = Parts {
        base: c.base_bps + c.direction_bps.get(i.direction),
        size: c.size_bps(i.piconero),
        option: c.option_weight * option_bps(i.sigma, i.option_secs),
        skew: i.skew_bps,
        spread: 0.0,
        cost: i.cost as f64 * PICONERO as f64 / value as f64 * 10_000.0,
    };
    p.spread = p.base + p.size + p.option + p.skew;
    // `max` would turn a NaN into the smallest spread: refused first.
    if !p.spread.is_finite() || p.spread > c.max_spread_bps {
        return Err(Unpriced::TooWide(p));
    }
    p.spread = p.spread.max(c.min_spread_bps);
    let ppm = (p.spread * 100.0).ceil() as u128;
    let factor = match i.direction {
        Direction::BuyXmr => PPM + ppm,
        Direction::SellXmr => PPM.checked_sub(ppm).ok_or(Unpriced::TooWide(p))?,
    };
    let scaled = value.checked_mul(factor).ok_or(Unpriced::Overflow)?;
    let cost = u128::from(i.cost);
    let amount = match i.direction {
        // The taker pays: rounded up, costs on top.
        Direction::BuyXmr => scaled.div_ceil(PICONERO * PPM) + cost,
        // The taker receives: rounded down, less the costs.
        Direction::SellXmr => (scaled / (PICONERO * PPM)).checked_sub(cost).ok_or(Unpriced::TooSmall)?,
    };
    match u64::try_from(amount) {
        Ok(0) => Err(Unpriced::TooSmall),
        Ok(a) => Ok((a, p)),
        Err(_) => Err(Unpriced::Overflow),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XMR: u64 = 1_000_000_000_000;

    fn inputs(direction: Direction, piconero: u64, option_secs: i64) -> Inputs {
        Inputs { direction, piconero, mid: 6_280_000_000, option_secs, sigma: 0.675, skew_bps: 0.0, cost: 0 }
    }

    /// The table of docs/MAKER.md.
    #[test]
    fn option_values() {
        for (secs, pct) in [(22 * 60, 0.17), (3 * 3_600, 0.50), (9 * 3_600, 0.87), (12 * 3_600, 1.00)] {
            let got = option_bps(0.675, secs) / 100.0;
            assert!((got - pct).abs() < 0.01, "{secs}: {got}");
        }
        assert_eq!(option_bps(0.675, 0), 0.0);
        assert_eq!(option_bps(0.675, -5), 0.0);
    }

    /// The figures the defaults were chosen for.
    #[test]
    fn default_quotes() {
        let c = SpreadConfig::default();
        let spread = |d, secs| quote(&c, &inputs(d, XMR, secs)).unwrap().1.spread;
        assert!((spread(Direction::BuyXmr, 3 * 3_600) - 75.0).abs() < 0.5);
        assert!((spread(Direction::SellXmr, 9 * 3_600) - 93.3).abs() < 0.5);
    }

    #[test]
    fn both_sides_of_the_market() {
        let c = SpreadConfig { option_weight: 0.0, ..Default::default() };
        let (buy, _) = quote(&c, &inputs(Direction::BuyXmr, XMR, 0)).unwrap();
        let (sell, _) = quote(&c, &inputs(Direction::SellXmr, XMR, 0)).unwrap();
        assert_eq!((buy, sell), (6_311_400_000, 6_248_600_000)); // ±0.5 %
                                                                 // Fixed costs are charged on top, both ways.
        let cost = |d| quote(&c, &Inputs { cost: 600_000, ..inputs(d, XMR, 0) }).unwrap().0;
        assert_eq!((cost(Direction::BuyXmr), cost(Direction::SellXmr)), (6_312_000_000, 6_248_000_000));
    }

    #[test]
    fn rounding_always_favours_the_maker() {
        let c = SpreadConfig { base_bps: 0.0, min_spread_bps: 0.0, option_weight: 0.0, ..Default::default() };
        let odd = |d| Inputs { mid: 3, ..inputs(d, XMR / 2, 0) }; // worth 1.5 units
        assert_eq!(quote(&c, &odd(Direction::BuyXmr)).unwrap().0, 2);
        assert_eq!(quote(&c, &odd(Direction::SellXmr)).unwrap().0, 1);
    }

    /// Whatever the skew and the trade, the maker keeps its minimum spread and
    /// its costs.
    #[test]
    fn never_below_the_floor() {
        let c = SpreadConfig::default();
        for xmr in [XMR / 100, XMR / 3, XMR, 7 * XMR + 13, 200 * XMR] {
            for skew in [-10_000.0, -300.0, -60.0, 0.0, 60.0, 150.0] {
                for secs in [0, 600, 10_500, 33_000] {
                    let value = xmr as f64 * 6_280_000_000.0 / XMR as f64;
                    let edge = value * c.min_spread_bps / 10_000.0 + 500_000.0;
                    let i = |d| Inputs { skew_bps: skew, cost: 500_000, ..inputs(d, xmr, secs) };
                    let (pays, _) = quote(&c, &i(Direction::BuyXmr)).unwrap();
                    let (gets, _) = quote(&c, &i(Direction::SellXmr)).unwrap();
                    assert!(pays as f64 >= value + edge - 1e-3, "{xmr} {skew}");
                    assert!(gets as f64 <= value - edge + 1e-3, "{xmr} {skew}");
                }
            }
        }
    }

    #[test]
    fn more_time_or_size_never_costs_less() {
        let c = SpreadConfig::default();
        let spread = |x, s| quote(&c, &inputs(Direction::BuyXmr, x, s)).unwrap().1.spread;
        assert!([0, 60, 600, 10_500, 33_000].windows(2).all(|w| spread(XMR, w[0]) <= spread(XMR, w[1])));
        assert!([1, 2, 5, 6, 25, 26, 500].windows(2).all(|w| spread(w[0] * XMR, 600) <= spread(w[1] * XMR, 600)));
    }

    #[test]
    fn refused_rather_than_absurd() {
        let c = SpreadConfig::default();
        let q = |i: Inputs| quote(&c, &i);
        let base = inputs(Direction::SellXmr, XMR, 600);
        assert!(matches!(q(Inputs { skew_bps: 1_000.0, ..base }), Err(Unpriced::TooWide(_))));
        for broken in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(q(Inputs { skew_bps: broken, ..base }), Err(Unpriced::TooWide(_))));
            assert!(matches!(q(Inputs { sigma: broken, ..base }), Err(Unpriced::TooWide(_))));
        }
        assert_eq!(q(Inputs { piconero: 100, ..base }), Err(Unpriced::TooSmall));
        assert_eq!(q(Inputs { piconero: 0, ..base }), Err(Unpriced::TooSmall));
        assert_eq!(q(Inputs { piconero: XMR / 10_000, cost: 700_000, ..base }), Err(Unpriced::TooSmall));
        assert_eq!(q(Inputs { piconero: u64::MAX, mid: u64::MAX, ..base }), Err(Unpriced::Overflow));
    }

    #[test]
    fn configuration_is_checked() {
        SpreadConfig::default().check().unwrap();
        let d = SpreadConfig::default;
        let bad = [
            SpreadConfig { min_spread_bps: -1.0, ..d() },
            SpreadConfig { min_spread_bps: 500.0, ..d() },
            SpreadConfig { max_spread_bps: f64::INFINITY, ..d() },
            SpreadConfig { base_bps: f64::NAN, ..d() },
            SpreadConfig { option_weight: -0.1, ..d() },
            SpreadConfig { sigma_annual: 0.0, ..d() },
            SpreadConfig {
                size_tiers: vec![Tier { up_to_xmr: 5.0, bps: 1.0 }, Tier { up_to_xmr: 1.0, bps: 2.0 }],
                ..d()
            },
        ];
        assert!(bad.iter().all(|c| c.check().is_err()));
    }
}
