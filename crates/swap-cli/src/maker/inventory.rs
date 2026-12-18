//! Keeping both sides stocked (docs/MAKER.md): prices that lean towards the
//! trades that refill the low side, and a floor under each side. Pure logic.
//!
//! Two different quantities, on purpose:
//! - the **price** follows what the maker *owns*, which only finished trades
//!   change. If open negotiations moved it, anyone could ask for a few quotes,
//!   tilt the price and trade against the tilt;
//! - the **floor** follows what is *available*, reservations deducted. It can
//!   only refuse a quote, never improve one.

use serde::{Deserialize, Serialize};

use crate::wire::Direction;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InventoryConfig {
    /// Share of the maker's value to hold in XMR.
    pub target_xmr_share: f64,
    /// No skew while a side is above `1 − deadband` of its target.
    pub deadband: f64,
    /// A direction is not quoted if it would leave the side it pays out
    /// below this fraction of its target.
    pub floor: f64,
    /// Most the spread widens on trades that drain the low side.
    pub max_widen_bps: f64,
    /// Most it narrows on trades that refill it.
    pub max_improve_bps: f64,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self { target_xmr_share: 0.5, deadband: 0.10, floor: 0.15, max_widen_bps: 150.0, max_improve_bps: 100.0 }
    }
}

impl InventoryConfig {
    pub fn check(&self) -> Result<(), String> {
        let within = |v: f64, lo: f64, hi: f64| v.is_finite() && v >= lo && v <= hi;
        if !within(self.target_xmr_share, 0.05, 0.95) {
            return Err("inventory.target_xmr_share must be between 0.05 and 0.95".into());
        }
        if !within(self.deadband, 0.0, 0.9) || !within(self.floor, 0.0, 0.9) || self.floor >= 1.0 - self.deadband {
            return Err("inventory: floor must be below 1 − deadband, both between 0 and 0.9".into());
        }
        if !within(self.max_widen_bps, 0.0, 2_000.0) || !within(self.max_improve_bps, 0.0, 2_000.0) {
            return Err("inventory.max_widen_bps and max_improve_bps must be between 0 and 2000".into());
        }
        Ok(())
    }
}

/// Both sides' value in the same unit (atomic units of the asset).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sides {
    pub xmr: f64,
    pub asset: f64,
}

impl Sides {
    /// After a trade worth `value` in this direction.
    pub fn after(self, d: Direction, value: f64) -> Self {
        match d {
            Direction::BuyXmr => Self { xmr: self.xmr - value, asset: self.asset + value },
            Direction::SellXmr => Self { xmr: self.xmr + value, asset: self.asset - value },
        }
    }

    fn total(&self) -> f64 {
        self.xmr + self.asset
    }

    /// The paid-out and the received side of a trade, each as a fraction of
    /// its target.
    fn fill(&self, d: Direction, c: &InventoryConfig) -> (f64, f64) {
        let total = self.total();
        let xmr = self.xmr / (total * c.target_xmr_share);
        let asset = self.asset / (total * (1.0 - c.target_xmr_share));
        match d {
            Direction::BuyXmr => (xmr, asset),
            Direction::SellXmr => (asset, xmr),
        }
    }
}

/// Integral of the pressure curve from 0 to `x`: pressure is 0 below 0, a
/// smooth step up to 1 at 1, and 1 beyond.
fn pressure_integral(x: f64) -> f64 {
    let s = x.clamp(0.0, 1.0);
    s * s * s - s * s * s * s / 2.0 + (x - 1.0).max(0.0)
}

/// Average pressure on a side while its fill goes from `from` to `to`.
///
/// The average over the whole path, not the value at one point of it, is what
/// makes a trade cost the same in one piece or in many.
fn pressure(c: &InventoryConfig, from: f64, to: f64) -> f64 {
    let top = 1.0 - c.deadband;
    let x = |fill: f64| (top - fill) / (top - c.floor);
    let (a, b) = (x(from), x(to));
    if (b - a).abs() < 1e-9 {
        let s = a.clamp(0.0, 1.0);
        return s * s * (3.0 - 2.0 * s);
    }
    (pressure_integral(b) - pressure_integral(a)) / (b - a)
}

/// Basis points to add to the spread of a trade worth `value`: positive when
/// it drains a low side, negative when it refills one.
pub fn skew_bps(c: &InventoryConfig, owned: Sides, d: Direction, value: f64) -> f64 {
    if !(owned.total() > 0.0 && value >= 0.0) {
        return 0.0;
    }
    let (out_before, in_before) = owned.fill(d, c);
    let (out_after, in_after) = owned.after(d, value).fill(d, c);
    c.max_widen_bps * pressure(c, out_before, out_after) - c.max_improve_bps * pressure(c, in_before, in_after)
}

/// Whether the side the trade pays out stays above its floor. `available`
/// has the reservations deducted; `owned` sets the target.
pub fn above_floor(c: &InventoryConfig, owned: Sides, available: Sides, d: Direction, value: f64) -> bool {
    let (left, target) = match d {
        Direction::BuyXmr => (available.xmr - value, owned.total() * c.target_xmr_share),
        Direction::SellXmr => (available.asset - value, owned.total() * (1.0 - c.target_xmr_share)),
    };
    left >= 0.0 && left >= c.floor * target
}

#[cfg(test)]
mod tests {
    use super::*;
    use Direction::{BuyXmr, SellXmr};

    fn sides(xmr: f64, asset: f64) -> Sides {
        Sides { xmr, asset }
    }

    #[test]
    fn balanced_inventory_has_no_skew() {
        let c = InventoryConfig::default();
        for s in [sides(50.0, 50.0), sides(46.0, 54.0), sides(54.0, 46.0)] {
            assert_eq!(skew_bps(&c, s, BuyXmr, 0.5), 0.0);
            assert_eq!(skew_bps(&c, s, SellXmr, 0.5), 0.0);
        }
    }

    #[test]
    fn a_low_side_is_dearer_to_drain_and_cheaper_to_refill() {
        let c = InventoryConfig::default();
        let low_xmr = sides(20.0, 80.0);
        let (drain, refill) = (skew_bps(&c, low_xmr, BuyXmr, 1.0), skew_bps(&c, low_xmr, SellXmr, 1.0));
        assert!(drain > 50.0 && drain <= c.max_widen_bps, "{drain}");
        assert!((-c.max_improve_bps..-30.0).contains(&refill), "{refill}");
        // The mirror image, for the other side.
        let low_asset = sides(80.0, 20.0);
        assert!((skew_bps(&c, low_asset, SellXmr, 1.0) - drain).abs() < 1e-9);
        assert!((skew_bps(&c, low_asset, BuyXmr, 1.0) - refill).abs() < 1e-9);
        // It reaches its limits at the floor, and stays there.
        assert!((skew_bps(&c, sides(7.0, 93.0), BuyXmr, 0.0) - c.max_widen_bps).abs() < 1e-6);
        assert!((skew_bps(&c, sides(0.0, 100.0), SellXmr, 0.0) + c.max_improve_bps).abs() < 1e-6);
    }

    /// One large trade or many small ones pay the same skew in total, so
    /// splitting gains nothing.
    #[test]
    fn splitting_a_trade_gains_nothing() {
        let c = InventoryConfig::default();
        for start in [sides(70.0, 30.0), sides(50.0, 50.0), sides(35.0, 65.0), sides(12.0, 88.0)] {
            for d in [BuyXmr, SellXmr] {
                let size = 10.0;
                let whole = skew_bps(&c, start, d, size) * size;
                for parts in [2, 3, 10, 100] {
                    let piece = size / f64::from(parts);
                    let (mut s, mut sum) = (start, 0.0);
                    for _ in 0..parts {
                        sum += skew_bps(&c, s, d, piece) * piece;
                        s = s.after(d, piece);
                    }
                    assert!((sum - whole).abs() < 1e-6, "{start:?} {d:?} {parts}: {sum} {whole}");
                }
            }
        }
    }

    /// A round trip never earns the skew back: what a drain pays is at least
    /// what the refill gets.
    #[test]
    fn a_round_trip_never_profits_from_the_skew() {
        let c = InventoryConfig::default();
        for xmr in 1..100 {
            let start = sides(f64::from(xmr), 100.0 - f64::from(xmr));
            for d in [BuyXmr, SellXmr] {
                let back = if d == BuyXmr { SellXmr } else { BuyXmr };
                let value = 1.0;
                let there = skew_bps(&c, start, d, value);
                let home = skew_bps(&c, start.after(d, value), back, value);
                assert!(there + home >= -1e-9, "{xmr} {d:?}: {there} {home}");
            }
        }
    }

    #[test]
    fn the_floor_stops_one_direction_only() {
        let c = InventoryConfig::default();
        let owned = sides(10.0, 90.0);
        assert!(above_floor(&c, owned, owned, BuyXmr, 2.0)); // leaves 8 ≥ 7.5
        assert!(!above_floor(&c, owned, owned, BuyXmr, 3.0));
        assert!(above_floor(&c, owned, owned, SellXmr, 3.0));
        // Reservations count against it.
        assert!(!above_floor(&c, owned, sides(9.0, 90.0), BuyXmr, 2.0));
        assert!(!above_floor(&c, sides(0.0, 0.0), sides(0.0, 0.0), BuyXmr, 1.0));
        assert!(!above_floor(&c, owned, sides(f64::NAN, 0.0), BuyXmr, 1.0));
    }

    #[test]
    fn an_empty_maker_has_no_skew() {
        let c = InventoryConfig::default();
        assert_eq!(skew_bps(&c, sides(0.0, 0.0), BuyXmr, 1.0), 0.0);
        assert_eq!(skew_bps(&c, sides(1.0, 1.0), BuyXmr, f64::NAN), 0.0);
    }

    #[test]
    fn configuration_is_checked() {
        InventoryConfig::default().check().unwrap();
        let d = InventoryConfig::default;
        let bad = [
            InventoryConfig { target_xmr_share: 1.0, ..d() },
            InventoryConfig { floor: 0.95, ..d() },
            InventoryConfig { deadband: f64::NAN, ..d() },
            InventoryConfig { max_widen_bps: -1.0, ..d() },
        ];
        assert!(bad.iter().all(|c| c.check().is_err()));
    }
}
