//! The maker's configuration file (docs/MAKER.md). Everything has a default
//! that is safe to start with; a command-line flag wins over the file.

use std::path::Path;

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use swap_core::{
    monero::{format_xmr, parse_xmr, Address, Network},
    policy::{
        FAST_FEE_CONFIRMATIONS, FEE_RELAY_MARGIN, MAX_GAS_TOP_UP, MAX_QUOTE_VALIDITY, MAX_UPFRONT_FEE_FRACTION,
        MIN_CONFIRMATIONS, SAFE_FEE_CONFIRMATIONS,
    },
    terms::SolPubkey,
};

use super::{
    describe::DescriptorConfig,
    events::EventConfig,
    exposure::{Caps, RiskConfig},
    feeds::FeedConfig,
    inventory::InventoryConfig,
    price::PriceLimits,
    rebalance::RebalanceConfig,
    screen::ScreenConfig,
    spread::SpreadConfig,
};
use crate::{
    discovery::{check_address, MAX_ADDRESSES},
    wire::Direction,
};

/// An XMR amount, written as a decimal (`"0.01"` or `0.01`), kept in piconero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Xmr(pub u64);

impl<'de> Deserialize<'de> for Xmr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Text(String),
            Whole(u64),
            Decimal(f64),
        }
        let text = match Written::deserialize(d)? {
            Written::Text(s) => s,
            Written::Whole(n) => n.to_string(),
            // The shortest text that reads back as the same number: what the
            // operator wrote.
            Written::Decimal(f) => f.to_string(),
        };
        parse_xmr(&text).map(Xmr).ok_or_else(|| serde::de::Error::custom(format!("invalid XMR amount {text:?}")))
    }
}

impl Serialize for Xmr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_xmr(self.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Validity {
    pub buy_xmr: i64,
    pub sell_xmr: i64,
}

impl Default for Validity {
    /// A buyer locks right after the negotiation. A seller first pays the fee,
    /// at the latest `FEE_RELAY_MARGIN` before the quote expires.
    fn default() -> Self {
        Self { buy_xmr: 120, sell_xmr: 420 }
    }
}

// Time to negotiate, sign the XMR lock and build the fee before its deadline.
const MIN_SELL_VALIDITY: i64 = FEE_RELAY_MARGIN + 60;
const _: () = assert!(420 >= MIN_SELL_VALIDITY && 420 <= MAX_QUOTE_VALIDITY);

impl Validity {
    pub fn get(&self, d: Direction) -> i64 {
        match d {
            Direction::BuyXmr => self.buy_xmr,
            Direction::SellXmr => self.sell_xmr,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuoteConfig {
    pub min_xmr: Xmr,
    pub max_xmr: Xmr,
    /// Serve takers that buy XMR.
    pub buy_xmr: bool,
    /// Serve takers that sell XMR.
    pub sell_xmr: bool,
    /// Monero confirmations of the XMR lock; larger swaps always get more (§9).
    pub confirmations: u16,
    pub validity_secs: Validity,
    /// XMR a selling taker pays before this maker locks (§8.1).
    pub upfront_fee: Xmr,
    /// The same, in proportion to the swap, on top of it.
    pub upfront_fee_bps: f64,
    pub min_fee_confirmations: u16,
    /// Largest gas top-up (lamports) for a selling taker without SOL.
    pub max_gas_top_up: u32,
}

impl Default for QuoteConfig {
    fn default() -> Self {
        Self {
            min_xmr: Xmr(10_000_000_000),
            max_xmr: Xmr(10_000_000_000_000),
            buy_xmr: true,
            sell_xmr: true,
            confirmations: MIN_CONFIRMATIONS,
            validity_secs: Validity::default(),
            upfront_fee: Xmr(200_000_000),
            upfront_fee_bps: 0.0,
            min_fee_confirmations: FAST_FEE_CONFIRMATIONS,
            max_gas_top_up: MAX_GAS_TOP_UP,
        }
    }
}

/// A price that never moves, for test networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedPrice {
    /// Atomic units of the asset per XMR, spread included.
    pub price: u64,
    /// Lamports per XMR, for gas top-ups; `price` when the asset is SOL.
    pub sol_price: Option<u64>,
}

/// Excess funds move to cold storage.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ColdConfig {
    pub xmr_address: Option<String>,
    /// XMR kept; what exceeds it is sent away.
    pub max_xmr: Option<Xmr>,
    pub sol_address: Option<SolPubkey>,
    /// Lamports kept.
    pub max_lamports: Option<u64>,
}

impl ColdConfig {
    pub fn xmr(&self) -> Option<(Address, u64)> {
        Some((self.xmr_address.as_ref()?.parse().ok()?, self.max_xmr?.0))
    }

    pub fn sol(&self) -> Option<(SolPubkey, u64)> {
        Some((self.sol_address?, self.max_lamports?))
    }
}

/// When the maker stops quoting by itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BreakerConfig {
    /// Share of a side whose unexplained disappearance stops the maker.
    pub balance_drop_bps: f64,
    /// Failed Solana transactions in ten minutes that stop it.
    pub failed_actions: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self { balance_drop_bps: 200.0, failed_actions: 5 }
    }
}

/// Keeping the hot wallet in working order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FloatConfig {
    /// Lamports that are never offered: they pay for transactions and rent.
    pub min_lamports: u64,
    /// Split the XMR so that this many outputs can each fund a swap. 0 never
    /// splits: then one swap may have to wait for the change of another.
    pub outputs: u32,
    /// Size of those outputs; `max_xmr` when left out.
    pub output_xmr: Option<Xmr>,
}

impl Default for FloatConfig {
    fn default() -> Self {
        Self { min_lamports: 100_000_000, outputs: 0, output_xmr: None }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MakerConfig {
    pub quotes: QuoteConfig,
    pub fixed: Option<FixedPrice>,
    pub feeds: FeedConfig,
    pub price: PriceLimits,
    pub spread: SpreadConfig,
    pub inventory: InventoryConfig,
    pub risk: RiskConfig,
    pub breakers: BreakerConfig,
    pub float: FloatConfig,
    pub cold: ColdConfig,
    pub rebalance: RebalanceConfig,
    pub screen: ScreenConfig,
    pub events: EventConfig,
    pub descriptor: DescriptorConfig,
}

/// What the configuration is checked against.
#[derive(Clone, Copy, Debug)]
pub struct Context_ {
    pub mainnet: bool,
    pub monero: Network,
    pub native: bool,
    /// The maker's own Solana address.
    pub own: SolPubkey,
    /// There is a Monero node to send transactions through.
    pub monero_node: bool,
}

impl MakerConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).map_err(|e| anyhow!("{}: {e}", path.display()))
    }

    /// Checks every rule, and returns the caps in force.
    pub fn check(&self, c: &Context_) -> Result<Caps> {
        let q = &self.quotes;
        ensure!(q.min_xmr.0 > 0 && q.min_xmr <= q.max_xmr, "quotes.min_xmr must be above 0 and at most max_xmr");
        ensure!(q.buy_xmr || q.sell_xmr, "quotes: this maker would serve nobody");
        ensure!(q.confirmations >= MIN_CONFIRMATIONS, "quotes.confirmations must be at least {MIN_CONFIRMATIONS}");
        ensure!(
            (FAST_FEE_CONFIRMATIONS..=SAFE_FEE_CONFIRMATIONS).contains(&q.min_fee_confirmations),
            "quotes.min_fee_confirmations must be between 1 and 10"
        );
        ensure!(
            (60..=MAX_QUOTE_VALIDITY).contains(&q.validity_secs.buy_xmr),
            "quotes.validity_secs.buy_xmr must be between 60 and {MAX_QUOTE_VALIDITY}"
        );
        ensure!(
            (MIN_SELL_VALIDITY..=MAX_QUOTE_VALIDITY).contains(&q.validity_secs.sell_xmr),
            "quotes.validity_secs.sell_xmr must be between {MIN_SELL_VALIDITY} and {MAX_QUOTE_VALIDITY}: \
             the seller pays its fee at least {FEE_RELAY_MARGIN} s before the quote expires"
        );
        ensure!(
            q.upfront_fee_bps.is_finite() && (0.0..=200.0).contains(&q.upfront_fee_bps),
            "quotes.upfront_fee_bps must be between 0 and 200"
        );
        if q.sell_xmr {
            ensure!(
                c.monero_node,
                "to buy XMR a maker needs --monero-attest-node: it sends the upfront fees of sellers through that node \
                 (or set quotes.sell_xmr = false)"
            );
            ensure!(
                self.upfront_fee(q.max_xmr.0) <= q.max_xmr.0 / MAX_UPFRONT_FEE_FRACTION,
                "the upfront fee is above 2 % of quotes.max_xmr: no taker could sell XMR to this maker"
            );
        }
        if let Some(f) = &self.fixed {
            ensure!(
                !c.mainnet,
                "a fixed price is for test networks: on mainnet, anyone could trade against it when the market moves"
            );
            ensure!(f.price > 0 && f.sol_price != Some(0), "fixed.price and fixed.sol_price must be above 0");
        }
        self.price.check().map_err(|e| anyhow!(e))?;
        ensure!(
            !c.mainnet || self.price.min_sources >= 2,
            "on mainnet, price.min_sources must be at least 2: one source could name any price"
        );
        self.spread.check().map_err(|e| anyhow!(e))?;
        self.inventory.check().map_err(|e| anyhow!(e))?;
        let b = &self.breakers;
        ensure!(
            b.balance_drop_bps.is_finite() && (10.0..=10_000.0).contains(&b.balance_drop_bps) && b.failed_actions > 0,
            "breakers.balance_drop_bps must be between 10 and 10000, and failed_actions above 0"
        );
        ensure!(self.float.outputs <= 15, "float.outputs must be at most 15: they come from one transaction");
        let cold = &self.cold;
        ensure!(
            cold.xmr_address.is_some() == cold.max_xmr.is_some()
                && cold.sol_address.is_some() == cold.max_lamports.is_some(),
            "cold: xmr_address goes with max_xmr, and sol_address with max_lamports"
        );
        if let Some(a) = &cold.xmr_address {
            let a: Address = a.parse().map_err(|e| anyhow!("cold.xmr_address: {e}"))?;
            ensure!(a.network == c.monero, "cold.xmr_address is on another Monero network");
        }
        ensure!(cold.sol_address != Some(c.own), "cold.sol_address is this maker's own address");
        self.rebalance.check()?;
        ensure!(self.descriptor.addresses.len() <= MAX_ADDRESSES, "descriptor: at most {MAX_ADDRESSES} addresses");
        for a in &self.descriptor.addresses {
            check_address(a).context("descriptor.addresses")?;
        }
        let caps = self.risk.caps(q.max_xmr.0, c.mainnet).map_err(|e| anyhow!(e))?;
        if let Some((_, keep)) = cold.xmr() {
            ensure!(
                keep >= q.max_xmr.0,
                "cold.max_xmr is below quotes.max_xmr: the maker would send away what it offers"
            );
        }
        if let Some((_, keep)) = cold.sol() {
            ensure!(
                keep > self.float.min_lamports,
                "cold.max_lamports must be above float.min_lamports: the maker would have nothing to offer"
            );
        }
        Ok(caps)
    }

    /// Piconero that a seller of `xmr` pays up front, before any gas top-up.
    pub fn upfront_fee(&self, xmr: u64) -> u64 {
        let hundredths = (self.quotes.upfront_fee_bps * 100.0).round() as u128;
        let share = (u128::from(xmr) * hundredths).div_ceil(1_000_000);
        self.quotes.upfront_fee.0.saturating_add(u64::try_from(share).unwrap_or(u64::MAX))
    }

    /// The settings that only a restart can change, if `new` changes any.
    pub fn needs_restart(&self, new: &Self) -> Option<&'static str> {
        if self.feeds != new.feeds {
            return Some("[feeds]");
        }
        if self.cold != new.cold {
            // Whoever can write the file must not be able to redirect funds
            // while the maker runs.
            return Some("[cold]");
        }
        if self.rebalance.command != new.rebalance.command {
            return Some("rebalance.command");
        }
        (self.fixed.is_some() != new.fixed.is_some()).then_some("[fixed]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(mainnet: bool) -> Context_ {
        Context_ { mainnet, monero: Network::Mainnet, native: true, own: SolPubkey([9; 32]), monero_node: true }
    }

    fn read(text: &str) -> Result<MakerConfig> {
        toml::from_str(text).map_err(Into::into)
    }

    fn checked(text: &str, mainnet: bool) -> Result<Caps> {
        read(text)?.check(&net(mainnet))
    }

    #[test]
    fn an_empty_file_is_the_default_and_needs_caps_on_mainnet() {
        assert_eq!(read("").unwrap(), MakerConfig::default());
        checked("", false).unwrap();
        assert!(checked("", true).unwrap_err().to_string().contains("max_open_xmr"));
        checked("[risk]\nmax_open_xmr = 50\nmax_open_asset = 300_000_000_000", true).unwrap();
    }

    /// The file of docs/MAKER.md is valid, and says what the defaults are.
    #[test]
    fn the_documented_file_is_the_default() {
        let documented = read(include_str!("../../../../docs/maker.example.toml")).unwrap();
        documented.check(&net(true)).unwrap();
        let unset = MakerConfig { risk: RiskConfig::default(), cold: ColdConfig::default(), ..documented.clone() };
        assert_eq!(unset, MakerConfig::default());
    }

    #[test]
    fn amounts_are_exact() {
        for (written, piconero) in [("\"0.01\"", 10_000_000_000), ("0.01", 10_000_000_000), ("3", 3_000_000_000_000)] {
            let c = read(&format!("[quotes]\nmin_xmr = {written}")).unwrap();
            assert_eq!(c.quotes.min_xmr, Xmr(piconero), "{written}");
        }
        for bad in ["-1", "\"1,5\"", "\"\"", "0.0000000000001", "true"] {
            assert!(read(&format!("[quotes]\nmin_xmr = {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn mistakes_are_refused() {
        let bad = [
            "[quote]\nmin_xmr = 1",   // unknown section
            "[quotes]\nmin_xrm = 1",  // unknown key
            "[quotes]\nmin_xmr = 11", // above the maximum
            "[quotes]\nbuy_xmr = false\nsell_xmr = false",
            "[quotes]\nconfirmations = 9",
            "[quotes]\nmin_fee_confirmations = 0",
            "[quotes]\nvalidity_secs = { buy_xmr = 30 }",
            "[quotes]\nvalidity_secs = { sell_xmr = 300 }", // no time to pay the fee
            "[quotes]\nvalidity_secs = { sell_xmr = 901 }",
            "[quotes]\nupfront_fee = 1", // above 2 % of max_xmr
            "[quotes]\nupfront_fee_bps = 201",
            "[spread]\nmin_spread_bps = -1",
            "[inventory]\nfloor = 2",
            "[price]\nmin_sources = 0",
            "[breakers]\nbalance_drop_bps = 0",
            "[float]\noutputs = 16",
            "[cold]\nmax_xmr = 20", // no address
            "[cold]\nxmr_address = \"nonsense\"\nmax_xmr = 20",
        ];
        for text in bad {
            assert!(checked(text, false).is_err(), "{text}");
        }
        assert!(checked("[fixed]\nprice = 1", false).is_ok());
        let capped = "[risk]\nmax_open_xmr = 50\nmax_open_asset = 1\n";
        assert!(checked(&format!("{capped}[fixed]\nprice = 1"), true).is_err(), "fixed on mainnet");
        assert!(checked(&format!("{capped}[price]\nmin_sources = 1"), true).is_err(), "one source on mainnet");
    }

    #[test]
    fn the_proportional_fee_rounds_up() {
        let c = read("[quotes]\nupfront_fee = 0\nupfront_fee_bps = 5").unwrap();
        assert_eq!(c.upfront_fee(1_000_000_000_000), 500_000_000);
        assert_eq!(c.upfront_fee(1), 1);
        assert_eq!(MakerConfig::default().upfront_fee(1_000_000_000_000), 200_000_000);
    }

    #[test]
    fn a_running_maker_never_changes_where_funds_go() {
        let a = MakerConfig::default();
        let mut b = a.clone();
        b.spread.base_bps = 80.0;
        assert_eq!(a.needs_restart(&b), None);
        b.cold.max_lamports = Some(1);
        assert_eq!(a.needs_restart(&b), Some("[cold]"));
    }
}
