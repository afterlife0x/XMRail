//! Finding a maker (PROTOCOL.md §5.1, §16): descriptors, in which a maker says
//! what it offers now, and signed lists, in which somebody the wallet trusts
//! says which makers exist.
//!
//! Neither is a promise. A descriptor's prices are indicative: only a quote
//! (M2) is firm. A list vouches for nobody's honesty, and need not: every swap
//! is verified on chain whoever the maker is.

use std::cmp::Ordering;

use anyhow::{anyhow, ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use swap_core::{
    chain::Chain,
    monero::Network,
    terms::{Asset, SolPubkey},
};

use crate::wire::{identity_from_str, identity_to_string, Direction, Signed, SignedMessage};

/// How long a descriptor holds. Short: prices and stock change.
pub const DESCRIPTOR_VALIDITY: i64 = 300;
/// Clocks of two honest parties may differ by this much.
const CLOCK_SLACK: i64 = 60;
/// Makers a list may name: a wallet asks all of them.
pub const MAX_MAKERS: usize = 64;
pub const MAX_ADDRESSES: usize = 8;
pub const DESCRIPTOR_VERSION: u16 = 1;
const LIST_VERSION: u16 = 1;

/// What a maker offers now. Signed by its identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Descriptor {
    pub version: u16,
    /// The identity that signs it, again, so that a copy names its author.
    pub maker: SolPubkey,
    /// On-chain time.
    pub issued_at: i64,
    pub expires_at: i64,
    /// Where it can be reached, as `host:port`; onion services included.
    pub addresses: Vec<String>,
    pub chain: Chain,
    pub solana_genesis: SolPubkey,
    pub program_id: SolPubkey,
    pub monero_network: Network,
    pub asset: Asset,
    pub offers: Vec<OfferSide>,
    /// Piconero a seller pays up front, whatever the amount, and hundredths of
    /// a basis point of the amount on top (§8.1).
    pub upfront_fee_xmr: u64,
    pub upfront_fee_rate: u32,
    pub min_fee_confirmations: u16,
    /// Largest gas top-up for a seller without SOL, in lamports.
    pub max_gas_top_up: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OfferSide {
    pub direction: Direction,
    /// Whether it quotes now.
    pub open: bool,
    pub min_xmr: u64,
    pub max_xmr: u64,
    /// Indicative: what some amounts of XMR cost or pay now, in order.
    pub prices: Vec<IndicativePrice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicativePrice {
    pub xmr: u64,
    /// Atomic units of the asset.
    pub amount: u64,
}

impl SignedMessage for Descriptor {
    const DOMAIN: &'static [u8] = b"xmr-sol-swap/v1/descriptor\0";
}

/// What a taker is looking for.
#[derive(Clone, Copy, Debug)]
pub struct Looking {
    pub direction: Direction,
    pub xmr: u64,
    pub asset: Asset,
    pub monero_network: Network,
    pub solana_genesis: [u8; 32],
    pub program_id: SolPubkey,
    pub gas_top_up: u32,
}

impl Descriptor {
    /// Opens a descriptor of `maker`, as received at on-chain time `now`.
    pub fn open(signed: &Signed, maker: &VerifyingKey, now: i64) -> Result<Self> {
        let d: Descriptor = signed.open(maker).context("descriptor")?;
        ensure!(d.version == DESCRIPTOR_VERSION, "descriptor of version {}", d.version);
        ensure!(d.maker.0 == maker.to_bytes(), "the descriptor names another maker");
        ensure!(d.issued_at <= now + CLOCK_SLACK && now < d.expires_at, "the descriptor is out of date");
        // Saturating: the maker chooses both numbers, and must not crash us.
        let validity = d.expires_at.saturating_sub(d.issued_at);
        ensure!(validity <= 2 * DESCRIPTOR_VALIDITY, "the descriptor claims to hold for too long");
        Ok(d)
    }

    /// What a seller of `xmr` pays up front, before any gas top-up.
    pub fn upfront_fee(&self, xmr: u64) -> u64 {
        let share = (u128::from(xmr) * u128::from(self.upfront_fee_rate)).div_ceil(1_000_000);
        self.upfront_fee_xmr.saturating_add(u64::try_from(share).unwrap_or(u64::MAX))
    }

    /// The indicative price of what we look for; `None` if this maker does not
    /// offer it now.
    pub fn price(&self, want: &Looking) -> Option<u64> {
        let same = self.chain == Chain::Solana
            && self.solana_genesis.0 == want.solana_genesis
            && self.program_id == want.program_id
            && self.monero_network == want.monero_network
            && self.asset == want.asset
            && self.max_gas_top_up >= want.gas_top_up;
        let side = self.offers.iter().find(|o| o.direction == want.direction)?;
        if !same || !side.open || !(side.min_xmr..=side.max_xmr).contains(&want.xmr) {
            return None;
        }
        // At the rate of the next larger amount listed. Above the largest one
        // the maker has nothing to offer now.
        let p = side.prices.iter().find(|p| p.xmr >= want.xmr && p.xmr > 0)?;
        u64::try_from(u128::from(p.amount) * u128::from(want.xmr) / u128::from(p.xmr)).ok()
    }
}

/// Orders two offers for the same XMR, the better one first. Each is an amount
/// of the asset and the upfront fee in piconero: a seller gives that up too.
pub fn better(direction: Direction, xmr: u64, a: (u64, u64), b: (u64, u64)) -> Ordering {
    // Saturating: a maker may claim any number, and the products must fit.
    let cost = |fee: u64| u128::from(xmr.saturating_add(fee));
    // a.0 / cost(a.1) against b.0 / cost(b.1), without dividing.
    let (left, right) = (u128::from(a.0) * cost(b.1), u128::from(b.0) * cost(a.1));
    match direction {
        Direction::BuyXmr => left.cmp(&right),
        Direction::SellXmr => right.cmp(&left),
    }
}

/// The makers somebody vouches for. Signed by a key the wallet pins.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MakerList {
    pub version: u16,
    /// Unix times.
    pub issued_at: i64,
    pub expires_at: i64,
    pub makers: Vec<ListedMaker>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListedMaker {
    /// The maker's identity, as `xmr-sol-swap identity` prints it.
    pub identity: String,
    /// `host:port`, in order of preference.
    pub addresses: Vec<String>,
    /// A name for people.
    #[serde(default)]
    pub label: String,
}

impl SignedMessage for MakerList {
    const DOMAIN: &'static [u8] = b"xmr-sol-swap/v1/maker-list\0";
}

impl MakerList {
    pub fn new(makers: Vec<ListedMaker>, issued_at: i64, expires_at: i64) -> Result<Self> {
        let list = Self { version: LIST_VERSION, issued_at, expires_at, makers };
        list.check()?;
        Ok(list)
    }

    /// Opens a list signed by `key`, at on-chain time `now`.
    pub fn open(signed: &Signed, key: &VerifyingKey, now: i64) -> Result<Self> {
        let list: MakerList = signed.open(key).context("maker list")?;
        list.check()?;
        ensure!(list.issued_at <= now + CLOCK_SLACK, "the maker list is from the future");
        ensure!(now < list.expires_at, "the maker list has expired: get a new one");
        Ok(list)
    }

    fn check(&self) -> Result<()> {
        ensure!(self.version == LIST_VERSION, "maker list of version {}", self.version);
        ensure!(self.issued_at < self.expires_at, "the maker list expires before it begins");
        ensure!((1..=MAX_MAKERS).contains(&self.makers.len()), "a maker list names 1 to {MAX_MAKERS} makers");
        let mut seen = std::collections::HashSet::new();
        for m in &self.makers {
            let key = m.key()?;
            ensure!(seen.insert(key.to_bytes()), "maker {} is listed twice", identity_to_string(&key));
            ensure!(
                (1..=MAX_ADDRESSES).contains(&m.addresses.len()),
                "maker {} needs 1 to {MAX_ADDRESSES} addresses",
                m.identity
            );
            for a in &m.addresses {
                check_address(a)?;
            }
            // Shown to people: no control characters that could draw a lie.
            ensure!(m.label.len() <= 64 && !m.label.chars().any(char::is_control), "maker {}: bad label", m.identity);
        }
        Ok(())
    }
}

impl ListedMaker {
    /// For logs and errors.
    pub fn name(&self) -> &str {
        if self.label.is_empty() {
            &self.identity
        } else {
            &self.label
        }
    }

    pub fn key(&self) -> Result<VerifyingKey> {
        identity_from_str(&self.identity)
    }
}

/// `host:port`, and nothing that could mean something else to a resolver.
pub fn check_address(a: &str) -> Result<()> {
    let (host, port) = a.rsplit_once(':').ok_or_else(|| anyhow!("{a:?} is not host:port"))?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':');
    ensure!(
        !host.is_empty() && host.len() <= 253 && host.chars().all(plain) && port.parse::<u16>().is_ok_and(|p| p > 0),
        "{a:?} is not host:port"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Quote;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    const NOW: i64 = 1_800_000_000;
    const XMR: u64 = 1_000_000_000_000;

    fn descriptor(key: &SigningKey) -> Descriptor {
        let side = |direction, prices: &[(u64, u64)]| OfferSide {
            direction,
            open: true,
            min_xmr: XMR / 100,
            max_xmr: 10 * XMR,
            prices: prices.iter().map(|(xmr, amount)| IndicativePrice { xmr: *xmr, amount: *amount }).collect(),
        };
        Descriptor {
            version: 1,
            maker: SolPubkey(key.verifying_key().to_bytes()),
            issued_at: NOW,
            expires_at: NOW + DESCRIPTOR_VALIDITY,
            addresses: vec!["maker.example:7070".into()],
            chain: Chain::Solana,
            solana_genesis: SolPubkey([3; 32]),
            program_id: SolPubkey([4; 32]),
            monero_network: Network::Stagenet,
            asset: Asset::Native,
            offers: vec![
                side(Direction::BuyXmr, &[(XMR, 6_000), (5 * XMR, 31_000)]),
                side(Direction::SellXmr, &[(XMR, 5_900)]),
            ],
            upfront_fee_xmr: 1,
            upfront_fee_rate: 0,
            min_fee_confirmations: 1,
            max_gas_top_up: 5_000_000,
        }
    }

    fn looking(direction: Direction, xmr: u64) -> Looking {
        Looking {
            direction,
            xmr,
            asset: Asset::Native,
            monero_network: Network::Stagenet,
            solana_genesis: [3; 32],
            program_id: SolPubkey([4; 32]),
            gas_top_up: 0,
        }
    }

    #[test]
    fn a_descriptor_is_its_makers_and_recent() {
        let key = SigningKey::generate(&mut OsRng);
        let me = key.verifying_key();
        let d = descriptor(&key);
        let signed = Signed::sign(&key, &d).unwrap();
        assert_eq!(Descriptor::open(&signed, &me, NOW).unwrap(), d);
        assert!(Descriptor::open(&signed, &me, NOW - CLOCK_SLACK).is_ok());
        assert!(Descriptor::open(&signed, &me, NOW - CLOCK_SLACK - 1).is_err());
        assert!(Descriptor::open(&signed, &me, d.expires_at).is_err());
        // Another maker cannot pass it off as its own, nor sign in its name.
        let other = SigningKey::generate(&mut OsRng);
        assert!(Descriptor::open(&signed, &other.verifying_key(), NOW).is_err());
        let resigned = Signed::sign(&other, &d).unwrap();
        assert!(Descriptor::open(&resigned, &other.verifying_key(), NOW).unwrap_err().to_string().contains("another"));
        for issued_at in [0, i64::MIN] {
            let eternal = Descriptor { expires_at: i64::MAX, issued_at, ..d.clone() };
            assert!(Descriptor::open(&Signed::sign(&key, &eternal).unwrap(), &me, NOW).is_err());
        }
        // It never opens as another message, nor another as it.
        assert!(signed.open::<Quote>(&me).unwrap_err().to_string().contains("signature"));
        assert!(signed.open::<MakerList>(&me).unwrap_err().to_string().contains("signature"));
    }

    #[test]
    fn only_a_fitting_offer_has_a_price() {
        let d = descriptor(&SigningKey::generate(&mut OsRng));
        let buy = |xmr| d.price(&looking(Direction::BuyXmr, xmr));
        assert_eq!((buy(XMR), buy(XMR / 2), buy(2 * XMR)), (Some(6_000), Some(3_000), Some(12_400)));
        assert_eq!(buy(6 * XMR), None, "nothing listed for so much");
        assert_eq!((buy(0), buy(11 * XMR)), (None, None), "outside its limits");
        type Change = fn(&mut Looking);
        let others: [Change; 5] = [
            |l| l.asset = Asset::Token { mint: SolPubkey([1; 32]), token_program: SolPubkey([2; 32]) },
            |l| l.monero_network = Network::Mainnet,
            |l| l.solana_genesis = [0; 32],
            |l| l.program_id = SolPubkey([0; 32]),
            |l| l.gas_top_up = 5_000_001,
        ];
        for change in others {
            let mut l = looking(Direction::BuyXmr, XMR);
            change(&mut l);
            assert_eq!(d.price(&l), None, "{l:?}");
        }
        let mut closed = d.clone();
        closed.offers[0].open = false;
        assert_eq!(closed.price(&looking(Direction::BuyXmr, XMR)), None);
        assert_eq!(closed.price(&looking(Direction::SellXmr, XMR)), Some(5_900));
    }

    #[test]
    fn the_better_offer_counts_the_fee() {
        use Ordering::*;
        assert_eq!(better(Direction::BuyXmr, XMR, (100, 0), (101, 0)), Less);
        assert_eq!(better(Direction::SellXmr, XMR, (101, 0), (100, 0)), Less);
        // 1 % more SOL does not make up for a fee of 2 %.
        assert_eq!(better(Direction::SellXmr, XMR, (1_010, XMR / 50), (1_000, 0)), Greater);
        assert_eq!(better(Direction::SellXmr, XMR, (1_030, XMR / 50), (1_000, 0)), Less);
        assert_eq!(better(Direction::SellXmr, u64::MAX, (u64::MAX, u64::MAX), (u64::MAX, u64::MAX)), Equal);
    }

    #[test]
    fn a_list_is_signed_current_and_sane() {
        let key = SigningKey::generate(&mut OsRng);
        let maker = |label: &str, address: &str| ListedMaker {
            identity: identity_to_string(&SigningKey::generate(&mut OsRng).verifying_key()),
            addresses: vec![address.into()],
            label: label.into(),
        };
        let a = maker("A", "abcdef.onion:7070");
        let list = MakerList::new(vec![a.clone(), maker("B", "[::1]:7070")], NOW, NOW + 100).unwrap();
        let signed = Signed::sign(&key, &list).unwrap();
        assert_eq!(MakerList::open(&signed, &key.verifying_key(), NOW).unwrap(), list);
        assert!(MakerList::open(&signed, &key.verifying_key(), NOW + 100).is_err());
        assert!(MakerList::open(&signed, &key.verifying_key(), NOW - 1_000).is_err());
        assert!(MakerList::open(&signed, &SigningKey::generate(&mut OsRng).verifying_key(), NOW).is_err());
        let bad = [
            vec![],
            vec![a.clone(), a.clone()],
            vec![maker("A", "no-port")],
            vec![maker("A", "evil/../x:1")],
            vec![maker("A", "host:0")],
            vec![maker("\u{1b}[2J", "host:1")],
            vec![ListedMaker { identity: "11111111111111111111111111111111".into(), ..a.clone() }],
            vec![ListedMaker { addresses: vec![], ..a }],
        ];
        for makers in bad {
            assert!(MakerList::new(makers.clone(), NOW, NOW + 1).is_err(), "{makers:?}");
        }
    }
}
