//! What this maker offers, for whoever asks (M0, PROTOCOL.md §5.1).

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use swap_core::{
    chain::Chain,
    policy::{min_confirmations_for, Margins, Mobility, Profile},
};
use swap_solana::to_sol;

use super::{Declined, Maker, Wanted, NOT_NOW};
use crate::{
    discovery::{Descriptor, IndicativePrice, OfferSide, DESCRIPTOR_VALIDITY, DESCRIPTOR_VERSION},
    wire::{Direction, Signed},
};

/// Asking again within this time gets the same answer: whoever asks for many
/// costs one signature and no calls to the wallets.
const REUSE: Duration = Duration::from_secs(5);

/// Amounts with an indicative price, in piconero; the largest swap is added.
const RUNGS: [u64; 10] = {
    const XMR: u64 = 1_000_000_000_000;
    [XMR / 100, XMR / 10, XMR / 2, XMR, 2 * XMR, 5 * XMR, 10 * XMR, 20 * XMR, 50 * XMR, 100 * XMR]
};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DescriptorConfig {
    /// Where takers reach this maker, as `host:port`. Only told to them.
    pub addresses: Vec<String>,
}

impl Maker {
    /// The profile of a swap: the taker is the party that comes and goes, and
    /// the value sets the confirmations (§9).
    pub fn profile(&self, d: Direction, xmr: u64) -> Profile {
        let mobility = Mobility { alice: d == Direction::BuyXmr, bob: d == Direction::SellXmr };
        let confirmations = self.active().config.quotes.confirmations.max(min_confirmations_for(xmr));
        Profile::new(confirmations, mobility, &Margins::default())
    }

    /// This maker's signed descriptor, from what the last health check saw.
    pub fn descriptor(&self) -> Result<Signed, Declined> {
        let mut last = crate::lock(&self.described);
        if let Some((_, signed)) = last.as_ref().filter(|(at, _)| at.elapsed() < REUSE) {
            return Ok(signed.clone());
        }
        let not_ready = Declined { code: "not_ready", public: NOT_NOW };
        let (view, now) = {
            let h = crate::lock(&self.health);
            (h.view.ok_or(not_ready.clone())?.0, h.chain_time)
        };
        let view = self.expected(&view);
        let active = self.active();
        let q = &active.config.quotes;
        let mid = self.mid();
        let side = |direction| {
            let open = self.open(direction).is_ok();
            let rungs = RUNGS.into_iter().filter(|x| (q.min_xmr.0..q.max_xmr.0).contains(x)).chain([q.max_xmr.0]);
            let priced = |xmr| {
                let wanted = Wanted {
                    direction,
                    xmr,
                    gas_top_up: 0,
                    profile: &self.profile(direction, xmr),
                    validity: q.validity_secs.get(direction),
                    fee_confirmations: q.min_fee_confirmations,
                };
                let (amount, _) = super::price_swap(&active.config, &wanted, mid.as_ref().ok()?, &view).ok()?;
                Some(IndicativePrice { xmr, amount })
            };
            let prices: Vec<_> = if open { rungs.filter_map(priced).collect() } else { vec![] };
            OfferSide { direction, open: !prices.is_empty(), min_xmr: q.min_xmr.0, max_xmr: q.max_xmr.0, prices }
        };
        let descriptor = Descriptor {
            version: DESCRIPTOR_VERSION,
            maker: swap_core::terms::SolPubkey(self.env.store.identity().verifying_key().to_bytes()),
            issued_at: now,
            expires_at: now.saturating_add(DESCRIPTOR_VALIDITY),
            addresses: active.config.descriptor.addresses.clone(),
            chain: Chain::Solana,
            solana_genesis: self.genesis,
            program_id: to_sol(&self.env.sol.escrow.program_id),
            monero_network: self.monero,
            asset: self.asset,
            offers: vec![side(Direction::BuyXmr), side(Direction::SellXmr)],
            upfront_fee_xmr: q.upfront_fee.0,
            upfront_fee_rate: (q.upfront_fee_bps * 100.0).round() as u32,
            min_fee_confirmations: q.min_fee_confirmations,
            // Without a price for SOL it could not charge for one.
            max_gas_top_up: if mid.is_ok_and(|m| m.lamports > 0) { q.max_gas_top_up } else { 0 },
        };
        let signed = Signed::sign(&self.env.store.identity(), &descriptor)
            .map_err(|_| Declined { code: "error", public: NOT_NOW })?;
        *last = Some((Instant::now(), signed.clone()));
        Ok(signed)
    }
}
