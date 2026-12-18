//! Timing parameters and terms policy (PROTOCOL.md §8, §9).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    chain::{Chain, SOLANA},
    keys::SecretKey,
    monero::{AddressKind, Network},
    terms::{SwapTerms, PROTOCOL_VERSION},
    Role,
};

/// Consensus spendable age of Monero outputs; the floor for `N`.
pub const MIN_CONFIRMATIONS: u16 = 10;
/// Value-scaled floor for `N` (§9): `(largest amount in piconero, N)`. A
/// reorg deeper than `N` after `ready` lets Bob double-spend his lock, and
/// a reorg of 18 blocks happened in 2025, so larger swaps need more depth.
pub const CONFIRMATION_FLOOR: &[(u64, u16)] = &[
    (1_000_000_000_000, 10),  // up to 1 XMR
    (5_000_000_000_000, 15),  // up to 5 XMR
    (25_000_000_000_000, 20), // up to 25 XMR
];
/// `N` for amounts above the last [`CONFIRMATION_FLOOR`] row.
pub const LARGE_SWAP_CONFIRMATIONS: u16 = 30;

/// The smallest `N` either party accepts for `xmr_amount` (§9).
pub fn min_confirmations_for(xmr_amount: u64) -> u16 {
    CONFIRMATION_FLOOR.iter().find(|(max, _)| xmr_amount <= *max).map_or(LARGE_SWAP_CONFIRMATIONS, |(_, n)| *n)
}

/// Reorgs at most this deep are ordinary orphaning and raise no alert.
pub const REORG_ALERT_DEPTH: u64 = 3;

/// Confirmations Alice waits for when the deepest Monero reorg recently seen
/// is `reorg_depth` blocks: twice that depth, never less than the terms' `N`.
/// When this cannot be reached before `t0`, Alice refunds, which is safe for
/// both parties (§9, T7).
pub fn confirmations_under_alert(n: u16, reorg_depth: u64) -> u64 {
    if reorg_depth < REORG_ALERT_DEPTH {
        return u64::from(n);
    }
    u64::from(n).max(reorg_depth.saturating_mul(2))
}
/// Monero target block time (seconds).
pub const MONERO_BLOCK_TIME: f64 = 120.0;
/// Safety factor applied to the confirmation-time quantile (hashrate swings).
pub const HASHRATE_SAFETY: f64 = 1.25;
/// Scanning/propagation allowance (seconds).
pub const SCAN_LATENCY: i64 = 180;
/// Default `lock_window`: Bob's time to observe the escrow at finalized
/// commitment and send the XMR lock (seconds).
pub const DEFAULT_LOCK_WINDOW: u32 = 1_200;
/// Bounds a party accepts for `lock_window`.
pub const MIN_LOCK_WINDOW: u32 = 300;
pub const MAX_LOCK_WINDOW: u32 = 2 * 3_600;
/// What a wallet user buying XMR gets on top of the shortest `t0_delay` of an
/// always-online Alice (§9): time to come back and send `ready` once the XMR
/// has its confirmations. Coming back later loses nothing, because these swaps
/// require her `ready` (§6.3); she refunds and the trade is off. It is part of
/// her option to delay (§10 T17), which the maker prices in.
pub const MOBILE_BUYER_SLACK: u32 = 90 * 60;
/// `t1_delay` of a wallet user selling XMR (§9, §11): the time to claim once
/// the maker sent `ready`. Nine hours cover a night's sleep. It is also the
/// length of that user's option to delay (§10 T17).
pub const MOBILE_SELLER_WINDOW: u32 = 9 * 3_600;
// Solana shorthands for callers; the rules read the values from
// `terms.chain.params()` (crate::chain).
pub const MIN_NATIVE_AMOUNT: u64 = SOLANA.min_native_amount;
pub const CLAIM_RESERVE: u64 = SOLANA.claim_reserve;
pub const MIN_GAS_TOP_UP: u32 = SOLANA.min_gas_top_up;
pub const MAX_GAS_TOP_UP: u32 = SOLANA.max_gas_top_up;
/// The upfront fee may be at most `xmr_amount / 50` (2 %).
pub const MAX_UPFRONT_FEE_FRACTION: u64 = 50;
/// Confirmations of the upfront fee before Alice locks, when Bob can fund his
/// XMR lock from outputs the fee does not touch (§8.1).
pub const FAST_FEE_CONFIRMATIONS: u16 = 1;
/// The same, when the fee may spend Bob's only output: Monero's spendable age,
/// after which the change of the fee transaction can fund his lock.
pub const SAFE_FEE_CONFIRMATIONS: u16 = 10;
/// Bob relays the upfront fee only while `T < expires_at − FEE_RELAY_MARGIN`,
/// so Alice sees it, pool included, before she gives up on it (§8.1).
pub const FEE_RELAY_MARGIN: i64 = 300;
// Bob's last moment to relay leaves Alice minutes to see the fee in the pool.
const _: () = assert!(FEE_RELAY_MARGIN + SCAN_LATENCY >= 5 * 60);

/// What a party chooses between speed and timing privacy (§12.1, PRIV-2).
/// Every swap action is public on Solana, so a Monero transaction sent, or
/// counted, at a fixed time from one of them points at its block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Privacy {
    /// No added delays.
    #[default]
    Fast,
    /// The delays below, which hide each Monero transaction among a few blocks
    /// instead of one, and add about 5 to 15 minutes to a swap.
    Private,
}

/// Bounds of the privacy delays, so that none ever costs liveness.
///
/// Bob relays his XMR lock up to this long after the escrow appears, and
/// within the first half of his time to send it.
pub const XMR_LOCK_DELAY_MAX: i64 = 300;
/// A sweep waits up to this long after the reveal that allows it.
pub const SWEEP_DELAY_MAX: i64 = 1_800;
/// Alice waits for up to this many confirmations beyond the required ones
/// before `lock` (of the upfront fee) and `ready` (of Bob's lock).
pub const EXTRA_CONFIRMATIONS_MAX: u64 = 4;
/// She stops waiting for them this long before the action's own deadline.
pub const EXTRA_CONFIRMATIONS_RESERVE: i64 = 900;

/// A value in `[0, bound)` for one privacy delay of one swap (PRIV-2), zero
/// in [`Privacy::Fast`]. Observers cannot predict it: it is derived from our
/// secret spend share. A restart cannot re-roll it towards zero: it is the
/// same every time.
pub fn privacy_delay(secret: &SecretKey, swap_id: &[u8; 32], action: &[u8], bound: u64, privacy: Privacy) -> u64 {
    if bound == 0 || privacy == Privacy::Fast {
        return 0;
    }
    let mut h = Sha256::new();
    h.update(b"xmr-sol-swap/v1/privacy-delay");
    h.update(secret.scalar().as_bytes());
    h.update(swap_id);
    h.update((action.len() as u64).to_le_bytes());
    h.update(action);
    let draw = u64::from_le_bytes(h.finalize()[..8].try_into().expect("8 bytes"));
    draw % bound
}

/// The top-up a recipient holding `balance` native units asks for (zero if
/// it can already pay). A token recipient without a token account also needs
/// the account's rent in case it has to settle by itself.
pub fn gas_top_up_needed(chain: Chain, balance: u64, needs_token_account: bool) -> u32 {
    let p = chain.params();
    let need = p.claim_reserve + if needs_token_account { p.token_account_rent } else { 0 };
    if balance >= need {
        return 0;
    }
    let missing = u32::try_from(need - balance).unwrap_or(p.max_gas_top_up);
    missing.clamp(p.min_gas_top_up, p.max_gas_top_up)
}

/// Safety margins in seconds (§8 defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Margins {
    /// Alice does not send `ready` within this distance of `t0`.
    pub ready: i64,
    /// Alice must refund if XMR is unverified this close to `t0`.
    pub refund: i64,
    /// Bob never broadcasts a claim within this distance of `t1`.
    pub claim: i64,
}

/// The Solana margins; a party on another chain starts from
/// `chain.params().margins`.
impl Default for Margins {
    fn default() -> Self {
        SOLANA.margins
    }
}

/// 99.9 % quantile of the time to mine `n` blocks: `60·χ²₀.₉₉₉(2n)` seconds,
/// using the Wilson–Hilferty approximation (error < 0.3 % for n ≥ 10).
pub fn confirmation_quantile_secs(n: u16) -> f64 {
    const Z_999: f64 = 3.090_232_306;
    let k = 2.0 * f64::from(n.max(1));
    let a = 2.0 / (9.0 * k);
    let chi2 = k * (1.0 - a + Z_999 * a.sqrt()).powi(3);
    chi2 / 2.0 * MONERO_BLOCK_TIME
}

/// `Δ_lock`: time from Bob's lock to `t0` that a timely lock needs to reach
/// `N` confirmations and be verified (§9). Bob never sends later than
/// `t0 − Δ_lock`, nor after his `lock_window`.
pub fn lock_margin(n: u16, margins: &Margins) -> i64 {
    (HASHRATE_SAFETY * confirmation_quantile_secs(n)).ceil() as i64 + margins.refund + SCAN_LATENCY
}

fn round_up_minutes(secs: i64) -> i64 {
    (secs + 59) / 60 * 60
}

/// `W_fee`: time for an upfront fee relayed before `expires_at` to reach `n`
/// confirmations, at the 99.9 % quantile with the hashrate safety factor,
/// plus scan latency (§9).
pub fn upfront_fee_window(n: u16) -> i64 {
    round_up_minutes((HASHRATE_SAFETY * confirmation_quantile_secs(n)).ceil() as i64) + SCAN_LATENCY
}

/// Latest on-chain time at which Alice may create the escrow (A1, E5): the
/// quote's expiry, extended by `W_fee` when Bob first pays an upfront fee.
pub fn lock_deadline(terms: &SwapTerms) -> i64 {
    if terms.upfront_fee_xmr > 0 {
        terms.expires_at + upfront_fee_window(terms.upfront_fee_confirmations)
    } else {
        terms.expires_at
    }
}

/// Smallest `t0_delay` leaving a timely Bob enough time to confirm.
pub fn min_t0_delay(n: u16, lock_window: u32, margins: &Margins) -> u32 {
    round_up_minutes(i64::from(lock_window) + lock_margin(n, margins)) as u32
}

/// Recommended `t0_delay` for `n` confirmations and an always-online Alice.
pub fn recommended_t0_delay(n: u16, margins: &Margins) -> u32 {
    min_t0_delay(n, DEFAULT_LOCK_WINDOW, margins)
}

/// How long after Alice's refund Bob keeps looking for an XMR lock whose relay
/// failed, before he concludes that it never went out: 15 blocks on average,
/// so that a transaction broadcast in spite of the error is mined by then.
pub const LOST_SEND_WATCH: i64 = 1_800;

/// Latest time Bob may send the XMR lock (B4/B5).
pub fn xmr_lock_deadline(created_at: i64, t0: i64, terms: &SwapTerms, margins: &Margins) -> i64 {
    (created_at + i64::from(terms.lock_window)).min(t0 - lock_margin(terms.xmr_confirmations, margins))
}

/// Which party is a wallet user, only intermittently online. The always-online
/// maker is not. Alice being one also decides that the escrow requires her
/// `ready` (§6.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mobility {
    pub alice: bool,
    pub bob: bool,
}

/// Minimum `t1_delay` (`Δ_claim + 30 min`).
pub fn min_t1_delay(margins: &Margins) -> u32 {
    (margins.claim + 1_800) as u32
}

/// Named parameter profiles (§9 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub confirmations: u16,
    pub lock_window: u32,
    pub t0_delay: u32,
    pub t1_delay: u32,
    /// Bob can claim only after Alice's `ready` (§6.3).
    pub ready_required: bool,
}

impl Profile {
    /// Timing for `n` confirmations. A wallet user gets a longer window to
    /// come back once; the always-online maker keeps short ones.
    pub fn new(n: u16, mobility: Mobility, margins: &Margins) -> Self {
        let n = n.max(MIN_CONFIRMATIONS);
        let mut t0_delay = recommended_t0_delay(n, margins);
        if mobility.alice {
            t0_delay += MOBILE_BUYER_SLACK;
        }
        let mut t1_delay: u32 = if n >= 20 { 4 * 3_600 } else { 3 * 3_600 };
        if mobility.bob {
            t1_delay = t1_delay.max(MOBILE_SELLER_WINDOW);
        }
        Self {
            confirmations: n,
            lock_window: DEFAULT_LOCK_WINDOW,
            t0_delay,
            t1_delay: t1_delay.max(min_t1_delay(margins)),
            ready_required: mobility.alice,
        }
    }

    pub fn standard() -> Self {
        Self::new(10, Mobility::default(), &Margins::default())
    }

    pub fn high_value() -> Self {
        Self::new(20, Mobility::default(), &Margins::default())
    }
}

/// How long, in seconds from the quote on, a taker can still walk away from a
/// swap at no loss but its fees: the life of the option that it holds and the
/// maker prices (§9, §10 T17).
///
/// Buying XMR, until its last moment to send `ready`. Selling it, until the
/// end of its time to claim. `taker` is its role; `validity` is the quote's.
pub fn taker_option_secs(
    profile: &Profile,
    taker: Role,
    validity: i64,
    fee_confirmations: u16,
    margins: &Margins,
) -> i64 {
    let (t0, t1) = (i64::from(profile.t0_delay), i64::from(profile.t1_delay));
    match taker {
        Role::Alice => validity + t0 - margins.ready,
        Role::Bob => {
            let fee = f64::from(fee_confirmations) * MONERO_BLOCK_TIME;
            validity + fee as i64 + i64::from(profile.lock_window) + t1
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TermsError {
    #[error("unsupported protocol version")]
    Version,
    #[error("xmr_confirmations below the consensus floor of {MIN_CONFIRMATIONS}")]
    Confirmations,
    #[error("{confirmations} confirmations are too few for this amount (need >= {min})")]
    ConfirmationsForValue { confirmations: u16, min: u16 },
    #[error("t0_delay too short for {confirmations} confirmations (need >= {min}s)")]
    T0TooShort { confirmations: u16, min: u32 },
    #[error("lock_window outside [{MIN_LOCK_WINDOW}, {MAX_LOCK_WINDOW}] seconds")]
    LockWindow,
    #[error("t1_delay too short (need >= {min}s)")]
    T1TooShort { min: u32 },
    #[error("swap lifetime exceeds the program maximum")]
    LifetimeTooLong,
    #[error("quote already expired")]
    Expired,
    #[error("quote expiry too far in the future")]
    ExpiryTooFar,
    #[error("Alice and Bob must use different Solana addresses")]
    SameParties,
    #[error("amounts must be non-zero, and a native amount at least the chain's minimum")]
    Amount,
    #[error("zero entropy contribution")]
    Entropy,
    #[error("a token asset needs a non-zero mint and token program")]
    Asset,
    #[error("gas_top_up must be 0 or within the chain's top-up bounds")]
    GasTopUp,
    #[error("the upfront fee must be at most 2 % of the XMR amount, paid to a standard or subaddress on the swap's Monero network, and cover any gas top-up")]
    UpfrontFee,
    #[error("an upfront fee needs 1 to {SAFE_FEE_CONFIRMATIONS} confirmations, and no fee needs none")]
    UpfrontFeeConfirmations,
    #[error("swap would overlap the Monero hard fork at height {fork_height}; retry after the fork")]
    ForkWindow { fork_height: u64 },
}

/// Maximum distance between `now` and `expires_at` a party accepts.
pub const MAX_QUOTE_VALIDITY: i64 = 15 * 60;

/// Checks every rule a party must enforce before exchanging keys.
pub fn validate_terms(terms: &SwapTerms, now: i64, margins: &Margins) -> Result<(), TermsError> {
    if terms.version != PROTOCOL_VERSION {
        return Err(TermsError::Version);
    }
    if terms.xmr_confirmations < MIN_CONFIRMATIONS {
        return Err(TermsError::Confirmations);
    }
    let min = min_confirmations_for(terms.xmr_amount);
    if terms.xmr_confirmations < min {
        return Err(TermsError::ConfirmationsForValue { confirmations: terms.xmr_confirmations, min });
    }
    if !(MIN_LOCK_WINDOW..=MAX_LOCK_WINDOW).contains(&terms.lock_window) {
        return Err(TermsError::LockWindow);
    }
    let min_t0 = min_t0_delay(terms.xmr_confirmations, terms.lock_window, margins);
    if terms.t0_delay < min_t0 {
        return Err(TermsError::T0TooShort { confirmations: terms.xmr_confirmations, min: min_t0 });
    }
    let min_t1 = min_t1_delay(margins);
    if terms.t1_delay < min_t1 {
        return Err(TermsError::T1TooShort { min: min_t1 });
    }
    let chain = terms.chain.params();
    if i64::from(terms.t0_delay) + i64::from(terms.t1_delay) + chain.timing_tolerance > chain.max_lifetime {
        return Err(TermsError::LifetimeTooLong);
    }
    if terms.expires_at <= now {
        return Err(TermsError::Expired);
    }
    if terms.expires_at > now + MAX_QUOTE_VALIDITY {
        return Err(TermsError::ExpiryTooFar);
    }
    if terms.alice_sol == terms.bob_sol || terms.alice_sol.is_zero() || terms.bob_sol.is_zero() {
        return Err(TermsError::SameParties);
    }
    if terms.xmr_amount == 0
        || terms.sol_amount == 0
        || (terms.is_native() && terms.sol_amount < chain.min_native_amount)
    {
        return Err(TermsError::Amount);
    }
    if terms.alice_entropy == [0u8; 32] || terms.bob_entropy == [0u8; 32] {
        return Err(TermsError::Entropy);
    }
    // Encoded like Native (§4.1): only one of the two may be valid (CRY-8).
    if let crate::terms::Asset::Token { mint, token_program } = terms.asset {
        if mint.is_zero() || token_program.is_zero() {
            return Err(TermsError::Asset);
        }
    }
    if terms.gas_top_up != 0 && !(chain.min_gas_top_up..=chain.max_gas_top_up).contains(&terms.gas_top_up) {
        return Err(TermsError::GasTopUp);
    }
    // A top-up is always paid for, through the upfront fee (§8.1).
    let fee_ok = match &terms.upfront_fee_address {
        None => terms.upfront_fee_xmr == 0 && terms.gas_top_up == 0,
        Some(a) => {
            terms.upfront_fee_xmr > 0
                && terms.upfront_fee_xmr <= terms.xmr_amount / MAX_UPFRONT_FEE_FRACTION
                && a.network == terms.monero_network
                && matches!(a.kind, AddressKind::Standard | AddressKind::Subaddress)
        }
    };
    if !fee_ok {
        return Err(TermsError::UpfrontFee);
    }
    // One encoding for "no fee"; never an unmined fee (§8.1).
    let depth_ok = match terms.upfront_fee_xmr {
        0 => terms.upfront_fee_confirmations == 0,
        _ => (FAST_FEE_CONFIRMATIONS..=SAFE_FEE_CONFIRMATIONS).contains(&terms.upfront_fee_confirmations),
    };
    if !depth_ok {
        return Err(TermsError::UpfrontFeeConfirmations);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PRIV-2: a delay is below its bound, the same after a restart, and
    /// drawn afresh for every swap and action.
    #[test]
    fn privacy_delays_are_bounded_stable_and_spread() {
        let s = SecretKey::generate(&mut rand::rngs::OsRng);
        let id = [7u8; 32];
        let m = Privacy::Private;
        for bound in [1u64, 5, 300, 1_800] {
            let d = privacy_delay(&s, &id, b"xmr-lock", bound, m);
            assert!(d < bound);
            assert_eq!(d, privacy_delay(&s, &id, b"xmr-lock", bound, m));
        }
        assert_eq!(privacy_delay(&s, &id, b"sweep", 0, m), 0);
        let swaps: std::collections::HashSet<u64> =
            (0..=255u8).map(|i| privacy_delay(&s, &[i; 32], b"sweep", 1_800, m)).collect();
        assert!(swaps.len() > 200, "delays should spread over the range");
        let actions: std::collections::HashSet<u64> = [&b"lock"[..], b"ready", b"sweep", b"xmr-lock"]
            .iter()
            .map(|a| privacy_delay(&s, &id, a, 1 << 40, m))
            .collect();
        assert_eq!(actions.len(), 4);
        assert!((0..=255u8).all(|i| privacy_delay(&s, &[i; 32], b"sweep", 1_800, Privacy::default()) == 0));
    }

    #[test]
    fn quantiles_match_chi_square_tables() {
        // χ²₀.₉₉₉(20) = 45.315, χ²₀.₉₉₉(30) = 59.703, χ²₀.₉₉₉(40) = 73.402
        for (n, table_minutes) in [(10u16, 45.315), (15, 59.703), (20, 73.402)] {
            let minutes = confirmation_quantile_secs(n) / 60.0;
            assert!((minutes - table_minutes).abs() / table_minutes < 0.005, "n={n}: {minutes} vs {table_minutes}");
        }
    }

    #[test]
    fn confirmations_scale_with_value() {
        const XMR: u64 = 1_000_000_000_000;
        assert_eq!(min_confirmations_for(1), MIN_CONFIRMATIONS);
        assert_eq!(min_confirmations_for(XMR), 10);
        assert_eq!(min_confirmations_for(XMR + 1), 15);
        assert_eq!(min_confirmations_for(5 * XMR), 15);
        assert_eq!(min_confirmations_for(25 * XMR), 20);
        assert_eq!(min_confirmations_for(25 * XMR + 1), LARGE_SWAP_CONFIRMATIONS);
        assert_eq!(min_confirmations_for(u64::MAX), LARGE_SWAP_CONFIRMATIONS);
        // Deeper than the 18-block reorg of 2025 above 5 XMR.
        assert!(CONFIRMATION_FLOOR.iter().all(|(max, n)| *max <= 5 * XMR || *n > 18));
        // The floor never decreases with the amount.
        assert!(CONFIRMATION_FLOOR.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1));
        // A swap at every floor fits the program's maximum lifetime.
        let m = Margins::default();
        for n in CONFIRMATION_FLOOR.iter().map(|(_, n)| *n).chain([LARGE_SWAP_CONFIRMATIONS]) {
            let p = Profile::new(n, Mobility { alice: true, bob: true }, &m);
            assert!(i64::from(p.t0_delay) + i64::from(p.t1_delay) + SOLANA.timing_tolerance <= SOLANA.max_lifetime);
        }
    }

    #[test]
    fn a_recent_deep_reorg_raises_alices_requirement() {
        assert_eq!(confirmations_under_alert(10, 0), 10);
        assert_eq!(confirmations_under_alert(10, REORG_ALERT_DEPTH - 1), 10);
        assert_eq!(confirmations_under_alert(10, 4), 10);
        assert_eq!(confirmations_under_alert(10, 18), 36);
        assert_eq!(confirmations_under_alert(30, 12), 30);
    }

    #[test]
    fn gas_top_up_covers_what_the_recipient_lacks() {
        let s = Chain::Solana;
        assert_eq!(gas_top_up_needed(s, 0, false), 1_000_000);
        assert_eq!(gas_top_up_needed(s, 0, true), 3_039_280);
        assert_eq!(gas_top_up_needed(s, CLAIM_RESERVE, false), 0);
        // Never below the rent-exempt floor, so the transfer cannot fail.
        assert_eq!(gas_top_up_needed(s, CLAIM_RESERVE - 1, false), MIN_GAS_TOP_UP);
        assert_eq!(gas_top_up_needed(s, 10_000_000, true), 0);
    }

    #[test]
    fn profiles_match_specification_table() {
        let m = Margins::default();
        // §9: standard Δ_lock 70 min / t0 90 min; high-value Δ_lock 105 min / t0 125 min.
        assert_eq!(round_up_minutes(lock_margin(10, &m)), 70 * 60);
        assert_eq!(Profile::standard().t0_delay, 90 * 60);
        assert_eq!(round_up_minutes(lock_margin(20, &m)), 105 * 60);
        assert_eq!(Profile::high_value().t0_delay, 125 * 60);
        let fixed = Mobility::default();
        assert_eq!(Profile::new(15, fixed, &m).t0_delay, 108 * 60);
        assert_eq!(Profile::new(3, fixed, &m).confirmations, MIN_CONFIRMATIONS);
        // §9: a mobile buyer gets 3 h at N = 10 and must send `ready`; a mobile
        // seller gets 9 h to claim, and may claim from t0 without `ready`.
        let alice = Profile::new(10, Mobility { alice: true, bob: false }, &m);
        assert_eq!((alice.t0_delay, alice.t1_delay, alice.ready_required), (3 * 3_600, 3 * 3_600, true));
        let bob = Profile::new(10, Mobility { alice: false, bob: true }, &m);
        assert_eq!((bob.t0_delay, bob.t1_delay, bob.ready_required), (90 * 60, 9 * 3_600, false));
        assert_eq!(Profile::new(10, fixed, &m).lock_window, 20 * 60);
        assert!(!Profile::new(10, fixed, &m).ready_required);
    }

    /// §9: how long a taker can wait and see where the price goes.
    #[test]
    fn the_option_a_taker_holds() {
        let m = Margins::default();
        let hours = |secs: i64| secs as f64 / 3_600.0;
        // A wallet user buying: until its last moment to send `ready`.
        let buy = Profile::new(10, Mobility { alice: true, bob: false }, &m);
        let t = taker_option_secs(&buy, Role::Alice, 120, 0, &m);
        assert_eq!(t, 120 + i64::from(buy.t0_delay) - m.ready);
        assert!((2.5..3.5).contains(&hours(t)), "{t}");
        // Selling: the fee, the maker's lock, its own lock and its time to claim.
        let sell = Profile::new(10, Mobility { alice: false, bob: true }, &m);
        let t = taker_option_secs(&sell, Role::Bob, 420, 1, &m);
        assert_eq!(t, 420 + 120 + 1_200 + 9 * 3_600);
        assert!(taker_option_secs(&sell, Role::Bob, 420, 10, &m) > t);
    }

    /// §9: whatever the confirmations, a mobile buyer keeps at least an hour
    /// to come back after a lock sent at the last moment is confirmed, even
    /// at the 99.9 % quantile with the hashrate safety factor.
    #[test]
    fn a_mobile_buyer_always_has_time_to_come_back() {
        let m = Margins::default();
        for n in [10u16, 15, 20, 30, 60] {
            let p = Profile::new(n, Mobility { alice: true, bob: false }, &m);
            let confirmed = i64::from(p.lock_window) + (HASHRATE_SAFETY * confirmation_quantile_secs(n)).ceil() as i64;
            let last_ready = i64::from(p.t0_delay) - m.ready;
            assert!(last_ready - confirmed >= 3_600, "N = {n}: {} s", last_ready - confirmed);
        }
    }
}

/// Scheduled Monero hard forks that change transaction or key formats
/// (FCMP++/Carrot). Empty until a height is fixed in a Monero release; a
/// client can pass a height explicitly to [`fork_guard`] before then.
pub const SCHEDULED_FORKS: &[(Network, u64)] = &[];

/// Blocks on each side of a fork during which no swap may be in flight (§13).
pub const FORK_GUARD_BLOCKS: u64 = 30;
/// Time after `t1` allowed for the final sweep (§13).
pub const SWEEP_WINDOW: i64 = 2 * 3_600;
/// Monero's target time between blocks, in seconds.
pub const TARGET_BLOCK_TIME: i64 = 120;

pub fn scheduled_fork(network: Network) -> Option<u64> {
    SCHEDULED_FORKS.iter().find(|(n, _)| *n == network).map(|(_, h)| *h)
}

/// §13 fork guard: refuses terms whose lifetime `[now, t1 + SWEEP_WINDOW]`
/// overlaps `[H_fork − 30, H_fork + 30]` blocks in estimated time. The latest
/// possible `t1` is used (lock at `lock_deadline`).
/// A Monero height read `secs` ago, with every block that time allows and one
/// more. Given to [`fork_guard`], it can only make a fork look closer.
pub fn height_since(height: u64, secs: u64) -> u64 {
    height.saturating_add(secs.div_ceil(TARGET_BLOCK_TIME as u64)).saturating_add(1)
}

pub fn fork_guard(terms: &SwapTerms, now: i64, monero_height: u64, fork_height: Option<u64>) -> Result<(), TermsError> {
    let Some(fork) = fork_height.or_else(|| scheduled_fork(terms.monero_network)) else {
        return Ok(());
    };
    // Saturating: the height comes from a node that may not be ours.
    let blocks_to = |h: u64| (h as i64).saturating_sub(monero_height as i64).saturating_mul(TARGET_BLOCK_TIME);
    let fork_start = now.saturating_add(blocks_to(fork.saturating_sub(FORK_GUARD_BLOCKS)));
    let fork_end = now.saturating_add(blocks_to(fork.saturating_add(FORK_GUARD_BLOCKS)));
    let swap_end = lock_deadline(terms)
        + i64::from(terms.t0_delay)
        + i64::from(terms.t1_delay)
        + terms.chain.params().timing_tolerance
        + SWEEP_WINDOW;
    if fork_end >= now && fork_start <= swap_end {
        return Err(TermsError::ForkWindow { fork_height: fork });
    }
    Ok(())
}

#[cfg(test)]
mod fork_tests {
    use super::*;
    use crate::{
        monero::Address,
        terms::{Asset, SolPubkey},
    };

    fn terms(now: i64) -> SwapTerms {
        let p = Profile::standard(); // t0 90 min, t1 3 h
        SwapTerms {
            version: PROTOCOL_VERSION,
            chain: Chain::Solana,
            solana_genesis: [1; 32],
            program_id: SolPubkey([2; 32]),
            monero_network: Network::Mainnet,
            alice_sol: SolPubkey([3; 32]),
            bob_sol: SolPubkey([4; 32]),
            asset: Asset::Native,
            sol_amount: 1_000_000_000,
            xmr_amount: 1,
            xmr_confirmations: p.confirmations,
            lock_window: p.lock_window,
            t0_delay: p.t0_delay,
            t1_delay: p.t1_delay,
            ready_required: p.ready_required,
            xmr_restore_height: 0,
            expires_at: now + 600,
            gas_top_up: 0,
            upfront_fee_xmr: 0,
            upfront_fee_confirmations: 0,
            upfront_fee_address: None,
            alice_entropy: [5; 32],
            bob_entropy: [6; 32],
        }
    }

    #[test]
    fn a_token_without_mint_or_program_is_refused() {
        let now = 1_800_000_000;
        let m = Margins::default();
        for (mint, program) in [(0u8, 0u8), (0, 9), (9, 0)] {
            let t = SwapTerms {
                asset: Asset::Token { mint: SolPubkey([mint; 32]), token_program: SolPubkey([program; 32]) },
                ..terms(now)
            };
            assert_eq!(validate_terms(&t, now, &m), Err(TermsError::Asset), "mint {mint}, program {program}");
        }
        let t = SwapTerms {
            asset: Asset::Token { mint: SolPubkey([8; 32]), token_program: SolPubkey([9; 32]) },
            ..terms(now)
        };
        assert_eq!(validate_terms(&t, now, &m), Ok(()));
    }

    #[test]
    fn gas_top_up_bounds() {
        let now = 1_800_000_000;
        let m = Margins::default();
        let address = |network, kind| {
            Some(Address {
                network,
                kind,
                spend: crate::keys::SecretKey::from_bytes([1; 32]).unwrap().public_key().to_bytes(),
                view: crate::keys::SecretKey::from_bytes([2; 32]).unwrap().public_key().to_bytes(),
            })
        };
        let base = SwapTerms { xmr_amount: 1_000_000_000_000, ..terms(now) };
        let paid = |top_up: u32| SwapTerms {
            gas_top_up: top_up,
            upfront_fee_xmr: 1_000_000_000,
            upfront_fee_confirmations: SAFE_FEE_CONFIRMATIONS,
            upfront_fee_address: address(Network::Mainnet, AddressKind::Subaddress),
            ..base.clone()
        };
        assert!(validate_terms(&base, now, &m).is_ok());
        for (top_up, ok) in [(MIN_GAS_TOP_UP, true), (MAX_GAS_TOP_UP, true), (1, false), (MAX_GAS_TOP_UP + 1, false)] {
            assert_eq!(validate_terms(&paid(top_up), now, &m).is_ok(), ok, "top-up {top_up}");
        }
        // A fee without a top-up is the anti-griefing fee alone.
        assert!(validate_terms(&paid(0), now, &m).is_ok());
        let bad = [
            // A top-up nobody pays for, and a fee with nowhere to go.
            SwapTerms { upfront_fee_xmr: 0, upfront_fee_address: None, ..paid(MIN_GAS_TOP_UP) },
            SwapTerms { upfront_fee_xmr: 0, ..paid(MIN_GAS_TOP_UP) },
            SwapTerms { upfront_fee_xmr: 1, ..base.clone() },
            // Over 2 %, wrong network, integrated address.
            SwapTerms { upfront_fee_xmr: 20_000_000_001, ..paid(MIN_GAS_TOP_UP) },
            SwapTerms {
                upfront_fee_address: address(Network::Stagenet, AddressKind::Subaddress),
                ..paid(MIN_GAS_TOP_UP)
            },
            SwapTerms {
                upfront_fee_address: address(Network::Mainnet, AddressKind::Integrated { payment_id: [0; 8] }),
                ..paid(MIN_GAS_TOP_UP)
            },
        ];
        for (i, t) in bad.iter().enumerate() {
            assert_eq!(validate_terms(t, now, &m), Err(TermsError::UpfrontFee), "case {i}");
        }
        // Never an unmined fee, never more than the spendable age, and a
        // single encoding for "no fee".
        for (n, ok) in [(0u16, false), (1, true), (5, true), (10, true), (11, false), (u16::MAX, false)] {
            let t = SwapTerms { upfront_fee_confirmations: n, ..paid(0) };
            assert_eq!(validate_terms(&t, now, &m).is_ok(), ok, "{n} fee confirmations");
        }
        let t = SwapTerms { upfront_fee_confirmations: 1, ..base.clone() };
        assert_eq!(validate_terms(&t, now, &m), Err(TermsError::UpfrontFeeConfirmations));
    }

    #[test]
    fn an_upfront_fee_extends_the_lock_deadline_by_its_confirmation_time() {
        // ⌈1.25·Q(10)⌉ = 57 min, plus 3 min of scan latency (§9).
        assert_eq!(upfront_fee_window(SAFE_FEE_CONFIRMATIONS), 60 * 60);
        // One block: ⌈1.25·Q(1)⌉ = 18 min, plus 3 min. The exact quantile of
        // one exponential block time is 120·ln(1000) s; ours is never below it.
        assert_eq!(upfront_fee_window(FAST_FEE_CONFIRMATIONS), 21 * 60);
        assert!(confirmation_quantile_secs(1) >= 120.0 * 1_000f64.ln());
        let now = 1_800_000_000;
        let t = terms(now);
        assert_eq!(lock_deadline(&t), t.expires_at);
        let with_fee = |n| SwapTerms { upfront_fee_xmr: 1, upfront_fee_confirmations: n, ..t.clone() };
        assert_eq!(lock_deadline(&with_fee(SAFE_FEE_CONFIRMATIONS)), t.expires_at + 3_600);
        assert_eq!(lock_deadline(&with_fee(FAST_FEE_CONFIRMATIONS)), t.expires_at + 1_260);
    }

    /// The height is what some node says: an absurd one stops nothing else.
    #[test]
    fn the_fork_guard_survives_any_height() {
        let now = 1_800_000_000;
        for fork in [0, 1, 3_000_000, u64::MAX] {
            for height in [0, 3_000_000, 1 << 63, u64::MAX] {
                let _ = fork_guard(&terms(now), now, height, Some(fork));
            }
        }
    }

    /// A height read a while ago stands for the current one only rounded up
    /// (CLI-30).
    #[test]
    fn a_height_read_a_while_ago_is_rounded_up() {
        assert_eq!(height_since(100, 0), 101);
        assert_eq!(height_since(100, 1), 102);
        assert_eq!(height_since(100, 120), 102);
        assert_eq!(height_since(100, 121), 103);
        assert_eq!(height_since(u64::MAX - 1, 600), u64::MAX);
    }

    #[test]
    fn fork_guard_windows() {
        let now = 1_800_000_000;
        let t = terms(now);
        let h = 1_000_000;
        // Lifetime ≈ 10 + 90 + 180 + 2 + 120 min ≈ 402 min ≈ 201 blocks.
        assert!(fork_guard(&t, now, h, None).is_ok(), "no fork scheduled");
        assert!(fork_guard(&t, now, h, Some(h + 400)).is_ok(), "fork window starts after the swap");
        assert!(fork_guard(&t, now, h, Some(h + 200)).is_err(), "fork window inside the swap");
        assert!(fork_guard(&t, now, h, Some(h + 10)).is_err(), "fork imminent");
        assert!(fork_guard(&t, now, h, Some(h - 20)).is_err(), "inside the post-fork buffer");
        assert!(fork_guard(&t, now, h, Some(h - 31)).is_ok(), "fork well past");
    }
}
