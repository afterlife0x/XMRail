//! Maker and taker sides of M0–M9. Both end with a persisted [`SwapRecord`]
//! whose keys are derived from the master secret (recoverable, §14).

use std::{collections::HashSet, sync::Arc};

use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use swap_core::{
    alice::{AliceProgress, AliceState},
    bob::{BobProgress, BobState, SignedPayload},
    chain::Chain,
    fraud::{LockCommitment, MakerCommitment, SetupAck},
    keys::PublicKey,
    memo::{MemoContext, RecoveryMemo},
    monero::{format_xmr, Address, Network},
    policy::{
        fork_guard, gas_top_up_needed, height_since, lock_deadline, recommended_t0_delay, validate_terms, Margins,
        Privacy, Profile, DEFAULT_LOCK_WINDOW, FAST_FEE_CONFIRMATIONS, FEE_RELAY_MARGIN, MAX_UPFRONT_FEE_FRACTION,
        MOBILE_BUYER_SLACK, MOBILE_SELLER_WINDOW, SAFE_FEE_CONFIRMATIONS,
    },
    setup::{JointKeys, KeySetup, OwnKeys, PeerKeys},
    terms::{Asset, SolPubkey, SwapTerms},
    xmr::Payment,
    xmr_tx::SignedTx,
    Role,
};
use swap_monero::{
    attest::{send_signed, Submitted},
    MoneroBackend,
};
use swap_solana::{
    fault::crash_point,
    handover,
    program::{associated_token_address, LockParams},
    rpc::SubmitError,
    to_pubkey, to_sol, Transaction,
};
use tokio::time::{Duration, Instant};
use tokio::{net::TcpStream, task::JoinSet};
use tracing::{info, warn};

use crate::{
    discovery::{self, Descriptor, ListedMaker, Looking},
    driver::{self, Env},
    ledger::{Doubt, LOCK_COSTS, XMR_FEE_RESERVE},
    maker::{ops::label, spread::Parts, Declined, Maker, Mid, Wanted, CANNOT_FUND},
    store::SwapRecord,
    wire::{
        dial, with_maker_entropy, Conn, Direction, MakerTransport, Msg, PeerError, Quote, QuoteRequest, Signed,
        TermsAccept,
    },
};

/// A maker-proposed restore height may lag the taker's view by at most this.
const MAX_RESTORE_LAG: u64 = 720;
const PICONERO: u128 = 1_000_000_000_000;
/// Upper bounds a taker accepts, so a maker cannot park the taker's funds for
/// weeks behind long timelocks (the program alone allows 30 days).
const MAX_CONFIRMATIONS: u16 = 60;
const MAX_T0_SLACK: u32 = 3_600;
const MAX_T1_DELAY: u32 = 24 * 3_600;

/// Piconero that pay for `lamports` at `lamports_per_xmr`, rounded up.
fn gas_fee_for(lamports: u32, lamports_per_xmr: u64) -> Result<u64> {
    ensure!(lamports_per_xmr > 0, "zero gas price");
    let fee = (u128::from(lamports) * PICONERO).div_ceil(u128::from(lamports_per_xmr));
    u64::try_from(fee).context("gas fee overflow")
}

/// What the taker accepts, checked against the signed quote.
#[derive(Clone, Debug)]
pub struct TakerIntent {
    pub direction: Direction,
    pub asset: Asset,
    pub xmr_amount: u64,
    /// BuyXmr: maximum asset amount to pay. SellXmr: minimum to receive.
    pub price_limit: u64,
    pub monero_network: Network,
    /// Demand the windows of an intermittently online user (§9).
    pub require_mobile_window: bool,
    /// Speed or timing privacy, for both sides of the swap (§12.1).
    pub privacy: Privacy,
    /// Largest upfront fee (piconero) we pay a maker when selling (§8.1).
    pub max_upfront_fee: u64,
    /// BuyXmr: what to pay out of the XMR bought (§7.2).
    pub payment: Option<Payment>,
}

fn role_of(direction: Direction, maker: bool) -> Role {
    match (direction, maker) {
        (Direction::BuyXmr, false) | (Direction::SellXmr, true) => Role::Alice,
        _ => Role::Bob,
    }
}

/// Refuses terms that we, as Alice, could not fund: checked before anything is
/// agreed, so the counterparty never waits for a lock that cannot land.
async fn ensure_can_lock(env: &Env, asset: &Asset, amount: u64, gas_top_up: u32) -> Result<()> {
    let me = env.signer.pubkey();
    let sol = env.sol.balance(&me).await?;
    let mut need_sol = LOCK_COSTS + u64::from(gas_top_up);
    match asset {
        Asset::Native => need_sol = need_sol.checked_add(amount).context("swap amount overflows")?,
        Asset::Token { mint, token_program } => {
            let ata = associated_token_address(&me, &to_pubkey(mint), &to_pubkey(token_program));
            let held = env.sol.token_balance(&ata).await?;
            ensure!(held >= amount, "the swap needs {amount} token units; the wallet holds {held}");
        }
    }
    ensure!(sol >= need_sol, "the swap needs {need_sol} lamports for amount, rent and fees; the wallet holds {sol}");
    Ok(())
}

/// Our recovery memo, bound to our role and to the escrow these terms create
/// (§14.2).
fn memo_for(
    env: &Env,
    terms: &SwapTerms,
    role: Role,
    own: &OwnKeys,
    peer: &PeerKeys,
) -> [u8; swap_core::memo::MEMO_LEN] {
    let (refund_point, claim_point) = match role {
        Role::Alice => (own.spend_public(), peer.spend_public),
        Role::Bob => (peer.spend_public, own.spend_public()),
    };
    RecoveryMemo {
        counterparty_view: peer.view_secret.clone(),
        xmr_amount: terms.xmr_amount,
        xmr_restore_height: terms.xmr_restore_height,
        xmr_confirmations: terms.xmr_confirmations,
        monero_network: terms.monero_network,
    }
    .seal(env.store.master(), &MemoContext::for_terms(terms, role, &refund_point, &claim_point))
}

/// M5–M7; Alice speaks first. A taker acting as Alice requires the maker's
/// lock commitment (§15) before anything is locked. Each side saves the swap
/// before the message that lets the other commit anything (RACE-14): Bob
/// before M6, the maker before M7. The taker commits only after the maker's
/// M7, so a maker that fails before its swap is on disk can never leave a
/// taker waiting on, or paying for, a lock that will not come. Once saved, a
/// swap is driven even if the connection drops: the decision tables' deadlines
/// end it if the peer never got our message.
///
/// This is the taker's side; a maker has [`buy_from`] and [`sell_to`].
async fn key_setup(
    env: &Env,
    conn: &mut Conn,
    terms: &SwapTerms,
    accept: Signed,
    maker: &VerifyingKey,
    intent: &TakerIntent,
) -> Result<SwapRecord> {
    let d = terms.digest();
    let role = role_of(intent.direction, false);
    let own = OwnKeys::derive(env.store.master(), &d, role);
    match role {
        Role::Alice => {
            conn.send(&Msg::KeySetup(KeySetup::new(&own, &d, Role::Alice, None, &mut OsRng))).await?;
            let Msg::KeySetup(m6) = conn.recv().await? else { bail!("expected KeySetup from Bob") };
            let peer: PeerKeys = m6.verify(&d, Role::Bob, &own)?;
            let Msg::LockCommitment { signature } = conn.recv().await? else {
                bail!("expected the maker's LockCommitment")
            };
            let joint = JointKeys::combine(&own, &peer)?;
            let maker = SolPubkey(maker.to_bytes());
            LockCommitment::new(d, peer.spend_public, &joint)
                .verify(&maker, &signature)
                .context("maker's lock commitment")?;
            let depositor_memo = memo_for(env, terms, Role::Alice, &own, &peer);
            let record = SwapRecord::Alice(AliceState {
                terms: terms.clone(),
                keys: own,
                peer: Some(peer),
                depositor_memo: Some(depositor_memo),
                recipient_memo: m6.recipient_memo,
                commitment: Some(MakerCommitment { maker, signature }),
                privacy: intent.privacy,
                restored: None,
                progress: AliceProgress { payment: intent.payment.clone(), ..Default::default() },
            });
            env.store.save(&record)?;
            Ok(record)
        }
        Role::Bob => {
            let Msg::KeySetup(m5) = conn.recv().await? else { bail!("expected KeySetup from Alice") };
            let peer: PeerKeys = m5.verify(&d, Role::Alice, &own)?;
            let recipient_memo = memo_for(env, terms, Role::Bob, &own, &peer);
            let m6 = KeySetup::new(&own, &d, Role::Bob, Some(recipient_memo), &mut OsRng);
            let joint = JointKeys::combine(&own, &peer)?.address(terms.monero_network);
            let mut state = BobState {
                terms: terms.clone(),
                keys: own,
                peer: Some(peer),
                recipient_memo: Some(recipient_memo),
                privacy: intent.privacy,
                restored: None,
                progress: BobProgress {
                    terms_accept: Some(SignedPayload { payload: accept.payload, signature: accept.signature }),
                    ..Default::default()
                },
            };
            env.store.save(&SwapRecord::Bob(state.clone()))?;
            send_after_save(conn, &Msg::KeySetup(m6)).await;
            if terms.upfront_fee_xmr > 0 {
                let transaction = driver::sign_fee(env, &mut state, joint).await?;
                conn.set_deadline(Instant::now() + ACKNOWLEDGED_WITHIN);
                send_after_save(conn, &Msg::FeeTransaction { transaction }).await;
                crash_point(|| "handed-in-fee".into());
            }
            match receive_setup_ack(conn, &d, maker).await {
                Ok(ack) => {
                    state.progress.setup_ack = Some(ack);
                    env.store.save(&SwapRecord::Bob(state.clone()))?;
                }
                // It declined, and did not send the fee: nobody will.
                Err(e) if e.is::<PeerError>() => {
                    state.progress.fee_given_up = terms.upfront_fee_xmr > 0;
                    driver::drop_earmark(env, &mut state).await;
                    return Err(e);
                }
                Err(e) if terms.upfront_fee_xmr > 0 => warn!(
                    "{e:#}. We do not send the upfront fee; the maker may have, so for a few minutes we watch \
                     whether it did"
                ),
                Err(e) => warn!("{e:#}; watching for the maker's escrow anyway"),
            }
            Ok(SwapRecord::Bob(state))
        }
    }
}

/// A send that must not abandon a swap already on disk: if the peer never
/// gets the message, it commits nothing, and our deadlines end the swap.
async fn send_after_save(conn: &mut Conn, msg: &Msg) {
    if let Err(e) = conn.send(msg).await {
        warn!("the peer may not have the last setup message ({e:#}); the swap ends at its deadline if it never acts");
    }
}

/// M7 from a maker acting as Alice, verified against its pinned identity.
async fn receive_setup_ack(conn: &mut Conn, d: &[u8; 32], maker: &VerifyingKey) -> Result<MakerCommitment> {
    let Msg::SetupAck { signature } = conn.recv().await? else { bail!("expected the maker's SetupAck") };
    let maker = SolPubkey(maker.to_bytes());
    SetupAck { swap_id: *d }.verify(&maker, &signature).context("maker's setup acknowledgement")?;
    Ok(MakerCommitment { maker, signature })
}

fn taker_entropy(terms: &SwapTerms, direction: Direction) -> [u8; 32] {
    match direction {
        Direction::BuyXmr => terms.alice_entropy,
        Direction::SellXmr => terms.bob_entropy,
    }
}

fn taker_address(terms: &SwapTerms, direction: Direction) -> SolPubkey {
    match direction {
        Direction::BuyXmr => terms.alice_sol,
        Direction::SellXmr => terms.bob_sol,
    }
}

/// A connection must open with its quote request within this time.
const FIRST_MESSAGE_TIMEOUT: Duration = Duration::from_secs(15);
/// After a descriptor (M0), the quote request must come within this time.
const COMPARING_TIMEOUT: Duration = Duration::from_secs(60);
/// A buyer has this long from M4 to hand in its signed lock. Nothing is kept
/// for it meanwhile but the connection.
const LOCK_WITHIN: Duration = Duration::from_secs(120);
/// So has a seller, to sign its XMR lock and its upfront fee.
const FEE_WITHIN: Duration = Duration::from_secs(120);
/// The whole negotiation, M1 to M7, must end within this time. An honest
/// taker needs seconds; a stalling one cannot pin a slot and a fund
/// reservation for long (RACE-13).
const NEGOTIATION_DEADLINE: Duration = Duration::from_secs(300);

/// Serves one taker connection. Returns the persisted swap on success.
pub async fn serve_taker(maker: &Maker, transport: &MakerTransport, stream: TcpStream) -> Result<SwapRecord> {
    let accepted = Instant::now();
    // The handshake and the quote request share the first deadline.
    let mut conn = Conn::accept(stream, transport, accepted + FIRST_MESSAGE_TIMEOUT).await?;
    let result = serve_inner(maker, &mut conn, accepted + NEGOTIATION_DEADLINE).await;
    if let Err(e) = &result {
        // Only a refusal reaches the anonymous peer; internal errors (RPC
        // endpoints and their keys, balances, paths) stay in our log (CLI-13).
        // Neither does the reason why the maker declines: which cap is full,
        // or what it holds, is its own business.
        let public = match (e.downcast_ref::<Refusal>(), e.downcast_ref::<Declined>()) {
            (Some(r), _) => r.0.as_str(),
            (None, Some(d)) => d.public,
            (None, None) => GENERIC_FAILURE,
        };
        conn.fail(public).await;
    }
    result
}

/// What a taker learns when the maker fails for an internal reason.
const GENERIC_FAILURE: &str = "the maker could not serve this request; try again later";

/// A reason the maker may give an anonymous taker. It is about the request,
/// never about the maker's internals (CLI-13). Every other error reaches the
/// taker as `GENERIC_FAILURE`, and its details stay in the maker's log.
#[derive(Debug)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

fn refusal(reason: impl Into<String>) -> anyhow::Error {
    Refusal(reason.into()).into()
}

/// `ensure!` for conditions whose failure the taker may be told about.
macro_rules! refuse {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(refusal(format!($($arg)+)));
        }
    };
}

async fn serve_inner(maker: &Maker, conn: &mut Conn, deadline: Instant) -> Result<SwapRecord> {
    // M1 → M2
    let mut first = conn.recv().await?;
    if matches!(first, Msg::DescriptorRequest) {
        // M0: the taker may compare a few makers before it asks one of them.
        conn.set_deadline(Instant::now() + COMPARING_TIMEOUT);
        conn.send(&Msg::Descriptor(maker.descriptor()?)).await?;
        first = conn.recv().await?;
    }
    let Msg::QuoteRequest(req) = first else { return Err(refusal("expected QuoteRequest")) };
    conn.set_deadline(deadline);
    let ops = &maker.env.ops;
    let priced = quote_for(maker, &req).await;
    let side = label(req.direction);
    let (quote, offer, mut fee_address) = match priced {
        Ok((q, o, a)) => {
            ops.quote(req.direction, "quoted");
            let fields = json!({
                "direction": side, "xmr": q.xmr_amount, "asset": q.sol_amount, "result": "quoted",
                "mid": o.mid.asset, "parts": o.parts, "fee_xmr": q.upfront_fee_xmr,
            });
            maker.events.record("quote", fields);
            (q, o, a)
        }
        Err(e) => {
            let code = match (e.downcast_ref::<Declined>(), e.downcast_ref::<Refusal>()) {
                (Some(d), _) => d.code,
                (None, Some(_)) => "bad_request",
                (None, None) => "error",
            };
            ops.quote(req.direction, code);
            maker.events.record("quote", json!({ "direction": side, "xmr": req.xmr_amount, "result": code }));
            return Err(e);
        }
    };
    let env = &*maker.env;
    let margins = Margins::default();
    conn.send(&Msg::Quote(Signed::sign(&env.store.identity(), &quote)?)).await?;

    // M3 → M4
    let Msg::TermsProposal { quote_id, terms } = conn.recv().await? else {
        return Err(refusal("expected TermsProposal"));
    };
    refuse!(quote_id == quote.quote_id, "unknown quote");
    // The taker's address first appears here, once it commits (PRIV-9).
    let taker_sol = taker_address(&terms, quote.direction);
    refuse!(taker_sol.0 != env.signer.pubkey().to_bytes(), "taker address equals the maker's");
    let theirs = taker_entropy(&terms, quote.direction);
    refuse!(terms == quote.terms(taker_sol, theirs), "proposed terms differ from the quote");
    let mut maker_entropy = [0u8; 32];
    OsRng.fill_bytes(&mut maker_entropy);
    let terms = with_maker_entropy(terms, quote.direction, maker_entropy);
    let now = env.sol.now().await?;
    // Declined now rather than once the taker has signed something. This
    // keeps nothing aside, and every check is made again when it has.
    let still = maker
        .screen(&taker_sol)
        .and_then(|()| {
            let fits = maker.ledger.check_address(&taker_sol, &maker.active().caps, now);
            fits.map_err(|u| Declined { code: u.name(), public: CANNOT_FUND })
        })
        .and_then(|()| maker.still_good(quote.direction, quote.xmr_amount, quote.sol_amount));
    let declined = |e: &anyhow::Error| {
        if let Some(d) = e.downcast_ref::<Declined>() {
            ops.quote(quote.direction, d.code);
        }
    };
    still.map_err(anyhow::Error::from).inspect_err(declined)?;
    validate_terms(&terms, now, &margins).map_err(|e| refusal(e.to_string()))?;
    fork_guard(&terms, now, env.xmr.height().await?, env.fork_height).map_err(|e| refusal(e.to_string()))?;
    let digest = terms.digest();
    conn.send(&Msg::TermsAccept(Signed::sign(
        &env.store.identity(),
        &TermsAccept { quote_id, maker_entropy, digest },
    )?))
    .await?;

    // M5 to M7, or to M8
    let profile = Profile {
        confirmations: quote.xmr_confirmations,
        lock_window: quote.lock_window,
        t0_delay: quote.t0_delay,
        t1_delay: quote.t1_delay,
        ready_required: quote.ready_required,
    };
    let wanted = Wanted {
        direction: quote.direction,
        xmr: quote.xmr_amount,
        gas_top_up: quote.gas_top_up,
        profile: &profile,
        validity: maker.active().config.quotes.validity_secs.get(quote.direction),
        fee_confirmations: quote.upfront_fee_confirmations,
    };
    let (mut record, sold) = match quote.direction {
        Direction::SellXmr => {
            conn.set_deadline((Instant::now() + FEE_WITHIN).min(deadline));
            let bought = buy_from(maker, conn, &terms, req.privacy, &wanted, &mut fee_address).await;
            (bought.inspect_err(declined)?, None)
        }
        Direction::BuyXmr => {
            conn.set_deadline((Instant::now() + LOCK_WITHIN).min(deadline));
            let sold = sell_to(maker, conn, &terms, req.privacy, &wanted).await.inspect_err(declined)?;
            (SwapRecord::Bob(sold.state.clone()), Some(sold))
        }
    };
    let (offer_mid, offer_parts) = (offer.mid.asset, offer.parts);
    ops.quote(quote.direction, "agreed");
    let fields = json!({
        "swap": hex::encode(digest), "direction": side, "xmr": quote.xmr_amount, "asset": quote.sol_amount,
        "mid": offer_mid, "parts": offer_parts, "fee_xmr": quote.upfront_fee_xmr,
    });
    maker.events.record("agreed", fields);
    info!(swap = %hex::encode(digest), direction = ?quote.direction, "terms agreed with taker");
    if let Some(sold) = sold {
        if !sold.finish(env, conn).await {
            maker.events.record("finished", json!({ "swap": hex::encode(digest), "result": "aborted" }));
            record = env.store.load(&digest)?;
        }
    }
    Ok(record)
}

/// How long a buyer's lock waits for the XMR of another purchase whose own
/// lock may still fail. Its blockhash lasts a minute or more.
const WAIT_FOR_ANOTHER: Duration = Duration::from_secs(20);
/// Time a lock gets to be included before its quote expires.
const LANDS_WITHIN: i64 = 20;
/// How far a buyer's `t0` may lie from the one our clock gives.
const CLOCK_SLACK: i64 = 60;

/// M5–M7 of a maker that buys XMR (§8.5, C5).
///
/// As for a buyer, nothing is reserved for words. The seller hands in the
/// signed transaction that pays its upfront fee. Once that is seen to pay what
/// was agreed, the maker reserves the SOL, saves the swap and sends the
/// transaction itself. Only a Monero node can tell whether it is valid: if the
/// node refuses it, the SOL is free again at once and nothing stays on disk.
/// So nobody can hold up the maker's SOL without paying the fee, and no seller
/// pays it for SOL that is not there.
async fn buy_from(
    maker: &Maker,
    conn: &mut Conn,
    terms: &SwapTerms,
    privacy: Privacy,
    w: &Wanted<'_>,
    fee_address: &mut FeeAddress<'_>,
) -> Result<SwapRecord> {
    let env = &*maker.env;
    let d = terms.digest();
    let own = OwnKeys::derive(env.store.master(), &d, Role::Alice);
    conn.send(&Msg::KeySetup(KeySetup::new(&own, &d, Role::Alice, None, &mut OsRng))).await?;
    let Msg::KeySetup(m6) = conn.recv().await? else { return Err(refusal("expected KeySetup")) };
    let peer: PeerKeys = m6.verify(&d, Role::Bob, &own).context(Refusal("key setup failed".into()))?;

    // M6a
    let mut fee = None;
    if let Some(to) = &terms.upfront_fee_address {
        let Msg::FeeTransaction { transaction } = conn.recv().await? else {
            return Err(refusal("expected FeeTransaction"));
        };
        let tx = SignedTx::parse(&transaction).map_err(|e| refusal(format!("the upfront fee: {e}")))?;
        let spend = PublicKey::from_bytes(to.spend).map_err(|e| anyhow!("our fee address: {e}"))?;
        refuse!(tx.unlock_time == 0, "the upfront fee is time-locked");
        refuse!(
            tx.pays(&maker.view_key, &spend) >= terms.upfront_fee_xmr,
            "the transaction handed in does not pay the upfront fee"
        );
        fee = Some((tx.txid, hex::encode(transaction)));
    }

    // Invalid signatures cost nothing, and each is tried against funds that are
    // reserved meanwhile. In turn, first come first served, that delays an
    // honest seller by a moment; it never turns one away.
    let turn = maker.paying.lock().await;
    let now = env.sol.now().await?;
    let last = if fee.is_some() { terms.expires_at - FEE_RELAY_MARGIN } else { terms.expires_at };
    refuse!(now < last, "the quote expired during the negotiation");
    maker.screen(&terms.bob_sol)?;
    // As at the quote: the stock, the caps and the reservation in one step.
    let offer = maker.offer(w, now).await?;
    let fits = offer.reservation.set_taker(terms.bob_sol, &maker.active().caps, now);
    fits.map_err(|u| Declined { code: u.name(), public: CANNOT_FUND })?;
    maker.still_good(Direction::SellXmr, terms.xmr_amount, terms.sol_amount)?;

    let depositor_memo = memo_for(env, terms, Role::Alice, &own, &peer);
    let record = SwapRecord::Alice(AliceState {
        terms: terms.clone(),
        keys: own,
        peer: Some(peer),
        depositor_memo: Some(depositor_memo),
        recipient_memo: m6.recipient_memo,
        commitment: None,
        privacy,
        restored: None,
        progress: AliceProgress { fee_transaction: fee.as_ref().map(|(_, tx)| tx.clone()), ..Default::default() },
    });
    // Before the fee can go out (RACE-14).
    env.store.save(&record)?;
    if let Some((txid, tx)) = fee {
        match send_signed(&env.attesters, &tx).await {
            Ok(Submitted::Accepted) => info!(%txid, "the seller's upfront fee is on its way"),
            // No payment came of it: the address can serve another quote.
            Ok(Submitted::Refused(why)) => {
                env.store.forget(&d)?;
                return Err(refusal(format!("the Monero node refused the upfront fee: {why}")));
            }
            // It may have gone out: then the seller has paid, and the swap
            // stands. The driver goes on sending it.
            Err(e) => warn!(%txid, "cannot tell whether the seller's upfront fee went out: {e:#}"),
        }
        // A payment to it may have come: never to be reused (RACE-15).
        fee_address.keep();
        crash_point(|| "fee-sent".into());
    }
    offer.reservation.bind(&record);
    drop(turn);
    let signature = SetupAck { swap_id: d }.sign(&env.store.identity());
    send_after_save(conn, &Msg::SetupAck { signature }).await;
    Ok(record)
}

/// M5–M9 of a maker that sells XMR (§8.5, C4).
///
/// Asking for a price, agreeing and exchanging keys cost a buyer nothing, so
/// they reserve nothing: no XMR, no room under a cap, no file. The buyer then
/// hands in its signed lock instead of sending it. Only when that is exactly
/// what was agreed, and would succeed now, does the maker sign its own XMR
/// lock, set the outputs aside and send the buyer's lock to the cluster. So
/// nobody can hold up the maker's XMR without SOL that really gets locked, and
/// no buyer locks SOL for XMR that is not there.
async fn sell_to(maker: &Maker, conn: &mut Conn, terms: &SwapTerms, privacy: Privacy, w: &Wanted<'_>) -> Result<Sold> {
    let env = &*maker.env;
    let d = terms.digest();
    let own = OwnKeys::derive(env.store.master(), &d, Role::Bob);
    let setup_failed = || Refusal("key setup failed".into());
    let Msg::KeySetup(m5) = conn.recv().await? else { return Err(refusal("expected KeySetup")) };
    let peer: PeerKeys = m5.verify(&d, Role::Alice, &own).context(setup_failed())?;
    let recipient_memo = memo_for(env, terms, Role::Bob, &own, &peer);
    let joint = JointKeys::combine(&own, &peer).context(setup_failed())?;
    let agreed = LockParams {
        swap_id: d,
        recipient: to_pubkey(&terms.bob_sol),
        amount: terms.sol_amount,
        claim_point: own.spend_public().to_bytes(),
        refund_point: peer.spend_public.to_bytes(),
        t0: 0,
        t1: 0,
        ready_required: terms.ready_required,
        depositor_memo: [0; swap_core::memo::MEMO_LEN],
        recipient_memo,
    };
    conn.send(&Msg::KeySetup(KeySetup::new(&own, &d, Role::Bob, Some(recipient_memo), &mut OsRng))).await?;
    let signature = LockCommitment::new(d, own.spend_public(), &joint).sign(&env.store.identity());
    conn.send(&Msg::LockCommitment { signature }).await?;

    // M8
    let Msg::LockTransaction { transaction } = conn.recv().await? else {
        return Err(refusal("expected LockTransaction"));
    };
    let token = match &terms.asset {
        Asset::Native => None,
        Asset::Token { mint, token_program } => Some((to_pubkey(mint), to_pubkey(token_program))),
    };
    let lock = handover::open_lock(&transaction, &env.sol.escrow, &to_pubkey(&terms.alice_sol), token, &agreed)
        .map_err(|e| refusal(format!("the lock is not the one agreed on: {e:#}")))?;
    let now = env.sol.now().await?;
    refuse!(now < lock_deadline(terms), "the quote expired before the lock came");
    refuse!(
        (lock.t0 - now - i64::from(terms.t0_delay)).abs() <= CLOCK_SLACK
            && lock.t1.checked_sub(lock.t0) == Some(i64::from(terms.t1_delay)),
        "the lock's times are not the agreed ones"
    );
    would_succeed(env, &lock.tx).await?;

    // The last moment to decline: nobody has committed anything yet.
    maker.screen(&terms.alice_sol)?;
    let until = Instant::now() + WAIT_FOR_ANOTHER;
    let offer = loop {
        // As at the quote: the stock, the caps and the reservation in one step.
        match maker.offer(w, now).await {
            Err(e) if e.is::<Declined>() && maker.ledger.in_doubt() && Instant::now() < until => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            other => break other?,
        }
    };
    let in_doubt = maker.ledger.doubt();
    let fits = offer.reservation.set_taker(terms.alice_sol, &maker.active().caps, now);
    fits.map_err(|u| Declined { code: u.name(), public: CANNOT_FUND })?;
    maker.still_good(Direction::BuyXmr, terms.xmr_amount, terms.sol_amount)?;

    let mut state = BobState {
        terms: terms.clone(),
        keys: own,
        peer: Some(peer),
        recipient_memo: Some(recipient_memo),
        privacy,
        restored: None,
        progress: Default::default(),
    };
    // Saved, signed and set aside before the lock can reach the chain
    // (RACE-14).
    driver::earmark_lock(env, &mut state, joint.address(terms.monero_network))
        .await
        .context("setting the XMR lock aside")?;
    offer.reservation.bind(&SwapRecord::Bob(state.clone()));
    // An escrow created after the deadline gets no XMR (E5), and its buyer
    // would wait for a refund.
    let now = env.sol.now().await;
    if !now.as_ref().is_ok_and(|t| t.saturating_add(LANDS_WITHIN) <= lock_deadline(terms)) {
        driver::drop_earmark(env, &mut state).await;
        return Err(now.err().unwrap_or_else(|| refusal("the quote expired before the lock could be sent")));
    }
    Ok(Sold { state, lock: lock.tx, in_doubt })
}

/// A purchase whose XMR is set aside, before the buyer hears of it.
struct Sold {
    state: BobState,
    lock: Transaction,
    in_doubt: Doubt,
}

impl Sold {
    /// M9, and the buyer's lock to the cluster. Returns whether it got there,
    /// or still may.
    async fn finish(self, env: &Env, conn: &mut Conn) -> bool {
        let Sold { mut state, lock, in_doubt: _in_doubt } = self;
        crash_point(|| "lock-accepted".into());
        conn.set_deadline(Instant::now() + FIRST_MESSAGE_TIMEOUT);
        // From here on the buyer sends it as well.
        send_after_save(conn, &Msg::LockAccepted).await;
        match env.sol.bring_in(&lock).await {
            Ok(sig) => {
                info!(%sig, "the buyer's lock is on chain");
                true
            }
            Err(SubmitError::Rpc(e)) => {
                // The driver finds out: it waits for the escrow until the deadline.
                warn!("cannot tell whether the buyer's lock went through: {e:#}");
                true
            }
            Err(e) => {
                info!("the buyer's lock failed, and its XMR is free again: {e}");
                driver::drop_earmark(env, &mut state).await;
                false
            }
        }
    }
}

/// Refuses a lock that the chain would reject. A node may not know yet the
/// block that the buyer's node gave it: it gets a few seconds.
async fn would_succeed(env: &Env, tx: &Transaction) -> Result<()> {
    for attempt in 0.. {
        match env.sol.simulate(tx).await {
            Ok(None) => break,
            Ok(Some(why)) => return Err(refusal(format!("the lock would fail: {why}"))),
            Err(e) if attempt >= 5 => return Err(e.context("simulating the buyer's lock")),
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
    Ok(())
}

/// M8 → M9 of a buyer: hands its signed lock to the maker. After an error the
/// maker may still send it, so only the chain tells what becomes of it.
pub async fn hand_in(conn: &mut Conn, tx: &Transaction) -> Result<()> {
    conn.set_deadline(Instant::now() + ACCEPTED_WITHIN);
    conn.send(&Msg::LockTransaction { transaction: handover::encode(tx)? }).await?;
    match conn.recv().await? {
        Msg::LockAccepted => Ok(()),
        _ => bail!("expected LockAccepted"),
    }
}

/// A buyer waits this long for M9: no longer than its lock can land. Signing
/// a Monero transaction may take the maker a while.
const ACCEPTED_WITHIN: Duration = Duration::from_secs(90);
/// A seller waits this long for M7: the maker takes sellers in turn.
const ACKNOWLEDGED_WITHIN: Duration = Duration::from_secs(90);

/// How a quote came about. It keeps no funds aside: asking costs nothing.
struct Priced {
    mid: Mid,
    parts: Option<Parts>,
}

/// M1 → M2: checks the request and prices it, against the funds and the caps.
async fn quote_for<'a>(maker: &'a Maker, req: &QuoteRequest) -> Result<(Quote, Priced, FeeAddress<'a>)> {
    let env = &*maker.env;
    let config = &maker.active().config;
    let limits = &config.quotes;
    // This maker's escrow lives on Solana; another chain is refused here
    // (and an unknown one already fails to parse).
    refuse!(req.chain == Chain::Solana, "this maker only swaps on Solana");
    maker.open(req.direction)?;
    refuse!((limits.min_xmr.0..=limits.max_xmr.0).contains(&req.xmr_amount), "amount outside the maker's limits");
    match req.direction {
        // Paid with `lock`, priced into the upfront fee.
        Direction::SellXmr => refuse!(
            req.gas_top_up <= limits.max_gas_top_up,
            "this maker funds at most {} lamports of gas",
            limits.max_gas_top_up
        ),
        Direction::BuyXmr => refuse!(req.gas_top_up == 0, "only the recipient of the escrow can get a gas top-up"),
    }
    refuse!(req.fee_confirmations <= SAFE_FEE_CONFIRMATIONS, "an upfront fee waits for at most 10 confirmations");
    let profile = maker.profile(req.direction, req.xmr_amount);
    let now = env.sol.now().await?;
    // A selling taker pays its upfront fee, the top-up's price included,
    // before we lock (§8.1).
    let top_up_price = if req.gas_top_up > 0 {
        let lamports = maker.mid()?.lamports;
        refuse!(lamports > 0, "this maker grants no gas top-ups for this asset");
        gas_fee_for(req.gas_top_up, lamports)?
    } else {
        0
    };
    let upfront_fee_xmr = match req.direction {
        Direction::SellXmr => {
            config.upfront_fee(req.xmr_amount).checked_add(top_up_price).context("upfront fee overflow")?
        }
        Direction::BuyXmr => 0,
    };
    refuse!(
        upfront_fee_xmr <= req.xmr_amount / MAX_UPFRONT_FEE_FRACTION,
        "swap too small for this maker's upfront fee"
    );
    // As many as the taker needs to be able to lock, and as we ask at least.
    let upfront_fee_confirmations = match upfront_fee_xmr {
        0 => 0,
        _ => req
            .fee_confirmations
            .max(limits.min_fee_confirmations)
            .clamp(FAST_FEE_CONFIRMATIONS, SAFE_FEE_CONFIRMATIONS),
    };
    let validity = limits.validity_secs.get(req.direction);
    // Priced against the funds that every swap in progress leaves (RACE-1).
    let offer = maker
        .offer(
            &Wanted {
                direction: req.direction,
                xmr: req.xmr_amount,
                gas_top_up: req.gas_top_up,
                profile: &profile,
                validity,
                fee_confirmations: upfront_fee_confirmations,
            },
            now,
        )
        .await?;
    if let Some(parts) = offer.parts {
        env.ops.parts(req.direction, parts);
    }
    let mut quote_id = [0u8; 16];
    OsRng.fill_bytes(&mut quote_id);
    let mut fee_address = FeeAddress { book: &env.fee_addresses, address: None };
    if upfront_fee_xmr > 0 {
        let spare = crate::lock(&env.fee_addresses).spare.pop();
        let address = match spare {
            Some(a) => a,
            None => {
                let a = env.xmr.fresh_subaddress(&format!("upfront fee {}", hex::encode(quote_id))).await?;
                ensure!(a.network == maker.monero, "wallet is on another Monero network");
                // A wallet restored from an old backup could hand an index out
                // again: one payment must never settle two swaps (RACE-15).
                let fresh = crate::lock(&env.fee_addresses).issued.insert(a.to_string());
                ensure!(fresh, "fee subaddress already used by another swap; the maker's wallet needs attention");
                a
            }
        };
        fee_address.address = Some(address);
    }
    let quote = Quote {
        quote_id,
        chain: req.chain,
        direction: req.direction,
        asset: maker.asset,
        xmr_amount: req.xmr_amount,
        sol_amount: offer.amount,
        xmr_confirmations: profile.confirmations,
        lock_window: profile.lock_window,
        t0_delay: profile.t0_delay,
        t1_delay: profile.t1_delay,
        ready_required: profile.ready_required,
        maker_sol: to_sol(&env.signer.pubkey()),
        monero_network: maker.monero,
        solana_genesis: SolPubkey(env.sol.genesis_hash().await?),
        program_id: to_sol(&env.sol.escrow.program_id),
        xmr_restore_height: env.xmr.height().await?.saturating_sub(1),
        expires_at: now.saturating_add(validity),
        gas_top_up: req.gas_top_up,
        upfront_fee_xmr,
        upfront_fee_confirmations,
        upfront_fee_address: fee_address.address,
    };
    Ok((quote, Priced { mid: offer.mid, parts: offer.parts }, fee_address))
}

/// The subaddresses a maker has named for upfront fees. A payment to one must
/// never settle a second swap (RACE-15).
#[derive(Debug, Default)]
pub struct FeeAddresses {
    pub issued: HashSet<String>,
    /// Quoted, and never agreed on: for the next quote. Otherwise anyone could
    /// grow the maker's wallet without end by asking for prices.
    spare: Vec<Address>,
}

impl FeeAddresses {
    pub fn new(issued: HashSet<String>) -> Self {
        Self { issued, spare: vec![] }
    }
}

/// The fee subaddress of a negotiation. It can serve another one unless it
/// was [kept](Self::keep) for a swap.
struct FeeAddress<'a> {
    book: &'a std::sync::Mutex<FeeAddresses>,
    address: Option<Address>,
}

impl FeeAddress<'_> {
    /// A payment to it may come from now on: never to be reused.
    fn keep(&mut self) {
        self.address = None;
    }
}

impl Drop for FeeAddress<'_> {
    fn drop(&mut self) {
        if let Some(a) = self.address.take() {
            crate::lock(self.book).spare.push(a);
        }
    }
}

/// Checks a maker's signed quote against what we asked for and our limits:
/// everything that needs neither a chain nor our balances.
fn check_quote(quote: &Quote, intent: &TakerIntent, asked: &QuoteRequest) -> Result<()> {
    ensure!(quote.direction == intent.direction, "quote direction differs from the request");
    ensure!(quote.xmr_amount == intent.xmr_amount, "quote XMR amount differs from the request");
    ensure!(quote.chain == asked.chain, "quote is for another chain");
    ensure!(quote.asset == intent.asset, "quote asset differs from the expected asset");
    ensure!(
        quote.gas_top_up == asked.gas_top_up,
        "quote gas top-up is {} lamports; we asked for {}",
        quote.gas_top_up,
        asked.gas_top_up
    );
    match intent.direction {
        Direction::BuyXmr => {
            ensure!(
                quote.sol_amount <= intent.price_limit,
                "quote asks {} but the limit is {}",
                quote.sol_amount,
                intent.price_limit
            );
            // Without it the maker could claim from `t0` while we are away (§6.3).
            ensure!(quote.ready_required, "quote lets the maker claim without our confirmation of the XMR");
            // The fee goes from Bob to Alice: a maker selling XMR never charges one.
            ensure!(
                quote.upfront_fee_xmr == 0 && quote.upfront_fee_address.is_none(),
                "a maker selling XMR cannot ask an upfront fee"
            );
        }
        Direction::SellXmr => {
            ensure!(
                quote.sol_amount >= intent.price_limit,
                "quote pays {} but the minimum is {}",
                quote.sol_amount,
                intent.price_limit
            );
            // With it, a maker that never sends `ready` would hold our XMR for
            // as long as it likes (§6.3).
            ensure!(!quote.ready_required, "quote lets the maker hold our XMR by withholding its confirmation");
            // Our time to send the XMR once the maker has locked. With less, it
            // could keep the upfront fee of a seller who does not make it.
            ensure!(
                quote.lock_window >= DEFAULT_LOCK_WINDOW,
                "quote leaves us {} s to send the XMR; we need {DEFAULT_LOCK_WINDOW} s",
                quote.lock_window
            );
            // Its address and upper bound are checked with the terms.
            if quote.upfront_fee_xmr > 0 {
                ensure!(
                    quote.upfront_fee_xmr <= intent.max_upfront_fee,
                    "maker asks an upfront fee of {} XMR; our limit is {} XMR",
                    format_xmr(quote.upfront_fee_xmr),
                    format_xmr(intent.max_upfront_fee)
                );
                // Fewer would let it lock while we cannot: the fee would be lost.
                ensure!(
                    (asked.fee_confirmations..=SAFE_FEE_CONFIRMATIONS).contains(&quote.upfront_fee_confirmations),
                    "maker locks after {} confirmations of its fee; we need {}",
                    quote.upfront_fee_confirmations,
                    asked.fee_confirmations
                );
            }
        }
    }
    ensure!(quote.xmr_confirmations <= MAX_CONFIRMATIONS, "quote demands {} confirmations", quote.xmr_confirmations);
    let short_t0 = recommended_t0_delay(quote.xmr_confirmations, &Margins::default());
    // Our time to come back, as Alice and as Bob (§9).
    let (mobile_t0, mobile_t1) = match intent.direction {
        Direction::BuyXmr => (short_t0 + MOBILE_BUYER_SLACK, 0),
        Direction::SellXmr => (short_t0, MOBILE_SELLER_WINDOW),
    };
    let t0_max = mobile_t0 + MAX_T0_SLACK;
    ensure!(quote.t0_delay <= t0_max, "quote t0_delay {} s exceeds {t0_max} s", quote.t0_delay);
    ensure!(quote.t1_delay <= MAX_T1_DELAY, "quote t1_delay {} s exceeds {MAX_T1_DELAY} s", quote.t1_delay);
    if intent.require_mobile_window {
        ensure!(
            quote.t0_delay >= mobile_t0 && quote.t1_delay >= mobile_t1,
            "quote windows {} s / {} s are shorter than the {mobile_t0} s / {mobile_t1} s a wallet user needs",
            quote.t0_delay,
            quote.t1_delay
        );
    }
    Ok(())
}

/// What we ask every maker, and where the swap must take place.
#[derive(Clone)]
struct Asked {
    request: QuoteRequest,
    genesis: [u8; 32],
    program_id: SolPubkey,
    /// Our Monero node's height, read before connecting, and when.
    height: u64,
    read_at: Instant,
}

async fn prepare(env: &Env, intent: &TakerIntent) -> Result<Asked> {
    // A seller may start with no SOL at all: ask for what `claim` (and, for a
    // token, creating the token account in `settle`) will cost.
    let gas_top_up = match (intent.direction, intent.asset) {
        (Direction::BuyXmr, _) => 0,
        (Direction::SellXmr, asset) => {
            let balance = env.sol.balance(&env.signer.pubkey()).await?;
            let needs_token_account = match asset {
                Asset::Native => false,
                Asset::Token { mint, token_program } => {
                    let ata =
                        associated_token_address(&env.signer.pubkey(), &to_pubkey(&mint), &to_pubkey(&token_program));
                    env.sol.balance(&ata).await? == 0
                }
            };
            gas_top_up_needed(Chain::Solana, balance, needs_token_account)
        }
    };
    if gas_top_up > 0 {
        info!(lamports = gas_top_up, "asking the maker for a gas top-up");
    }
    // Coin control (§8.1): with the XMR lock funded apart, the maker may lock
    // after one confirmation of the fee, whose change stays locked for ten.
    let fee_confirmations = match intent.direction {
        Direction::BuyXmr => 0,
        Direction::SellXmr if env.xmr.can_fund_apart(intent.xmr_amount, intent.max_upfront_fee).await? => {
            FAST_FEE_CONFIRMATIONS
        }
        Direction::SellXmr => {
            info!(
                "the wallet cannot pay an upfront fee and the XMR lock from separate outputs: a maker that charges one \
                 waits for {SAFE_FEE_CONFIRMATIONS} confirmations of it; splitting the balance beforehand avoids that"
            );
            SAFE_FEE_CONFIRMATIONS
        }
    };
    let request = QuoteRequest {
        chain: Chain::Solana,
        direction: intent.direction,
        xmr_amount: intent.xmr_amount,
        gas_top_up,
        fee_confirmations,
        privacy: intent.privacy,
    };
    let program_id = to_sol(&env.sol.escrow.program_id);
    // From M2 a buyer has the quote's validity to get its lock to the maker;
    // a slow node must not take that time (CLI-30).
    let height = env.xmr.height().await?;
    let read_at = Instant::now();
    Ok(Asked { request, genesis: env.sol.genesis_hash().await?, program_id, height, read_at })
}

/// A firm quote we would accept, on the connection it came from.
struct Firm {
    conn: Conn,
    maker: VerifyingKey,
    quote: Quote,
}

/// M1 → M2.
async fn firm_quote(mut conn: Conn, maker: VerifyingKey, intent: &TakerIntent, asked: &Asked) -> Result<Firm> {
    conn.send(&Msg::QuoteRequest(asked.request.clone())).await?;
    let Msg::Quote(signed) = conn.recv().await? else { bail!("expected Quote") };
    let quote: Quote = signed.open(&maker)?;
    check_quote(&quote, intent, &asked.request)?;
    ensure!(quote.monero_network == intent.monero_network, "quote uses a different Monero network");
    ensure!(quote.program_id == asked.program_id, "quote names a different escrow program");
    ensure!(quote.solana_genesis.0 == asked.genesis, "quote is for a different Solana cluster");
    Ok(Firm { conn, maker, quote })
}

/// Terms both sides signed, and the Monero height they were checked against.
struct Agreed {
    terms: SwapTerms,
    accept: Signed,
    height: u64,
    read_at: Instant,
}

/// M3 → M4. Nothing is written and nobody has committed anything: if it fails,
/// another maker can be asked.
async fn agree(env: &Env, firm: &mut Firm, intent: &TakerIntent, asked: &Asked) -> Result<Agreed> {
    let Firm { conn, maker, quote } = firm;
    if quote.upfront_fee_xmr > 0 {
        info!(
            fee = quote.upfront_fee_xmr,
            confirmations = quote.upfront_fee_confirmations,
            "the maker charges an upfront fee of {} XMR, paid before it locks; it is not refunded",
            format_xmr(quote.upfront_fee_xmr)
        );
    }
    // The height read before connecting serves, unless the maker's restore
    // height is past it: then a block was found meanwhile, or our node lags.
    let (mut height, mut read_at) = (asked.height, asked.read_at);
    if quote.xmr_restore_height > height {
        height = env.xmr.height().await?;
        read_at = Instant::now();
    }
    ensure!(
        quote.xmr_restore_height <= height && quote.xmr_restore_height + MAX_RESTORE_LAG >= height,
        "maker restore height {} is inconsistent with our node height {height}",
        quote.xmr_restore_height
    );

    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let proposal = quote.terms(to_sol(&env.signer.pubkey()), entropy);
    match intent.direction {
        Direction::BuyXmr => ensure_can_lock(env, &quote.asset, quote.sol_amount, quote.gas_top_up).await?,
        // The wallet can fund the lock apart from any fee we accept.
        Direction::SellXmr if quote.upfront_fee_xmr > 0 && quote.upfront_fee_confirmations < SAFE_FEE_CONFIRMATIONS => {
        }
        // The fee is lost if we cannot lock afterwards: check both fit now.
        Direction::SellXmr => {
            // One subaddress must hold it all: transfers never merge them.
            let unlocked = env.xmr.spendable_at_once().await?;
            let need = quote
                .xmr_amount
                .saturating_add(quote.upfront_fee_xmr)
                .saturating_add(if quote.upfront_fee_xmr > 0 { 2 } else { 1 } * XMR_FEE_RESERVE);
            ensure!(
                unlocked >= need,
                "the largest unlocked balance of one subaddress, {} XMR, is below the {} XMR this swap needs",
                format_xmr(unlocked),
                format_xmr(need)
            );
        }
    }
    conn.send(&Msg::TermsProposal { quote_id: quote.quote_id, terms: proposal.clone() }).await?;
    let Msg::TermsAccept(signed) = conn.recv().await? else { bail!("expected TermsAccept") };
    let accept: TermsAccept = signed.open(maker)?;
    ensure!(accept.quote_id == quote.quote_id, "accept refers to another quote");
    let terms = with_maker_entropy(proposal, quote.direction, accept.maker_entropy);
    ensure!(terms.digest() == accept.digest, "maker signed a different terms digest");
    let now = env.sol.now().await?;
    validate_terms(&terms, now, &Margins::default())?;
    fork_guard(&terms, now, height_since(height, read_at.elapsed().as_secs()), env.fork_height)?;
    Ok(Agreed { terms, accept: signed, height, read_at })
}

/// M5 to M7. The swap is on disk when this returns, and may be when it fails:
/// from here on it is this maker or none.
async fn set_up(env: &Env, firm: &mut Firm, agreed: &Agreed, intent: &TakerIntent) -> Result<SwapRecord> {
    let terms = &agreed.terms;
    let record = key_setup(env, &mut firm.conn, terms, agreed.accept.clone(), &firm.maker, intent).await?;
    info!(swap = %hex::encode(terms.digest()), "terms agreed with maker");
    Ok(record)
}

/// A swap just agreed, on disk. A buyer needs the connection once more: its
/// lock goes through the maker (M8, M9).
pub struct Taken {
    pub record: SwapRecord,
    pub maker: Option<Handover>,
}

/// What a buyer needs to hand its lock to the maker, which waits for it only
/// `LOCK_WITHIN` after M4, and only until the quote expires: the connection,
/// and the Monero height the terms were checked against. With it the buyer
/// signs its lock without asking a node that may be slow anything first
/// (CLI-30).
pub struct Handover {
    pub conn: Conn,
    pub height: u64,
    pub read_at: Instant,
}

impl Taken {
    fn new(record: SwapRecord, firm: Firm, agreed: &Agreed, intent: &TakerIntent) -> Self {
        let maker = (intent.direction == Direction::BuyXmr).then_some(Handover {
            conn: firm.conn,
            height: agreed.height,
            read_at: agreed.read_at,
        });
        Self { record, maker }
    }
}

/// Runs M1–M7 against the maker at `address`, whose identity key is pinned.
///
/// The wallet and the chain are asked before connecting, never after: a maker
/// waits only `FIRST_MESSAGE_TIMEOUT` for the quote request, and a wallet on a
/// remote node can take longer than that to answer (CLI-29).
pub async fn take(
    env: &Env,
    address: &str,
    proxy: Option<&str>,
    maker: &VerifyingKey,
    intent: &TakerIntent,
) -> Result<Taken> {
    let asked = prepare(env, intent).await?;
    let conn = Conn::connect(dial(address, proxy).await?, maker).await?;
    let mut firm = firm_quote(conn, *maker, intent, &asked).await?;
    let agreed = agree(env, &mut firm, intent, &asked).await?;
    Ok(Taken::new(set_up(env, &mut firm, &agreed, intent).await?, firm, &agreed, intent))
}

/// Asks a maker, given where it is, what it offers (M0).
pub async fn describe(address: &str, maker: &VerifyingKey, proxy: Option<&str>) -> Result<(Conn, Signed)> {
    let mut conn = Conn::connect(dial(address, proxy).await?, maker).await?;
    conn.send(&Msg::DescriptorRequest).await?;
    let Msg::Descriptor(signed) = conn.recv().await? else { bail!("expected Descriptor") };
    Ok((conn, signed))
}

/// Makers asked for a firm quote.
const FIRM_QUOTES: usize = 5;
/// Time for all makers to say what they offer (the first connection to an
/// onion service takes a minute or two), and for the best of them to quote.
const DESCRIPTORS_WITHIN: Duration = Duration::from_secs(150);
const QUOTES_WITHIN: Duration = Duration::from_secs(60);
/// Once one maker has answered, the others get this long. Well under a maker's
/// `COMPARING_TIMEOUT` and the validity of its quote.
const GRACE: Duration = Duration::from_secs(15);

/// What `tasks` deliver by `limit`, and within [`GRACE`] of the first success:
/// one slow maker does not hold up the others.
async fn gather<T: 'static>(mut tasks: JoinSet<(String, Result<T>)>, limit: Duration) -> Vec<(String, T)> {
    let mut until = Instant::now() + limit;
    let mut out = vec![];
    while let Ok(Some(joined)) = tokio::time::timeout_at(until, tasks.join_next()).await {
        match joined {
            Ok((name, Ok(v))) => {
                if out.is_empty() {
                    until = until.min(Instant::now() + GRACE);
                }
                out.push((name, v));
            }
            Ok((name, Err(e))) => info!(maker = %name, "left out: {e:#}"),
            Err(e) => warn!("asking a maker failed: {e}"),
        }
    }
    out
}

/// Sorts offers of `(amount, upfront fee)`, the best first.
fn best_first<T>(offers: &mut [(String, T)], intent: &TakerIntent, terms: impl Fn(&T) -> (u64, u64)) {
    offers.sort_by(|(_, a), (_, b)| discovery::better(intent.direction, intent.xmr_amount, terms(a), terms(b)));
}

/// Takes the best of the makers listed (§16). Their descriptors, whose prices
/// promise nothing, only decide who is asked for a firm quote; among those the
/// best one wins. They learn the amount and the direction, and not who asks:
/// our address goes to the one we choose.
pub async fn take_best(env: &Env, makers: &[ListedMaker], proxy: Option<&str>, intent: &TakerIntent) -> Result<Taken> {
    let asked = Arc::new(prepare(env, intent).await?);
    let (now, read_at) = (env.sol.now().await?, Instant::now());
    let want = Looking {
        direction: intent.direction,
        xmr: intent.xmr_amount,
        asset: intent.asset,
        monero_network: intent.monero_network,
        solana_genesis: asked.genesis,
        program_id: asked.program_id,
        gas_top_up: asked.request.gas_top_up,
    };
    let mut tasks = JoinSet::new();
    for m in makers {
        let (m, proxy) = (m.clone(), proxy.map(str::to_owned));
        tasks.spawn(async move {
            let found = async {
                let key = m.key()?;
                let mut tried = vec![];
                for at in &m.addresses {
                    match describe(at, &key, proxy.as_deref()).await {
                        Ok((conn, signed)) => {
                            let now = now.saturating_add(read_at.elapsed().as_secs() as i64);
                            let d = Descriptor::open(&signed, &key, now)?;
                            let amount = d.price(&want).context("it does not offer this now")?;
                            return Ok((conn, key, (amount, d.upfront_fee(want.xmr))));
                        }
                        Err(e) => tried.push(format!("{e:#}")),
                    }
                }
                bail!("no answer: {}", tried.join("; "))
            };
            (m.name().to_string(), found.await)
        });
    }
    let mut offers = gather(tasks, DESCRIPTORS_WITHIN).await;
    ensure!(!offers.is_empty(), "none of the {} makers listed offers this swap now", makers.len());
    best_first(&mut offers, intent, |(_, _, terms)| *terms);
    offers.truncate(FIRM_QUOTES);

    let mut tasks = JoinSet::new();
    for (name, (conn, key, _)) in offers {
        let (intent, asked) = (intent.clone(), asked.clone());
        tasks.spawn(async move { (name, firm_quote(conn, key, &intent, &asked).await) });
    }
    let mut quotes = gather(tasks, QUOTES_WITHIN).await;
    best_first(&mut quotes, intent, |f: &Firm| (f.quote.sol_amount, f.quote.upfront_fee_xmr));
    for (name, f) in &quotes {
        info!(maker = %name, amount = f.quote.sol_amount, fee = f.quote.upfront_fee_xmr, "firm quote");
    }
    let mut quotes = quotes.into_iter();
    while let Some((name, mut firm)) = quotes.next() {
        match agree(env, &mut firm, intent, &asked).await {
            Ok(agreed) => {
                info!(maker = %name, "taking its quote");
                drop(quotes);
                return Ok(Taken::new(set_up(env, &mut firm, &agreed, intent).await?, firm, &agreed, intent));
            }
            Err(e) => warn!(maker = %name, "did not agree: {e:#}"),
        }
    }
    bail!("no maker gave a quote within your limits; try again later")
}

#[cfg(test)]
mod tests {
    use super::*;
    use swap_core::policy::{Mobility, Profile};

    /// Quotes that lead nowhere share addresses; swaps never do.
    #[test]
    fn a_fee_address_serves_one_swap() {
        let key = swap_core::keys::SecretKey::from_bytes([1; 32]).unwrap().public_key();
        let a = Address::standard(Network::Stagenet, &key, &key);
        let book = std::sync::Mutex::new(FeeAddresses::default());
        let negotiation = || FeeAddress { book: &book, address: crate::lock(&book).spare.pop() };
        drop(FeeAddress { book: &book, address: Some(a) });
        {
            let first = negotiation();
            assert_eq!(first.address, Some(a), "a quote nobody took");
            assert_eq!(negotiation().address, None, "not two at a time");
        }
        negotiation().keep();
        assert_eq!(negotiation().address, None, "gone with the swap");
    }

    #[test]
    fn a_top_up_is_paid_in_full() {
        // 0.001 SOL at 1.5 SOL/XMR costs 0.000666667 XMR, rounded up.
        assert_eq!(gas_fee_for(1_000_000, 1_500_000_000).unwrap(), 666_666_667);
        assert_eq!(gas_fee_for(1_500_000, 1_500_000_000).unwrap(), 1_000_000_000);
        assert!(gas_fee_for(1, 0).is_err());
        assert!(gas_fee_for(u32::MAX, 1).is_err());
    }

    /// An honest maker's answer to `asked`.
    fn quote_for(intent: &TakerIntent, asked: &QuoteRequest) -> Quote {
        let buys = intent.direction == Direction::BuyXmr;
        let p = Profile::new(10, Mobility { alice: buys, bob: !buys }, &Margins::default());
        Quote {
            quote_id: [1; 16],
            chain: Chain::Solana,
            direction: intent.direction,
            asset: intent.asset,
            xmr_amount: intent.xmr_amount,
            sol_amount: intent.price_limit,
            xmr_confirmations: p.confirmations,
            lock_window: p.lock_window,
            t0_delay: p.t0_delay,
            t1_delay: p.t1_delay,
            ready_required: p.ready_required,
            maker_sol: SolPubkey([2; 32]),
            monero_network: intent.monero_network,
            solana_genesis: SolPubkey([3; 32]),
            program_id: SolPubkey([4; 32]),
            xmr_restore_height: 1,
            expires_at: 1,
            gas_top_up: asked.gas_top_up,
            upfront_fee_xmr: if buys { 0 } else { intent.max_upfront_fee },
            upfront_fee_confirmations: asked.fee_confirmations,
            upfront_fee_address: None,
        }
    }

    fn intent(direction: Direction) -> TakerIntent {
        TakerIntent {
            direction,
            asset: Asset::Native,
            xmr_amount: PICONERO as u64,
            price_limit: 2_000_000_000,
            monero_network: Network::Stagenet,
            require_mobile_window: true,
            privacy: Privacy::Fast,
            max_upfront_fee: 5_000_000_000,
            payment: None,
        }
    }

    fn asked(i: &TakerIntent, fee_confirmations: u16) -> QuoteRequest {
        QuoteRequest {
            chain: Chain::Solana,
            direction: i.direction,
            xmr_amount: i.xmr_amount,
            gas_top_up: 0,
            fee_confirmations,
            privacy: i.privacy,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_maker_does_not_hold_up_the_others() {
        let ask = |answers: &[(u64, Option<u64>)]| {
            let mut tasks = JoinSet::new();
            for (secs, answer) in answers.iter().copied() {
                tasks.spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    (secs.to_string(), answer.context("refused"))
                });
            }
            tasks
        };
        let start = Instant::now();
        // The refusal does not start the clock, and the first answer does.
        let got = gather(ask(&[(1, None), (10, Some(1)), (20, Some(2)), (26, Some(3)), (90, Some(4))]), QUOTES_WITHIN);
        let got: Vec<u64> = got.await.into_iter().map(|(_, v)| v).collect();
        assert_eq!((got, start.elapsed().as_secs()), (vec![1, 2], 25));
        let start = Instant::now();
        assert!(gather(ask(&[(500, Some(1))]), QUOTES_WITHIN).await.is_empty());
        assert_eq!(start.elapsed(), QUOTES_WITHIN);
        // Everybody done: no waiting.
        let start = Instant::now();
        assert_eq!(gather(ask(&[(2, Some(1)), (3, None)]), QUOTES_WITHIN).await.len(), 1);
        assert_eq!(start.elapsed().as_secs(), 3);
        // The grace never outlives a maker's patience, nor its quote.
        assert!(GRACE * 2 < COMPARING_TIMEOUT && GRACE * 4 <= Duration::from_secs(60));
    }

    #[test]
    fn the_best_offer_comes_first() {
        let sorted = |direction| {
            let i = intent(direction);
            let fee = i.xmr_amount / 100;
            let mut o = vec![("a".to_string(), (100, 0)), ("b".into(), (102, 0)), ("c".into(), (102, fee * 3))];
            best_first(&mut o, &i, |t| *t);
            o.into_iter().map(|(n, _)| n).collect::<String>()
        };
        assert_eq!(sorted(Direction::BuyXmr), "cab");
        assert_eq!(sorted(Direction::SellXmr), "bac");
    }

    /// What a taker refuses in a signed quote, change by change.
    #[test]
    fn a_taker_refuses_every_quote_that_is_not_what_it_asked_for() {
        type Change = fn(&mut Quote);
        let both: Vec<(&str, Change)> = vec![
            ("direction", |q| {
                q.direction = if q.direction == Direction::BuyXmr { Direction::SellXmr } else { Direction::BuyXmr }
            }),
            ("amount", |q| q.xmr_amount -= 1),
            ("asset", |q| q.asset = Asset::Token { mint: SolPubkey([9; 32]), token_program: SolPubkey([8; 32]) }),
            ("top-up", |q| q.gas_top_up += 1),
            ("ready", |q| q.ready_required ^= true),
            ("confirmations", |q| q.xmr_confirmations = MAX_CONFIRMATIONS + 1),
            ("long t0", |q| q.t0_delay += MAX_T0_SLACK + 1),
            ("long t1", |q| q.t1_delay = MAX_T1_DELAY + 1),
            ("short t0", |q| q.t0_delay -= 1),
        ];
        let buy: Vec<(&str, Change)> = vec![("price", |q| q.sol_amount += 1), ("fee", |q| q.upfront_fee_xmr = 1)];
        let sell: Vec<(&str, Change)> = vec![
            ("price", |q| q.sol_amount -= 1),
            ("fee", |q| q.upfront_fee_xmr += 1),
            ("short t1", |q| q.t1_delay = MOBILE_SELLER_WINDOW - 1),
            ("short time to send", |q| q.lock_window = DEFAULT_LOCK_WINDOW - 1),
            ("unspendable change", |q| q.upfront_fee_confirmations -= 1),
            ("fee depth", |q| q.upfront_fee_confirmations = SAFE_FEE_CONFIRMATIONS + 1),
        ];
        for (direction, depth, own) in
            [(Direction::BuyXmr, 0, buy), (Direction::SellXmr, 10, sell.clone()), (Direction::SellXmr, 1, sell)]
        {
            let i = intent(direction);
            let req = asked(&i, depth);
            let honest = quote_for(&i, &req);
            check_quote(&honest, &i, &req).unwrap();
            for (what, change) in both.iter().chain(&own) {
                let mut q = honest.clone();
                change(&mut q);
                assert!(check_quote(&q, &i, &req).is_err(), "{direction:?}: accepted a changed {what}");
            }
        }
        // A maker may insist on a deeper fee than we need, never on less.
        let i = intent(Direction::SellXmr);
        let req = asked(&i, 1);
        let mut q = quote_for(&i, &req);
        q.upfront_fee_confirmations = 10;
        check_quote(&q, &i, &req).unwrap();
        // An always-online taker accepts shorter windows, but never the wrong
        // rule on `ready`.
        for direction in [Direction::BuyXmr, Direction::SellXmr] {
            let i = TakerIntent { require_mobile_window: false, ..intent(direction) };
            let req = asked(&i, if direction == Direction::BuyXmr { 0 } else { 1 });
            let p = Profile::new(10, Mobility::default(), &Margins::default());
            let mut q = Quote { t0_delay: p.t0_delay, t1_delay: p.t1_delay, ..quote_for(&i, &req) };
            check_quote(&q, &i, &req).unwrap();
            q.ready_required ^= true;
            assert!(check_quote(&q, &i, &req).is_err(), "{direction:?}");
        }
    }

    /// CLI-13: a refusal survives added context; an internal error, such as
    /// one naming an RPC endpoint and its key, is never shown to the taker.
    #[test]
    fn only_refusals_reach_the_taker() {
        let refused = anyhow::anyhow!("rpc https://key@example.invalid failed").context(Refusal("no funds now".into()));
        assert_eq!(refused.downcast_ref::<Refusal>().map(|r| r.0.as_str()), Some("no funds now"));
        let nested = anyhow::Error::from(Refusal("unknown quote".into())).context("while negotiating");
        assert_eq!(nested.downcast_ref::<Refusal>().map(|r| r.0.as_str()), Some("unknown quote"));
        let internal = anyhow::anyhow!("rpc https://key@example.invalid failed");
        assert!(internal.downcast_ref::<Refusal>().is_none());
    }

    #[test]
    fn roles_follow_direction() {
        assert_eq!(role_of(Direction::BuyXmr, false), Role::Alice);
        assert_eq!(role_of(Direction::BuyXmr, true), Role::Bob);
        assert_eq!(role_of(Direction::SellXmr, false), Role::Bob);
        assert_eq!(role_of(Direction::SellXmr, true), Role::Alice);
    }
}
