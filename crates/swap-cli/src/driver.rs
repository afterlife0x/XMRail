//! Executes the decision tables of `swap-core` against real chains.
//!
//! The loop is: observe (Solana clock + escrow at finalized commitment,
//! joint Monero wallet) → `absorb` → `decide` → perform one action →
//! persist. Every action is idempotent or guarded by persisted progress, so
//! the loop can be killed and resumed at any point.

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use solana_commitment_config::CommitmentConfig;
use swap_core::{
    alice::{self, AliceAction, AliceState},
    bob::{self, BobAction, BobState, PreparedXmr},
    escrow::{EscrowPhase, EscrowView},
    machine::{Observation, Outcome, Reveal, SweepKeys},
    monero::{format_xmr, Address},
    policy::{
        confirmations_under_alert, fork_guard, gas_top_up_needed, height_since, lock_deadline, xmr_lock_deadline,
        Margins, FEE_RELAY_MARGIN, MAX_QUOTE_VALIDITY, SAFE_FEE_CONFIRMATIONS,
    },
    setup::JointKeys,
    terms::{Asset, SwapTerms},
    xmr::{payment_step, sweep_step, Payment, PaymentStep, SweepStep},
    xmr_tx::SignedTx,
};
use swap_monero::{
    attest::{attested_confirmations, deepest_recent_reorg, known_to_any, send_signed, DaemonRpc, Submitted},
    JointWallet, MoneroBackend, PreparedTx, Relayed, SweepError, TransferState, WalletRpc, WalletSecret,
};
use swap_solana::{
    account::EscrowAccount,
    fault::crash_point,
    program::{associated_token_address, lock_with_top_up, Instruction, LockParams},
    rpc::{SolanaRpc, SubmitError, SubmitOpts},
    signer::TxSigner,
    to_pubkey, Signature,
};
use tracing::{debug, error, info, warn};

use crate::{
    ledger::Ledger,
    maker::ops::{outcome_label, Ops, Standing},
    negotiate::{self, FeeAddresses, Handover, Taken},
    store::{Store, SwapRecord},
    wire::Conn,
};

pub struct Env {
    pub sol: SolanaRpc,
    pub xmr: WalletRpc,
    /// Our Solana address, and whoever signs for it.
    pub signer: Box<dyn TxSigner>,
    pub store: Store,
    pub margins: Margins,
    pub poll: Duration,
    /// Monero hard-fork height for the §13 guard, if not in `SCHEDULED_FORKS`.
    pub fork_height: Option<u64>,
    /// A maker's commitments: updated after every persisted step.
    pub ledger: Option<Arc<Ledger>>,
    /// What happens here, counted for a maker's operator.
    pub ops: Ops,
    /// Independent daemons that attest the counterparty's XMR lock (L6).
    pub attesters: Vec<DaemonRpc>,
    /// Swaps driven right now by this process (R9).
    pub active: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
    /// Held from choosing outputs of our wallet until they are set aside or
    /// spent, so that no two swaps ever pick the same ones.
    pub spending: tokio::sync::Mutex<()>,
    /// What the escrow program must be before funds are committed (ONC-6).
    pub program_policy: ProgramPolicy,
    /// A maker's upfront fee subaddresses, every swap on record included.
    pub fee_addresses: std::sync::Mutex<FeeAddresses>,
}

/// Requirements on the escrow program (ONC-6, I8, T15).
#[derive(Clone, Debug, Default)]
pub struct ProgramPolicy {
    /// The audited build's executable hash, if pinned.
    pub expected_hash: Option<[u8; 32]>,
    /// Accept a program whose upgrade authority is not revoked.
    pub allow_upgradeable: bool,
}

/// Checks run right before funds are committed (Alice's lock, Bob's XMR
/// lock), also for swaps resumed after a restart: the escrow program meets
/// the policy (ONC-6), and the swap cannot straddle a Monero hard fork
/// configured or scheduled since it was negotiated (§13).
///
/// `seen` is a height read while negotiating, and how long ago: a buyer whose
/// maker waits for its lock uses it rather than wait for a slow node (CLI-30).
async fn pre_commit(env: &Env, terms: &SwapTerms, now: i64, seen: Option<(u64, Duration)>) -> Result<()> {
    check_program(&env.sol, &env.program_policy).await?;
    let height = match seen {
        Some((height, ago)) => height_since(height, ago.as_secs()),
        None => tokio::time::timeout(MONERO_TIMEOUT, env.xmr.height())
            .await
            .map_err(|_| anyhow!("Monero height timed out"))??,
    };
    fork_guard(terms, now, height, env.fork_height)?;
    Ok(())
}

/// B4: Bob locks XMR only if he can pay for `claim`, and for creating his
/// token account in `settle` when he has none (§8.1). Otherwise his XMR
/// would wait for Alice's refund while he could not claim the SOL.
async fn ensure_can_claim(env: &Env, terms: &SwapTerms) -> Result<()> {
    let me = to_pubkey(&terms.bob_sol);
    let balance = env.sol.balance(&me).await?;
    let needs_token_account = match &terms.asset {
        Asset::Native => false,
        Asset::Token { mint, token_program } => {
            env.sol.balance(&associated_token_address(&me, &to_pubkey(mint), &to_pubkey(token_program))).await? == 0
        }
    };
    let missing = gas_top_up_needed(terms.chain, balance, needs_token_account);
    if missing > 0 {
        bail!("our SOL balance ({balance} lamports) cannot pay for the claim; about {missing} more lamports needed");
    }
    Ok(())
}

/// Fails unless the deployed escrow program meets `policy`. Checked at
/// startup and again right before funds are committed: while a program can
/// be upgraded, its authority could replace the code and take every escrow.
pub async fn check_program(sol: &SolanaRpc, policy: &ProgramPolicy) -> Result<()> {
    let status = sol.program_status().await.context("reading the escrow program")?;
    if let Some(expected) = policy.expected_hash {
        if status.executable_hash != expected {
            bail!(
                "the deployed escrow program ({}) is not the expected build ({})",
                hex::encode(status.executable_hash),
                hex::encode(expected)
            );
        }
    }
    match status.upgrade_authority {
        None => Ok(()),
        Some(authority) if policy.allow_upgradeable => {
            debug!(%authority, "escrow program is still upgradeable");
            Ok(())
        }
        Some(authority) => bail!(
            "the escrow program can still be upgraded by {authority}; refusing to commit funds \
             (--allow-upgradeable-program to accept)"
        ),
    }
}

/// Marks a swap as driven; released on drop, whatever way the driver ends.
struct Driving<'a> {
    env: &'a Env,
    id: [u8; 32],
}

impl Drop for Driving<'_> {
    fn drop(&mut self) {
        crate::lock(&self.env.active).remove(&self.id);
    }
}

impl Env {
    /// Whether this process is driving `id` right now.
    pub fn is_driving(&self, id: &[u8; 32]) -> bool {
        crate::lock(&self.active).contains(id)
    }
}

/// `own_spend`: our secret share, from which the wallet files' passwords
/// are derived (CRY-7).
fn joint_wallet(
    swap_id: &[u8; 32],
    terms: &SwapTerms,
    joint: &JointKeys,
    role: &str,
    own_spend: &swap_core::keys::SecretKey,
) -> JointWallet {
    let label = format!("swap-{}-{role}", &hex::encode(swap_id)[..16]);
    JointWallet {
        secret: WalletSecret::derive(own_spend, &label),
        label,
        address: joint.address(terms.monero_network),
        view: joint.view.clone(),
        restore_height: terms.xmr_restore_height,
    }
}

/// The escrow can only be created between negotiation and `expires_at`.
pub fn escrow_earliest(terms: &SwapTerms) -> i64 {
    terms.expires_at - MAX_QUOTE_VALIDITY
}

/// `fee_address`: Alice's upfront fee subaddress, read until the escrow
/// exists (the fee only gates `lock`). `attest`: Alice counts a joint
/// output's confirmations only as far as every attester agrees (L6).
async fn observe(
    env: &Env,
    swap_id: &[u8; 32],
    terms: &SwapTerms,
    wallet: &JointWallet,
    fee_address: Option<&swap_core::monero::Address>,
    attest: bool,
    with_monero: bool,
) -> Result<Observation> {
    let now = env.sol.now().await?;
    let depositor = to_pubkey(&terms.alice_sol);
    // A closed swap leaves a record with its reveal at the same address
    // (§6.5), so no history lookup is needed.
    let (escrow, closed_reveal) = match env.sol.fetch_escrow(&depositor, swap_id, CommitmentConfig::finalized()).await?
    {
        Some(EscrowAccount::Open(view)) => (Some(*view), None),
        Some(EscrowAccount::Closed(c)) => (None, Some(Reveal { phase: c.phase, secret: c.secret, at: c.revealed_at })),
        None => (None, None),
    };
    // The Monero side never blocks the Solana side: a node that is down or
    // slow yields an observation marked unavailable, on which the decision
    // tables refuse every conclusion that rests on Monero. Not asked at all, it
    // is unavailable too.
    if !with_monero {
        return Ok(Observation {
            now,
            escrow,
            xmr_outputs: vec![],
            closed_reveal,
            fee_outputs: vec![],
            xmr_unavailable: true,
        });
    }
    let monero = tokio::time::timeout(MONERO_TIMEOUT, async {
        let mut outputs = env.xmr.joint_outputs(wallet).await?;
        if attest && !env.attesters.is_empty() {
            // After a recent deep reorg, wait for more blocks than the terms'
            // N (T7): every count is lowered by the extra depth required.
            let n = terms.xmr_confirmations;
            let required = confirmations_under_alert(n, deepest_recent_reorg(&env.attesters).await);
            let extra = required.saturating_sub(u64::from(n));
            if extra > 0 {
                debug!(required, "recent Monero reorg: waiting for more confirmations than the terms' {n}");
            }
            for o in outputs.iter_mut().filter(|o| o.confirmations > 0) {
                o.confirmations = match attested_confirmations(&env.attesters, wallet, o).await {
                    Ok(c) => c.min(o.confirmations).saturating_sub(extra),
                    Err(e) => {
                        warn!(txid = %o.txid, "XMR output not attested, counted as unconfirmed: {e:#}");
                        0
                    }
                };
            }
        }
        let fees = match (fee_address, &escrow, &closed_reveal) {
            (Some(a), None, None) => env.xmr.received_at(a).await?,
            _ => vec![],
        };
        anyhow::Ok((outputs, fees))
    })
    .await;
    let (xmr_outputs, fee_outputs, xmr_unavailable) = match monero {
        Ok(Ok((outputs, fees))) => (outputs, fees, false),
        Ok(Err(e)) => {
            warn!("Monero unavailable: {e:#}");
            (vec![], vec![], true)
        }
        Err(_) => {
            warn!("Monero did not answer within {MONERO_TIMEOUT:?}");
            (vec![], vec![], true)
        }
    };
    Ok(Observation { now, escrow, xmr_outputs, closed_reveal, fee_outputs, xmr_unavailable })
}

/// Tells the user, and writes the fraud proof if the maker committed (§15).
async fn report_fraud(env: &Env, s: &AliceState) {
    error!("the counterparty claimed the escrow without delivering the agreed XMR");
    if s.commitment.is_none() {
        warn!("no maker commitment was recorded for this swap: no fraud proof can be built");
        return;
    }
    match crate::fraud::export(&env.sol, &env.store, s).await {
        Ok(path) => {
            error!(
                "fraud proof written to {}; anyone can check it with `xmr-sol-swap verify-proof {}`",
                path.display(),
                path.display()
            );
            warn!("{}", crate::fraud::PRIVACY_NOTICE);
        }
        Err(e) => error!("could not build the fraud proof yet: {e:#}; run `xmr-sol-swap fraud-proof <swap id>` later"),
    }
}

/// Sleeps until `until` (on-chain time) or one poll interval, whichever is first.
async fn wait(env: &Env, now: i64, until: Option<i64>) {
    let secs = until.map_or(env.poll.as_secs(), |u| u.saturating_sub(now).clamp(1, env.poll.as_secs() as i64) as u64);
    tokio::time::sleep(Duration::from_secs(secs).min(env.poll)).await;
}

fn settle_ix(env: &Env, terms: &SwapTerms, e: &EscrowView) -> Instruction {
    let swap = to_pubkey(&e.address);
    let beneficiary = match e.phase {
        EscrowPhase::Claimed => to_pubkey(&e.recipient),
        _ => to_pubkey(&e.depositor),
    };
    match &terms.asset {
        Asset::Native => env.sol.escrow.settle_native(&swap, &beneficiary),
        Asset::Token { mint, token_program } => env.sol.escrow.settle_token(
            &env.signer.pubkey(),
            &swap,
            &to_pubkey(mint),
            &to_pubkey(token_program),
            &beneficiary,
            &to_pubkey(&e.depositor),
        ),
    }
}

/// How long one Monero observation may take before the Solana side goes on
/// without it.
const MONERO_TIMEOUT: Duration = Duration::from_secs(90);

/// What became of one submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Landed {
    /// Finalized.
    Yes,
    /// Provably never landed and never will (or landed and failed, which
    /// changes no escrow state).
    No,
    /// The RPC failed after broadcasting: it may still land. Only the chain,
    /// observed again, can tell.
    Unknown,
}

/// Submits and waits for finality. Never fails: every error leads back to a
/// fresh observation, which is the only source of truth (a long-running
/// maker must not drop a swap on a transient RPC error).
async fn submit(env: &Env, what: &'static str, ixs: &[Instruction], opts: SubmitOpts) -> Landed {
    crash_point(|| format!("submit-{what}"));
    let result = env.sol.submit_with(ixs, &*env.signer, &opts).await;
    crash_point(|| format!("submitted-{what}"));
    settled(env, what, result).await
}

/// A buyer's lock: signed, handed to the maker, and sent once the maker says
/// that its XMR is set aside. If it does not say so, nothing is sent from
/// here; but it holds the transaction, so we watch until that has expired.
async fn lock_through(env: &Env, mut conn: Conn, ixs: &[Instruction], opts: SubmitOpts) -> Landed {
    crash_point(|| "submit-lock".into());
    let signed = match env.sol.sign(ixs, &*env.signer, &opts, 0).await {
        Ok(s) => s,
        Err(e) => return settled(env, "lock", Err(e)).await,
    };
    let accepted = negotiate::hand_in(&mut conn, &signed.tx).await;
    crash_point(|| "handed-in-lock".into());
    match &accepted {
        Ok(()) => info!("the maker set its XMR aside and sends our lock"),
        Err(e) => warn!(
            "the maker did not take our lock: {e:#}. It is not sent; for a minute or two we watch that the maker \
             does not send it either"
        ),
    }
    let result = env.sol.follow(&signed, accepted.is_ok()).await;
    crash_point(|| "submitted-lock".into());
    settled(env, "lock", result).await
}

/// Counts and reports what became of a submission.
async fn settled(env: &Env, what: &'static str, result: Result<Signature, SubmitError>) -> Landed {
    let label = match &result {
        Ok(_) => "landed",
        Err(SubmitError::Failed(_)) => "failed",
        Err(SubmitError::NotSent(_)) => "not_sent",
        Err(e) if e.provably_not_landed() => "expired",
        Err(_) => "unknown",
    };
    env.ops.transaction(what, label);
    match result {
        Ok(sig) => {
            info!(%sig, "{what} finalized");
            Landed::Yes
        }
        Err(SubmitError::Failed(e)) => {
            // Usually benign: our finalized view lags the confirmed state the
            // preflight runs against (e.g. the peer already settled).
            warn!("{what} failed on-chain: {}; re-evaluating after the next poll", program_error(&e));
            tokio::time::sleep(env.poll).await;
            Landed::No
        }
        Err(e @ SubmitError::NotSent(_)) => {
            warn!("{what}: {}; re-evaluating after the next poll", program_error(&e.to_string()));
            tokio::time::sleep(env.poll).await;
            Landed::No
        }
        Err(e) if e.provably_not_landed() => {
            warn!("{what}: {e}; re-evaluating");
            Landed::No
        }
        Err(e) => {
            warn!("{what}: {e:#}; outcome unknown, re-evaluating from the chain");
            tokio::time::sleep(env.poll).await;
            Landed::Unknown
        }
    }
}

/// Saves the record. A failure is logged, never fatal: a step that needed
/// the write (write-ahead, R2) is skipped, and everything else is re-derived
/// from the chain on the next observation.
async fn persist(env: &Env, record: SwapRecord) -> bool {
    if let Some(ledger) = &env.ledger {
        ledger.update(&record);
    }
    match env.store.save(&record) {
        Ok(()) => true,
        Err(e) => {
            env.ops.persist_failed();
            error!("ATTENTION: cannot save the swap state: {e:#}");
            false
        }
    }
}

/// Extracts the Anchor error message from a preflight failure, if present.
fn program_error(e: &str) -> &str {
    e.split("Error Message: ").nth(1).and_then(|m| m.split('.').next()).unwrap_or_else(|| e.lines().next().unwrap_or(e))
}

/// Result of one sweep pass.
enum SweepPass {
    /// Final: the value for `xmr_swept`.
    Final(String),
    Pending,
    /// The joint wallet never received anything.
    Empty,
}

/// The swap's payout subaddress, created and saved on first use: each swap
/// pays a subaddress of its own, so payouts are not linked by address
/// (PRIV-12). `None` if it could not be created or saved yet.
async fn payout_address(env: &Env, current: Option<&Address>) -> Option<Address> {
    if let Some(a) = current {
        return Some(*a);
    }
    match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.fresh_subaddress("xmr-sol-swap payout")).await {
        Ok(Ok(a)) => Some(a),
        Ok(Err(e)) => {
            warn!("cannot create a payout subaddress: {e:#}; retrying");
            None
        }
        Err(_) => {
            warn!("creating a payout subaddress timed out; retrying");
            None
        }
    }
}

/// After so many failures in a row, over so long, a payment from the joint
/// output is left undone: the XMR must not stay in the joint wallet for its
/// sake. Long enough to outlast a node that restarts.
const PAYMENT_ATTEMPTS: u32 = 20;
const PAYMENT_PATIENCE: Duration = Duration::from_secs(600);

/// Failures in a row.
#[derive(Debug, Default)]
struct Failures(Option<(tokio::time::Instant, u32)>);

impl Failures {
    /// Counts one more; whether they are too many by now.
    fn another(&mut self) -> bool {
        let (since, times) = self.0.get_or_insert((tokio::time::Instant::now(), 0));
        *times += 1;
        *times >= PAYMENT_ATTEMPTS && since.elapsed() >= PAYMENT_PATIENCE
    }
}

/// Pays from the joint output what the user asked for when they bought (§7.2).
/// As with Bob's lock (R2), one transaction is signed and saved, and only that
/// one is ever sent. A sweep spends the same outputs, so giving up can never
/// pay twice either. Returns whether the sweep must wait for another round.
async fn pay_from_joint(
    env: &Env,
    s: &mut AliceState,
    wallet: &JointWallet,
    keys: &SweepKeys,
    rest: &Address,
    failures: &mut Failures,
) -> bool {
    let Some(p) = s.progress.payment.clone().filter(|p| !p.given_up || p.prepared.is_some()) else { return false };
    let late = |_| anyhow!("the wallet did not answer in time");
    let funds = match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.joint_funds(wallet, keys)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            warn!("cannot read the joint wallet: {e:#}; retrying");
            return true;
        }
        Err(_) => return true,
    };
    let mut give_up = None;
    let mut failed = |what: &str, e: anyhow::Error| {
        warn!("payment from the joint output: {what}: {e:#}");
        failures.another().then(|| format!("{what} keeps failing"))
    };
    match payment_step(&p, &funds) {
        PaymentStep::Sweep => return false,
        PaymentStep::Wait(reason) => debug!("{reason}"),
        PaymentStep::GiveUp(why) => give_up = Some(why.to_string()),
        PaymentStep::MadeAfterAll => {
            warn!("ATTENTION: {} XMR were paid after all: do not pay them again", format_xmr(p.amount));
            s.progress.payment = Some(Payment { given_up: false, ..p });
            persist(env, SwapRecord::Alice(s.clone())).await;
        }
        PaymentStep::Build => {
            let signing = env.xmr.prepare_joint_payment(wallet, keys, &p.to, p.amount, rest);
            match tokio::time::timeout(MONERO_TIMEOUT, signing).await.map_err(late).and_then(|r| r) {
                Ok(tx) => {
                    s.progress.payment = Some(Payment { prepared: Some(prepared_xmr(tx)), ..p.clone() });
                    if !persist(env, SwapRecord::Alice(s.clone())).await {
                        s.progress.payment = Some(p); // never sent, so another may be signed
                    }
                }
                Err(e) => give_up = failed("signing it", e),
            }
        }
        PaymentStep::Relay => {
            let Some(tx) = p.prepared.map(prepared_tx) else { return true };
            let sending = env.xmr.relay_joint(wallet, keys, &tx);
            match tokio::time::timeout(MONERO_TIMEOUT, sending).await.map_err(late).and_then(|r| r) {
                Ok(Relayed::Accepted) => {
                    crash_point(|| "payment-relayed".into());
                    *failures = Failures::default();
                    info!(txid = %tx.txid, fee = tx.fee, "paid {} XMR from the joint output; the rest is on its way to your wallet", format_xmr(p.amount));
                }
                Ok(Relayed::Conflict) => give_up = Some("the joint XMR was spent otherwise".into()),
                Err(e) => give_up = failed(&format!("sending it (transaction {})", tx.txid), e),
            }
        }
    }
    if let (Some(why), Some(p)) = (give_up, &mut s.progress.payment) {
        let amount = format_xmr(p.amount);
        error!("ATTENTION: {amount} XMR were NOT paid: {why}. They go to your own wallet");
        if p.prepared.is_some() {
            error!("ATTENTION: do not pay them in another way until this swap ends: the transaction signed may still arrive");
        }
        p.given_up = true;
        persist(env, SwapRecord::Alice(s.clone())).await;
    }
    true
}

/// One sweep pass (§7.2, RACE-9). Decides from the joint wallet's real
/// state: sweeps what is spendable, then waits until every spend is
/// `SWEEP_CONFIRMATIONS` deep and nothing worth sweeping is left.
async fn sweep_pass(
    env: &Env,
    swap_id: &[u8; 32],
    wallet: &JointWallet,
    keys: &SweepKeys,
    dest: &Address,
) -> SweepPass {
    let funds = match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.joint_funds(wallet, keys)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            warn!("cannot read the joint wallet: {e:#}; retrying");
            return SweepPass::Pending;
        }
        Err(_) => {
            warn!("joint wallet read timed out; retrying");
            return SweepPass::Pending;
        }
    };
    if funds.received == 0 {
        return SweepPass::Empty;
    }
    match sweep_step(&funds) {
        SweepStep::Sweep => match env.xmr.sweep(wallet, keys, dest).await.inspect(|_| crash_point(|| "swept".into())) {
            Ok(txids) => info!(?txids, "joint XMR swept; waiting for confirmations"),
            Err(SweepError::NotYetSpendable) => info!("joint output not spendable yet (Monero 10-block rule)"),
            Err(SweepError::Other(e)) => warn!("sweep failed: {e:#}; retrying"),
        },
        SweepStep::Wait(reason) => {
            // Mined and nothing left: the wallet's own balance has it now.
            if let (Some(ledger), 0) = (&env.ledger, funds.unlocked + funds.locked) {
                if funds.spends.iter().any(|(_, confirmations)| *confirmations > 0) {
                    ledger.arrived(swap_id);
                }
            }
            debug!("{reason}")
        }
        SweepStep::Done => {
            if funds.unlocked + funds.locked > 0 {
                info!(left = funds.unlocked + funds.locked, "joint wallet holds only dust; left alone");
            }
            info!("joint XMR sweep is final");
            return SweepPass::Final(
                funds.spends.last().map_or_else(|| "nothing-to-sweep".into(), |(txid, _)| txid.clone()),
            );
        }
    }
    SweepPass::Pending
}

/// Signs the XMR lock before the upfront fee is paid and has the wallet set
/// its inputs aside (coin control, §8.1), so that the lock can go out while
/// the fee's change is still locked. Every step is idempotent: a failure or a
/// crash leads back here, and no fee is paid until it is done.
async fn set_lock_aside(env: &Env, s: &mut BobState, to: Address, amount: u64) -> Result<()> {
    let _spending = env.spending.lock().await;
    if s.progress.xmr_lock_prepared.is_none() {
        let p = tokio::time::timeout(MONERO_TIMEOUT, env.xmr.prepare_send(&[(to, amount)]))
            .await
            .context("the wallet did not answer in time")??;
        ensure!(!p.inputs.is_empty(), "the wallet does not name the outputs it spends");
        // Recorded before anything is frozen, so that a crash never leaves
        // outputs frozen that nobody remembers.
        s.progress.reserved_inputs = p.inputs.clone();
        s.progress.xmr_lock_prepared = Some(prepared_xmr(p));
        if !persist(env, SwapRecord::Bob(s.clone())).await {
            s.progress.reserved_inputs.clear();
            s.progress.xmr_lock_prepared = None;
            bail!("the swap state could not be saved");
        }
    }
    tokio::time::timeout(MONERO_TIMEOUT, env.xmr.set_aside(&s.progress.reserved_inputs))
        .await
        .context("the wallet did not answer in time")??;
    crash_point(|| "set-aside".into());
    s.progress.lock_set_aside = true;
    persist(env, SwapRecord::Bob(s.clone())).await;
    info!("XMR lock signed and its outputs set aside");
    Ok(())
}

/// Gives the wallet back the outputs set aside for the XMR lock: they are
/// spent by it, or the swap no longer needs them.
async fn release_inputs(env: &Env, s: &mut BobState) {
    if s.progress.reserved_inputs.is_empty() {
        return;
    }
    let released = tokio::time::timeout(MONERO_TIMEOUT, env.xmr.release(&s.progress.reserved_inputs))
        .await
        .map_err(|_| anyhow!("the wallet did not answer in time"))
        .and_then(|r| r);
    match released {
        Ok(()) => {
            crash_point(|| "released".into());
            s.progress.reserved_inputs.clear();
            s.progress.lock_set_aside = false;
            persist(env, SwapRecord::Bob(s.clone())).await;
        }
        Err(e) => warn!("outputs set aside for the XMR lock are still frozen in the wallet: {e:#}; `resume` retries"),
    }
}

fn prepared_xmr(p: PreparedTx) -> PreparedXmr {
    PreparedXmr { txid: p.txid, fee: p.fee, metadata: p.metadata, inputs: p.inputs }
}

fn prepared_tx(p: PreparedXmr) -> PreparedTx {
    PreparedTx { txid: p.txid, fee: p.fee, metadata: p.metadata, inputs: p.inputs, blob: String::new() }
}

/// Bob gave up waiting for the escrow after paying the upfront fee (B2).
async fn report_kept_fee(env: &Env, txid: &str) {
    match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.transfer_state(txid)).await {
        Ok(Ok(TransferState::Mined)) => error!(
            fee_txid = %txid,
            "ATTENTION: the maker took the upfront fee and never locked (T27). This swap record holds its signed \
             terms and setup acknowledgement; `get_tx_proof` on the fee transaction proves the payment"
        ),
        Ok(Ok(TransferState::Failed | TransferState::Unknown)) => {
            info!(fee_txid = %txid, "the upfront fee was never mined: nothing was paid")
        }
        Ok(Ok(TransferState::Pending)) => {
            warn!(fee_txid = %txid, "the upfront fee is still unconfirmed past the maker's lock deadline")
        }
        Ok(Err(e)) => warn!(fee_txid = %txid, "cannot check the upfront fee: {e:#}"),
        Err(_) => warn!(fee_txid = %txid, "cannot check the upfront fee: the wallet did not answer in time"),
    }
}

/// Relays the prepared upfront fee, unless the clock, re-read now, says it
/// is past the relay deadline (PRO-15): a late fee would pay for a swap
/// Alice has already given up.
async fn relay_fee(env: &Env, s: &mut BobState) {
    let Some(tx) = s.progress.fee_prepared.clone().map(prepared_tx) else { return };
    match env.sol.now().await {
        Ok(now) if now < s.terms.expires_at - FEE_RELAY_MARGIN => {}
        Ok(_) => {
            // Too late: decide() turns to ReconcileFee { may_relay: false }.
            tokio::time::sleep(env.poll).await;
            return;
        }
        Err(e) => {
            warn!("cannot re-read the clock before relaying the fee: {e:#}");
            tokio::time::sleep(env.poll).await;
            return;
        }
    }
    match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.relay(&tx)).await {
        Ok(Ok(Relayed::Accepted)) => {
            crash_point(|| "fee-relayed".into());
            info!(txid = %tx.txid, fee = tx.fee, "upfront fee relayed; waiting for the maker's escrow");
            s.progress.fee_txid = Some(tx.txid);
            persist(env, SwapRecord::Bob(s.clone())).await;
        }
        Ok(Ok(Relayed::Conflict)) => {
            // As for the lock below: never another one in its place.
            warn!(txid = %tx.txid, "the wallet says that the inputs of the upfront fee were spent; no other is signed");
            tokio::time::sleep(env.poll).await;
        }
        Ok(Err(e)) => {
            warn!("upfront fee relay: {e:#}; retrying the same transaction");
            tokio::time::sleep(env.poll).await;
        }
        Err(_) => warn!("upfront fee relay: the wallet did not answer in time; retrying the same transaction"),
    }
    // The maker sends it too.
    if s.progress.fee_txid.is_none() && !env.attesters.is_empty() {
        let txid = s.progress.fee_prepared.as_ref().map(|p| p.txid.clone()).unwrap_or_default();
        if let Ok(Ok(true)) = tokio::time::timeout(MONERO_TIMEOUT, known_to_any(&env.attesters, &txid)).await {
            info!(%txid, "the upfront fee is on its way");
            s.progress.fee_txid = Some(txid);
            persist(env, SwapRecord::Bob(s.clone())).await;
        }
    }
}

/// Sends the upfront fee that a seller handed in (§8.1).
async fn send_fee(env: &Env, s: &mut AliceState, transaction: &str) {
    match send_signed(&env.attesters, transaction).await {
        Ok(Submitted::Accepted) => {}
        Ok(Submitted::Refused(why)) => {
            info!("the Monero node refuses the seller's upfront fee ({why}): the swap ends");
            s.progress.fee_refused = true;
            persist(env, SwapRecord::Alice(s.clone())).await;
            return;
        }
        Err(e) => warn!("sending the seller's upfront fee: {e:#}"),
    }
    tokio::time::sleep(env.poll).await;
}

/// Relays Bob's prepared XMR lock and records the outcome.
async fn relay_lock(env: &Env, s: &mut BobState) {
    let Some(tx) = s.progress.xmr_lock_prepared.clone().map(prepared_tx) else { return };
    match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.relay(&tx)).await {
        Ok(Ok(Relayed::Accepted)) => {
            crash_point(|| "lock-relayed".into());
            info!(txid = %tx.txid, fee = tx.fee, "XMR lock relayed");
            s.progress.xmr_lock_txid = Some(tx.txid);
            persist(env, SwapRecord::Bob(s.clone())).await;
            // Spent now; and spendable again if the lock is ever dropped.
            release_inputs(env, s).await;
        }
        Ok(Ok(Relayed::Conflict)) => {
            // That is the word of the wallet's node. One that lies could keep
            // this transaction, have a second one signed from other outputs,
            // and send both to the joint address. So a swap signs one lock
            // (R2): this one is sent until the deadline and looked for until
            // long after the refund, and the buyer's client calls the swap off.
            warn!(
                txid = %tx.txid,
                "the wallet says that the inputs of the XMR lock were spent; no other is signed, and the swap ends \
                 with a refund unless this one goes through"
            );
            tokio::time::sleep(env.poll).await;
        }
        Ok(Err(e)) => {
            warn!("XMR lock relay: {e:#}; retrying the same transaction");
            tokio::time::sleep(env.poll).await;
        }
        Err(_) => warn!("XMR lock relay: the wallet did not answer in time; retrying the same transaction"),
    }
}

/// Bob's XMR lock, if his wallet or any independent node knows that it went
/// out. An error means that nobody can tell.
async fn relayed_lock(env: &Env, s: &BobState, joint: &Address) -> Result<Option<String>> {
    let Some(p) = &s.progress.xmr_lock_prepared else {
        return env.xmr.find_sent(joint, s.terms.xmr_amount).await;
    };
    let state = tokio::time::timeout(MONERO_TIMEOUT, env.xmr.transfer_state(&p.txid))
        .await
        .context("the wallet did not answer in time")??;
    if matches!(state, TransferState::Pending | TransferState::Mined) {
        return Ok(Some(p.txid.clone()));
    }
    Ok(known_to_any(&env.attesters, &p.txid).await?.then(|| p.txid.clone()))
}

/// Signs the XMR lock of a swap under negotiation and sets its outputs aside,
/// before a maker selling XMR commits to it: what it promises is then in its
/// wallet, spendable, and no other swap can take it. On failure the swap is
/// recorded as aborted and the outputs are free again.
pub(crate) async fn earmark_lock(env: &Env, s: &mut BobState, joint: Address) -> Result<()> {
    let amount = s.terms.xmr_amount;
    let result = set_lock_aside(env, s, joint, amount).await;
    if result.is_err() {
        drop_earmark(env, s).await;
    }
    result
}

/// Signs the upfront fee of a seller and saves it, for the maker to send
/// (§8.1). A fast fee leaves its change locked when the maker locks: then the
/// XMR lock is signed first, from other outputs. If anything fails the swap is
/// over, and nothing has left this device.
pub(crate) async fn sign_fee(env: &Env, s: &mut BobState, joint: Address) -> Result<Vec<u8>> {
    let result = try_sign_fee(env, s, joint).await;
    if result.is_err() {
        drop_earmark(env, s).await;
    }
    result
}

async fn try_sign_fee(env: &Env, s: &mut BobState, joint: Address) -> Result<Vec<u8>> {
    let to = s.terms.upfront_fee_address.context("upfront fee without an address")?;
    let (fee, amount) = (s.terms.upfront_fee_xmr, s.terms.xmr_amount);
    if s.terms.upfront_fee_confirmations < SAFE_FEE_CONFIRMATIONS {
        set_lock_aside(env, s, joint, amount).await.context("setting the XMR lock aside")?;
    }
    let _spending = env.spending.lock().await;
    let p = tokio::time::timeout(MONERO_TIMEOUT, env.xmr.prepare_send(&[(to, fee)]))
        .await
        .context("the wallet did not answer in time")?
        .context("signing the upfront fee")?;
    let tx = hex::decode(&p.blob).context("the wallet returned no transaction for the upfront fee")?;
    let read = SignedTx::parse(&tx)?;
    ensure!(read.txid == p.txid, "the wallet returned another transaction than the upfront fee it signed");
    // Saved before it leaves this device (R2).
    s.progress.fee_prepared = Some(prepared_xmr(p));
    if !persist(env, SwapRecord::Bob(s.clone())).await {
        s.progress.fee_prepared = None;
        bail!("the swap state could not be saved");
    }
    let now = env.sol.now().await?;
    ensure!(now < s.terms.expires_at - FEE_RELAY_MARGIN, "the quote expired while the upfront fee was being signed");
    crash_point(|| "fee-signed".into());
    Ok(tx)
}

/// Ends a swap of ours as Bob in which nothing was sent: frees the outputs set
/// aside for the XMR lock.
pub(crate) async fn drop_earmark(env: &Env, s: &mut BobState) {
    release_inputs(env, s).await;
    s.progress.outcome = Some(Outcome::Aborted);
    persist(env, SwapRecord::Bob(s.clone())).await;
}

/// How close to `t0` a maker that locked SOL has long refunded, if the XMR did
/// not come: the decision table does it `Margins::refund` before.
const REFUND_OVERDUE: i64 = 300;
/// How long before the end of its time to claim a party has long claimed.
const CLAIM_OVERDUE: i64 = 1_800;

/// Notes where a swap stands, and by when we must have acted.
fn note(env: &Env, role: &'static str, swap_id: [u8; 32], ready_required: bool, obs: &Observation) {
    let phase = match (&obs.escrow, &obs.closed_reveal) {
        (Some(e), _) => e.phase,
        (None, Some(r)) => r.phase,
        (None, None) => {
            env.ops.standing(swap_id, Standing { role, phase: "agreed", due: None });
            return;
        }
    };
    let name = match phase {
        EscrowPhase::Locked => "locked",
        EscrowPhase::Ready => "ready",
        EscrowPhase::Claimed => "claimed",
        EscrowPhase::Refunded => "refunded",
    };
    let due = obs.escrow.as_ref().and_then(|e| match (role, phase) {
        ("alice", EscrowPhase::Locked) if !ready_required => Some(e.t0 - REFUND_OVERDUE),
        ("bob", EscrowPhase::Ready) => Some(e.t1 - env.margins.claim - CLAIM_OVERDUE),
        ("bob", EscrowPhase::Locked) if !ready_required && obs.now >= e.t0 => {
            Some(e.t1 - env.margins.claim - CLAIM_OVERDUE)
        }
        _ => None,
    });
    env.ops.standing(swap_id, Standing { role, phase: name, due });
}

/// `maker` is what a buyer needs to hand its lock to the maker (§8.5, C4): the
/// connection on which it agreed the terms, and the Monero height they were
/// checked against.
pub async fn run_alice(env: &Env, mut s: AliceState, mut maker: Option<Handover>) -> Result<Outcome> {
    let peer = s.peer.clone().context("swap has no peer keys")?;
    let joint = JointKeys::combine(&s.keys, &peer)?;
    let swap_id = s.swap_id();
    let wallet = joint_wallet(&swap_id, &s.terms, &joint, "alice", &s.keys.spend);
    // Logs never pair the public swap id with the joint address (PRIV-7).
    info!(swap = %hex::encode(swap_id), "running as Alice (SOL seller)");
    debug!(joint = %wallet.address, "joint Monero address");
    let mut last_reason = "";
    let mut payment_failures = Failures::default();
    loop {
        // While the maker waits for our lock (M8), nothing decided rests on
        // Monero: a slow node must not make us miss it (CLI-30).
        let fee_address = s.terms.upfront_fee_address.as_ref();
        let obs = match observe(env, &swap_id, &s.terms, &wallet, fee_address, true, maker.is_none()).await {
            Ok(o) => o,
            Err(e) => {
                warn!("observation failed: {e:#}");
                tokio::time::sleep(env.poll).await;
                continue;
            }
        };
        let before = s.progress.clone();
        s.absorb(&obs);
        if s.progress != before {
            persist(env, SwapRecord::Alice(s.clone())).await;
        }
        note(env, "alice", swap_id, s.terms.ready_required, &obs);
        let action = alice::decide(&s, &obs, &env.margins);
        match action {
            AliceAction::AwaitPeerKeys => return Err(anyhow!("setup incomplete: no peer keys")),
            AliceAction::SendFee { transaction } => send_fee(env, &mut s, &transaction).await,
            AliceAction::Lock { t0, t1 } => {
                // A buyer holds the maker's lock commitment. The maker has
                // XMR for it only once it took the buyer's signed lock, so
                // that goes through it, once, or the swap ends here.
                if s.commitment.is_some() && maker.is_none() {
                    info!("nothing was locked, and the maker is no longer waiting for it: the swap ends");
                    s.progress.outcome = Some(Outcome::Aborted);
                    persist(env, SwapRecord::Alice(s.clone())).await;
                    return Ok(Outcome::Aborted);
                }
                let seen = maker.as_ref().map(|h| (h.height, h.read_at.elapsed()));
                if let Err(e) = pre_commit(env, &s.terms, obs.now, seen).await {
                    error!("ATTENTION: not locking: {e:#}");
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                let params = LockParams {
                    swap_id,
                    recipient: to_pubkey(&s.terms.bob_sol),
                    amount: s.terms.sol_amount,
                    claim_point: peer.spend_public.to_bytes(),
                    refund_point: s.keys.spend_public().to_bytes(),
                    t0,
                    t1,
                    ready_required: s.terms.ready_required,
                    depositor_memo: s.depositor_memo.context("missing depositor memo")?,
                    recipient_memo: s.recipient_memo.context("missing recipient memo")?,
                };
                let me = env.signer.pubkey();
                let ix = match &s.terms.asset {
                    Asset::Native => env.sol.escrow.lock_native(&me, &params),
                    Asset::Token { mint, token_program } => {
                        let (mint, tp) = (to_pubkey(mint), to_pubkey(token_program));
                        let source = associated_token_address(&me, &mint, &tp);
                        env.sol.escrow.lock_token(&me, &mint, &tp, &source, &params)
                    }
                };
                // The gas top-up rides on the lock, which succeeds once (A1).
                let ixs = lock_with_top_up(&me, &params.recipient, u64::from(s.terms.gas_top_up), ix);
                s.progress.lock_submitted = true;
                s.progress.lock_submitted_at = Some(obs.now);
                if !persist(env, SwapRecord::Alice(s.clone())).await {
                    tokio::time::sleep(env.poll).await;
                    continue; // never lock without the write-ahead record
                }
                info!(t0, t1, gas_top_up = s.terms.gas_top_up, "locking {} in the escrow", s.terms.sol_amount);
                // The lock must land before its deadline: Bob stops waiting then.
                let opts = SubmitOpts { deadline: Some(lock_deadline(&s.terms)), ..SubmitOpts::default() };
                let landed = match maker.take() {
                    Some(handover) => lock_through(env, handover.conn, &ixs, opts).await,
                    None => submit(env, "lock", &ixs, opts).await,
                };
                if landed == Landed::No {
                    // Provably not landed: decide() may retry or abort. After
                    // an unknown outcome the landing window (R3) runs out first.
                    s.progress.lock_submitted = false;
                    s.progress.lock_submitted_at = None;
                    persist(env, SwapRecord::Alice(s.clone())).await;
                }
            }
            AliceAction::Ready => {
                let e = obs.escrow.as_ref().expect("ready implies an escrow");
                // Write-ahead: while this `ready` may land, no refund is signed.
                s.progress.ready_submitted_at = Some(obs.now);
                if !persist(env, SwapRecord::Alice(s.clone())).await {
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                info!("XMR lock verified; sending ready");
                let ix = env.sol.escrow.ready(&env.signer.pubkey(), &to_pubkey(&e.address));
                let opts = SubmitOpts { deadline: Some(e.t0), ..SubmitOpts::default() };
                if submit(env, "ready", &[ix], opts).await == Landed::No {
                    s.progress.ready_submitted_at = None;
                    persist(env, SwapRecord::Alice(s.clone())).await;
                }
            }
            AliceAction::Refund { secret, sign_before } => {
                let e = obs.escrow.as_ref().expect("refund implies an escrow");
                // S2, on every attempt. Without a deadline the refund stays
                // admissible however late it lands.
                let opts = sign_before.map_or_else(SubmitOpts::default, SubmitOpts::secret_bearing);
                // Write-ahead: while this refund may land, no `ready` is sent.
                s.progress.refund_submitted_at = Some(obs.now);
                if !persist(env, SwapRecord::Alice(s.clone())).await {
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                info!("refunding (reveals our key share)");
                let ix = env.sol.escrow.refund(&to_pubkey(&e.address), &secret.to_bytes());
                if submit(env, "refund", &[ix], opts).await == Landed::No {
                    s.progress.refund_submitted_at = None;
                    persist(env, SwapRecord::Alice(s.clone())).await;
                }
            }
            AliceAction::Settle => {
                let e = obs.escrow.as_ref().expect("settle implies an escrow");
                submit(env, "settle", &[settle_ix(env, &s.terms, e)], SubmitOpts::patient()).await;
            }
            AliceAction::SweepXmr(keys) => {
                let Some(dest) = payout_address(env, s.progress.xmr_payout.as_ref()).await else {
                    tokio::time::sleep(env.poll).await;
                    continue;
                };
                if s.progress.xmr_payout.is_none() {
                    // Saved before any sweep pays it.
                    s.progress.xmr_payout = Some(dest);
                    if !persist(env, SwapRecord::Alice(s.clone())).await {
                        tokio::time::sleep(env.poll).await;
                        continue;
                    }
                }
                if pay_from_joint(env, &mut s, &wallet, &keys, &dest, &mut payment_failures).await {
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                // Alice sweeps only after seeing Bob's lock: an empty joint
                // wallet just means the spend wallet has not caught up.
                if let SweepPass::Final(txid) = sweep_pass(env, &swap_id, &wallet, &keys, &dest).await {
                    s.progress.xmr_swept = Some(txid);
                    persist(env, SwapRecord::Alice(s.clone())).await;
                } else {
                    tokio::time::sleep(env.poll).await;
                }
            }
            AliceAction::Close => {
                let e = obs.escrow.as_ref().expect("close implies an escrow");
                let me = env.signer.pubkey();
                let ix = env.sol.escrow.close(&me, &to_pubkey(&e.address), &to_pubkey(&e.depositor));
                if submit(env, "close", &[ix], SubmitOpts::patient()).await == Landed::Yes {
                    s.progress.closed = true;
                    persist(env, SwapRecord::Alice(s.clone())).await;
                }
            }
            AliceAction::Wait { until, reason } => {
                if reason != last_reason {
                    info!(until, "{reason}");
                    last_reason = reason;
                }
                wait(env, obs.now, until).await;
            }
            AliceAction::Done(outcome) => {
                let first = s.progress.outcome != Some(outcome);
                s.progress.outcome = Some(outcome);
                // If this write fails, a resume reaches the same outcome again.
                persist(env, SwapRecord::Alice(s.clone())).await;
                if outcome == Outcome::Defrauded && first {
                    report_fraud(env, &s).await;
                }
                info!(?outcome, "swap finished");
                return Ok(outcome);
            }
            AliceAction::Alert(msg) => {
                error!("ATTENTION: {msg}");
                tokio::time::sleep(env.poll).await;
            }
        }
    }
}

pub async fn run_bob(env: &Env, mut s: BobState) -> Result<Outcome> {
    let peer = s.peer.clone().context("swap has no peer keys")?;
    let joint = JointKeys::combine(&s.keys, &peer)?;
    let swap_id = s.swap_id();
    let wallet = joint_wallet(&swap_id, &s.terms, &joint, "bob", &s.keys.spend);
    info!(swap = %hex::encode(swap_id), "running as Bob (XMR seller)");
    debug!(joint = %wallet.address, "joint Monero address");
    let mut last_reason = "";
    let mut reconcile_misses = 0u32;
    loop {
        let obs = match observe(env, &swap_id, &s.terms, &wallet, None, false, true).await {
            Ok(o) => o,
            Err(e) => {
                warn!("observation failed: {e:#}");
                tokio::time::sleep(env.poll).await;
                continue;
            }
        };
        let before = s.progress.clone();
        s.absorb(&obs);
        if s.progress != before {
            persist(env, SwapRecord::Bob(s.clone())).await;
        }
        note(env, "bob", swap_id, s.terms.ready_required, &obs);
        match bob::decide(&s, &obs, &env.margins) {
            BobAction::AwaitPeerKeys => return Err(anyhow!("setup incomplete: no peer keys")),
            BobAction::ReconcileFee { may_relay: true, .. } => relay_fee(env, &mut s).await,
            BobAction::ReconcileFee { may_relay: false, may_drop } => {
                // Not ours to relay: only ask whether it went out, by the
                // maker's hand or before a restart.
                let Some(txid) = s.progress.fee_prepared.as_ref().map(|p| p.txid.clone()) else { continue };
                let sent = async {
                    let state = env.xmr.transfer_state(&txid).await?;
                    anyhow::Ok(
                        matches!(state, TransferState::Pending | TransferState::Mined)
                            || known_to_any(&env.attesters, &txid).await?,
                    )
                };
                match tokio::time::timeout(MONERO_TIMEOUT, sent).await {
                    Ok(Ok(true)) => {
                        info!(%txid, "the upfront fee is on its way");
                        s.progress.fee_txid = Some(txid);
                    }
                    Ok(Ok(false)) if !may_drop => {
                        tokio::time::sleep(env.poll).await;
                        continue;
                    }
                    Ok(Ok(false)) => {
                        info!(%txid, "the upfront fee never went out and it is too late now: the swap ends");
                        s.progress.fee_given_up = true;
                    }
                    Ok(Err(e)) => {
                        warn!("upfront fee: {e:#}");
                        tokio::time::sleep(env.poll).await;
                        continue;
                    }
                    Err(_) => {
                        warn!("upfront fee: the wallet did not answer in time");
                        continue;
                    }
                }
                persist(env, SwapRecord::Bob(s.clone())).await;
            }
            BobAction::SendXmr { address, amount } => {
                let ready = match pre_commit(env, &s.terms, obs.now, None).await {
                    Ok(()) => ensure_can_claim(env, &s.terms).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = ready {
                    error!("ATTENTION: not locking XMR: {e:#}");
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                let spending = env.spending.lock().await;
                info!(amount, "escrow verified (E1–E9); locking XMR");
                // The lock pays the joint address alone: the upfront fee was
                // settled before the escrow existed (§8.1).
                let destinations = vec![(address, amount)];
                // Two-phase send (R2): build and sign without relaying, persist
                // the signed transaction, then relay it. After a crash the same
                // transaction is relayed again, which can never pay twice.
                // With a fast fee it was signed before the fee was paid.
                let signed_before = s.progress.xmr_lock_prepared.clone();
                let prepared = match &signed_before {
                    Some(p) => p.clone(),
                    None => match tokio::time::timeout(MONERO_TIMEOUT, env.xmr.prepare_send(&destinations)).await {
                        Ok(Ok(p)) => prepared_xmr(p),
                        Ok(Err(e)) => {
                            drop(spending);
                            warn!("XMR lock: cannot build the transfer: {e:#}");
                            tokio::time::sleep(env.poll).await;
                            continue;
                        }
                        Err(_) => {
                            warn!("XMR lock: the wallet did not answer in time");
                            continue;
                        }
                    },
                };
                // The observation's clock predates the slow Monero calls above:
                // re-read it, and never relay past our deadline (PRO-15). The
                // unrelayed transfer is simply dropped; nothing left the wallet.
                let e = obs.escrow.as_ref().expect("SendXmr implies an escrow");
                let deadline = xmr_lock_deadline(e.created_at, e.t0, &s.terms, &env.margins);
                match env.sol.now().await {
                    Ok(now) if now <= deadline => {}
                    Ok(_) => {
                        warn!("XMR lock deadline passed while building the transfer; not sending");
                        continue;
                    }
                    Err(e) => {
                        warn!("cannot re-read the clock before relaying: {e:#}");
                        continue;
                    }
                }
                s.progress.xmr_send_started = true;
                s.progress.xmr_lock_prepared = Some(prepared);
                if !persist(env, SwapRecord::Bob(s.clone())).await {
                    // Not persisted, so never relayed: nothing left the wallet.
                    s.progress.xmr_send_started = false;
                    s.progress.xmr_lock_prepared = signed_before;
                    tokio::time::sleep(env.poll).await;
                    continue;
                }
                relay_lock(env, &mut s).await;
                drop(spending);
            }
            BobAction::ReconcileXmrSend { may_relay, may_drop } => {
                if may_relay && s.progress.xmr_lock_prepared.is_some() {
                    relay_lock(env, &mut s).await;
                    continue;
                }
                // Too late to relay it: did it go out? The joint address, whose
                // view includes the pool, is a witness of its own.
                let at_joint = obs.xmr_outputs.iter().find(|o| o.amount >= s.terms.xmr_amount).map(|o| o.txid.clone());
                let found = match at_joint {
                    Some(txid) => Some(txid),
                    None => match relayed_lock(env, &s, &wallet.address).await {
                        Ok(found) => found,
                        Err(e) => {
                            warn!("reconcile: {e:#}");
                            tokio::time::sleep(env.poll).await;
                            continue;
                        }
                    },
                };
                match found {
                    Some(txid) => {
                        info!(%txid, "found the XMR lock relayed before the restart");
                        s.progress.xmr_lock_txid = Some(txid);
                        persist(env, SwapRecord::Bob(s.clone())).await;
                    }
                    None if may_drop && reconcile_misses >= 3 && !obs.xmr_unavailable => {
                        warn!("long after the refund, neither the wallet, the joint address nor any node shows our XMR lock: it was never sent");
                        s.progress.xmr_send_started = false;
                        s.progress.xmr_lock_prepared = None;
                        persist(env, SwapRecord::Bob(s.clone())).await;
                    }
                    None => {
                        reconcile_misses += 1;
                        if reconcile_misses == 1 {
                            info!("our XMR lock may have gone out in spite of an error; looking for it until the escrow ends");
                        }
                        // This may take hours: look often at first only.
                        let pause = if reconcile_misses > 10 { env.poll * 10 } else { env.poll };
                        tokio::time::sleep(pause).await;
                    }
                }
            }
            BobAction::Claim { secret, sign_before } => {
                let e = obs.escrow.as_ref().expect("claim implies an escrow");
                info!("claiming (reveals our key share)");
                let ix = env.sol.escrow.claim(&to_pubkey(&e.address), &secret.to_bytes());
                // S2 on every attempt: never signed at or after that time, nor
                // while the cluster is halted (S6).
                submit(env, "claim", &[ix], SubmitOpts::secret_bearing(sign_before)).await;
            }
            BobAction::Settle => {
                let e = obs.escrow.as_ref().expect("settle implies an escrow");
                submit(env, "settle", &[settle_ix(env, &s.terms, e)], SubmitOpts::patient()).await;
            }
            BobAction::SweepXmr(keys) => {
                let Some(dest) = payout_address(env, s.progress.xmr_payout.as_ref()).await else {
                    tokio::time::sleep(env.poll).await;
                    continue;
                };
                if s.progress.xmr_payout.is_none() {
                    // Saved before any sweep pays it.
                    s.progress.xmr_payout = Some(dest);
                    if !persist(env, SwapRecord::Bob(s.clone())).await {
                        tokio::time::sleep(env.poll).await;
                        continue;
                    }
                }
                let finished = match sweep_pass(env, &swap_id, &wallet, &keys, &dest).await {
                    SweepPass::Final(txid) => Some(txid),
                    // RACE-16: our lock was dropped or double-spent, so it
                    // never left our wallet: nothing to sweep back. Not on the
                    // word of the wallet's node alone.
                    SweepPass::Empty => match &s.progress.xmr_lock_txid {
                        Some(txid)
                            if matches!(
                                tokio::time::timeout(MONERO_TIMEOUT, env.xmr.transfer_state(txid)).await,
                                Ok(Ok(TransferState::Failed))
                            ) && matches!(
                                tokio::time::timeout(MONERO_TIMEOUT, known_to_any(&env.attesters, txid)).await,
                                Ok(Ok(false))
                            ) =>
                        {
                            info!(%txid, "our XMR lock was never mined; nothing to sweep back");
                            Some("lock-never-mined".into())
                        }
                        _ => None,
                    },
                    SweepPass::Pending => None,
                };
                if let Some(txid) = finished {
                    s.progress.xmr_swept = Some(txid);
                    persist(env, SwapRecord::Bob(s.clone())).await;
                } else {
                    tokio::time::sleep(env.poll).await;
                }
            }
            BobAction::Wait { until, reason } => {
                if reason != last_reason {
                    info!(until, "{reason}");
                    last_reason = reason;
                }
                wait(env, obs.now, until).await;
            }
            BobAction::Done(outcome) => {
                if let (Outcome::Aborted, None, Some(txid)) = (outcome, s.progress.outcome, &s.progress.fee_txid) {
                    if obs.escrow.is_none() && s.progress.escrow.identity.is_none() {
                        report_kept_fee(env, txid).await;
                    }
                }
                release_inputs(env, &mut s).await;
                s.progress.outcome = Some(outcome);
                persist(env, SwapRecord::Bob(s.clone())).await;
                info!(?outcome, "swap finished");
                return Ok(outcome);
            }
            BobAction::Abort(msg) => {
                warn!("aborting before locking XMR: {msg}");
                release_inputs(env, &mut s).await;
                s.progress.outcome = Some(Outcome::Aborted);
                persist(env, SwapRecord::Bob(s.clone())).await;
                return Ok(Outcome::Aborted);
            }
            BobAction::Alert(msg) => {
                error!("ATTENTION: {msg}");
                tokio::time::sleep(env.poll).await;
            }
        }
    }
}

/// Drives one swap to an outcome. Refuses a swap this process already
/// drives: two drivers could each sign and send (R9).
pub async fn run(env: &Env, record: SwapRecord) -> Result<Outcome> {
    run_taken(env, Taken { record, maker: None }).await
}

/// [`run`] for a swap just agreed as a taker, with the connection to its maker
/// if its lock still has to go through it.
pub async fn run_taken(env: &Env, Taken { record, maker }: Taken) -> Result<Outcome> {
    let id = record.swap_id();
    if !crate::lock(&env.active).insert(id) {
        bail!("swap {} is already being driven", hex::encode(id));
    }
    let _driving = Driving { env, id };
    let (role, result) = match record {
        SwapRecord::Alice(s) => ("alice", run_alice(env, s, maker).await),
        SwapRecord::Bob(s) => ("bob", run_bob(env, s).await),
    };
    env.ops.ended(&id, role, result.as_ref().ok().map(|o| outcome_label(*o)));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both many and lasting: a node that restarts cancels no payment.
    #[tokio::test(start_paused = true)]
    async fn a_short_outage_cancels_no_payment() {
        let mut quick = Failures::default();
        assert!(!(0..1_000).any(|_| quick.another()), "all at once");
        let (mut slow, mut times) = (Failures::default(), 1);
        while !slow.another() {
            times += 1;
            tokio::time::advance(Duration::from_secs(120)).await;
        }
        assert_eq!(times, PAYMENT_ATTEMPTS, "few, however long they take");
        tokio::time::advance(PAYMENT_PATIENCE).await;
        assert!(quick.another());
    }
}
