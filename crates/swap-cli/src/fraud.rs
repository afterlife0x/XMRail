//! Fraud proofs on real chains (PROTOCOL.md §15): export from a swap where
//! the maker claimed without delivering, and independent verification.

use std::path::PathBuf;

use anyhow::{anyhow, ensure, Context, Result};
use swap_core::{
    alice::AliceState,
    escrow::EscrowPhase,
    fraud::{delivered, verdict, FraudProof, Statement, Verdict},
    terms::SolPubkey,
};
use swap_monero::{JointWallet, MoneroBackend, WalletSecret};
use swap_solana::{history::RevealTx, rpc::SolanaRpc, to_pubkey};

use crate::store::Store;

/// Shown whenever a proof is written (§15.2, PRIV-11).
pub const PRIVACY_NOTICE: &str = "privacy: the proof reveals this swap's joint view key. If the maker delivered part \
of the XMR, anyone holding the proof can find your sweep of it. The file is private; before sharing it, \
move the swept XMR on (churn) or wait.";

/// Builds the proof for one of our swaps as Alice and writes it under
/// `<data dir>/proofs/`. Finds the claim in the escrow's history.
pub async fn export(sol: &SolanaRpc, store: &Store, state: &AliceState) -> Result<PathBuf> {
    let swap_id = state.swap_id();
    let claim = sol
        .find_reveal(
            &to_pubkey(&state.terms.alice_sol),
            &swap_id,
            crate::driver::escrow_earliest(&state.terms),
            state.progress.escrow.revealed_at,
        )
        .await?
        .filter(|r| r.phase == EscrowPhase::Claimed)
        .ok_or_else(|| anyhow!("no claim found in the escrow's history"))?;
    let proof = FraudProof::from_state(state, claim.signature).context("building the fraud proof")?;
    store.write_proof(&swap_id, &serde_json::to_vec_pretty(&proof)?)
}

/// Everything a verifier established.
#[derive(Debug)]
pub struct Report {
    pub maker: SolPubkey,
    pub statement: Statement,
    pub claim: RevealTx,
    pub monero_height: u64,
    pub verdict: Verdict,
}

/// Verifies a proof against the verifier's own Solana and Monero nodes.
/// `xmr` must be a wallet-rpc dedicated to this check: it creates a
/// view-only wallet for the committed address.
pub async fn verify(sol: &SolanaRpc, xmr: &impl MoneroBackend, proof: &FraudProof) -> Result<Report> {
    let statement = proof.statement()?;
    let terms = &proof.terms;
    ensure!(terms.chain == swap_core::chain::Chain::Solana, "the proof is for a swap on another chain");
    ensure!(
        sol.genesis_hash().await? == terms.solana_genesis,
        "the proof is for another Solana cluster than this RPC serves"
    );
    ensure!(sol.escrow.program_id == to_pubkey(&terms.program_id), "the RPC client targets another escrow program");

    let claim = sol
        .reveal_in_transaction(&proof.claim_transaction, &to_pubkey(&terms.alice_sol), &statement.swap_id)
        .await?
        .ok_or_else(|| {
            anyhow!("transaction {} does not claim or refund this swap's escrow", proof.claim_transaction)
        })?;
    ensure!(claim.phase == EscrowPhase::Claimed, "transaction {} is a refund, not a claim", proof.claim_transaction);
    proof.check_claim_secret(&claim.secret)?;

    let label = format!("verify-{}", &hex::encode(statement.swap_id)[..16]);
    let wallet = JointWallet {
        // View-only, from a view key the proof publishes.
        secret: WalletSecret::from_public(&statement.view.to_bytes()[..], &label),
        label,
        address: statement.address,
        view: statement.view.clone(),
        restore_height: terms.xmr_restore_height,
    };
    let outputs = xmr.joint_outputs(&wallet).await.context("scanning the committed Monero address")?;
    let monero_height = xmr.joint_height(&wallet).await?;
    let now = sol.now().await?;
    let verdict = verdict(statement.required, delivered(&outputs, monero_height, now));
    Ok(Report { maker: proof.maker, statement, claim, monero_height, verdict })
}
