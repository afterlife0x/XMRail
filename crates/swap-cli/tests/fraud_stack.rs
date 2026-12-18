//! Fraud proofs on real chains (PROTOCOL.md §15), against the local stack
//! (`scripts/local-stack.sh up`). A real theft must yield a proof that
//! verifies; an honest maker must not be framed.
//!
//! `SWAP_STACK=1 cargo test -p swap-cli --test fraud_stack -- --nocapture`
//! (wallet-rpcs 18083/18084 must not be in use by anything else).

use std::time::Duration;

use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use solana_commitment_config::CommitmentConfig;
use solana_keypair::Keypair;
use solana_rpc_client::nonblocking::rpc_client::RpcClient;
use solana_signer::Signer;
use swap_cli::fraud;
use swap_core::{
    alice::AliceState,
    escrow::EscrowPhase,
    fraud::{FraudProof, LockCommitment, MakerCommitment, Verdict},
    memo::MEMO_LEN,
    monero::Network,
    setup::{JointKeys, OwnKeys, PeerKeys},
    terms::{Asset, SolPubkey, SwapTerms, PROTOCOL_VERSION},
};
use swap_monero::{MoneroBackend, WalletRpc};
use swap_solana::{
    account::EscrowAccount,
    program::{swap_address, LockParams},
    rpc::SolanaRpc,
    to_sol, Pubkey,
};

const SOLANA: &str = "http://127.0.0.1:8899";
const PROGRAM: &str = "3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU";
const DAEMON: &str = "http://127.0.0.1:18081/json_rpc";
const VERIFIER_WALLET: &str = "http://127.0.0.1:18083/json_rpc";
const BOB_WALLET: &str = "http://127.0.0.1:18084/json_rpc";
const XMR: u64 = 1_000_000_000; // 0.001 XMR

struct Swap {
    alice: Keypair,
    bob: Keypair,
    bob_keys: OwnKeys,
    state: AliceState,
}

struct Sigs {
    lock: String,
    claim: String,
}

async fn mine(blocks: u64, address: &str) {
    let body = json!({"jsonrpc": "2.0", "id": "0", "method": "generateblocks",
        "params": {"amount_of_blocks": blocks, "wallet_address": address}});
    let r: serde_json::Value =
        reqwest::Client::new().post(DAEMON).json(&body).send().await.unwrap().json().await.unwrap();
    assert!(r.get("error").is_none(), "generateblocks: {r}");
}

/// Creates the wallet-rpc's `main` wallet on a fresh stack.
async fn ensure_wallet(url: &str) {
    let call = |method: &str, params: serde_json::Value| {
        let body = json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params});
        reqwest::Client::new().post(url).json(&body).send()
    };
    let opened: serde_json::Value =
        call("open_wallet", json!({"filename": "main", "password": ""})).await.unwrap().json().await.unwrap();
    if opened.get("error").is_some() {
        let r: serde_json::Value =
            call("create_wallet", json!({"filename": "main", "password": "", "language": "English"}))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert!(r.get("error").is_none(), "create_wallet: {r}");
    }
}

async fn funded(rpc: &RpcClient) -> Keypair {
    let k = Keypair::new();
    rpc.request_airdrop(&k.pubkey(), 2_000_000_000).await.unwrap();
    while rpc.get_balance_with_commitment(&k.pubkey(), CommitmentConfig::finalized()).await.unwrap().value == 0 {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    k
}

/// Terms and keys as M1–M7 would produce them, with the maker as Bob.
async fn new_swap(sol: &SolanaRpc, rpc: &RpcClient, restore_height: u64) -> Swap {
    let (alice, bob) = (funded(rpc).await, funded(rpc).await);
    let (alice_keys, bob_keys) = (OwnKeys::random(&mut OsRng), OwnKeys::random(&mut OsRng));
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let terms = SwapTerms {
        version: PROTOCOL_VERSION,
        chain: swap_core::chain::Chain::Solana,
        solana_genesis: sol.genesis_hash().await.unwrap(),
        program_id: PROGRAM.parse().unwrap(),
        monero_network: Network::Mainnet, // regtest uses mainnet addresses
        alice_sol: to_sol(&alice.pubkey()),
        bob_sol: to_sol(&bob.pubkey()),
        asset: Asset::Native,
        sol_amount: 100_000_000,
        xmr_amount: XMR,
        xmr_confirmations: 10,
        lock_window: 1_200,
        t0_delay: 5_400,
        t1_delay: 10_800,
        ready_required: true,
        xmr_restore_height: restore_height,
        expires_at: sol.now().await.unwrap() + 600,
        gas_top_up: 0,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
        alice_entropy: entropy,
        bob_entropy: [0; 32],
    };
    let peer = PeerKeys { spend_public: bob_keys.spend_public(), view_secret: bob_keys.view.clone() };
    let joint = JointKeys::combine(&alice_keys, &peer).unwrap();
    let maker = SigningKey::generate(&mut OsRng);
    let signature = LockCommitment::new(terms.digest(), bob_keys.spend_public(), &joint).sign(&maker);
    let state = AliceState {
        terms,
        keys: alice_keys,
        peer: Some(peer),
        depositor_memo: None,
        recipient_memo: None,
        commitment: Some(MakerCommitment { maker: SolPubkey(maker.verifying_key().to_bytes()), signature }),
        privacy: Default::default(),
        restored: None,
        progress: Default::default(),
    };
    Swap { alice, bob, bob_keys, state }
}

fn escrow_of(sol: &SolanaRpc, s: &Swap) -> Pubkey {
    swap_address(&sol.escrow.program_id, &s.alice.pubkey(), &s.state.terms.digest()).0
}

/// Alice locks and sends `ready`; Bob claims and settles.
async fn lock_ready_claim(sol: &SolanaRpc, s: &Swap) -> Sigs {
    let t = &s.state.terms;
    let t0 = sol.now().await.unwrap() + i64::from(t.t0_delay);
    let params = LockParams {
        swap_id: t.digest(),
        recipient: s.bob.pubkey(),
        amount: t.sol_amount,
        claim_point: s.bob_keys.spend_public().to_bytes(),
        refund_point: s.state.keys.spend_public().to_bytes(),
        t0,
        t1: t0 + i64::from(t.t1_delay),
        ready_required: t.ready_required,
        depositor_memo: [1; MEMO_LEN],
        recipient_memo: [2; MEMO_LEN],
    };
    let swap = escrow_of(sol, s);
    let lock = sol.submit(&[sol.escrow.lock_native(&s.alice.pubkey(), &params)], &s.alice).await.unwrap();
    sol.submit(&[sol.escrow.ready(&s.alice.pubkey(), &swap)], &s.alice).await.unwrap();
    let claim = sol.submit(&[sol.escrow.claim(&swap, &s.bob_keys.spend.to_bytes())], &s.bob).await.unwrap();
    sol.submit(&[sol.escrow.settle_native(&swap, &s.bob.pubkey())], &s.bob).await.unwrap();
    Sigs { lock: lock.to_string(), claim: claim.to_string() }
}

#[tokio::test]
async fn fraud_proofs_on_real_chains() {
    if std::env::var("SWAP_STACK").as_deref() != Ok("1") {
        eprintln!("skipped: start scripts/local-stack.sh and set SWAP_STACK=1");
        return;
    }
    let sol = SolanaRpc::new(&[SOLANA.into()], PROGRAM.parse().unwrap()).unwrap();
    let rpc = RpcClient::new(SOLANA.into());
    ensure_wallet(VERIFIER_WALLET).await;
    ensure_wallet(BOB_WALLET).await;
    let verifier = WalletRpc::new(VERIFIER_WALLET, "main", "");
    let bob_wallet = WalletRpc::new(BOB_WALLET, "main", "");
    let bob_address = bob_wallet.funding_address().await.unwrap().to_string();
    // Coinbase unlocks after 60 blocks; ring signatures need decoys too.
    mine(150, &bob_address).await;

    // ---- Theft: Bob claims without ever sending XMR.
    let s = new_swap(&sol, &rpc, verifier.height().await.unwrap()).await;
    let sigs = lock_ready_claim(&sol, &s).await;
    // Alice may close right after a claim; the account becomes a record that
    // keeps the claim secret (§6.5).
    let swap = escrow_of(&sol, &s);
    sol.submit(&[sol.escrow.close(&s.alice.pubkey(), &swap, &s.alice.pubkey())], &s.alice).await.unwrap();
    let d = s.state.terms.digest();
    let revealed_at = match sol.fetch_escrow(&s.alice.pubkey(), &d, CommitmentConfig::finalized()).await.unwrap() {
        Some(EscrowAccount::Closed(c)) => {
            assert_eq!((c.phase, c.secret), (EscrowPhase::Claimed, *s.bob_keys.spend.to_bytes()));
            c.revealed_at
        }
        other => panic!("expected a closed record, got {other:?}"),
    };

    // History also yields the claim transaction, which the fraud proof names:
    // searched around the recorded reveal time, and without it.
    // The terms were built at `expires_at - 600` (see `new_swap`), so no escrow
    // predates that, less a minute of clock slack. Production uses the widest
    // bound the protocol allows and needs a full-history RPC; the local
    // validator keeps only minutes of history (`--limit-ledger-size`).
    let since = s.state.terms.expires_at - 600 - 60;
    for around in [Some(revealed_at), None] {
        let found = sol.find_reveal(&s.alice.pubkey(), &d, since, around).await.unwrap().expect("claim in history");
        assert_eq!((found.phase, found.signature.as_str()), (EscrowPhase::Claimed, sigs.claim.as_str()));
        assert_eq!(found.secret, *s.bob_keys.spend.to_bytes());
    }
    // A reveal time far from the claim's finds nothing, and stops early.
    assert!(sol.find_reveal(&s.alice.pubkey(), &d, since, Some(revealed_at - 3_600)).await.unwrap().is_none());
    let found = sol.find_reveal(&s.alice.pubkey(), &d, since, Some(revealed_at)).await.unwrap().unwrap();

    mine(2, &bob_address).await;
    let proof = FraudProof::from_state(&s.state, found.signature).unwrap();
    let report = fraud::verify(&sol, &verifier, &proof).await.unwrap();
    eprintln!("theft: {:?}", report.verdict);
    assert_eq!(report.verdict, Verdict::Proven { delivered: 0, required: XMR });
    if let Ok(path) = std::env::var("FRAUD_PROOF_OUT") {
        std::fs::write(path, serde_json::to_vec_pretty(&proof).unwrap()).unwrap();
    }

    // The proof must point at the claim itself.
    let mut wrong = proof.clone();
    wrong.claim_transaction = sigs.lock;
    let err = fraud::verify(&sol, &verifier, &wrong).await.unwrap_err();
    eprintln!("lock instead of claim: {err:#}");
    assert!(format!("{err:#}").contains("does not claim"), "{err:#}");

    // ---- Honest maker: the XMR reaches the committed address first.
    let s = new_swap(&sol, &rpc, verifier.height().await.unwrap()).await;
    let joint = JointKeys::combine(&s.state.keys, s.state.peer.as_ref().unwrap()).unwrap();
    bob_wallet.height().await.unwrap(); // refresh before spending
    bob_wallet.send(&[(joint.address(Network::Mainnet), XMR)]).await.unwrap();
    mine(2, &bob_address).await;
    let sigs = lock_ready_claim(&sol, &s).await;
    let proof = FraudProof::from_state(&s.state, sigs.claim).unwrap();
    let report = fraud::verify(&sol, &verifier, &proof).await.unwrap();
    eprintln!("honest: {:?}", report.verdict);
    assert!(matches!(report.verdict, Verdict::NotFraud { delivered, .. } if delivered >= XMR));
}
