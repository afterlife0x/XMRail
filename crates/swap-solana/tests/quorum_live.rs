//! Agreed reads against Solana devnet (network access):
//! `cargo test -p swap-solana --test quorum_live -- --ignored`.
//!
//! Uses the record left by a closed devnet test swap.

use solana_commitment_config::CommitmentConfig;
use solana_pubkey::Pubkey;
use swap_solana::{account::EscrowAccount, program::is_mainnet, rpc::SolanaRpc};

const DEVNET: &str = "https://api.devnet.solana.com";
/// Nothing listens here: an endpoint that is down.
const DEAD: &str = "http://127.0.0.1:9";
const PROGRAM: &str = "3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU";
const DEPOSITOR: &str = "6WZCG1hP69FB5fi82DmC1ngcmxZco39nzSf96BrPMawn";
const SWAP_ID: &str = "ffe7a647915a43661f840e8fae20c4de589fdf97dcaa567379323191ea38c77f";

fn rpc(urls: &[&str]) -> SolanaRpc {
    SolanaRpc::new(&urls.iter().map(|u| u.to_string()).collect::<Vec<_>>(), PROGRAM.parse().unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "needs network access to Solana devnet"]
async fn a_majority_reads_the_escrow_and_the_clock() {
    let depositor: Pubkey = DEPOSITOR.parse().unwrap();
    let swap_id: [u8; 32] = hex::decode(SWAP_ID).unwrap().try_into().unwrap();

    // Two healthy endpoints out of three are a majority.
    let sol = rpc(&[DEVNET, DEAD, DEVNET]);
    assert!(!is_mainnet(&sol.genesis_hash().await.unwrap()));
    let now = sol.now().await.unwrap();
    assert!(now > 1_797_432_887, "{now}");
    match sol.fetch_escrow(&depositor, &swap_id, CommitmentConfig::finalized()).await.unwrap() {
        Some(EscrowAccount::Closed(record)) => assert_eq!(record.revealed_at, 1_797_432_887),
        other => panic!("expected the closed record, got {other:?}"),
    }

    // One healthy endpoint out of two is not: nothing is decided.
    let sol = rpc(&[DEVNET, DEAD]);
    assert!(sol.now().await.is_err());
    assert!(sol.fetch_escrow(&depositor, &swap_id, CommitmentConfig::finalized()).await.is_err());
}

#[tokio::test]
#[ignore = "needs network access to Solana devnet"]
async fn program_status_matches_the_local_build() {
    let sol = rpc(&[DEVNET, DEVNET]);
    let status = sol.program_status().await.unwrap();
    // Still upgradeable on devnet, by the test deployer.
    assert_eq!(status.upgrade_authority, Some(DEPOSITOR.parse().unwrap()));
    let so = concat!(env!("CARGO_MANIFEST_DIR"), "/../../onchain/target/deploy/xmr_sol_escrow.so");
    let local = swap_solana::program::executable_hash(&std::fs::read(so).unwrap());
    println!("executable hash {}", hex::encode(status.executable_hash));
    assert_eq!(status.executable_hash, local, "devnet runs the local anchor build");
}
