//! Attestation against public stagenet daemons (network access):
//! `cargo test -p swap-monero --test attest_live -- --ignored`.

use swap_core::{keys::SecretKey, monero::Address, xmr::XmrOutput};
use swap_monero::{
    attest::{attested_confirmations, DaemonRpc},
    JointWallet, WalletSecret,
};

fn lock() -> (JointWallet, XmrOutput) {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../swap-core/tests/data/stagenet-lock.json"))
            .unwrap(),
    )
    .unwrap();
    let wallet = JointWallet {
        secret: WalletSecret::from_public(b"attest-live", "attest-live"),
        label: "attest-live".into(),
        address: Address::parse(v["joint_address"].as_str().unwrap()).unwrap(),
        view: SecretKey::from_hex(v["joint_view_secret"].as_str().unwrap()).unwrap(),
        restore_height: 0,
    };
    let output = XmrOutput {
        txid: v["txid"].as_str().unwrap().into(),
        amount: v["expected"]["amount"].as_u64().unwrap(),
        one_time_key: Some(hex::decode(v["expected"]["output_key"].as_str().unwrap()).unwrap().try_into().unwrap()),
        confirmations: 1,
        unlock_time: 0,
    };
    (wallet, output)
}

#[tokio::test]
#[ignore = "needs network access to public stagenet nodes"]
async fn two_public_daemons_attest_a_real_lock() {
    let (wallet, output) = lock();
    let daemons =
        [DaemonRpc::new("http://stagenet.xmr-tw.org:38081"), DaemonRpc::new("http://node.monerodevs.org:38089")];
    let confirmations = attested_confirmations(&daemons, &wallet, &output).await.unwrap();
    assert!(confirmations >= 10, "{confirmations}");

    // A claimed amount the transaction does not carry is refused.
    let inflated = XmrOutput { amount: output.amount * 10, ..output.clone() };
    assert!(attested_confirmations(&daemons, &wallet, &inflated).await.is_err());
    // So is a transaction that does not pay the joint address.
    let other = XmrOutput { one_time_key: Some([1; 32]), ..output };
    assert!(attested_confirmations(&daemons, &wallet, &other).await.is_err());
}

#[tokio::test]
#[ignore = "needs network access to public stagenet nodes"]
async fn reorg_watch_reads_public_daemons() {
    // Public daemons are restricted: headers work, alternate chains do not.
    let daemons =
        [DaemonRpc::new("http://stagenet.xmr-tw.org:38081"), DaemonRpc::new("http://node.monerodevs.org:38089")];
    for d in &daemons {
        let first = d.deepest_recent_reorg().await.unwrap();
        let again = d.deepest_recent_reorg().await.unwrap();
        assert!(first <= 60 && again <= 60, "{first} {again}");
    }
    assert!(swap_monero::attest::deepest_recent_reorg(&daemons).await <= 60);
}
