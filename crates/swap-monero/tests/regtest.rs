//! Validates the Monero side against real software (monerod regtest +
//! monero-wallet-rpc). Requires `scripts/local-stack.sh up`; run with
//! `MONERO_REGTEST=1 cargo test -p swap-monero --test regtest -- --nocapture`.

use std::time::Duration;

use rand::rngs::OsRng;
use serde_json::{json, Value};
use swap_core::{
    keys::PublicKey,
    machine::SweepKeys,
    monero::{Address, Network},
    setup::{JointKeys, OwnKeys, PeerKeys},
    xmr::{evaluate_lock, fee_status, sweep_step, LockStatus, SweepStep, SWEEP_CONFIRMATIONS},
    xmr_tx::SignedTx,
};
use swap_monero::{
    attest::{send_signed, DaemonRpc, Submitted},
    JointWallet, MoneroBackend, Relayed, SweepError, TransferState, WalletRpc, WalletSecret,
};

const DAEMON: &str = "http://127.0.0.1:18081/json_rpc";
const ALICE_RPC: &str = "http://127.0.0.1:18083/json_rpc";
const BOB_RPC: &str = "http://127.0.0.1:18084/json_rpc";
const XMR: u64 = 1_000_000_000_000;
const FEE: u64 = 200_000_000;
const FEE_CONFIRMATIONS: u64 = 10;

/// One test at a time: they share the chain and the wallet-rpc instances.
static STACK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":"0","method":method,"params":params});
    reqwest::Client::new().post(url).json(&body).send().await.unwrap().json().await.unwrap()
}

async fn mine(n: u64, addr: &str) {
    // Another miner on the same daemon makes a call fail now and then.
    for _ in 0..20 {
        let r = rpc(DAEMON, "generateblocks", json!({"amount_of_blocks": n, "wallet_address": addr})).await;
        if r.get("error").is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("generateblocks keeps failing");
}

async fn ensure_wallet(url: &str, name: &str) {
    let r = rpc(url, "open_wallet", json!({"filename": name, "password": ""})).await;
    if r.get("error").is_some() {
        let r = rpc(url, "create_wallet", json!({"filename": name, "password": "", "language": "English"})).await;
        assert!(r.get("error").is_none(), "create_wallet: {r}");
    }
}

#[tokio::test]
async fn joint_wallet_lock_verify_and_sweep() {
    if std::env::var("MONERO_REGTEST").is_err() {
        eprintln!("skipped: set MONERO_REGTEST=1 with the local stack running");
        return;
    }
    let _stack = STACK.lock().await;
    ensure_wallet(ALICE_RPC, "main").await;
    ensure_wallet(BOB_RPC, "main").await;
    let alice = WalletRpc::new(ALICE_RPC, "main", "");
    let bob = WalletRpc::new(BOB_RPC, "main", "");
    let bob_addr = bob.funding_address().await.unwrap();
    let alice_addr = alice.funding_address().await.unwrap();
    assert_eq!(bob_addr.network, Network::Mainnet, "regtest uses mainnet address prefixes");

    // Fund Bob (coinbase outputs unlock after 60 blocks).
    mine(80, &bob_addr.to_string()).await;
    let start_height = alice.height().await.unwrap();

    // Joint keys from two independent parties.
    let (ka, kb) = (OwnKeys::random(&mut OsRng), OwnKeys::random(&mut OsRng));
    let peer_b = PeerKeys { spend_public: kb.spend_public(), view_secret: kb.view.clone() };
    let joint = JointKeys::combine(&ka, &peer_b).unwrap();
    let address = joint.address(Network::Mainnet);
    let label = format!("joint-{}", &address.to_string()[..12]);
    let wallet = JointWallet {
        secret: WalletSecret::derive(&ka.spend, &label),
        label,
        address,
        view: joint.view.clone(),
        restore_height: start_height,
    };

    // generate_from_keys rejects an address inconsistent with the view key:
    // this validates our address derivation against wallet2.
    let outputs = alice.joint_outputs(&wallet).await.expect("wallet-rpc accepts our joint address");
    assert_eq!(evaluate_lock(&outputs, XMR, 10), LockStatus::NotSeen);

    // The upfront fee (§8.1): Alice's fresh subaddress, a two-phase payment
    // from Bob, and the states each side reads while it confirms.
    let fee_address = alice.fresh_subaddress("upfront fee").await.unwrap();
    let unknown = "00".repeat(32);
    assert_eq!(bob.transfer_state(&unknown).await.unwrap(), TransferState::Unknown);
    let fee_tx = bob.prepare_send(&[(fee_address, FEE)]).await.unwrap();
    assert_eq!(bob.transfer_state(&fee_tx.txid).await.unwrap(), TransferState::Unknown, "prepared, not relayed");
    // The maker reads the transaction it is handed, and sends it itself.
    let bytes = hex::decode(&fee_tx.blob).unwrap();
    let read = SignedTx::parse(&bytes).unwrap();
    let spend = |a: &Address| PublicKey::from_bytes(a.spend).unwrap();
    let view = alice.view_key().await.unwrap();
    assert_eq!((&read.txid, read.unlock_time), (&fee_tx.txid, 0));
    assert_eq!(read.key_images.iter().map(hex::encode).collect::<Vec<_>>(), fee_tx.inputs);
    assert_eq!(read.pays(&view, &spend(&fee_address)), FEE);
    assert_eq!(read.pays(&view, &spend(&alice_addr)), 0);
    assert_eq!(read.pays(&bob.view_key().await.unwrap(), &spend(&fee_address)), 0);
    let node = [DaemonRpc::new(DAEMON.trim_end_matches("/json_rpc"))];
    let mut forged = bytes.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(SignedTx::parse(&forged).unwrap().pays(&view, &spend(&fee_address)), FEE);
    let refused = send_signed(&node, &hex::encode(forged)).await.unwrap();
    assert!(matches!(refused, Submitted::Refused(_)), "a forged signature: {refused:?}");
    for _ in 0..2 {
        assert_eq!(send_signed(&node, &fee_tx.blob).await.unwrap(), Submitted::Accepted);
    }
    assert_eq!(bob.relay(&fee_tx).await.unwrap(), Relayed::Accepted, "after the maker did");
    assert_eq!(bob.relay(&fee_tx).await.unwrap(), Relayed::Accepted, "relaying again is idempotent");
    assert_eq!(bob.transfer_state(&fee_tx.txid).await.unwrap(), TransferState::Pending);
    let seen = alice.received_at(&fee_address).await.unwrap();
    assert!(fee_status(&seen, FEE, FEE_CONFIRMATIONS).seen, "fee visible in the pool: {seen:?}");
    mine(FEE_CONFIRMATIONS, &bob_addr.to_string()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(bob.transfer_state(&fee_tx.txid).await.unwrap(), TransferState::Mined);
    assert_eq!(send_signed(&node, &fee_tx.blob).await.unwrap(), Submitted::Accepted, "also once it is in a block");
    let mined = alice.received_at(&fee_address).await.unwrap();
    assert!(fee_status(&mined, FEE, FEE_CONFIRMATIONS).confirmed, "fee final: {mined:?}");
    assert_ne!(alice.fresh_subaddress("upfront fee").await.unwrap(), fee_address, "a subaddress is used once");

    let sent = bob.send(&[(address, XMR)]).await.unwrap();
    println!("bob lock tx {} fee {}", sent.txid, sent.fee);
    assert_eq!(bob.find_sent(&address, XMR).await.unwrap(), Some(sent.txid.clone()), "reconcile finds the send");

    let seen = alice.joint_outputs(&wallet).await.unwrap();
    assert!(evaluate_lock(&seen, XMR, 0).is_seen_valid(), "lock visible in the pool: {seen:?}");

    mine(10, &bob_addr.to_string()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let outputs = alice.joint_outputs(&wallet).await.unwrap();
    let status = evaluate_lock(&outputs, XMR, 10);
    println!("joint outputs {outputs:?} -> {status:?}");
    assert!(status.is_confirmed(), "L1–L4 hold after 10 blocks");

    // Alice learns s_B (as from a claim) and sweeps with s_A + s_B.
    let spend = JointKeys::full_spend_key(&ka.spend, &kb.spend).unwrap();
    let keys = SweepKeys { spend, view: joint.view.clone(), restore_height: start_height };
    let before = alice.joint_funds(&wallet, &keys).await.unwrap();
    assert_eq!(before.received, XMR);
    assert!(before.spends.is_empty());
    let mut txids = None;
    for _ in 0..5 {
        match alice.sweep(&wallet, &keys, &alice_addr).await {
            Ok(t) => {
                txids = Some(t);
                break;
            }
            Err(SweepError::NotYetSpendable) => mine(1, &bob_addr.to_string()).await,
            Err(e) => panic!("sweep failed: {e}"),
        }
    }
    let txids = txids.expect("sweep succeeded");
    println!("sweep txs {txids:?}");
    // Relayed is not final: the pass waits until the sweep is buried.
    let relayed = alice.joint_funds(&wallet, &keys).await.unwrap();
    println!("after relay: {relayed:?}");
    assert!(matches!(sweep_step(&relayed), SweepStep::Wait(_)), "{relayed:?}");
    assert!(relayed.spends.iter().any(|(t, _)| txids.contains(t)));
    mine(SWEEP_CONFIRMATIONS, &bob_addr.to_string()).await;
    let buried = alice.joint_funds(&wallet, &keys).await.unwrap();
    assert_eq!(sweep_step(&buried), SweepStep::Done, "{buried:?}");
    // Nothing left: a second sweep finds nothing to spend.
    assert!(matches!(alice.sweep(&wallet, &keys, &alice_addr).await, Err(SweepError::NotYetSpendable)));
    // Never to the joint address itself.
    assert!(matches!(alice.sweep(&wallet, &keys, &wallet.address).await, Err(SweepError::Other(_))));
    let (balance, _) = alice.funding_balance().await.unwrap();
    assert!(balance > XMR * 99 / 100, "Alice received the swept XMR (minus fee): {balance}");

    // A wrong key is refused before touching the wallet.
    let wrong = SweepKeys { spend: ka.spend.clone(), view: joint.view.clone(), restore_height: start_height };
    assert!(matches!(alice.sweep(&wallet, &wrong, &alice_addr).await, Err(SweepError::Other(_))));
    let _ = Address::parse(&alice_addr.to_string()).unwrap();
}

/// Coin control (§8.1) against the real wallet: the XMR lock is signed first
/// and its inputs set aside, the upfront fee is paid from others, and the lock
/// is relayed one block later, while the fee's change is still locked.
#[tokio::test]
async fn a_fee_never_touches_the_outputs_of_a_prepared_lock() {
    if std::env::var("MONERO_REGTEST").is_err() {
        eprintln!("skipped: set MONERO_REGTEST=1 with the local stack running");
        return;
    }
    let _stack = STACK.lock().await;
    let name = format!("coins-{}", std::process::id());
    ensure_wallet(BOB_RPC, "main").await;
    let funder = WalletRpc::new(BOB_RPC, "main", "");
    let funder_addr = funder.funding_address().await.unwrap().to_string();
    mine(80, &funder_addr).await;
    ensure_wallet(ALICE_RPC, "main").await;
    ensure_wallet(ALICE_RPC, &name).await;
    let seller = WalletRpc::new(ALICE_RPC, &name, "");
    let own = seller.funding_address().await.unwrap();
    let somewhere = funder.fresh_subaddress("somewhere").await.unwrap();

    // One output: the fee would lock its change for ten blocks, so the fast
    // path is refused (§8.1 asks for ten confirmations then).
    funder.send(&[(own, 3 * XMR)]).await.unwrap();
    mine(12, &funder_addr).await;
    assert!(!seller.can_fund_apart(XMR, FEE).await.unwrap(), "one output cannot fund both");
    assert!(!seller.can_fund_apart(5 * XMR, FEE).await.unwrap(), "more than the wallet holds");

    // wallet2 may add an input it does not need, so two spare outputs.
    for _ in 0..2 {
        funder.send(&[(own, XMR / 2)]).await.unwrap();
    }
    mine(12, &funder_addr).await;
    assert!(seller.can_fund_apart(2 * XMR, FEE).await.unwrap());
    let before = seller.funding_balance().await.unwrap();

    let lock = seller.prepare_send(&[(somewhere, 2 * XMR)]).await.unwrap();
    assert!(!lock.inputs.is_empty(), "the wallet names the inputs it spends");
    assert_eq!(seller.funding_balance().await.unwrap(), before, "a prepared transfer moves nothing");
    assert!(seller.frozen_outputs().await.unwrap().is_empty());
    seller.set_aside(&lock.inputs).await.unwrap();
    seller.set_aside(&lock.inputs).await.unwrap(); // idempotent
                                                   // What `recover` reports when nobody remembers why they are set aside.
    let frozen = seller.frozen_outputs().await.unwrap();
    assert!(frozen.iter().all(|(i, amount)| lock.inputs.contains(i) && *amount > 0));
    assert_eq!(frozen.len(), lock.inputs.len());
    assert!(seller.prepare_send(&[(somewhere, 2 * XMR)]).await.is_err(), "nothing else can spend them");
    let fee = seller.prepare_send(&[(somewhere, FEE)]).await.unwrap();
    assert!(fee.inputs.iter().all(|i| !lock.inputs.contains(i)), "the fee took an input of the lock");
    assert_eq!(seller.relay(&fee).await.unwrap(), Relayed::Accepted);
    mine(1, &funder_addr).await;
    // The change of the fee is locked, and the lock goes out all the same.
    assert_eq!(seller.relay(&lock).await.unwrap(), Relayed::Accepted);
    seller.release(&lock.inputs).await.unwrap();
    assert_eq!(seller.relay(&lock).await.unwrap(), Relayed::Accepted, "still idempotent");
    mine(12, &funder_addr).await;
    assert_eq!(seller.transfer_state(&lock.txid).await.unwrap(), TransferState::Mined);

    // Releasing gives the outputs back, and tolerates unknown ones.
    let spare = seller.prepare_send(&[(somewhere, FEE)]).await.unwrap();
    let free = seller.funding_balance().await.unwrap().1;
    seller.set_aside(&spare.inputs).await.unwrap();
    assert!(seller.funding_balance().await.unwrap().1 < free);
    seller.release(&[spare.inputs.clone(), vec!["00".repeat(32)]].concat()).await.unwrap();
    assert_eq!(seller.funding_balance().await.unwrap().1, free);

    // A prepared transfer whose inputs were spent by another one is a
    // conflict, in the pool and mined: never relayed again, never retried.
    let all = free - free / 10;
    let (a, b) = (seller.prepare_send(&[(somewhere, all)]).await, seller.prepare_send(&[(own, all)]).await);
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.inputs.iter().any(|i| b.inputs.contains(i)), "the two must compete");
    assert_eq!(seller.relay(&a).await.unwrap(), Relayed::Accepted);
    assert_eq!(seller.relay(&b).await.unwrap(), Relayed::Conflict, "competes with the pool");
    mine(2, &funder_addr).await;
    assert_eq!(seller.relay(&b).await.unwrap(), Relayed::Conflict, "competes with the chain");
    assert_eq!(seller.relay(&a).await.unwrap(), Relayed::Accepted, "the winner is still itself");
}

/// A purchase spent at the claim (§7.2): one transaction pays somebody and
/// sends all the rest to the buyer's wallet. Nothing returns to the joint
/// address, and neither a repetition nor a sweep can pay twice.
#[tokio::test]
async fn a_payment_from_the_joint_output_leaves_nothing_behind() {
    if std::env::var("MONERO_REGTEST").is_err() {
        eprintln!("skipped: set MONERO_REGTEST=1 with the local stack running");
        return;
    }
    let _stack = STACK.lock().await;
    ensure_wallet(ALICE_RPC, "main").await;
    ensure_wallet(BOB_RPC, "main").await;
    let (alice, bob) = (WalletRpc::new(ALICE_RPC, "main", ""), WalletRpc::new(BOB_RPC, "main", ""));
    let miner = bob.funding_address().await.unwrap().to_string();
    mine(80, &miner).await;
    let restore_height = alice.height().await.unwrap();
    let (ka, kb) = (OwnKeys::random(&mut OsRng), OwnKeys::random(&mut OsRng));
    let peer = PeerKeys { spend_public: kb.spend_public(), view_secret: kb.view.clone() };
    let joint = JointKeys::combine(&ka, &peer).unwrap();
    let address = joint.address(Network::Mainnet);
    let label = format!("joint-{}", &address.to_string()[..12]);
    let secret = WalletSecret::derive(&ka.spend, &label);
    let wallet = JointWallet { secret, label, address, view: joint.view.clone(), restore_height };
    let spend = JointKeys::full_spend_key(&ka.spend, &kb.spend).unwrap();
    let keys = SweepKeys { spend, view: joint.view.clone(), restore_height };
    // Two outputs: the payment takes them all.
    bob.send(&[(address, XMR)]).await.unwrap();
    mine(1, &miner).await;
    bob.send(&[(address, XMR / 4)]).await.unwrap();
    mine(10, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    let shop = bob.fresh_subaddress("shop").await.unwrap();
    let own = alice.fresh_subaddress("rest").await.unwrap();
    let pay = |amount| alice.prepare_joint_payment(&wallet, &keys, &shop, amount, &own);
    assert!(pay(XMR * 5 / 4).await.is_err(), "nothing left for the fee");
    let to_joint = alice.prepare_joint_payment(&wallet, &keys, &shop, XMR, &address).await;
    assert!(to_joint.unwrap_err().to_string().contains("refusing"));
    let tx = pay(XMR / 2).await.unwrap();
    assert_eq!(tx.inputs.len(), 2);
    assert!(alice.joint_funds(&wallet, &keys).await.unwrap().spends.is_empty(), "signed, not sent");
    assert_eq!(alice.relay_joint(&wallet, &keys, &tx).await.unwrap(), Relayed::Accepted);
    assert_eq!(alice.relay_joint(&wallet, &keys, &tx).await.unwrap(), Relayed::Accepted, "idempotent");
    let funds = alice.joint_funds(&wallet, &keys).await.unwrap();
    assert_eq!(funds.unlocked + funds.locked, 0, "no change at the joint address: {funds:?}");
    assert!(funds.spends.iter().any(|(t, _)| *t == tx.txid), "{funds:?}");
    let swept = alice.sweep(&wallet, &keys, &own).await;
    assert!(matches!(swept, Err(SweepError::NotYetSpendable)), "{swept:?}");
    mine(SWEEP_CONFIRMATIONS, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let paid: u64 = bob.received_at(&shop).await.unwrap().iter().map(|o| o.amount).sum();
    let rest: u64 = alice.received_at(&own).await.unwrap().iter().map(|o| o.amount).sum();
    assert_eq!(paid, XMR / 2, "exactly what was asked");
    assert_eq!(rest + paid + tx.fee, XMR * 5 / 4, "and not a piconero less for us");
    assert_eq!(sweep_step(&alice.joint_funds(&wallet, &keys).await.unwrap()), SweepStep::Done);

    // Signed, and then the output goes elsewhere: a conflict, never a payment.
    bob.send(&[(address, XMR)]).await.unwrap();
    mine(10, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let late = pay(XMR / 2).await.unwrap();
    alice.sweep(&wallet, &keys, &own).await.unwrap();
    assert_eq!(alice.relay_joint(&wallet, &keys, &late).await.unwrap(), Relayed::Conflict);
    mine(2, &miner).await;
    assert_eq!(alice.relay_joint(&wallet, &keys, &late).await.unwrap(), Relayed::Conflict);
}

/// What the maker believes it owns while its own transfers are on their way:
/// a figure that dipped would look like a theft and stop it.
#[tokio::test]
async fn own_funds_stay_whole_through_transfers_and_splits() {
    if std::env::var("MONERO_REGTEST").is_err() {
        eprintln!("skipped: set MONERO_REGTEST=1 with the local stack running");
        return;
    }
    let _stack = STACK.lock().await;
    let name = format!("funds-{}", std::process::id());
    ensure_wallet(BOB_RPC, "main").await;
    ensure_wallet(ALICE_RPC, "main").await;
    ensure_wallet(ALICE_RPC, &name).await;
    let funder = WalletRpc::new(BOB_RPC, "main", "");
    let maker = WalletRpc::new(ALICE_RPC, &name, "");
    let miner = funder.funding_address().await.unwrap().to_string();
    let elsewhere = funder.fresh_subaddress("elsewhere").await.unwrap();
    mine(80, &miner).await;
    funder.send(&[(maker.funding_address().await.unwrap(), 10 * XMR)]).await.unwrap();
    mine(12, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let f = maker.own_funds().await.unwrap();
    assert_eq!((f.total, f.at_once, f.spendable.len()), (10 * XMR, 10 * XMR, 1));

    // Set aside: still ours, and not to be spent.
    let lock = maker.prepare_send(&[(elsewhere, 2 * XMR)]).await.unwrap();
    maker.set_aside(&lock.inputs).await.unwrap();
    let f = maker.own_funds().await.unwrap();
    assert_eq!((f.total, f.at_once, f.spendable.len()), (10 * XMR, 0, 0));

    // Sent: exactly the amount and the fee are gone, in the pool and mined.
    assert_eq!(maker.relay(&lock).await.unwrap(), Relayed::Accepted);
    let left = 8 * XMR - lock.fee;
    assert_eq!(maker.own_funds().await.unwrap().total, left);
    maker.release(&lock.inputs).await.unwrap();
    assert_eq!(maker.own_funds().await.unwrap().total, left);
    mine(1, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let f = maker.own_funds().await.unwrap();
    assert_eq!((f.total, f.at_once), (left, 0), "the change is locked");
    mine(11, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(maker.own_funds().await.unwrap().at_once, left);

    // A split costs its fee and nothing else.
    let split = maker.prepare_split(3, 2 * XMR).await.unwrap();
    assert_eq!(maker.relay(&split).await.unwrap(), Relayed::Accepted);
    assert_eq!(maker.own_funds().await.unwrap().total, left - split.fee);
    mine(12, &miner).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let f = maker.own_funds().await.unwrap();
    assert_eq!((f.total, f.at_once), (left - split.fee, left - split.fee));
    assert_eq!(f.spendable.iter().filter(|a| **a == 2 * XMR).count(), 3, "{f:?}");
}

/// A restart, or a seller whose maker already sent its fee, relays a
/// transaction that may be mined by then. wallet2 would list it as pending a
/// second time, mark that entry failed, and count its inputs as unspent again.
#[tokio::test]
async fn a_mined_transaction_is_never_relayed_again() {
    if std::env::var("MONERO_REGTEST").is_err() {
        eprintln!("skipped: set MONERO_REGTEST=1 with the local stack running");
        return;
    }
    let _stack = STACK.lock().await;
    let name = format!("ghost-{}", std::process::id());
    ensure_wallet(BOB_RPC, "main").await;
    let funder = WalletRpc::new(BOB_RPC, "main", "");
    let funder_addr = funder.funding_address().await.unwrap().to_string();
    mine(80, &funder_addr).await;
    ensure_wallet(ALICE_RPC, "main").await;
    ensure_wallet(ALICE_RPC, &name).await;
    let wallet = WalletRpc::new(ALICE_RPC, &name, "");
    let own = wallet.funding_address().await.unwrap();
    let somewhere = funder.fresh_subaddress("somewhere").await.unwrap();
    funder.send(&[(own, 3 * XMR)]).await.unwrap();
    mine(12, &funder_addr).await;
    let (before, _) = wallet.funding_balance().await.unwrap();

    let tx = wallet.prepare_send(&[(somewhere, XMR)]).await.unwrap();
    assert_eq!(wallet.relay(&tx).await.unwrap(), Relayed::Accepted);
    assert_eq!(wallet.relay(&tx).await.unwrap(), Relayed::Accepted, "again from the pool");
    mine(1, &funder_addr).await;
    for _ in 0..4 {
        assert_eq!(wallet.relay(&tx).await.unwrap(), Relayed::Accepted, "again once mined");
        mine(1, &funder_addr).await;
        assert_eq!(wallet.transfer_state(&tx.txid).await.unwrap(), TransferState::Mined);
    }
    let after = wallet.funding_balance().await.unwrap();
    let listed = rpc(ALICE_RPC, "get_transfers", json!({ "pending": true, "failed": true, "pool": true })).await;
    assert!(listed["result"].as_object().is_none_or(|r| r.is_empty()), "listed again: {listed}");
    assert_eq!(after.0, before - XMR - tx.fee, "the balance counts the inputs once");
}
