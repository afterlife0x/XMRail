//! HTTP digest login against a real `monero-wallet-rpc --rpc-login` (CLI-16).
//!
//! Needs a wallet-rpc started with `--rpc-login USER:PASSWORD` that holds a
//! wallet file `main` with an empty password, then:
//! `WALLET_RPC_LOGIN_URL=http://127.0.0.1:18999/json_rpc WALLET_RPC_LOGIN=USER:PASSWORD
//!  cargo test -p swap-monero --test login_live`. Skipped otherwise.

use swap_monero::{digest::Login, WalletRpc};

fn setup() -> Option<(String, String)> {
    Some((std::env::var("WALLET_RPC_LOGIN_URL").ok()?, std::env::var("WALLET_RPC_LOGIN").ok()?))
}

#[tokio::test]
async fn digest_login_against_a_real_wallet_rpc() {
    let Some((url, login)) = setup() else {
        eprintln!("skipped: set WALLET_RPC_LOGIN_URL and WALLET_RPC_LOGIN");
        return;
    };
    // Several calls answer one challenge with an increasing nonce count.
    let rpc = WalletRpc::new(&url, "main", "").with_login(Login::parse(&login).unwrap());
    let address = rpc.funding_address().await.expect("authenticated call");
    for _ in 0..3 {
        assert_eq!(rpc.funding_address().await.expect("authenticated call"), address);
    }

    let anonymous = WalletRpc::new(&url, "main", "");
    let e = anonymous.funding_address().await.unwrap_err();
    assert!(format!("{e:#}").contains("requires a login"), "{e:#}");

    let (user, _) = login.split_once(':').unwrap();
    let wrong = WalletRpc::new(&url, "main", "").with_login(Login::parse(&format!("{user}:wrong")).unwrap());
    let e = wrong.funding_address().await.unwrap_err();
    assert!(format!("{e:#}").contains("login was rejected"), "{e:#}");
}
