//! Monero side of the XMR ⇄ SOL swap (PROTOCOL.md §7).
//!
//! [`MoneroBackend`] is the integration seam: a wallet (e.g. one built on
//! `monero_c` / wallet2) implements it over its own stack. [`WalletRpc`] is
//! the reference implementation over `monero-wallet-rpc` started with
//! `--wallet-dir`.

use std::collections::HashMap;

pub mod attest;
pub mod digest;

use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{
    header::{AUTHORIZATION, WWW_AUTHENTICATE},
    StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use swap_core::{
    keys::SecretKey,
    machine::SweepKeys,
    monero::Address,
    xmr::{JointFunds, XmrOutput},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// The joint wallet of one swap (view-only until a sweep).
#[derive(Clone, Debug)]
pub struct JointWallet {
    /// Unique, filesystem-safe label (e.g. hex of the swap id).
    pub label: String,
    pub address: Address,
    pub view: SecretKey,
    pub restore_height: u64,
    /// Gives each of this swap's wallet files its own password.
    pub secret: WalletSecret,
}

/// The secret behind a swap's joint wallet passwords (CRY-7). Each file the
/// wallet-rpc writes for the swap gets its own password, derived from this
/// secret and the file name. Nothing is stored: a client re-derives it from
/// its own secret spend share, which the counterparty never learns, so even
/// a counterparty holding the joint view key cannot open the files, and the
/// one holding the full spend key after a sweep stays encrypted at rest.
#[derive(Clone)]
pub struct WalletSecret(Zeroizing<[u8; 32]>);

const WALLET_SECRET_INFO: &[u8] = b"xmr-sol-swap/v1/joint-wallet-secret";
/// A distinct domain, so public material never yields a private secret.
const PUBLIC_WALLET_SECRET_INFO: &[u8] = b"xmr-sol-swap/v1/joint-wallet-secret/public";
const WALLET_PASSWORD_INFO: &[u8] = b"xmr-sol-swap/v1/joint-wallet-password";

impl WalletSecret {
    /// From our own secret share of the swap's spend key.
    pub fn derive(own_spend: &SecretKey, label: &str) -> Self {
        Self(hkdf32(&own_spend.to_bytes()[..], &[WALLET_SECRET_INFO, label.as_bytes()].concat()))
    }

    /// For wallets that hold nothing secret beyond a key already published,
    /// such as a fraud proof's view-only wallet.
    pub fn from_public(material: &[u8], label: &str) -> Self {
        Self(hkdf32(material, &[PUBLIC_WALLET_SECRET_INFO, label.as_bytes()].concat()))
    }

    fn password(&self, filename: &str) -> Zeroizing<String> {
        let key = hkdf32(&self.0[..], &[WALLET_PASSWORD_INFO, filename.as_bytes()].concat());
        Zeroizing::new(hex::encode(&key[..]))
    }
}

impl std::fmt::Debug for WalletSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletSecret(..)")
    }
}

fn hkdf32(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, ikm).expand(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentTx {
    pub txid: String,
    pub fee: u64,
}

/// A transfer built and signed by the wallet but not yet relayed (two-phase
/// send, PROTOCOL.md R2). The caller persists it before relaying: relaying
/// the same signed transaction again can never spend twice, so a crash
/// anywhere leads to a re-relay, never to a second transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedTx {
    pub txid: String,
    pub fee: u64,
    /// The wallet's opaque `tx_metadata`, which `relay_tx` takes.
    pub metadata: String,
    /// Key images (hex) of the outputs it spends.
    #[serde(default)]
    pub inputs: Vec<String>,
    /// The transaction itself (hex), as any node takes it. Unlike `metadata`
    /// it tells nothing about the wallet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob: String,
}

/// An outgoing transfer as the sending wallet sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferState {
    /// Never relayed by this wallet.
    Unknown,
    /// In the pool.
    Pending,
    Mined,
    /// Dropped from the pool or double-spent: it never left the wallet and
    /// never will.
    Failed,
}

/// What became of a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relayed {
    /// In the pool or mined.
    Accepted,
    /// The daemon refused it and, as it tells the wallet, another transaction
    /// spent one of its inputs. That daemon may lie: this never justifies
    /// another payment in its place.
    Conflict,
}

#[derive(Debug, thiserror::Error)]
pub enum SweepError {
    /// Outputs are not spendable yet (10-block age); retry later.
    #[error("joint output not spendable yet")]
    NotYetSpendable,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Integration seam for wallets.
#[allow(async_fn_in_trait)]
pub trait MoneroBackend {
    /// Current chain height as seen by the backend's node.
    async fn height(&self) -> Result<u64>;
    /// Outputs received by the joint view-only wallet (L1–L4 inputs).
    async fn joint_outputs(&self, wallet: &JointWallet) -> Result<Vec<XmrOutput>>;
    /// Height the joint view-only wallet is synced to; needs no funding
    /// wallet (fraud-proof verifiers have none).
    async fn joint_height(&self, wallet: &JointWallet) -> Result<u64>;
    /// Sends from the user's own wallet in one transaction, one output per
    /// destination (the XMR lock, plus the gas fee when there is one).
    async fn send(&self, destinations: &[(Address, u64)]) -> Result<SentTx>;
    /// Builds and signs the same transfer as [`MoneroBackend::send`] without
    /// relaying it.
    async fn prepare_send(&self, destinations: &[(Address, u64)]) -> Result<PreparedTx>;
    /// Relays a prepared transfer. Idempotent: one the wallet already lists as
    /// mined or pending is not relayed again. It also relays one whose inputs
    /// are set aside.
    async fn relay(&self, tx: &PreparedTx) -> Result<Relayed>;
    /// Whether the user's own wallet can pay `first` now and still pay
    /// `second`, fees included, from other outputs that are spendable now
    /// (coin control, §8.1). Moves and reserves nothing.
    async fn can_fund_apart(&self, first: u64, second: u64) -> Result<bool>;
    /// Keeps the wallet from spending these outputs (key images) in any other
    /// transfer. Idempotent, and durable before it returns.
    async fn set_aside(&self, inputs: &[String]) -> Result<()>;
    /// Undoes [`MoneroBackend::set_aside`]. Idempotent: outputs that are not
    /// set aside, or spent, are left as they are.
    async fn release(&self, inputs: &[String]) -> Result<()>;
    /// A new subaddress of the user's own wallet. The wallet file is stored
    /// before the address is returned, so a crash can never hand the same
    /// subaddress out twice.
    async fn fresh_subaddress(&self, label: &str) -> Result<Address>;
    /// Transfers received at `address`, a subaddress of the user's own
    /// wallet, mined or in the pool (upfront fee, §8.1).
    async fn received_at(&self, address: &Address) -> Result<Vec<XmrOutput>>;
    /// Looks for an already relayed transfer (crash recovery, `ReconcileXmrSend`).
    async fn find_sent(&self, to: &Address, amount: u64) -> Result<Option<String>>;
    /// What the user's own wallet knows of an outgoing transfer.
    async fn transfer_state(&self, txid: &str) -> Result<TransferState>;
    /// The joint wallet's state with the full key: what it received, what is
    /// left, and the transactions spending from it (§7.2). Sweep decisions
    /// rest on this, never on a recorded txid.
    async fn joint_funds(&self, wallet: &JointWallet, keys: &SweepKeys) -> Result<JointFunds>;
    /// Sweeps every spendable joint output with the full key to `dest`.
    async fn sweep(&self, wallet: &JointWallet, keys: &SweepKeys, dest: &Address) -> Result<Vec<String>, SweepError>;
    /// Signs, without relaying it, one transaction that spends every spendable
    /// joint output: `amount` to `to` and all the rest, less the fee, to
    /// `rest`. Nothing returns to the joint address.
    async fn prepare_joint_payment(
        &self,
        wallet: &JointWallet,
        keys: &SweepKeys,
        to: &Address,
        amount: u64,
        rest: &Address,
    ) -> Result<PreparedTx>;
    /// [`MoneroBackend::relay`] for a transaction of the joint wallet.
    async fn relay_joint(&self, wallet: &JointWallet, keys: &SweepKeys, tx: &PreparedTx) -> Result<Relayed>;
}

/// `monero-wallet-rpc` client.
///
/// The RPC holds one open wallet at a time. Every operation runs under a lock,
/// opens the wallet it needs and **proves** which wallet is open by checking
/// its address before (and, for reads, after) the call. Reading the user's
/// own wallet as if it were the joint wallet would make a confirmed lock
/// appear that does not exist. The instance must still be dedicated to this
/// client: another client switching wallets makes operations fail and retry.
#[derive(Debug)]
pub struct WalletRpc {
    url: String,
    http: reqwest::Client,
    funding_wallet: String,
    password: String,
    session: Mutex<Session>,
    /// For a wallet-rpc started with `--rpc-login` (CLI-16).
    login: Option<digest::Login>,
    /// The last digest challenge, answered on every request.
    challenge: std::sync::Mutex<Option<digest::Challenge>>,
    /// Another wallet-rpc for the joint wallets, so that they never take the
    /// funding wallet's place.
    joint: Option<Box<WalletRpc>>,
}

#[derive(Debug, Default)]
struct Session {
    /// Wallet file we believe is open (verified by address before use).
    open: Option<String>,
    /// Address of the funding wallet, learned when it is first opened.
    funding: Option<String>,
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcErrorBody>,
}

#[derive(Deserialize, Debug)]
struct RpcErrorBody {
    code: i64,
    message: String,
}

impl WalletRpc {
    /// `url` like `http://127.0.0.1:18083/json_rpc`; `funding_wallet` is the
    /// user's own wallet file inside `--wallet-dir`.
    pub fn new(url: impl Into<String>, funding_wallet: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            // A refresh of a new wallet can scan for minutes; anything longer
            // means the RPC is stuck. Callers add shorter deadlines of their own.
            http: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(300))
                .build()
                .expect("static HTTP client configuration"),
            funding_wallet: funding_wallet.into(),
            password: password.into(),
            session: Mutex::new(Session::default()),
            login: None,
            challenge: std::sync::Mutex::new(None),
            joint: None,
        }
    }

    /// Keeps the swaps' joint wallets in another wallet-rpc.
    pub fn with_joint(mut self, joint: WalletRpc) -> Self {
        self.joint = Some(Box::new(joint));
        self
    }

    /// The wallet-rpc that holds the joint wallets.
    fn joint(&self) -> &WalletRpc {
        self.joint.as_deref().unwrap_or(self)
    }

    /// Authenticates every call with HTTP digest, as a wallet-rpc started
    /// with `--rpc-login user:password` requires.
    pub fn with_login(mut self, login: digest::Login) -> Self {
        self.login = Some(login);
        self
    }

    /// The request URI the digest answers cover: the URL's path and query.
    fn request_uri(&self) -> String {
        match reqwest::Url::parse(&self.url) {
            Ok(u) => match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            },
            Err(_) => "/json_rpc".to_string(),
        }
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        match self.call_raw(method, params).await? {
            Ok(v) => Ok(v),
            Err(e) => bail!("wallet-rpc {method}: error {} {}", e.code, e.message),
        }
    }

    /// Like `call`, but returns the wallet's own error to the caller.
    async fn call_raw<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<Result<T, RpcErrorBody>> {
        let body = json!({ "jsonrpc": "2.0", "id": "0", "method": method, "params": params });
        // A second attempt answers a fresh or stale digest challenge.
        for attempt in 0..2 {
            let mut request = self.http.post(&self.url).json(&body);
            if let Some(login) = &self.login {
                let mut challenge = self.challenge.lock().expect("digest challenge lock");
                if let Some(c) = challenge.as_mut() {
                    request = request.header(AUTHORIZATION, c.authorize(login, "POST", &self.request_uri()));
                }
            }
            let response = request.send().await.with_context(|| format!("wallet-rpc {method}: transport"))?;
            if response.status() == StatusCode::UNAUTHORIZED {
                if self.login.is_none() {
                    bail!("wallet-rpc {method}: the wallet-rpc requires a login; pass --wallet-rpc-login");
                }
                let offered = response.headers().get_all(WWW_AUTHENTICATE);
                let fresh = digest::Challenge::from_headers(offered.iter().filter_map(|v| v.to_str().ok()))
                    .with_context(|| format!("wallet-rpc {method}: no usable digest challenge"))?;
                *self.challenge.lock().expect("digest challenge lock") = Some(fresh);
                if attempt == 0 {
                    continue;
                }
                bail!("wallet-rpc {method}: the login was rejected");
            }
            let resp: RpcResponse<T> = response.json().await.with_context(|| format!("wallet-rpc {method}: decode"))?;
            if let Some(e) = resp.error {
                return Ok(Err(e));
            }
            return resp.result.map(Ok).ok_or_else(|| anyhow!("wallet-rpc {method}: empty result"));
        }
        unreachable!("the loop returns or fails on its second attempt")
    }

    async fn open_wallet(&self, s: &mut Session, name: &str) -> Result<()> {
        self.open_wallet_with(s, name, &self.password).await
    }

    async fn open_wallet_with(&self, s: &mut Session, name: &str, password: &str) -> Result<()> {
        s.open = None;
        let _: Value = self.call("open_wallet", json!({ "filename": name, "password": password })).await?;
        s.open = Some(name.to_string());
        Ok(())
    }

    async fn open_address(&self) -> Result<String> {
        let r: Value = self.call("get_address", json!({ "account_index": 0 })).await?;
        Ok(r["address"].as_str().context("get_address")?.to_string())
    }

    /// Makes `name` the open wallet and proves it by its address.
    async fn select(&self, s: &mut Session, name: &str, password: &str, expected: &str) -> Result<()> {
        if s.open.as_deref() != Some(name) {
            self.open_wallet_with(s, name, password).await?;
        }
        if self.open_address().await? == expected {
            return Ok(());
        }
        // Another client switched wallets behind our back: reopen and recheck.
        self.open_wallet_with(s, name, password).await?;
        ensure!(
            self.open_address().await? == expected,
            "wallet-rpc has a different wallet open than requested; it must be dedicated to this client"
        );
        Ok(())
    }

    /// Fails if the open wallet changed while an operation was running.
    async fn still(&self, s: &mut Session, expected: &str) -> Result<()> {
        if self.open_address().await? != expected {
            s.open = None;
            bail!("wallet-rpc switched wallets during the operation; result discarded");
        }
        Ok(())
    }

    async fn select_funding(&self, s: &mut Session) -> Result<String> {
        let addr = match &s.funding {
            Some(a) => a.clone(),
            None => {
                self.open_wallet(s, &self.funding_wallet).await?;
                let a = self.open_address().await?;
                s.funding = Some(a.clone());
                a
            }
        };
        self.select(s, &self.funding_wallet, &self.password, &addr).await?;
        Ok(addr)
    }

    /// Selects one of a swap's joint wallet files, creating it from keys on
    /// first use under its own password (CRY-7).
    async fn select_joint(
        &self,
        s: &mut Session,
        name: &str,
        w: &JointWallet,
        view: &SecretKey,
        spend: Option<&SecretKey>,
        restore_height: u64,
    ) -> Result<String> {
        let expected = w.address.to_string();
        let password = w.secret.password(name);
        if s.open.as_deref() != Some(name) && self.open_wallet_with(s, name, &password).await.is_err() {
            let mut params = json!({
                "filename": name,
                "address": expected,
                "viewkey": view.to_hex().as_str(),
                "restore_height": restore_height,
                "password": password.as_str(),
                "autosave_current": true,
            });
            if let Some(k) = spend {
                params["spendkey"] = Value::String(k.to_hex().to_string());
            }
            // wallet2 rejects keys inconsistent with the address.
            let _: Value = self.call("generate_from_keys", params).await.context("generate_from_keys")?;
            s.open = Some(name.to_string());
        }
        self.select(s, name, &password, &expected).await?;
        Ok(expected)
    }

    /// Relays a transaction of the wallet that is open, `open`.
    async fn relay_from(&self, s: &mut Session, open: &str, tx: &PreparedTx) -> Result<Relayed> {
        // Never again once the wallet lists it as sent. A daemon accepts a
        // transaction that is already mined without a word, and wallet2 then
        // adds it to its pending list a second time. That entry is never
        // confirmed: it soon turns "failed", and the wallet marks the inputs
        // unspent again, a balance that is not there. A transaction the
        // wallet only lost from the pool ("failed", not mined) goes out again.
        self.refresh().await?;
        if matches!(self.sent_state(&tx.txid).await?, TransferState::Mined | TransferState::Pending) {
            self.still(s, open).await?;
            return Ok(Relayed::Accepted);
        }
        let relayed: Result<Value> = self.call("relay_tx", json!({ "hex": tx.metadata })).await;
        // Whatever the answer, the wallet's own record decides: it lists the
        // transfer once its daemon accepted it (now or before a crash).
        self.refresh().await?;
        let known: Result<Value> = self.call("get_transfer_by_txid", json!({ "txid": tx.txid })).await;
        // The wallet does not say why a daemon refused a transaction ("Failed
        // to commit tx."), so a conflict is read from the inputs themselves.
        let spent_elsewhere = relayed.is_err() && any_spent(&self.outputs().await?, &tx.inputs);
        self.still(s, open).await?;
        if let Ok(k) = &known {
            let kinds = transfer_kinds(k);
            if kinds.contains(&"out") && kinds.iter().any(|k| matches!(*k, "pending" | "pool")) {
                // A block with it arrived between the check and the relay.
                tracing::warn!(
                    txid = %tx.txid,
                    "the wallet lists this transaction as mined and as pending: its balance will count the \
                     inputs again once it marks the second one failed; `rescan_spent` corrects it"
                );
            }
            if kinds.iter().any(|k| matches!(*k, "out" | "pending" | "pool")) {
                return Ok(Relayed::Accepted);
            }
        }
        match relayed {
            Ok(r) if r["tx_hash"].as_str() == Some(tx.txid.as_str()) => Ok(Relayed::Accepted),
            Ok(r) => bail!("relay_tx returned an unexpected transaction: {r}"),
            Err(_) if spent_elsewhere => Ok(Relayed::Conflict),
            Err(e) => Err(e),
        }
    }

    async fn refresh(&self) -> Result<()> {
        let _: Value = self.call("refresh", json!({})).await?;
        Ok(())
    }

    /// What the open wallet knows of an outgoing transfer. It may list one
    /// transaction more than once: mined counts first, then pending.
    async fn sent_state(&self, txid: &str) -> Result<TransferState> {
        // wallet-rpc's WALLET_RPC_ERROR_CODE_WRONG_TXID: no such transfer.
        const WRONG_TXID: i64 = -8;
        let known: Result<Value, RpcErrorBody> = self.call_raw("get_transfer_by_txid", json!({ "txid": txid })).await?;
        let k = match known {
            Err(e) if e.code == WRONG_TXID => return Ok(TransferState::Unknown),
            Err(e) => bail!("wallet-rpc get_transfer_by_txid: error {} {}", e.code, e.message),
            Ok(k) => k,
        };
        let kinds = transfer_kinds(&k);
        Ok(if kinds.contains(&"out") {
            TransferState::Mined
        } else if kinds.iter().any(|k| matches!(*k, "pending" | "pool")) {
            TransferState::Pending
        } else if kinds.contains(&"failed") {
            TransferState::Failed
        } else {
            bail!("get_transfer_by_txid: {txid} is not an outgoing transfer ({kinds:?})")
        })
    }

    /// Builds and signs a transfer without relaying it. The funding wallet
    /// must be selected and refreshed.
    async fn build_transfer(&self, destinations: &[(Address, u64)]) -> Result<PreparedTx> {
        let from = self.funding_subaddress(destinations).await?;
        let destinations: Vec<Value> =
            destinations.iter().map(|(to, amount)| json!({ "amount": amount, "address": to.to_string() })).collect();
        let r: Value = self
            .call(
                "transfer",
                json!({
                    "destinations": destinations,
                    "account_index": 0,
                    "subaddr_indices": [from],
                    "priority": TRANSFER_PRIORITY,
                    "get_tx_key": true,
                    "do_not_relay": true,
                    "get_tx_metadata": true,
                    "get_tx_hex": true,
                }),
            )
            .await?;
        prepared(&r)
    }

    /// Every output the open wallet ever received, with its key image and
    /// whether it is spent, frozen or still locked.
    async fn outputs(&self) -> Result<Vec<Value>> {
        let r: Value = self.call("incoming_transfers", json!({ "transfer_type": "all", "account_index": 0 })).await?;
        Ok(r["transfers"].as_array().cloned().unwrap_or_default())
    }

    /// The subaddress of the funding wallet's account 0 that pays
    /// `destinations` alone (PRIV-12). The funding wallet must be selected.
    async fn funding_subaddress(&self, destinations: &[(Address, u64)]) -> Result<u32> {
        let need = destinations.iter().try_fold(0u64, |sum, (_, amount)| sum.checked_add(*amount));
        let need = need.context("transfer amount overflows")?;
        let r: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        pick_subaddress(&r["per_subaddress"], need)
    }

    /// What the user's own wallet holds, and what it can spend now.
    pub async fn own_funds(&self) -> Result<OwnFunds> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let balance: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        let unspent: Value =
            self.call("incoming_transfers", json!({ "transfer_type": "available", "account_index": 0 })).await?;
        self.still(&mut s, &addr).await?;
        Ok(OwnFunds::read(&balance, unspent["transfers"].as_array().map_or(&[], Vec::as_slice)))
    }

    /// The outputs of the user's own wallet that are set aside (frozen), by
    /// key image, with their amounts. Some may be the user's own doing.
    pub async fn frozen_outputs(&self) -> Result<Vec<(String, u64)>> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        let unspent: Value =
            self.call("incoming_transfers", json!({ "transfer_type": "available", "account_index": 0 })).await?;
        self.still(&mut s, &addr).await?;
        let frozen = unspent["transfers"].as_array().into_iter().flatten().filter(|o| o["frozen"] == true);
        Ok(frozen.filter_map(|o| Some((o["key_image"].as_str()?.to_string(), o["amount"].as_u64()?))).collect())
    }

    /// Builds a transfer that splits the largest subaddress's funds into
    /// `count` more outputs of `size` each, paid to that same subaddress, so
    /// that several transfers can be funded at once. Not relayed.
    pub async fn prepare_split(&self, count: usize, size: u64) -> Result<PreparedTx> {
        ensure!((1..=15).contains(&count) && size > 0, "a split makes 1 to 15 outputs");
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let need = size.checked_mul(count as u64).context("split amount overflows")?;
        let r: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        let from = pick_subaddress(&r["per_subaddress"], need)?;
        let r: Value = self.call("get_address", json!({ "account_index": 0, "address_index": [from] })).await?;
        let to = r["addresses"][0]["address"].as_str().context("get_address: address")?;
        let to = Address::parse(to).map_err(|e| anyhow!("{e}"))?;
        // `build_transfer` picks the funding subaddress by the same rule, so
        // it spends `from`: no two subaddresses are linked (PRIV-12).
        let prepared = self.build_transfer(&vec![(to, size); count]).await?;
        self.still(&mut s, &funding).await?;
        Ok(prepared)
    }

    /// Address of the user's own (funding) wallet.
    pub async fn funding_address(&self) -> Result<Address> {
        let mut s = self.session.lock().await;
        self.select_funding(&mut s).await?.parse().map_err(|e| anyhow!("{e}"))
    }

    /// The private spend key of the user's (funding) wallet, from which the
    /// swap master secret derives (§14.1). A watch-only wallet has none.
    pub async fn spend_key(&self) -> Result<SecretKey> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        let r: Value = self
            .call("query_key", json!({ "key_type": "spend_key" }))
            .await
            .context("reading the wallet's spend key (a watch-only or hardware wallet has none to read)")?;
        self.still(&mut s, &addr).await?;
        let key = Zeroizing::new(r["key"].as_str().context("query_key: no key")?.to_string());
        let bytes = Zeroizing::new(hex32(key.as_str()).context("query_key: not a 32-byte key")?);
        ensure!(*bytes != [0u8; 32], "the wallet is watch-only: it holds no spend key");
        SecretKey::from_bytes(*bytes).map_err(|e| anyhow!("the wallet's spend key is invalid: {e}"))
    }

    /// The private view key of the user's (funding) wallet, with which it
    /// recognises what it receives.
    pub async fn view_key(&self) -> Result<SecretKey> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        let r: Value = self.call("query_key", json!({ "key_type": "view_key" })).await?;
        self.still(&mut s, &addr).await?;
        let key = Zeroizing::new(r["key"].as_str().context("query_key: no key")?.to_string());
        let bytes = Zeroizing::new(hex32(key.as_str()).context("query_key: not a 32-byte key")?);
        SecretKey::from_bytes(*bytes).map_err(|e| anyhow!("the wallet's view key is invalid: {e}"))
    }

    /// The most one transfer can spend: the largest unlocked balance of a
    /// single subaddress, since transfers never merge subaddresses (PRIV-12).
    pub async fn spendable_at_once(&self) -> Result<u64> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let r: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        self.still(&mut s, &addr).await?;
        Ok(largest_unlocked(&r["per_subaddress"]))
    }

    pub async fn funding_balance(&self) -> Result<(u64, u64)> {
        let mut s = self.session.lock().await;
        let addr = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let r: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        self.still(&mut s, &addr).await?;
        Ok((r["balance"].as_u64().unwrap_or(0), r["unlocked_balance"].as_u64().unwrap_or(0)))
    }
}

/// wallet2's automatic priority: the lowest tier while the pool has no
/// backlog and recent blocks have room, the normal tier otherwise. Most
/// wallets use it, so our transactions pay what everyone else pays.
const TRANSFER_PRIORITY: u32 = 0;

/// Room left for the fee when choosing a funding subaddress: a generous bound
/// for a two-output transaction at the normal tier.
const FEE_RESERVE: u64 = 1_000_000_000;

/// Chooses which subaddress funds a transfer of `need` piconero, from
/// `get_balance`'s `per_subaddress`. One transaction never spends outputs of
/// two subaddresses: that would show they belong to one wallet (PRIV-12).
/// Prefers the smallest unlocked balance with room for the fee, so large
/// balances are not touched; otherwise the largest one above `need`.
pub fn pick_subaddress(per_subaddress: &Value, need: u64) -> Result<u32> {
    let mut candidates: Vec<(u64, u32)> = per_subaddress
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|e| {
                    let index = u32::try_from(e["address_index"].as_u64()?).ok()?;
                    Some((e["unlocked_balance"].as_u64()?, index))
                })
                .filter(|(unlocked, _)| *unlocked > need)
                .collect()
        })
        .unwrap_or_default();
    candidates.sort_unstable();
    let roomy = candidates.iter().find(|(unlocked, _)| unlocked.saturating_sub(need) >= FEE_RESERVE);
    match roomy.or(candidates.last()) {
        Some((_, index)) => Ok(*index),
        None => bail!(
            "no single subaddress holds {} XMR unlocked; one transaction spending several would link them, so move the funds to one subaddress first",
            swap_core::monero::format_xmr(need)
        ),
    }
}

/// The user's own wallet at one moment, in piconero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnFunds {
    /// Everything: unlocked, change that is still locked, and outputs set
    /// aside for a transfer that has not gone out.
    pub total: u64,
    /// The most one transfer can spend now (PRIV-12).
    pub at_once: u64,
    /// The amounts of the outputs that can be spent now.
    pub spendable: Vec<u64>,
}

impl OwnFunds {
    /// From `get_balance`, which leaves out frozen outputs and counts change
    /// not mined yet, and `incoming_transfers`, which shows the frozen ones.
    fn read(balance: &Value, unspent: &[Value]) -> Self {
        let amount = |o: &Value| o["amount"].as_u64().unwrap_or(0);
        let frozen = unspent.iter().filter(|o| o["spent"] == false && o["frozen"] == true).map(amount);
        Self {
            total: frozen.fold(balance["balance"].as_u64().unwrap_or(0), u64::saturating_add),
            at_once: largest_unlocked(&balance["per_subaddress"]),
            spendable: unspent
                .iter()
                .filter(|o| o["spent"] == false && o["frozen"] == false && o["unlocked"] == true)
                .map(amount)
                .collect(),
        }
    }
}

/// The answer to a `transfer` that was not relayed.
fn prepared(r: &Value) -> Result<PreparedTx> {
    Ok(PreparedTx {
        txid: r["tx_hash"].as_str().context("transfer: tx_hash")?.to_string(),
        fee: r["fee"].as_u64().unwrap_or(0),
        metadata: r["tx_metadata"].as_str().filter(|m| !m.is_empty()).context("transfer: tx_metadata")?.to_string(),
        inputs: strings(&r["spent_key_images"]["key_images"]),
        blob: r["tx_blob"].as_str().unwrap_or_default().to_string(),
    })
}

/// The strings of a JSON array; anything else counts as empty.
fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_string)).collect()
}

/// The most one transfer could spend (one subaddress, PRIV-12) from
/// `incoming_transfers` if the outputs `taken` were gone.
fn spendable_without(outputs: &[Value], taken: &[String]) -> u64 {
    let mut by_subaddress: HashMap<u64, u64> = HashMap::new();
    for o in outputs {
        let free = o["unlocked"] == true && o["spent"] == false && o["frozen"] == false;
        let (Some(key_image), Some(minor), Some(amount)) =
            (o["key_image"].as_str(), o["subaddr_index"]["minor"].as_u64(), o["amount"].as_u64())
        else {
            continue;
        };
        if free && !taken.iter().any(|t| t == key_image) {
            let sum = by_subaddress.entry(minor).or_default();
            *sum = sum.saturating_add(amount);
        }
    }
    by_subaddress.into_values().max().unwrap_or(0)
}

/// Whether the wallet holds one of `inputs` as already spent.
/// Every kind under which `get_transfer_by_txid` lists a transaction.
fn transfer_kinds(v: &Value) -> Vec<&str> {
    let all: Vec<&str> = v["transfers"].as_array().into_iter().flatten().filter_map(|t| t["type"].as_str()).collect();
    if all.is_empty() {
        v["transfer"]["type"].as_str().into_iter().collect()
    } else {
        all
    }
}

fn any_spent(outputs: &[Value], inputs: &[String]) -> bool {
    outputs.iter().any(|o| o["spent"] == true && inputs.iter().any(|i| o["key_image"].as_str() == Some(i)))
}

/// Whether an RPC URL names this machine. Without TLS, a login and every
/// wallet call cross the network in the clear for any other host.
pub fn is_loopback_url(url: &str) -> bool {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_owned)).is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

/// The body of an answer of at most `max` bytes. A server that is not ours
/// could otherwise send data until our memory runs out. Errors leave out the
/// URL, which may hold a key.
pub async fn read_capped(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| anyhow!("{}", e.without_url()))? {
        ensure!(body.len() + chunk.len() <= max, "the answer is too long");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The largest unlocked balance in `get_balance`'s `per_subaddress`.
pub fn largest_unlocked(per_subaddress: &Value) -> u64 {
    per_subaddress
        .as_array()
        .and_then(|list| list.iter().filter_map(|e| e["unlocked_balance"].as_u64()).max())
        .unwrap_or(0)
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// What happens in a swap's joint wallet. These use `self` throughout: one
/// that took a step in the other wallet-rpc would take it in the user's own
/// wallet. Only the trait's methods call them, through [`WalletRpc::joint`].
impl WalletRpc {
    async fn joint_height_here(&self, w: &JointWallet) -> Result<u64> {
        let mut s = self.session.lock().await;
        let name = format!("{}-view", w.label);
        let expected = self.select_joint(&mut s, &name, w, &w.view, None, w.restore_height).await?;
        self.refresh().await?;
        let r: Value = self.call("get_height", json!({})).await?;
        self.still(&mut s, &expected).await?;
        r["height"].as_u64().context("height")
    }

    async fn joint_outputs_here(&self, w: &JointWallet) -> Result<Vec<XmrOutput>> {
        let mut s = self.session.lock().await;
        let name = format!("{}-view", w.label);
        let expected = self.select_joint(&mut s, &name, w, &w.view, None, w.restore_height).await?;
        self.refresh().await?;

        // Per-transaction confirmations / unlock time.
        let t: Value = self.call("get_transfers", json!({ "in": true, "pool": true })).await?;
        let mut by_tx: HashMap<String, (u64, u64)> = HashMap::new();
        for e in t["in"].as_array().into_iter().flatten() {
            let txid = e["txid"].as_str().unwrap_or_default().to_string();
            by_tx.insert(txid, (e["confirmations"].as_u64().unwrap_or(0), e["unlock_time"].as_u64().unwrap_or(0)));
        }

        // Per-output amounts and one-time keys (confirmed outputs).
        let inc: Value = self.call("incoming_transfers", json!({ "transfer_type": "all" })).await?;
        let mut outputs = Vec::new();
        for o in inc["transfers"].as_array().into_iter().flatten() {
            let txid = o["tx_hash"].as_str().unwrap_or_default().to_string();
            let key = o["pubkey"].as_str().and_then(hex32).context("output pubkey")?;
            let (confirmations, unlock_time) = by_tx.get(&txid).copied().unwrap_or((0, 0));
            outputs.push(XmrOutput {
                txid,
                amount: o["amount"].as_u64().unwrap_or(0),
                one_time_key: Some(key),
                confirmations,
                unlock_time,
            });
        }
        // Mempool entries: visible to Bob's "seen" check, never confirmed.
        for e in t["pool"].as_array().into_iter().flatten() {
            outputs.push(XmrOutput {
                txid: e["txid"].as_str().unwrap_or_default().to_string(),
                amount: e["amount"].as_u64().unwrap_or(0),
                one_time_key: None,
                confirmations: 0,
                unlock_time: e["unlock_time"].as_u64().unwrap_or(0),
            });
        }
        self.still(&mut s, &expected).await?;
        Ok(outputs)
    }

    async fn joint_funds_here(&self, w: &JointWallet, keys: &SweepKeys) -> Result<JointFunds> {
        ensure!(keys.spend.public_key().to_bytes() == w.address.spend, "sweep key does not match the joint address");
        let mut s = self.session.lock().await;
        let name = format!("{}-spend", w.label);
        let expected = self.select_joint(&mut s, &name, w, &keys.view, Some(&keys.spend), keys.restore_height).await?;
        self.refresh().await?;
        let b: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        let t: Value =
            self.call("get_transfers", json!({ "in": true, "out": true, "pending": true, "pool": true })).await?;
        self.still(&mut s, &expected).await?;
        let (balance, unlocked) = (b["balance"].as_u64().unwrap_or(0), b["unlocked_balance"].as_u64().unwrap_or(0));
        let entries = |key: &str| t[key].as_array().cloned().unwrap_or_default();
        let received = entries("in")
            .iter()
            .chain(&entries("pool"))
            .fold(0u64, |sum, e| sum.saturating_add(e["amount"].as_u64().unwrap_or(0)));
        // With the spend key the wallet recognises every spend of its
        // outputs, including sweeps made by an earlier device. Failed
        // (dropped) transactions are not listed: their outputs are back.
        let mut spends: Vec<(String, u64)> = vec![];
        for (key, mined) in [("out", true), ("pending", false), ("pool", false)] {
            for e in entries(key) {
                let txid = e["txid"].as_str().unwrap_or_default().to_string();
                let confirmations = if mined { e["confirmations"].as_u64().unwrap_or(0) } else { 0 };
                if !spends.iter().any(|(t, _)| *t == txid) {
                    spends.push((txid, confirmations));
                }
            }
        }
        Ok(JointFunds { received, unlocked, locked: balance.saturating_sub(unlocked), spends })
    }

    /// Two-phase and fenced (R2, RACE-8): builds the sweep without relaying
    /// it, proves the joint wallet was open throughout and that the
    /// transactions spend no more than its unlocked balance, then relays.
    async fn sweep_here(&self, w: &JointWallet, keys: &SweepKeys, dest: &Address) -> Result<Vec<String>, SweepError> {
        if keys.spend.public_key().to_bytes() != w.address.spend {
            return Err(SweepError::Other(anyhow!("sweep key does not match the joint address")));
        }
        if *dest == w.address {
            return Err(SweepError::Other(anyhow!("refusing to sweep the joint wallet to itself")));
        }
        let mut s = self.session.lock().await;
        let name = format!("{}-spend", w.label);
        let expected = self.select_joint(&mut s, &name, w, &keys.view, Some(&keys.spend), keys.restore_height).await?;
        self.refresh().await?;
        let b: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        let unlocked = b["unlocked_balance"].as_u64().unwrap_or(0);
        if unlocked == 0 {
            return Err(SweepError::NotYetSpendable);
        }
        let r: Value = self
            .call(
                "sweep_all",
                json!({
                    "address": dest.to_string(),
                    "account_index": 0,
                    "do_not_relay": true,
                    "get_tx_metadata": true,
                }),
            )
            .await?;
        self.still(&mut s, &expected).await?;
        let list = |key: &str| r[key].as_array().cloned().unwrap_or_default();
        let txids: Vec<String> = list("tx_hash_list").iter().filter_map(|t| t.as_str().map(str::to_string)).collect();
        let metadata: Vec<String> =
            list("tx_metadata_list").iter().filter_map(|t| t.as_str().map(str::to_string)).collect();
        if txids.is_empty() || txids.len() != metadata.len() {
            return Err(SweepError::Other(anyhow!("sweep_all returned no usable transactions")));
        }
        // Built from the joint wallet: never more than what it holds.
        let spent = list("amount_list")
            .iter()
            .chain(&list("fee_list"))
            .fold(0u64, |sum, v| sum.saturating_add(v.as_u64().unwrap_or(0)));
        if spent == 0 || spent > unlocked {
            return Err(SweepError::Other(anyhow!(
                "sweep spends {spent} but the joint wallet holds {unlocked}; discarded without relaying"
            )));
        }
        for m in &metadata {
            self.still(&mut s, &expected).await?;
            let _: Value = self.call("relay_tx", json!({ "hex": m })).await?;
        }
        Ok(txids)
    }

    async fn prepare_joint_payment_here(
        &self,
        w: &JointWallet,
        keys: &SweepKeys,
        to: &Address,
        amount: u64,
        rest: &Address,
    ) -> Result<PreparedTx> {
        ensure!(keys.spend.public_key().to_bytes() == w.address.spend, "sweep key does not match the joint address");
        ensure!(*rest != w.address && *to != w.address, "refusing to pay the joint address");
        let mut s = self.session.lock().await;
        let name = format!("{}-spend", w.label);
        let expected = self.select_joint(&mut s, &name, w, &keys.view, Some(&keys.spend), keys.restore_height).await?;
        self.refresh().await?;
        let b: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        let unlocked = b["unlocked_balance"].as_u64().unwrap_or(0);
        let left = unlocked.checked_sub(amount).filter(|l| *l > 0).context("the joint output does not cover it")?;
        // Destinations that add up to everything, the fee taken from the last:
        // no change, which the wallet would send to the joint address.
        let r: Value = self
            .call(
                "transfer",
                json!({
                    "destinations": [
                        { "amount": amount, "address": to.to_string() },
                        { "amount": left, "address": rest.to_string() },
                    ],
                    "subtract_fee_from_outputs": [1],
                    "account_index": 0,
                    "priority": TRANSFER_PRIORITY,
                    "get_tx_key": true,
                    "do_not_relay": true,
                    "get_tx_metadata": true,
                }),
            )
            .await?;
        self.still(&mut s, &expected).await?;
        let (sent, fee) = (r["amount"].as_u64().unwrap_or(0), r["fee"].as_u64().unwrap_or(0));
        ensure!(
            fee > 0 && fee < left && sent.checked_add(fee) == Some(unlocked),
            "the transaction sends {sent} with a fee of {fee} out of {unlocked}; discarded"
        );
        prepared(&r)
    }

    async fn relay_joint_here(&self, w: &JointWallet, keys: &SweepKeys, tx: &PreparedTx) -> Result<Relayed> {
        let mut s = self.session.lock().await;
        let name = format!("{}-spend", w.label);
        let expected = self.select_joint(&mut s, &name, w, &keys.view, Some(&keys.spend), keys.restore_height).await?;
        self.relay_from(&mut s, &expected, tx).await
    }
}

impl MoneroBackend for WalletRpc {
    async fn height(&self) -> Result<u64> {
        let mut s = self.session.lock().await;
        self.select_funding(&mut s).await?;
        self.refresh().await?; // get_height reports the wallet's synced height
        let r: Value = self.call("get_height", json!({})).await?;
        r["height"].as_u64().context("height")
    }

    async fn send(&self, destinations: &[(Address, u64)]) -> Result<SentTx> {
        let mut s = self.session.lock().await;
        self.select_funding(&mut s).await?;
        self.refresh().await?;
        let from = self.funding_subaddress(destinations).await?;
        let destinations: Vec<Value> =
            destinations.iter().map(|(to, amount)| json!({ "amount": amount, "address": to.to_string() })).collect();
        let r: Value = self
            .call(
                "transfer",
                json!({
                    "destinations": destinations,
                    "account_index": 0,
                    "subaddr_indices": [from],
                    "priority": TRANSFER_PRIORITY,
                    "get_tx_key": true,
                }),
            )
            .await?;
        Ok(SentTx { txid: r["tx_hash"].as_str().context("tx_hash")?.to_string(), fee: r["fee"].as_u64().unwrap_or(0) })
    }

    async fn prepare_send(&self, destinations: &[(Address, u64)]) -> Result<PreparedTx> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let prepared = self.build_transfer(destinations).await?;
        self.still(&mut s, &funding).await?;
        Ok(prepared)
    }

    async fn can_fund_apart(&self, first: u64, second: u64) -> Result<bool> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let r: Value = self.call("get_balance", json!({ "account_index": 0 })).await?;
        if pick_subaddress(&r["per_subaddress"], first).is_err() {
            return Ok(false);
        }
        // wallet2 decides which outputs a transfer spends, so ask it: the same
        // transfer, to ourselves, built and thrown away.
        let me = Address::parse(&funding).map_err(|e| anyhow!("{e}"))?;
        let Ok(dry_run) = self.build_transfer(&[(me, first)]).await else { return Ok(false) };
        let outputs = self.outputs().await?;
        self.still(&mut s, &funding).await?;
        // A wallet that does not say which outputs it spends cannot set them aside.
        let need = second.saturating_add(FEE_RESERVE);
        Ok(!dry_run.inputs.is_empty() && spendable_without(&outputs, &dry_run.inputs) >= need)
    }

    async fn set_aside(&self, inputs: &[String]) -> Result<()> {
        ensure!(!inputs.is_empty(), "no inputs to set aside");
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        for key_image in inputs {
            let _: Value = self.call("freeze", json!({ "key_image": key_image })).await?;
        }
        for key_image in inputs {
            let r: Value = self.call("frozen", json!({ "key_image": key_image })).await?;
            ensure!(r["frozen"] == true, "the wallet did not freeze output {key_image}");
        }
        let _: Value = self.call("store", json!({})).await?;
        self.still(&mut s, &funding).await
    }

    async fn release(&self, inputs: &[String]) -> Result<()> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        for key_image in inputs {
            match self.call_raw::<Value>("thaw", json!({ "key_image": key_image })).await? {
                Ok(_) => {}
                // After a reorg or a rescan the output may be gone for good.
                Err(e) if e.message.to_lowercase().contains("not found") => {}
                Err(e) => bail!("wallet-rpc thaw: error {} {}", e.code, e.message),
            }
        }
        let _: Value = self.call("store", json!({})).await?;
        self.still(&mut s, &funding).await
    }

    async fn relay(&self, tx: &PreparedTx) -> Result<Relayed> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.relay_from(&mut s, &funding, tx).await
    }

    async fn fresh_subaddress(&self, label: &str) -> Result<Address> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        let r: Value = self.call("create_address", json!({ "account_index": 0, "label": label })).await?;
        let _: Value = self.call("store", json!({})).await?;
        self.still(&mut s, &funding).await?;
        Address::parse(r["address"].as_str().context("create_address: no address")?).context("create_address")
    }

    async fn received_at(&self, address: &Address) -> Result<Vec<XmrOutput>> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let index: Value = self.call("get_address_index", json!({ "address": address.to_string() })).await?;
        let (major, minor) = (
            index["index"]["major"].as_u64().context("get_address_index: major")?,
            index["index"]["minor"].as_u64().context("get_address_index: minor")?,
        );
        let t: Value = self
            .call(
                "get_transfers",
                json!({ "in": true, "pool": true, "account_index": major, "subaddr_indices": [minor] }),
            )
            .await?;
        self.still(&mut s, &funding).await?;
        let mut outputs = Vec::new();
        for key in ["in", "pool"] {
            for e in t[key].as_array().into_iter().flatten() {
                // Defensive: the RPC filters by subaddress, but check anyway.
                if e["subaddr_index"]["minor"].as_u64() != Some(minor) {
                    continue;
                }
                outputs.push(XmrOutput {
                    txid: e["txid"].as_str().unwrap_or_default().to_string(),
                    amount: e["amount"].as_u64().unwrap_or(0),
                    one_time_key: None,
                    confirmations: if key == "pool" { 0 } else { e["confirmations"].as_u64().unwrap_or(0) },
                    unlock_time: e["unlock_time"].as_u64().unwrap_or(0),
                });
            }
        }
        Ok(outputs)
    }

    async fn find_sent(&self, to: &Address, amount: u64) -> Result<Option<String>> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let t: Value = self.call("get_transfers", json!({ "out": true, "pending": true, "pool": true })).await?;
        self.still(&mut s, &funding).await?;
        let target = to.to_string();
        for key in ["out", "pending", "pool"] {
            for e in t[key].as_array().into_iter().flatten() {
                let hit =
                    e["destinations"].as_array().into_iter().flatten().any(|d| {
                        d["address"].as_str() == Some(target.as_str()) && d["amount"].as_u64() == Some(amount)
                    });
                if hit {
                    return Ok(e["txid"].as_str().map(str::to_string));
                }
            }
        }
        Ok(None)
    }

    async fn transfer_state(&self, txid: &str) -> Result<TransferState> {
        let mut s = self.session.lock().await;
        let funding = self.select_funding(&mut s).await?;
        self.refresh().await?;
        let state = self.sent_state(txid).await;
        self.still(&mut s, &funding).await?;
        state
    }

    // Each of these runs whole on the wallet-rpc that holds the joint wallets.

    async fn joint_height(&self, w: &JointWallet) -> Result<u64> {
        self.joint().joint_height_here(w).await
    }

    async fn joint_outputs(&self, w: &JointWallet) -> Result<Vec<XmrOutput>> {
        self.joint().joint_outputs_here(w).await
    }

    async fn joint_funds(&self, w: &JointWallet, keys: &SweepKeys) -> Result<JointFunds> {
        self.joint().joint_funds_here(w, keys).await
    }

    async fn sweep(&self, w: &JointWallet, keys: &SweepKeys, dest: &Address) -> Result<Vec<String>, SweepError> {
        self.joint().sweep_here(w, keys, dest).await
    }

    async fn prepare_joint_payment(
        &self,
        w: &JointWallet,
        keys: &SweepKeys,
        to: &Address,
        amount: u64,
        rest: &Address,
    ) -> Result<PreparedTx> {
        self.joint().prepare_joint_payment_here(w, keys, to, amount, rest).await
    }

    async fn relay_joint(&self, w: &JointWallet, keys: &SweepKeys, tx: &PreparedTx) -> Result<Relayed> {
        self.joint().relay_joint_here(w, keys, tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swap_core::monero::Network;

    #[test]
    fn a_transfer_is_funded_by_one_subaddress() {
        const XMR: u64 = 1_000_000_000_000;
        let balances = |list: &[(u64, u64)]| {
            Value::Array(
                list.iter().map(|(i, b)| json!({ "address_index": i, "unlocked_balance": b, "balance": b })).collect(),
            )
        };
        let wallet = balances(&[(0, 5 * XMR), (1, XMR / 2), (2, 2 * XMR), (3, XMR + FEE_RESERVE / 2)]);
        // The smallest balance with room for the fee, not the largest.
        assert_eq!(pick_subaddress(&wallet, XMR).unwrap(), 2);
        assert_eq!(pick_subaddress(&wallet, XMR / 4).unwrap(), 1);
        // Without room for the full reserve anywhere, the largest that covers it.
        let tight = balances(&[(0, XMR / 2), (3, XMR + FEE_RESERVE / 2)]);
        assert_eq!(pick_subaddress(&tight, XMR).unwrap(), 3);
        // Spread over several subaddresses: refused rather than merged.
        let spread = balances(&[(0, XMR / 2), (1, XMR / 2), (2, XMR / 2)]);
        assert!(pick_subaddress(&spread, XMR).unwrap_err().to_string().contains("no single subaddress"));
        assert!(pick_subaddress(&Value::Null, 1).is_err());
        assert_eq!(largest_unlocked(&spread), XMR / 2);
        assert_eq!(largest_unlocked(&wallet), 5 * XMR);
    }

    /// Coin control (§8.1): what is left for the upfront fee once the lock's
    /// outputs are set aside, in one subaddress and spendable now.
    #[test]
    fn the_fee_needs_outputs_the_lock_does_not_take() {
        let out = |ki: &str, minor: u64, amount: u64, unlocked: bool, spent: bool, frozen: bool| {
            json!({ "key_image": ki, "subaddr_index": { "major": 0, "minor": minor }, "amount": amount,
                    "unlocked": unlocked, "spent": spent, "frozen": frozen })
        };
        let wallet = [
            out("a", 0, 50, true, false, false),
            out("b", 0, 7, true, false, false),
            out("c", 1, 9, true, false, false),
            out("locked", 2, 99, false, false, false),
            out("spent", 2, 99, true, true, false),
            out("frozen", 2, 99, true, false, true),
            json!({ "amount": 99 }),
        ];
        let taken = |list: &[&str]| spendable_without(&wallet, &list.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(taken(&[]), 57);
        // Never summed across subaddresses, and never an output that is
        // locked, spent or already set aside.
        assert_eq!(taken(&["a"]), 9);
        assert_eq!(taken(&["a", "c"]), 7);
        assert_eq!(taken(&["a", "b", "c"]), 0);

        assert!(any_spent(&wallet, &["x".into(), "spent".into()]));
        assert!(!any_spent(&wallet, &["a".into(), "frozen".into()]));
        assert!(!any_spent(&wallet, &[]), "a transfer of unknown inputs is never called a conflict");
    }

    /// Outputs set aside are still ours: leaving them out would look like a
    /// loss, and counting them as spendable would promise them twice.
    #[test]
    fn own_funds_count_what_is_set_aside() {
        let out = |amount: u64, unlocked: bool, frozen: bool| json!({ "amount": amount, "spent": false, "unlocked": unlocked, "frozen": frozen });
        let balance = json!({ "balance": 60, "unlocked_balance": 50, "per_subaddress": [
            { "address_index": 0, "balance": 30, "unlocked_balance": 20 },
            { "address_index": 1, "balance": 30, "unlocked_balance": 30 },
        ]});
        let outputs = [out(20, true, false), out(30, true, false), out(10, false, false), out(7, true, true)];
        let funds = OwnFunds::read(&balance, &outputs);
        assert_eq!(funds, OwnFunds { total: 67, at_once: 30, spendable: vec![20, 30] });
        assert_eq!(OwnFunds::read(&Value::Null, &[]), OwnFunds::default());
    }

    #[test]
    fn loopback_urls_are_recognised() {
        for local in ["http://127.0.0.1:18083/json_rpc", "http://localhost:1/json_rpc", "http://[::1]:18083/json_rpc"] {
            assert!(is_loopback_url(local), "{local}");
        }
        for remote in ["http://10.0.0.2:18083/json_rpc", "http://wallet.example:18083/json_rpc", "not a url"] {
            assert!(!is_loopback_url(remote), "{remote}");
        }
    }

    fn share(b: u8) -> SecretKey {
        SecretKey::from_bytes([b; 32]).unwrap()
    }

    /// CRY-7: every file has its own password, a restart derives the same
    /// one, and nothing the counterparty holds derives it.
    #[test]
    fn joint_wallet_passwords_are_per_file_stable_and_private() {
        let secret = WalletSecret::derive(&share(1), "swap-ab-alice");
        let (view, spend) = (secret.password("swap-ab-alice-view"), secret.password("swap-ab-alice-spend"));
        assert_ne!(*view, *spend);
        assert_eq!(view.len(), 64);
        assert_eq!(*view, *WalletSecret::derive(&share(1), "swap-ab-alice").password("swap-ab-alice-view"));
        // The other party's share, or the joint view key it knows, gives another password.
        assert_ne!(*view, *WalletSecret::derive(&share(2), "swap-ab-alice").password("swap-ab-alice-view"));
        assert_ne!(*view, *WalletSecret::from_public(&[1; 32], "swap-ab-alice").password("swap-ab-alice-view"));
        assert_eq!(format!("{secret:?}"), "WalletSecret(..)");
    }

    /// A wallet-rpc that answers `answers` and remembers what it was asked.
    async fn fake_rpc(answers: fn(&str) -> Value) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/json_rpc", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let log = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut request, mut buf) = (vec![], [0u8; 4096]);
                let method = loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let body = request.windows(4).position(|w| w == b"\r\n\r\n").map(|i| &request[i + 4..]);
                    if let Some(v) = body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                        break v["method"].as_str().unwrap().to_string();
                    }
                    assert!(n > 0, "request cut short");
                };
                let body = json!({ "jsonrpc": "2.0", "id": "0", "result": answers(&method) }).to_string();
                log.lock().unwrap().push(method);
                let head = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
                stream.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
            }
        });
        (url, asked)
    }

    /// With a wallet-rpc of their own, the joint wallets never touch the
    /// user's: a sweep built there would send the user's own funds.
    #[tokio::test]
    async fn joint_wallets_stay_in_their_own_wallet_rpc() {
        let (funding, asked_funding) = fake_rpc(|_| json!({})).await;
        let (joint, asked_joint) = fake_rpc(|method| match method {
            "get_address" => json!({ "address": fake_joint().0.address.to_string() }),
            "get_balance" => json!({ "balance": 10, "unlocked_balance": 10 }),
            "get_height" => json!({ "height": 7 }),
            "sweep_all" => {
                json!({ "tx_hash_list": ["aa"], "tx_metadata_list": ["bb"], "amount_list": [9], "fee_list": [1] })
            }
            _ => json!({}),
        })
        .await;
        fn fake_joint() -> (JointWallet, SweepKeys) {
            let address = Address::standard(Network::Mainnet, &share(3).public_key(), &share(4).public_key());
            let secret = WalletSecret::derive(&share(1), "swap");
            let wallet = JointWallet { label: "swap".into(), address, view: share(4), restore_height: 1, secret };
            (wallet, SweepKeys { spend: share(3), view: share(4), restore_height: 1 })
        }
        let (wallet, keys) = fake_joint();
        let own = Address::standard(Network::Mainnet, &share(5).public_key(), &share(6).public_key());
        let rpc = WalletRpc::new(&funding, "main", "").with_joint(WalletRpc::new(&joint, "", ""));
        assert_eq!(rpc.joint_height(&wallet).await.unwrap(), 7);
        assert!(rpc.joint_outputs(&wallet).await.unwrap().is_empty());
        assert_eq!(rpc.joint_funds(&wallet, &keys).await.unwrap().unlocked, 10);
        assert_eq!(rpc.sweep(&wallet, &keys, &own).await.unwrap(), ["aa"]);
        assert_eq!(*asked_funding.lock().unwrap(), Vec::<String>::new());
        let asked = asked_joint.lock().unwrap().clone();
        assert!(asked.contains(&"sweep_all".into()) && asked.contains(&"relay_tx".into()), "{asked:?}");
        // And without one, everything happens in the only one there is.
        assert!(WalletRpc::new(&funding, "main", "").joint_height(&wallet).await.is_err());
        assert!(!asked_funding.lock().unwrap().is_empty());
    }
}
