//! RPC access for the reference client (PROTOCOL.md §8.3 S1, S3, S4).

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use futures_util::future::{join_all, BoxFuture, FutureExt};
use solana_account_decoder_client_types::UiAccountEncoding;
use solana_commitment_config::{CommitmentConfig, CommitmentLevel};
use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use solana_rpc_client::{
    api::{client_error::ErrorKind as ClientErrorKind, request::RpcError},
    http_sender::HttpSender,
    nonblocking::rpc_client::RpcClient,
    rpc_client::{GetConfirmedSignaturesForAddress2Config, RpcClientConfig},
};
use solana_rpc_client_types::{
    config::{
        RpcAccountInfoConfig, RpcProgramAccountsConfig, RpcSendTransactionConfig, RpcSimulateTransactionConfig,
        RpcTransactionConfig,
    },
    filter::{Memcmp, RpcFilterType},
};
use solana_signature::Signature;
use solana_transaction::Transaction;
use solana_transaction_status_client_types::UiTransactionEncoding;
use swap_core::escrow::EscrowView;
use tracing::warn;

use crate::{
    account::{
        clock_unix_timestamp, decode_escrow_account, decode_swap, mint_decimals, token_account_amount, vault_payable,
        EscrowAccount, SWAP_ACCOUNT_LEN,
    },
    fault::crash_point,
    history::{locks_in, reveals_in, RevealTx},
    program::{
        decode_program_status, program_data_address, set_compute_unit_limit, set_compute_unit_price, swap_address,
        Escrow, ProgramStatus, CLOCK_SYSVAR,
    },
    quorum::{agreed_clock, majority},
    signer::TxSigner,
};

/// One endpoint's answer to an agreed read: the slot it was served at and
/// the value.
type Read<'c, T> = BoxFuture<'c, Result<(u64, T)>>;

/// A read that does not answer in time counts as a failure.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Agreement attempts, to ride out endpoints a few slots apart.
const AGREE_ATTEMPTS: u32 = 3;
const AGREE_RETRY: Duration = Duration::from_secs(1);

/// An account as compared across endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RawAccount {
    owner: Pubkey,
    lamports: u64,
    data: Vec<u8>,
}

/// Upper bound on signatures scanned for one escrow address. Anyone can add
/// transactions that merely mention the address; beyond this the lookup
/// fails loudly instead of running unbounded (§10 T19).
const MAX_HISTORY: usize = 5_000;
/// The claim's block time lies within this many seconds of the reveal time
/// the escrow recorded (block time and the Clock sysvar differ slightly).
const REVEAL_TIME_SLACK: i64 = 120;
/// Signature pages (1 000 each) a time-bounded reveal search reads at most.
/// Skipping by block time needs no `getTransaction`, so spam outside the
/// window costs the search little (§10 T19).
const MAX_HISTORY_PAGES: usize = 200;
/// Transactions fetched at most inside the time window.
const MAX_REVEAL_CANDIDATES: usize = 20_000;
/// The landing monitor gives up after this long with the outcome unknown. A
/// recent blockhash expires within about 90 s; a monitor still running long
/// after means a stalled or stuck RPC, and the caller must re-observe.
const MONITOR_LIMIT: Duration = Duration::from_secs(300);

/// Outcome of a submission that did not reach finality.
#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    /// Refused before broadcast (preflight, blockhash or clock unavailable):
    /// it was never sent and can never land.
    #[error("transaction not sent: {0}")]
    NotSent(String),
    /// The blockhash expired on the finalized chain and no history knows the
    /// signature: it can never land, so it is safe to rebuild and resubmit.
    #[error("transaction expired without landing")]
    Expired,
    /// The deadline passed before signing (S2): nothing was sent.
    #[error("signing deadline passed; nothing sent")]
    DeadlinePassed,
    /// The cluster is not producing blocks (S6): nothing was sent.
    #[error("cluster is not producing blocks; nothing sent")]
    ClusterStalled,
    /// The transaction landed and failed.
    #[error("transaction failed on-chain: {0}")]
    Failed(String),
    /// The RPC failed after broadcasting: the transaction may or may not land.
    #[error(transparent)]
    Rpc(#[from] anyhow::Error),
}

impl SubmitError {
    /// Whether this transaction provably never landed and never will.
    pub fn provably_not_landed(&self) -> bool {
        matches!(self, Self::NotSent(_) | Self::Expired | Self::DeadlinePassed | Self::ClusterStalled)
    }
}

/// How one transaction is submitted (§8.3).
#[derive(Clone, Copy, Debug)]
pub struct SubmitOpts {
    /// Latest on-chain time at which the transaction may be signed (S2),
    /// checked against a fresh clock read before every attempt.
    pub deadline: Option<i64>,
    /// Sign only while the cluster produces blocks (S6). For secret-bearing
    /// transactions.
    pub require_live_cluster: bool,
    /// Most lamports one attempt may pay as priority fee.
    pub max_priority_lamports: u64,
    /// Attempts with a fresh blockhash, each after the previous provably expired.
    pub attempts: u32,
}

/// Most priority fee, in lamports, one attempt of a transaction with a
/// deadline may pay.
pub const URGENT_MAX_PRIORITY: u64 = 50_000;
/// Most priority fee one attempt of a deadline-free transaction (`settle`,
/// `close`) may pay. It can wait out congestion, and a recipient funded by a
/// gas top-up must still afford it after its claim.
pub const PATIENT_MAX_PRIORITY: u64 = 10_000;

impl Default for SubmitOpts {
    fn default() -> Self {
        Self { deadline: None, require_live_cluster: false, max_priority_lamports: URGENT_MAX_PRIORITY, attempts: 3 }
    }
}

impl SubmitOpts {
    /// For `claim` and `refund`: they publish a secret, so they are signed
    /// only before `deadline` and while the cluster is live.
    pub fn secret_bearing(deadline: i64) -> Self {
        Self { deadline: Some(deadline), require_live_cluster: true, ..Self::default() }
    }

    /// For `settle` and `close`: no deadline, a low priority fee.
    pub fn patient() -> Self {
        Self { max_priority_lamports: PATIENT_MAX_PRIORITY, ..Self::default() }
    }
}

/// A signed transaction, and the last block height at which it can land.
#[derive(Clone, Debug)]
pub struct SignedTx {
    pub tx: Transaction,
    pub last_valid: u64,
}

/// Result of [`SolanaRpc::find_swaps`].
#[derive(Debug, Default)]
pub struct SwapDiscovery {
    pub swaps: Vec<EscrowView>,
    /// Whether the history scan reached the beginning of the address's
    /// history (closed swaps older than the scan limit are otherwise missed).
    pub complete: bool,
    /// Accounts or transactions that could not be decoded and were skipped.
    pub skipped: usize,
    /// Open swaps the endpoints named and did not agree on: search again.
    pub unread: usize,
}

pub struct SolanaRpc {
    /// Every client takes part in agreed reads (escrow, clock, cluster) and
    /// receives broadcasts. The first one is primary: preflight, fees,
    /// balances and history.
    clients: Vec<RpcClient>,
    pub escrow: Escrow,
    /// Lowest slot of the last agreed read per commitment. Later reads pass
    /// it as `minContextSlot`, so no endpoint can serve an older state.
    seen_finalized: AtomicU64,
    seen_confirmed: AtomicU64,
    rent: Mutex<HashMap<usize, u64>>,
}

impl std::fmt::Debug for SolanaRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SolanaRpc")
            .field("rpcs", &self.clients.len())
            .field("program", &self.escrow.program_id)
            .finish()
    }
}

impl SolanaRpc {
    pub fn new(urls: &[String], program_id: Pubkey) -> Result<Self> {
        Self::with_proxy(urls, program_id, None)
    }

    /// `proxy`: a `socks5h://` URL, such as a local Tor client, that every
    /// request goes through (PRIV-6). Requests then carry no client headers.
    /// An endpoint on this machine is reached directly: Tor refuses private
    /// addresses, and a local node learns nothing the proxy would hide.
    pub fn with_proxy(urls: &[String], program_id: Pubkey, proxy: Option<&str>) -> Result<Self> {
        if urls.is_empty() {
            bail!("at least one Solana RPC url is required");
        }
        let clients = urls
            .iter()
            .map(|u| -> Result<RpcClient> {
                let Some(proxy) = proxy.filter(|_| !is_loopback_url(u)) else {
                    return Ok(RpcClient::new_with_commitment(u.clone(), CommitmentConfig::confirmed()));
                };
                let http = reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(proxy).context("Solana RPC proxy")?)
                    .connect_timeout(Duration::from_secs(30))
                    .timeout(Duration::from_secs(60))
                    .build()
                    .context("Solana RPC client")?;
                Ok(RpcClient::new_sender(
                    HttpSender::new_with_client(u.clone(), http),
                    RpcClientConfig::with_commitment(CommitmentConfig::confirmed()),
                ))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            clients,
            escrow: Escrow::new(program_id),
            seen_finalized: AtomicU64::new(0),
            seen_confirmed: AtomicU64::new(0),
            rent: Mutex::new(HashMap::new()),
        })
    }

    /// Number of configured endpoints.
    pub fn endpoints(&self) -> usize {
        self.clients.len()
    }

    fn primary(&self) -> &RpcClient {
        &self.clients[0]
    }

    fn seen(&self, commitment: CommitmentConfig) -> &AtomicU64 {
        match commitment.commitment {
            CommitmentLevel::Finalized => &self.seen_finalized,
            _ => &self.seen_confirmed,
        }
    }

    /// Runs `read` on every endpoint at once, each with `min_slot`.
    async fn read_all<T>(
        &self,
        min_slot: u64,
        read: &(impl for<'c> Fn(&'c RpcClient, u64) -> Read<'c, T> + Sync),
    ) -> Vec<Result<(u64, T)>> {
        join_all(self.clients.iter().map(|c| async move {
            tokio::time::timeout(READ_TIMEOUT, read(c, min_slot)).await.unwrap_or_else(|_| Err(anyhow!("timed out")))
        }))
        .await
    }

    /// The value a majority of endpoints agree on (S8). With `seen`, reads
    /// start from the last agreed slot and advance it.
    async fn agree<T: PartialEq + Clone>(
        &self,
        what: &str,
        seen: Option<&AtomicU64>,
        read: impl for<'c> Fn(&'c RpcClient, u64) -> Read<'c, T> + Sync,
    ) -> Result<T> {
        let mut last = None;
        for attempt in 0..AGREE_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(AGREE_RETRY).await;
            }
            let min_slot = seen.map_or(0, |s| s.load(Ordering::Acquire));
            let answers = self.read_all(min_slot, &read).await;
            let values: Vec<Result<&T, ()>> =
                answers.iter().map(|a| a.as_ref().map(|(_, v)| v).map_err(|_| ())).collect();
            match majority(&values) {
                Ok((value, members)) => {
                    let dissent: Vec<usize> =
                        (0..answers.len()).filter(|i| !members.contains(i) && answers[*i].is_ok()).collect();
                    if !dissent.is_empty() {
                        warn!(endpoints = ?dissent, "Solana RPC endpoints disagree with the majority on {what}");
                    }
                    if let Some(seen) = seen {
                        let slot = members.iter().filter_map(|i| answers[*i].as_ref().ok()).map(|(s, _)| *s).min();
                        seen.fetch_max(slot.unwrap_or(0), Ordering::AcqRel);
                    }
                    return Ok(value.clone());
                }
                Err(e) => last = Some(e),
            }
        }
        bail!("Solana RPCs do not agree on {what}: {}", last.map(|e| e.to_string()).unwrap_or_default())
    }

    /// On-chain time (Clock sysvar) at confirmed commitment, agreed by a
    /// majority of endpoints within a few seconds (S8). Decisions use this,
    /// never local time.
    pub async fn now(&self) -> Result<i64> {
        let mut last = None;
        for attempt in 0..AGREE_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(AGREE_RETRY).await;
            }
            let readings = self
                .read_all(0, &|c, _| {
                    async move {
                        let acc = c
                            .get_account_with_commitment(&CLOCK_SYSVAR, CommitmentConfig::confirmed())
                            .await?
                            .value
                            .context("clock sysvar missing")?;
                        Ok((0, clock_unix_timestamp(&acc.data).context("malformed clock sysvar")?))
                    }
                    .boxed()
                })
                .await;
            let times: Vec<Result<i64, ()>> =
                readings.iter().map(|r| r.as_ref().map(|(_, t)| *t).map_err(|_| ())).collect();
            match agreed_clock(&times) {
                Ok(t) => return Ok(t),
                Err(e) => last = Some(e),
            }
        }
        bail!("Solana RPCs do not agree on the time: {}", last.map(|e| e.to_string()).unwrap_or_default())
    }

    pub async fn genesis_hash(&self) -> Result<[u8; 32]> {
        self.agree("the genesis hash", None, |c, _| {
            async move { Ok((0, c.get_genesis_hash().await?.to_bytes())) }.boxed()
        })
        .await
    }

    /// Rent-exempt minimum for `len` bytes, agreed once and cached.
    async fn rent_exempt(&self, len: usize) -> Result<u64> {
        if let Some(r) = self.rent.lock().expect("rent cache").get(&len) {
            return Ok(*r);
        }
        let r = self
            .agree("the rent", None, |c, _| {
                async move { Ok((0, c.get_minimum_balance_for_rent_exemption(len).await?)) }.boxed()
            })
            .await?;
        self.rent.lock().expect("rent cache").insert(len, r);
        Ok(r)
    }

    /// Whether a majority of endpoints see `sig`'s blockhash expired on the
    /// finalized chain and know nothing of the signature.
    async fn agreed_expiry(&self, sig: &Signature, last_valid: u64) -> Result<bool> {
        let sig = *sig;
        self.agree("a transaction's expiry", None, |c, _| {
            async move {
                let height = c.get_block_height_with_commitment(CommitmentConfig::finalized()).await?;
                if height <= last_valid {
                    return Ok((0, false));
                }
                let status = c.get_signature_statuses_with_history(&[sig]).await?.value.into_iter().next().flatten();
                Ok((0, status.is_none()))
            }
            .boxed()
        })
        .await
    }

    /// The escrow program's upgrade authority and executable hash, agreed
    /// by a majority of endpoints (ONC-6).
    pub async fn program_status(&self) -> Result<ProgramStatus> {
        let program_id = self.escrow.program_id;
        let programdata = program_data_address(&program_id);
        let accounts = self
            .agree("the escrow program", Some(self.seen(CommitmentConfig::finalized())), |c, min| {
                Self::read_accounts(c, [program_id, programdata], CommitmentConfig::finalized(), min)
            })
            .await?;
        let program = accounts[0].as_ref().with_context(|| format!("escrow program {program_id} not found"))?;
        decode_program_status(&program_id, &program.owner, &program.data, accounts[1].as_ref().map(|a| &a.data[..]))
            .map_err(|e| anyhow!(e))
    }

    /// Accounts at `keys` from one endpoint, in one consistent snapshot.
    fn read_accounts<'c>(
        c: &'c RpcClient,
        keys: [Pubkey; 2],
        commitment: CommitmentConfig,
        min_slot: u64,
    ) -> Read<'c, Vec<Option<RawAccount>>> {
        async move {
            let config = RpcAccountInfoConfig {
                encoding: Some(UiAccountEncoding::Base64),
                commitment: Some(commitment),
                data_slice: None,
                min_context_slot: (min_slot > 0).then_some(min_slot),
            };
            let r = c.get_multiple_ui_accounts_with_config(&keys, config).await?;
            let accounts = r
                .value
                .into_iter()
                .map(|a| {
                    a.map(|a| {
                        Ok(RawAccount {
                            owner: a.owner.parse().map_err(|_| anyhow!("bad account owner from RPC"))?,
                            lamports: a.lamports,
                            data: a.data.decode().context("undecodable account data from RPC")?,
                        })
                    })
                    .transpose()
                })
                .collect::<Result<_>>()?;
            Ok((r.context.slot, accounts))
        }
        .boxed()
    }

    pub async fn balance(&self, key: &Pubkey) -> Result<u64> {
        Ok(self.primary().get_balance(key).await?)
    }

    /// Amount held by a token account; zero if it does not exist.
    pub async fn token_balance(&self, account: &Pubkey) -> Result<u64> {
        Ok(self
            .primary()
            .get_account_with_commitment(account, CommitmentConfig::confirmed())
            .await?
            .value
            .and_then(|a| token_account_amount(&a.data))
            .unwrap_or(0))
    }

    /// Decimals of an SPL mint, which must belong to `token_program`.
    pub async fn mint_decimals(&self, mint: &Pubkey, token_program: &Pubkey) -> Result<u8> {
        let account = self
            .primary()
            .get_account_with_commitment(mint, CommitmentConfig::finalized())
            .await?
            .value
            .context("the mint does not exist on this cluster")?;
        if account.owner != *token_program {
            bail!("the mint belongs to another token program");
        }
        mint_decimals(&account.data).context("not an initialized token mint")
    }

    /// Fetches and decodes the account at the escrow's canonical PDA: the
    /// open swap, or the record `close` left (§6.5). Enforces E1: the account
    /// must be owned by the escrow program and live at
    /// `["swap", depositor, swap_id]`.
    pub async fn fetch_escrow(
        &self,
        depositor: &Pubkey,
        swap_id: &[u8; 32],
        commitment: CommitmentConfig,
    ) -> Result<Option<EscrowAccount>> {
        let address = self.escrow.swap(depositor, swap_id);
        let vault_address = self.escrow.vault(&address);
        // Escrow and vault in one snapshot, agreed by a majority (S8).
        let accounts = self
            .agree("the escrow account", Some(self.seen(commitment)), |c, min| {
                Self::read_accounts(c, [address, vault_address], commitment, min)
            })
            .await?;
        let mut accounts = accounts.into_iter();
        let (Some(acc), vault) = (accounts.next().flatten(), accounts.next().flatten()) else {
            return Ok(None);
        };
        if acc.owner != self.escrow.program_id {
            bail!("escrow account {address} is not owned by the escrow program");
        }
        let mut view = match decode_escrow_account(&address, &acc.data).map_err(|e| anyhow!("{e}"))? {
            // The address is the canonical PDA of (depositor, swap_id) and only
            // the program can write a record there.
            closed @ EscrowAccount::Closed(_) => return Ok(Some(closed)),
            EscrowAccount::Open(view) => view,
        };
        if view.depositor.0 != depositor.to_bytes() || view.swap_id != *swap_id {
            bail!("escrow account content does not match its address");
        }
        view.escrowed_balance = if view.settled {
            None
        } else if view.mint.is_zero() {
            let rent = self.rent_exempt(acc.data.len()).await?;
            Some(acc.lamports.saturating_sub(rent))
        } else {
            // A missing or unsound vault pays nothing (E3, CLI-17).
            Some(vault.map_or(0, |v| vault_payable(&v.owner, &v.data, &view.token_program, &view.mint, &view.address)))
        };
        Ok(Some(EscrowAccount::Open(view)))
    }

    /// Signs with a *recent blockhash* (S1: never a durable nonce, so the
    /// transaction cannot land after ~150 slots), broadcasts to every RPC
    /// (S3) and waits for finalized commitment (S4).
    /// The claim or refund carried by a finalized, successful transaction on
    /// the escrow of `(depositor, swap_id)` (§15).
    pub async fn reveal_in_transaction(
        &self,
        signature: &str,
        depositor: &Pubkey,
        swap_id: &[u8; 32],
    ) -> Result<Option<RevealTx>> {
        let sig: Signature = signature.parse().map_err(|_| anyhow!("invalid transaction signature {signature}"))?;
        let config = RpcTransactionConfig {
            encoding: Some(UiTransactionEncoding::Base64),
            commitment: Some(CommitmentConfig::finalized()),
            max_supported_transaction_version: Some(0),
            min_context_slot: None,
        };
        let tx = self.clients[0]
            .get_transaction_with_config(&sig, config)
            .await
            .with_context(|| format!("transaction {signature} not found at finalized commitment"))?;
        let (swap, _) = swap_address(&self.escrow.program_id, depositor, swap_id);
        let found = reveals_in(&tx, &self.escrow.program_id, &swap).map_err(|e| anyhow!(e))?;
        Ok(found.into_iter().next().map(|(phase, secret)| RevealTx {
            signature: signature.to_string(),
            slot: tx.slot,
            block_time: tx.block_time,
            phase,
            secret,
        }))
    }

    /// Whether this node's ledger reaches back to on-chain time `t`. Pruned
    /// nodes (including `solana-test-validator` by default) forget old
    /// transactions, and a missing claim on them proves nothing (R7).
    pub async fn history_reaches(&self, t: i64) -> Result<bool> {
        let first = self.primary().get_first_available_block().await.context("getFirstAvailableBlock")?;
        if first == 0 {
            return Ok(true);
        }
        let time = self.primary().get_block_time(first).await.context("getBlockTime")?;
        Ok(time <= t)
    }

    /// Every escrow naming `me` as depositor or recipient (§14.3): open
    /// accounts through `getProgramAccounts`, plus closed ones rebuilt from
    /// `lock` transactions in `me`'s finalized history (the program lists the
    /// recipient in `lock` for this). An address holds one swap ever (I9),
    /// so open state and history describe the same swap; open state wins.
    ///
    /// Never fails because of one bad account or a long history: open swaps,
    /// the ones with deadlines, are always returned, and `complete` says
    /// whether the history scan covered everything. Any endpoint can name an
    /// open swap, and only a majority says what is in it (S8): one that lies
    /// can neither hide a swap, nor alter it, nor invent one.
    ///
    /// `ours` tells which escrows are worth reading, best by their keys:
    /// anyone can lock funds for `me`, or claim that somebody did.
    pub async fn find_swaps(&self, me: &Pubkey, ours: impl Fn(&EscrowView) -> bool) -> Result<SwapDiscovery> {
        let mut named: Vec<(Pubkey, [u8; 32])> = vec![];
        let mut skipped = 0usize;
        let mut answered = 0usize;
        let mut last_error = None;
        for client in &self.clients {
            match self.open_swaps(client, me, &ours, &mut skipped).await {
                Ok(swaps) => {
                    answered += 1;
                    for s in swaps {
                        if !named.contains(&s) {
                            named.push(s);
                        }
                    }
                }
                Err(e) => last_error = Some(e),
            }
        }
        if answered == 0 {
            return Err(last_error.unwrap_or_else(|| anyhow!("no Solana RPC answered")));
        }
        let complete_open = answered == self.clients.len();
        let mut found: Vec<EscrowView> = vec![];
        let mut unread = 0usize;
        for (depositor, swap_id) in named {
            match self.fetch_escrow(&depositor, &swap_id, CommitmentConfig::finalized()).await {
                Ok(Some(EscrowAccount::Open(view))) => found.push(*view),
                // Closed meanwhile, which the history below shows, or invented.
                Ok(_) => {}
                Err(e) => {
                    warn!("an open swap could not be read: {e:#}");
                    unread += 1;
                }
            }
        }

        let config = RpcTransactionConfig {
            encoding: Some(UiTransactionEncoding::Base64),
            commitment: Some(CommitmentConfig::finalized()),
            max_supported_transaction_version: Some(0),
            min_context_slot: None,
        };
        let mut before = None;
        let mut scanned = 0;
        let complete = loop {
            let page = self.clients[0]
                .get_signatures_for_address_with_config(
                    me,
                    GetConfirmedSignaturesForAddress2Config {
                        before,
                        until: None,
                        limit: Some(1_000),
                        commitment: Some(CommitmentConfig::finalized()),
                    },
                )
                .await
                .context("getSignaturesForAddress")?;
            let Some(last) = page.last() else { break true };
            before = Some(last.signature.parse().map_err(|_| anyhow!("bad signature from RPC"))?);
            for entry in page.iter().filter(|e| e.err.is_none()) {
                let Ok(sig) = entry.signature.parse::<Signature>() else {
                    skipped += 1;
                    continue;
                };
                let tx = self.clients[0].get_transaction_with_config(&sig, config).await.context("getTransaction")?;
                let Ok(locks) = locks_in(&tx, &self.escrow.program_id) else {
                    skipped += 1;
                    continue;
                };
                for view in locks {
                    if ours(&view) && !found.iter().any(|f| f.address == view.address) {
                        found.push(view);
                    }
                }
            }
            scanned += page.len();
            if scanned >= MAX_HISTORY {
                break false;
            }
        };
        Ok(SwapDiscovery { swaps: found, complete: complete && complete_open, skipped, unread })
    }

    /// Depositor and swap id of our open escrows naming `me`, as one endpoint
    /// has it.
    async fn open_swaps(
        &self,
        client: &RpcClient,
        me: &Pubkey,
        ours: &impl Fn(&EscrowView) -> bool,
        skipped: &mut usize,
    ) -> Result<Vec<(Pubkey, [u8; 32])>> {
        let mut named = vec![];
        // Account layout: discriminator 8, five one-byte fields, then
        // depositor (offset 13) and recipient (offset 45).
        for offset in [13, 45] {
            let config = RpcProgramAccountsConfig {
                filters: Some(vec![
                    RpcFilterType::DataSize(SWAP_ACCOUNT_LEN as u64),
                    RpcFilterType::Memcmp(Memcmp::new_raw_bytes(offset, me.to_bytes().to_vec())),
                ]),
                account_config: RpcAccountInfoConfig {
                    encoding: Some(UiAccountEncoding::Base64),
                    commitment: Some(CommitmentConfig::finalized()),
                    ..Default::default()
                },
                ..Default::default()
            };
            let accounts = client
                .get_program_ui_accounts_with_config(&self.escrow.program_id, config)
                .await
                .context("getProgramAccounts")?;
            for (address, account) in accounts {
                match account.data.decode().map(|data| decode_swap(&address, &data)) {
                    Some(Ok((view, _))) if ours(&view) => {
                        named.push((Pubkey::new_from_array(view.depositor.0), view.swap_id))
                    }
                    Some(Ok(_)) => {}
                    _ => *skipped += 1,
                }
            }
        }
        Ok(named)
    }

    /// Searches the escrow address's finalized history for its claim or
    /// refund (R7). At most one can succeed per escrow. `since` is an
    /// on-chain time before the escrow could have been created: `None` is
    /// only returned if the node's history provably covers it.
    ///
    /// With `revealed_at`, the reveal time the escrow recorded (§6.5), only
    /// transactions whose block time is within [`REVEAL_TIME_SLACK`] of it are
    /// fetched, and the search stops below that window: transactions that
    /// merely mention the address after the claim cannot hide it.
    pub async fn find_reveal(
        &self,
        depositor: &Pubkey,
        swap_id: &[u8; 32],
        since: i64,
        revealed_at: Option<i64>,
    ) -> Result<Option<RevealTx>> {
        let (swap, _) = swap_address(&self.escrow.program_id, depositor, swap_id);
        let mut before = None;
        let (mut scanned, mut pages, mut fetched) = (0, 0, 0);
        loop {
            let page = self.clients[0]
                .get_signatures_for_address_with_config(
                    &swap,
                    GetConfirmedSignaturesForAddress2Config {
                        before,
                        until: None,
                        limit: Some(1_000),
                        commitment: Some(CommitmentConfig::finalized()),
                    },
                )
                .await
                .context("getSignaturesForAddress")?;
            let Some(last) = page.last() else {
                if !self.history_reaches(since).await? {
                    bail!(
                        "this Solana RPC has pruned the history this swap needs; use one with full transaction history"
                    );
                }
                return Ok(None);
            };
            before = Some(last.signature.parse().map_err(|_| anyhow!("bad signature from RPC"))?);
            for entry in page.iter().filter(|e| e.err.is_none()) {
                if let (Some(at), Some(time)) = (revealed_at, entry.block_time) {
                    if time > at + REVEAL_TIME_SLACK {
                        continue; // after the reveal: settle, close, or spam
                    }
                    if time < at - REVEAL_TIME_SLACK {
                        return Ok(None); // newest first: everything further is older
                    }
                }
                fetched += 1;
                if fetched > MAX_REVEAL_CANDIDATES {
                    bail!("too many transactions around the reveal; pass the claim signature explicitly");
                }
                if let Some(found) = self.reveal_in_transaction(&entry.signature, depositor, swap_id).await? {
                    return Ok(Some(found));
                }
            }
            scanned += page.len();
            pages += 1;
            if revealed_at.is_none() && scanned >= MAX_HISTORY {
                bail!("escrow address has over {MAX_HISTORY} transactions; pass the claim signature explicitly");
            }
            if pages >= MAX_HISTORY_PAGES {
                bail!("escrow address history is too long to search; pass the claim signature explicitly");
            }
        }
    }

    /// Submits with the default options: no deadline, a modest priority fee.
    pub async fn submit(&self, ixs: &[Instruction], payer: &dyn TxSigner) -> Result<Signature, SubmitError> {
        self.submit_with(ixs, payer, &SubmitOpts::default()).await
    }

    /// Signs and lands `ixs`, waiting for finalized commitment (S4). Each
    /// attempt uses a fresh *recent blockhash* (S1: never a durable nonce),
    /// re-reads the on-chain clock right before signing (S2), optionally
    /// checks that the cluster is producing blocks (S6), and broadcasts to
    /// every RPC (S3). A new attempt is made only after the previous one
    /// provably expired.
    pub async fn submit_with(
        &self,
        ixs: &[Instruction],
        payer: &dyn TxSigner,
        opts: &SubmitOpts,
    ) -> Result<Signature, SubmitError> {
        let mut last = SubmitError::Expired;
        for attempt in 0..opts.attempts.max(1) {
            match self.submit_once(ixs, payer, opts, attempt).await {
                Err(SubmitError::Expired) => last = SubmitError::Expired,
                other => return other,
            }
        }
        Err(last)
    }

    /// Signs `ixs` as [`Self::submit_with`] does for one attempt, and sends
    /// nothing.
    pub async fn sign(
        &self,
        ixs: &[Instruction],
        payer: &dyn TxSigner,
        opts: &SubmitOpts,
        attempt: u32,
    ) -> Result<SignedTx, SubmitError> {
        let not_sent = |what: &str, e: &dyn std::fmt::Display| SubmitError::NotSent(format!("{what}: {e}"));
        if opts.require_live_cluster && !self.cluster_is_live().await.map_err(|e| not_sent("liveness check", &e))? {
            return Err(SubmitError::ClusterStalled);
        }
        let budget = self.compute_budget(ixs, &payer.pubkey(), opts, attempt).await;
        let mut all = budget.to_vec();
        all.extend_from_slice(ixs);
        let (blockhash, last_valid) = self
            .primary()
            .get_latest_blockhash_with_commitment(CommitmentConfig::confirmed())
            .await
            .map_err(|e| not_sent("blockhash", &e))?;
        // S2, right before signing: nothing has been sent yet.
        if let Some(deadline) = opts.deadline {
            let now = self.now().await.map_err(|e| not_sent("clock", &e))?;
            if now >= deadline {
                return Err(SubmitError::DeadlinePassed);
            }
        }
        let mut tx = Transaction::new_with_payer(&all, Some(&payer.pubkey()));
        tx.message.recent_blockhash = blockhash;
        let sig = payer.sign(&tx.message.serialize()).await.map_err(|e| not_sent("signing", &format!("{e:#}")))?;
        tx.signatures = vec![sig];
        Ok(SignedTx { tx, last_valid })
    }

    async fn submit_once(
        &self,
        ixs: &[Instruction],
        payer: &dyn TxSigner,
        opts: &SubmitOpts,
        attempt: u32,
    ) -> Result<Signature, SubmitError> {
        let signed = self.sign(ixs, payer, opts, attempt).await?;
        let (tx, sig) = (&signed.tx, signed.tx.signatures[0]);

        // Preflight on the primary surfaces program errors before anything lands.
        let preflight = RpcSendTransactionConfig {
            skip_preflight: false,
            preflight_commitment: Some(CommitmentLevel::Confirmed),
            max_retries: Some(0),
            ..Default::default()
        };
        if let Err(e) = self.primary().send_transaction_with_config(tx, preflight).await {
            // A JSON-RPC error answer means the node refused the transaction
            // and did not forward it; it was sent nowhere else. A transport
            // error proves nothing: the node may have accepted it, so it is
            // monitored to expiry like any broadcast transaction.
            let refused = matches!(e.kind(), ClientErrorKind::RpcError(RpcError::RpcResponseError { .. }));
            if refused && self.signature_status(&sig, CommitmentConfig::finalized()).await?.is_none() {
                return Err(SubmitError::NotSent(e.to_string()));
            }
        }
        self.monitor(&signed, true).await
    }

    /// Whether `tx` would succeed now: `None`, or what makes it fail. An error
    /// when the node cannot tell, such as one that lags behind the block that
    /// the transaction names.
    pub async fn simulate(&self, tx: &Transaction) -> Result<Option<String>> {
        let config = RpcSimulateTransactionConfig {
            sig_verify: true,
            commitment: Some(CommitmentConfig::confirmed()),
            ..Default::default()
        };
        let r = tokio::time::timeout(READ_TIMEOUT, self.primary().simulate_transaction_with_config(tx, config))
            .await
            .context("the simulation did not answer in time")??;
        match r.value.err.map(|e| format!("{e:?}")) {
            Some(e) if e.contains("BlockhashNotFound") || e.contains("AlreadyProcessed") => bail!("{e}"),
            other => Ok(other),
        }
    }

    /// Lands a transaction that somebody else signed and may want to fail:
    /// sends it until it is confirmed, and gives up as soon as it cannot
    /// succeed any more, because its payer moved the funds away.
    pub async fn bring_in(&self, tx: &Transaction) -> Result<Signature, SubmitError> {
        let sig = tx.signatures[0];
        // It names a block from before this one, so it expires earlier.
        let latest = self.primary().get_latest_blockhash_with_commitment(CommitmentConfig::confirmed()).await;
        let last_valid = latest.map_err(anyhow::Error::from)?.1;
        let broadcast = RpcSendTransactionConfig { skip_preflight: true, max_retries: Some(0), ..Default::default() };
        let started = std::time::Instant::now();
        let mut doomed = 0;
        while started.elapsed() < MONITOR_LIMIT {
            join_all(self.clients.iter().map(|c| c.send_transaction_with_config(tx, broadcast))).await;
            tokio::time::sleep(Duration::from_millis(800)).await;
            match self.signature_status(&sig, CommitmentConfig::confirmed()).await {
                Ok(Some(Ok(true))) => return Ok(sig),
                Ok(Some(Err(e))) => return Err(SubmitError::Failed(e)),
                Ok(Some(Ok(false))) | Err(_) => {
                    doomed = 0;
                    continue;
                }
                Ok(None) => {}
            }
            // Twice in a row, as the node may be a moment behind.
            match self.simulate(tx).await {
                Ok(Some(why)) if doomed > 0 => return Err(SubmitError::Failed(why)),
                Ok(Some(_)) => doomed += 1,
                _ => doomed = 0,
            }
            if self.agreed_expiry(&sig, last_valid).await.unwrap_or(false) {
                return Err(SubmitError::Expired);
            }
        }
        Err(SubmitError::Rpc(anyhow!("landing not settled within {} s", MONITOR_LIMIT.as_secs())))
    }

    /// Follows a signed transaction to its end (see [`Self::monitor`]).
    /// Without `send`, somebody else may be sending it.
    pub async fn follow(&self, signed: &SignedTx, send: bool) -> Result<Signature, SubmitError> {
        self.monitor(signed, send).await
    }

    /// Rebroadcasts until the transaction is finalized, failed, or provably
    /// expired: the finalized block height is past its `last_valid_block_height`
    /// and a history-wide status lookup does not know the signature.
    async fn monitor(&self, signed: &SignedTx, send: bool) -> Result<Signature, SubmitError> {
        let SignedTx { tx, last_valid } = signed;
        let last_valid = *last_valid;
        let sig = tx.signatures[0];
        let broadcast = RpcSendTransactionConfig { skip_preflight: true, max_retries: Some(0), ..Default::default() };
        let mut rpc_failures = 0u32;
        let mut sent = false;
        let started = std::time::Instant::now();
        loop {
            if started.elapsed() >= MONITOR_LIMIT {
                return Err(SubmitError::Rpc(anyhow!(
                    "landing not settled within {} s; the RPC may be stalled",
                    MONITOR_LIMIT.as_secs()
                )));
            }
            if send {
                for c in &self.clients {
                    let _ = c.send_transaction_with_config(tx, broadcast).await;
                }
            }
            if send && !std::mem::replace(&mut sent, true) {
                crash_point(|| {
                    let last = tx.message.instructions.last().map_or(&[][..], |i| &i.data);
                    format!("broadcast-{}", bs58::encode(&last[..last.len().min(8)]).into_string())
                });
            }
            tokio::time::sleep(Duration::from_millis(800)).await;
            let step = async {
                if let Some(status) = self.signature_status(&sig, CommitmentConfig::finalized()).await? {
                    return Ok(Some(status));
                }
                let height = self
                    .primary()
                    .get_block_height_with_commitment(CommitmentConfig::finalized())
                    .await
                    .map_err(anyhow::Error::from)?;
                if height <= last_valid {
                    return Ok(None);
                }
                // Past its validity on the finalized chain: one last lookup
                // over the whole history settles it.
                if let Some(status) = self.signature_status(&sig, CommitmentConfig::finalized()).await? {
                    return Ok(Some(status));
                }
                // "It can never land" clears write-ahead records and S5
                // fencing, so one node's word is not enough: a majority must
                // see the blockhash expired and the signature unknown (S8).
                if self.agreed_expiry(&sig, last_valid).await.unwrap_or(false) {
                    Err(SubmitError::Expired)
                } else {
                    Ok(None)
                }
            };
            match step.await {
                Ok(Some(Err(err))) => return Err(SubmitError::Failed(err)),
                Ok(Some(Ok(true))) => return Ok(sig),
                Ok(Some(Ok(false))) | Ok(None) => rpc_failures = 0,
                Err(SubmitError::Rpc(e)) => {
                    rpc_failures += 1;
                    // Keep trying: the outcome is unknown, and giving up early
                    // would only hide a transaction that may still land.
                    if rpc_failures >= 30 {
                        return Err(SubmitError::Rpc(e));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `None` if no RPC history knows `sig`; otherwise whether it has reached
    /// `commitment`, or the on-chain error.
    async fn signature_status(
        &self,
        sig: &Signature,
        commitment: CommitmentConfig,
    ) -> Result<Option<Result<bool, String>>, SubmitError> {
        let statuses =
            self.primary().get_signature_statuses_with_history(&[*sig]).await.map_err(anyhow::Error::from)?;
        Ok(statuses.value.into_iter().next().flatten().map(|status| match &status.err {
            Some(err) => Err(format!("{err:?}")),
            None => Ok(status.satisfies_commitment(commitment)),
        }))
    }

    /// Whether the cluster is producing blocks: the confirmed slot advances
    /// within a few seconds. A transaction signed just before a halt could
    /// land long after it, past a deadline the margins were sized for (S6).
    pub async fn cluster_is_live(&self) -> Result<bool> {
        let first = self.primary().get_slot_with_commitment(CommitmentConfig::confirmed()).await?;
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(1_000)).await;
            if self.primary().get_slot_with_commitment(CommitmentConfig::confirmed()).await? > first {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Compute-unit limit from a simulation (consumed + 20%), and a price from
    /// recent fees paid for the same writable accounts (75th percentile),
    /// doubled on every retry and capped at `opts.max_priority_lamports`.
    /// Never fails: without data it falls back to safe defaults, and the
    /// preflight reports any real problem.
    async fn compute_budget(
        &self,
        ixs: &[Instruction],
        payer: &Pubkey,
        opts: &SubmitOpts,
        attempt: u32,
    ) -> [Instruction; 2] {
        const MAX_UNITS: u32 = 1_400_000;
        let mut probe = vec![set_compute_unit_limit(MAX_UNITS), set_compute_unit_price(0)];
        probe.extend_from_slice(ixs);
        let simulate = RpcSimulateTransactionConfig {
            sig_verify: false,
            replace_recent_blockhash: true,
            commitment: Some(CommitmentConfig::confirmed()),
            ..Default::default()
        };
        let units = match self
            .primary()
            .simulate_transaction_with_config(&Transaction::new_with_payer(&probe, Some(payer)), simulate)
            .await
        {
            Ok(r) if r.value.err.is_none() => r.value.units_consumed,
            _ => None,
        };
        let limit = units.map_or(200_000, |u| (u.saturating_mul(6) / 5 + 1_000).min(u64::from(MAX_UNITS)) as u32);

        let mut writable: Vec<Pubkey> =
            ixs.iter().flat_map(|ix| ix.accounts.iter().filter(|m| m.is_writable).map(|m| m.pubkey)).collect();
        writable.sort_unstable();
        writable.dedup();
        writable.truncate(128);
        let mut fees: Vec<u64> = match self.primary().get_recent_prioritization_fees(&writable).await {
            Ok(list) => list.into_iter().map(|f| f.prioritization_fee).collect(),
            Err(_) => vec![],
        };
        fees.sort_unstable();
        let p75 = fees.get(fees.len() * 3 / 4).copied().unwrap_or(0);
        // A retry follows an expiry: bid more, from a small floor.
        let floor = if attempt == 0 { 0 } else { 1_000 };
        let price = p75.max(floor).saturating_mul(1u64 << attempt.min(10));
        let cap = opts.max_priority_lamports.saturating_mul(1_000_000) / u64::from(limit);
        [set_compute_unit_limit(limit), set_compute_unit_price(price.min(cap))]
    }
}

/// Whether `url` names this machine.
fn is_loopback_url(url: &str) -> bool {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_owned)).is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_remote_endpoints_go_through_the_proxy() {
        for local in ["http://127.0.0.1:8899", "http://localhost:8899", "http://[::1]:8899", "http://127.0.0.2:8899"] {
            assert!(is_loopback_url(local), "{local}");
        }
        for remote in ["https://api.devnet.solana.com", "http://10.0.0.2:8899", "http://rpc.example.onion"] {
            assert!(!is_loopback_url(remote), "{remote}");
        }
    }
}
