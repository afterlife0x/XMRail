//! Multi-source attestation of joint-address outputs (PROTOCOL.md L6).
//!
//! The wallet RPC finds the outputs that reached the joint address, but it
//! trusts one daemon, often a remote one. Before Alice treats an output as
//! confirmed, every configured attester daemon, each queried directly,
//! must serve the transaction from a block. The client then decodes the
//! output itself with the joint view key ([`swap_core::xmr_scan`]), and all
//! attesters must agree on the block's hash. The confirmations counted are
//! the smallest any source reports. A single lying daemon can then delay a
//! swap, never fake a lock.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use swap_core::{
    keys::PublicKey,
    xmr::XmrOutput,
    xmr_scan::{decode_output, parse_extra, EncodedOutput},
};

use crate::JointWallet;

/// A `monerod` RPC endpoint, queried without any wallet.
#[derive(Clone, Debug)]
pub struct DaemonRpc {
    base: String,
    http: reqwest::Client,
    reorgs: Arc<Mutex<ReorgLog>>,
    /// One request at a time per daemon: public nodes drop parallel
    /// connections from one client.
    gate: Arc<tokio::sync::Semaphore>,
}

/// Retries of a request that failed in transport (connection refused,
/// reset or timed out), with this growing pause between them.
const TRANSPORT_RETRIES: u32 = 2;
const TRANSPORT_BACKOFF: Duration = Duration::from_millis(400);
/// Largest answer read. The longest one is a transaction, in hex and in JSON,
/// which Monero keeps below 150 kB in binary.
const MAX_BODY: usize = 8 * 1024 * 1024;

/// Blocks compared on each reorg check: deeper reorgs than this go unseen
/// by the hash comparison (the alternate-chain list still reports them).
const REORG_WINDOW: u64 = 60;
/// At most one reorg check per this interval (blocks come every ~2 min).
const REORG_POLL: Duration = Duration::from_secs(60);
/// A reorg raises the alert for this long.
const REORG_MEMORY: Duration = Duration::from_secs(24 * 3_600);
/// Monero blocks in [`REORG_MEMORY`].
const DAY_BLOCKS: u64 = 720;

/// Reorgs seen through one daemon (§9, T7).
#[derive(Debug, Default)]
struct ReorgLog {
    /// Recent main-chain block hashes by height.
    hashes: BTreeMap<u64, String>,
    /// When each reorg was seen, and its depth.
    events: Vec<(Instant, u64)>,
    /// Longest recent alternate chain the daemon reports (unrestricted
    /// daemons only): a reorg that happened, or one that was attempted.
    alternate: u64,
    checked: Option<Instant>,
}

impl ReorgLog {
    /// Records the latest headers; returns the depth of the reorg they show.
    fn absorb(&mut self, fresh: BTreeMap<u64, String>) -> Option<u64> {
        let old_tip = self.hashes.keys().next_back().copied();
        let fork =
            fresh.iter().filter(|(h, hash)| self.hashes.get(h).is_some_and(|old| old != *hash)).map(|(h, _)| *h).min();
        let depth = match (fork, old_tip) {
            (Some(fork), Some(tip)) => Some(tip.saturating_sub(fork).saturating_add(1)),
            _ => None,
        };
        if let Some(d) = depth {
            self.events.push((Instant::now(), d));
        }
        let low = fresh.keys().next().copied().unwrap_or(0);
        self.hashes.retain(|h, _| *h >= low);
        self.hashes.extend(fresh);
        depth
    }

    fn deepest(&mut self) -> u64 {
        self.events.retain(|(t, _)| t.elapsed() < REORG_MEMORY);
        self.events.iter().map(|(_, d)| *d).max().unwrap_or(0).max(self.alternate)
    }
}

/// One attester's view of an output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub block_height: u64,
    pub block_hash: String,
    pub confirmations: u64,
}

/// What a daemon made of a transaction sent to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// In its pool or in a block. It checked the signatures, the inputs and the
    /// network fee.
    Accepted,
    /// Invalid, or one of its inputs was spent.
    Refused(String),
}

/// A daemon has this long for a verdict on a transaction.
const SUBMIT_WITHIN: Duration = Duration::from_secs(10);

impl DaemonRpc {
    /// `base` like `http://node.example:18081` (no path).
    pub fn new(base: impl Into<String>) -> Self {
        Self::with_proxy(base, None).expect("static HTTP client configuration")
    }

    /// `proxy`: a `socks5h://` URL, such as a local Tor client, that every
    /// request goes through (PRIV-6). Onion services take longer to reach. A
    /// node on this machine is reached directly: Tor refuses private addresses.
    pub fn with_proxy(base: impl Into<String>, proxy: Option<&str>) -> anyhow::Result<Self> {
        let base = base.into().trim_end_matches('/').to_string();
        let mut http = reqwest::Client::builder();
        let (connect, total) = match proxy.filter(|_| !crate::is_loopback_url(&base)) {
            Some(p) => {
                http = http.proxy(reqwest::Proxy::all(p).map_err(|e| anyhow::anyhow!("Monero node proxy: {e}"))?);
                (30, 60)
            }
            None => (10, 30),
        };
        let http = http
            .connect_timeout(std::time::Duration::from_secs(connect))
            .timeout(std::time::Duration::from_secs(total))
            .build()
            .map_err(|e| anyhow::anyhow!("Monero node client: {e}"))?;
        Ok(Self { base, http, reorgs: Arc::default(), gate: Arc::new(tokio::sync::Semaphore::new(1)) })
    }

    /// The deepest Monero reorg this daemon showed in the last 24 hours
    /// (§9, T7). Compares recent block hashes with those seen before, at
    /// most once a minute, and adds the daemon's alternate chains when it
    /// serves them.
    pub async fn deepest_recent_reorg(&self) -> Result<u64> {
        let due = self.reorgs.lock().expect("reorg log").checked.is_none_or(|t| t.elapsed() >= REORG_POLL);
        if due {
            let tip = self.height().await?.saturating_sub(1);
            let start = tip.saturating_sub(REORG_WINDOW - 1);
            let v =
                self.json_rpc("get_block_headers_range", json!({ "start_height": start, "end_height": tip })).await?;
            let fresh: BTreeMap<u64, String> = v["headers"]
                .as_array()
                .context("get_block_headers_range: headers")?
                .iter()
                .filter_map(|h| Some((h["height"].as_u64()?, h["hash"].as_str()?.to_string())))
                .filter(|(h, _)| (start..=tip).contains(h))
                .collect();
            // Restricted (public) daemons refuse this call; that is fine.
            let alternate = match self.json_rpc("get_alternate_chains", json!({})).await {
                Ok(v) => v["chains"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|c| {
                        let (h, len) = (c["height"].as_u64().unwrap_or(0), c["length"].as_u64().unwrap_or(0));
                        h.saturating_add(len).saturating_add(DAY_BLOCKS) >= tip
                    })
                    .filter_map(|c| c["length"].as_u64())
                    .max()
                    .unwrap_or(0),
                Err(_) => 0,
            };
            let mut log = self.reorgs.lock().expect("reorg log");
            if let Some(depth) = log.absorb(fresh) {
                tracing::warn!(daemon = %self.base, depth, "Monero reorg observed");
            }
            log.alternate = alternate;
            log.checked = Some(Instant::now());
        }
        Ok(self.reorgs.lock().expect("reorg log").deepest())
    }

    pub fn url(&self) -> &str {
        &self.base
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let _turn = self.gate.acquire().await.expect("daemon gate is never closed");
        let url = format!("{}{path}", self.base);
        let mut attempt = 0;
        let response = loop {
            match self.http.post(&url).json(&body).send().await {
                Ok(r) => break r,
                Err(e) if attempt < TRANSPORT_RETRIES && (e.is_connect() || e.is_request() || e.is_timeout()) => {
                    attempt += 1;
                    tokio::time::sleep(TRANSPORT_BACKOFF * attempt).await;
                }
                Err(e) => return Err(anyhow!(e).context(format!("{url}: transport"))),
            }
        };
        let body = crate::read_capped(response.error_for_status()?, MAX_BODY).await.with_context(|| url.clone())?;
        serde_json::from_slice(&body).with_context(|| format!("{url}: decode"))
    }

    async fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let v =
            self.post("/json_rpc", json!({ "jsonrpc": "2.0", "id": "0", "method": method, "params": params })).await?;
        if let Some(e) = v.get("error") {
            bail!("{method}: {e}");
        }
        v.get("result").cloned().ok_or_else(|| anyhow!("{method}: no result"))
    }

    /// Chain height (number of blocks).
    pub async fn height(&self) -> Result<u64> {
        let v = self.json_rpc("get_info", json!({})).await?;
        v["height"].as_u64().context("get_info: height")
    }

    pub async fn block_hash(&self, height: u64) -> Result<String> {
        let v = self.json_rpc("get_block_header_by_height", json!({ "height": height })).await?;
        v["block_header"]["hash"].as_str().map(str::to_string).context("block header: hash")
    }

    /// Whether this daemon has the transaction, in its pool or in a block.
    pub async fn knows(&self, txid: &str) -> Result<bool> {
        let v = self.post("/get_transactions", json!({ "txs_hashes": [txid] })).await?;
        ensure!(v["status"].as_str() == Some("OK"), "get_transactions: status {}", v["status"]);
        Ok(v["txs"].as_array().into_iter().flatten().any(|t| t["tx_hash"].as_str() == Some(txid)))
    }

    /// Sends somebody's signed transaction (hex) to the network. A node that
    /// already has it accepts it again.
    pub async fn submit(&self, tx: &str) -> Result<Submitted> {
        let v = self.post("/send_raw_transaction", json!({ "tx_as_hex": tx, "do_not_relay": false })).await?;
        match v["status"].as_str() {
            Some("OK") => Ok(Submitted::Accepted),
            Some("Failed") => {
                let flags = v.as_object().into_iter().flatten().filter(|(_, on)| **on == true).map(|(k, _)| k.as_str());
                let why: Vec<&str> = flags.chain(v["reason"].as_str().filter(|r| !r.is_empty())).collect();
                Ok(Submitted::Refused(why.join(", ")))
            }
            s => bail!("send_raw_transaction: status {s:?}"),
        }
    }

    /// Fetches `output`'s transaction, decodes it locally and reports where
    /// this daemon has it. Fails if the daemon does not have it in a block,
    /// or if the output does not decode to the joint address with the
    /// claimed amount and no time lock.
    pub async fn sight(&self, wallet: &JointWallet, output: &XmrOutput) -> Result<Sighting> {
        let key = output.one_time_key.context("output has no one-time key yet")?;
        let v = self.post("/get_transactions", json!({ "txs_hashes": [output.txid], "decode_as_json": true })).await?;
        ensure!(v["status"].as_str() == Some("OK"), "get_transactions: status {}", v["status"]);
        let tx = v["txs"].as_array().and_then(|t| t.first()).context("transaction unknown to this daemon")?;
        ensure!(tx["tx_hash"].as_str() == Some(output.txid.as_str()), "daemon returned another transaction");
        ensure!(tx["in_pool"].as_bool() == Some(false), "transaction is not in a block yet");
        let block_height = tx["block_height"].as_u64().context("block height")?;
        let body: Value = serde_json::from_str(tx["as_json"].as_str().context("as_json")?).context("as_json")?;
        ensure!(body["unlock_time"].as_u64() == Some(0), "output is time-locked");

        let extra: Vec<u8> = body["extra"]
            .as_array()
            .context("extra")?
            .iter()
            .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()).context("extra byte"))
            .collect::<Result<_>>()?;
        let tx_keys = parse_extra(&extra);
        let vout = body["vout"].as_array().context("vout")?;
        let rct = &body["rct_signatures"];
        let index = vout
            .iter()
            .position(|o| out_key(o) == Some(key))
            .context("transaction has no output with this one-time key")?;
        let encoded = EncodedOutput {
            index: index as u64,
            key,
            view_tag: vout[index]["target"]["tagged_key"]["view_tag"]
                .as_str()
                .and_then(|t| u8::from_str_radix(t, 16).ok()),
            ecdh_amount: hex_n(&rct["ecdhInfo"][index]["amount"]).context("ecdhInfo")?,
            commitment: hex_n(&rct["outPk"][index]).context("outPk")?,
        };
        let spend = PublicKey::from_bytes(wallet.address.spend).map_err(|e| anyhow!("joint spend key: {e}"))?;
        let amount = decode_output(&wallet.view, &spend, &tx_keys, &encoded)
            .context("output does not decode to the joint address with a valid commitment")?;
        ensure!(amount == output.amount, "decoded amount {amount} differs from the reported {}", output.amount);

        let height = self.height().await?;
        let block_hash = self.block_hash(block_height).await?;
        Ok(Sighting { block_height, block_hash, confirmations: height.saturating_sub(block_height) })
    }
}

fn out_key(o: &Value) -> Option<[u8; 32]> {
    let target = &o["target"];
    let key = target["tagged_key"]["key"].as_str().or_else(|| target["key"].as_str())?;
    hex_n(&Value::String(key.to_string()))
}

fn hex_n<const N: usize>(v: &Value) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(v.as_str()?, &mut out).ok()?;
    Some(out)
}

/// The deepest recent reorg any attester showed; attesters that cannot be
/// read count as no information (attestation itself fails without them).
pub async fn deepest_recent_reorg(attesters: &[DaemonRpc]) -> u64 {
    let mut deepest = 0;
    for d in attesters {
        match d.deepest_recent_reorg().await {
            Ok(depth) => deepest = deepest.max(depth),
            Err(e) => tracing::debug!(daemon = %d.url(), "reorg check failed: {e:#}"),
        }
    }
    deepest
}

/// Sends a transaction through the first of these daemons that gives a verdict
/// on it. An error when none does: then it may be on its way or not.
pub async fn send_signed(daemons: &[DaemonRpc], tx: &str) -> Result<Submitted> {
    for d in daemons {
        match tokio::time::timeout(SUBMIT_WITHIN, d.submit(tx)).await {
            Ok(Ok(verdict)) => return Ok(verdict),
            Ok(Err(e)) => tracing::warn!(daemon = %d.url(), "sending a transaction failed: {e:#}"),
            Err(_) => tracing::warn!(daemon = %d.url(), "sending a transaction: no answer in time"),
        }
    }
    bail!("no independent Monero node took the transaction or refused it")
}

/// Whether any of these daemons has the transaction. One that says so is
/// enough; an error when none of them answers, since then nobody can tell.
pub async fn known_to_any(daemons: &[DaemonRpc], txid: &str) -> Result<bool> {
    let mut answered = daemons.is_empty();
    for d in daemons {
        match d.knows(txid).await {
            Ok(true) => return Ok(true),
            Ok(false) => answered = true,
            Err(e) => tracing::debug!(daemon = %d.url(), "transaction lookup failed: {e:#}"),
        }
    }
    ensure!(answered, "no independent Monero node answered");
    Ok(false)
}

/// The confirmations of `output` that every attester agrees on: the smallest
/// count, provided all of them have it in the same block. Any failure or
/// disagreement yields an error, and the caller counts the output as
/// unconfirmed.
pub async fn attested_confirmations(attesters: &[DaemonRpc], wallet: &JointWallet, output: &XmrOutput) -> Result<u64> {
    ensure!(!attesters.is_empty(), "no attester configured");
    let mut sightings = Vec::with_capacity(attesters.len());
    for d in attesters {
        let s = d.sight(wallet, output).await.with_context(|| format!("attester {}", d.url()))?;
        sightings.push(s);
    }
    let first = &sightings[0];
    for s in &sightings[1..] {
        ensure!(
            s.block_height == first.block_height && s.block_hash == first.block_hash,
            "attesters disagree on the block of transaction {}",
            output.txid
        );
    }
    Ok(sightings.iter().map(|s| s.confirmations).min().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(range: std::ops::RangeInclusive<u64>, tag: &str) -> BTreeMap<u64, String> {
        range.map(|h| (h, format!("{tag}{h}"))).collect()
    }

    #[tokio::test]
    async fn an_endless_answer_is_cut_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon = DaemonRpc::new(format!("http://{}", listener.local_addr().unwrap()));
        let sent = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0u8; 4096]).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"x\":\"").await.unwrap();
            let mut sent = 0;
            while stream.write_all(&[b'a'; 65_536]).await.is_ok() {
                sent += 65_536;
            }
            sent
        });
        let e = format!("{:#}", daemon.height().await.unwrap_err());
        assert!(e.contains("too long"), "{e}");
        // What was on its way when we hung up comes on top.
        assert!(sent.await.unwrap() < 4 * MAX_BODY);
    }

    /// The heights come from a node that may lie: it can raise the alert, and
    /// must not stop us with numbers that overflow.
    #[test]
    fn absurd_heights_are_only_a_deep_reorg() {
        let mut log = ReorgLog::default();
        log.absorb([(0, "a".to_string()), (u64::MAX, "b".to_string())].into());
        assert_eq!(log.absorb([(0, "c".to_string())].into()), Some(u64::MAX));
        assert_eq!(log.deepest(), u64::MAX);
    }

    #[test]
    fn a_replaced_block_is_measured_as_a_reorg() {
        let mut log = ReorgLog::default();
        assert_eq!(log.absorb(chain(100..=159, "a")), None, "first sight shows nothing");
        // Two new blocks on the same chain.
        assert_eq!(log.absorb(chain(102..=161, "a")), None);
        // Blocks from 150 up were replaced: the old chain lost 161 - 150 + 1 = 12 blocks.
        let mut fresh = chain(104..=149, "a");
        fresh.extend(chain(150..=163, "b"));
        assert_eq!(log.absorb(fresh), Some(12));
        assert_eq!(log.deepest(), 12);
        log.alternate = 18;
        assert_eq!(log.deepest(), 18);
    }
}
