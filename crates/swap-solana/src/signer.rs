//! Who signs our transactions: a key in this process, or another process that
//! holds it and signs only what a swap needs (docs/MAKER.md, CLI-16).
//!
//! [`Policy`] is what such a process enforces. It reads the very bytes it is
//! asked to sign and accepts them only if every instruction is one the swap
//! driver sends. Whoever takes over the client's machine can then still take
//! funds by locking them in escrows of its own, up to the hourly limit, and
//! nothing more: it can neither send the wallet's SOL or tokens away nor
//! redirect a payout.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use futures_util::future::{BoxFuture, FutureExt};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::{
    program::{ix_discriminator, COMPUTE_BUDGET_PROGRAM, MEMO_LEN, SYSTEM_PROGRAM},
    rpc::URGENT_MAX_PRIORITY,
};

/// Signs transactions for one address.
pub trait TxSigner: Send + Sync {
    fn pubkey(&self) -> Pubkey;
    /// Signs the bytes of a serialized legacy message.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Signature>>;
    /// Whether it could sign now.
    fn check(&self) -> BoxFuture<'_, Result<()>> {
        async { Ok(()) }.boxed()
    }
}

impl TxSigner for Keypair {
    fn pubkey(&self) -> Pubkey {
        Signer::pubkey(self)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Signature>> {
        async move { Ok(self.try_sign_message(message)?) }.boxed()
    }
}

/// Asks a signer process over a Unix socket: one line with the request, one
/// with the answer.
#[derive(Debug)]
pub struct RemoteSigner {
    socket: PathBuf,
    pubkey: Pubkey,
}

/// A signer answers at once; one that does not is down.
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest line either way: a transaction has at most 1 232 bytes.
pub const MAX_LINE: u64 = 8 * 1024;

impl RemoteSigner {
    pub async fn connect(socket: &Path) -> Result<Self> {
        let pubkey = ask(socket, "pubkey").await?.parse().map_err(|e| anyhow!("the signer's address: {e}"))?;
        Ok(Self { socket: socket.to_path_buf(), pubkey })
    }
}

async fn ask(socket: &Path, request: &str) -> Result<String> {
    let answer = async {
        let mut s = tokio::net::UnixStream::connect(socket)
            .await
            .with_context(|| format!("no signer answers on {}", socket.display()))?;
        s.write_all(format!("{request}\n").as_bytes()).await?;
        let mut line = String::new();
        BufReader::new(s.take(MAX_LINE)).read_line(&mut line).await?;
        anyhow::Ok(line)
    };
    let line = tokio::time::timeout(SIGN_TIMEOUT, answer).await.context("the signer did not answer in time")??;
    match line.trim_end().split_once(' ') {
        Some(("ok", v)) => Ok(v.to_string()),
        Some(("refused", why)) => bail!("the signer refused: {why}"),
        _ => bail!("the signer closed the connection without an answer"),
    }
}

impl TxSigner for RemoteSigner {
    fn pubkey(&self) -> Pubkey {
        self.pubkey
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Signature>> {
        async move {
            let request = format!("sign {}", bs58::encode(message).into_string());
            let s: Signature =
                ask(&self.socket, &request).await?.parse().map_err(|e| anyhow!("the signer's signature: {e}"))?;
            ensure!(s.verify(self.pubkey.as_ref(), message), "the signer returned a signature that does not verify");
            Ok(s)
        }
        .boxed()
    }

    fn check(&self) -> BoxFuture<'_, Result<()>> {
        async {
            ensure!(ask(&self.socket, "pubkey").await? == self.pubkey.to_string(), "the signer holds another key now");
            Ok(())
        }
        .boxed()
    }
}

/// What the signer allows.
#[derive(Clone, Debug)]
pub struct Rules {
    /// The address it signs for.
    pub own: Pubkey,
    pub program_id: Pubkey,
    /// The token the wallet trades; `None` for SOL. Locks of anything else
    /// are refused.
    pub mint: Option<Pubkey>,
    /// Most one escrow may hold, in atomic units of the asset.
    pub max_lock: u64,
    /// Most new escrows may take within an hour.
    pub max_locked_per_hour: u64,
    /// Most SOL that may go along with a lock, for a recipient without any.
    pub max_gas_top_up: u64,
    /// Most SOL that fees, rent and top-ups may take within an hour before new
    /// locks are refused. As much again is kept for the steps of the swaps in
    /// progress: refusing a claim or a refund could lose the whole swap.
    pub max_costs_per_hour: u64,
    /// The one address SOL may be sent to.
    pub cold: Option<Pubkey>,
}

/// Rent of a new escrow (and vault) account, deposited with the lock.
const LOCK_RENT: u64 = 8_000_000;
/// Rent of the token account `settle_token` may create for its beneficiary.
const TOKEN_ACCOUNT_RENT: u64 = 3_000_000;
const BASE_FEE: u64 = 5_000;
const HOUR: Duration = Duration::from_secs(3_600);
/// `LockParams` after the discriminator.
const LOCK_ARGS: usize = 32 + 32 + 8 + 32 + 32 + 8 + 8 + 1 + 2 * MEMO_LEN;

/// What a message does, as far as the rules are concerned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Effects {
    /// Swap id, recipient and amount.
    lock: Option<([u8; 32], Pubkey, u64)>,
    /// Recipient and lamports.
    transfer: Option<(Pubkey, u64)>,
    /// Lamports for fees and rent.
    costs: u64,
}

/// The rules, with the memory they need.
#[derive(Debug)]
pub struct Policy {
    rules: Rules,
    /// Per swap, when it was first signed and what it may take: a lock is
    /// signed again after its blockhash expires, and lands once at most.
    locks: HashMap<[u8; 32], (Duration, u64, u64)>,
    costs: Vec<(Duration, u64)>,
}

impl Policy {
    pub fn new(rules: Rules) -> Self {
        Self { rules, locks: HashMap::new(), costs: vec![] }
    }

    /// Decides whether `message` may be signed at `now`, a monotonic time, and
    /// counts it. The error says why not.
    pub fn allow(&mut self, message: &[u8], now: Duration) -> Result<&'static str> {
        let e = self.effects(message)?;
        let r = &self.rules;
        let fresh = |at: Duration| now.saturating_sub(at) < HOUR;
        self.locks.retain(|_, (at, ..)| fresh(*at));
        self.costs.retain(|(at, _)| fresh(*at));

        let mut top_up = 0;
        match (e.lock, e.transfer) {
            (Some((_, recipient, _)), Some((to, lamports))) => {
                ensure!(to == recipient, "a lock may only be accompanied by SOL for its own recipient");
                ensure!(lamports <= r.max_gas_top_up, "gas top-up of {lamports} lamports is above the limit");
                top_up = lamports;
            }
            (None, Some((to, _))) => {
                ensure!(r.cold == Some(to), "SOL may not be sent to {to}");
            }
            _ => {}
        }
        // Everything is checked before anything is counted.
        let before = e.lock.and_then(|(id, ..)| self.locks.get(&id).copied());
        let spent: u64 = self.costs.iter().map(|(_, c)| c).sum();
        let (_, counted_amount, counted_top_up) = before.unwrap_or_default();
        let costs = e.costs.saturating_add(top_up.saturating_sub(counted_top_up));
        let step = e.lock.is_none() && e.transfer.is_none();
        let limit = if step { r.max_costs_per_hour.saturating_mul(2) } else { r.max_costs_per_hour };
        ensure!(spent.saturating_add(costs) <= limit, "fees and rent would exceed {limit} lamports within the hour");
        if let Some((id, _, amount)) = e.lock {
            ensure!(amount <= r.max_lock, "a lock of {amount} is above the limit of {}", r.max_lock);
            let others: u64 = self.locks.iter().filter(|(i, _)| **i != id).map(|(_, (_, a, _))| *a).sum();
            ensure!(
                others.saturating_add(amount.max(counted_amount)) <= r.max_locked_per_hour,
                "new locks would exceed {} within the hour",
                r.max_locked_per_hour
            );
            let at = before.map_or(now, |(at, ..)| at);
            self.locks.insert(id, (at, amount.max(counted_amount), top_up.max(counted_top_up)));
        }
        self.costs.push((now, costs));
        Ok(match (e.lock, e.transfer) {
            (Some(_), _) => "lock",
            (None, Some(_)) => "cold transfer",
            _ => "swap step",
        })
    }

    fn effects(&self, message: &[u8]) -> Result<Effects> {
        let r = &self.rules;
        let m = Message::parse(message)?;
        ensure!(
            m.signers == 1 && m.keys.first() == Some(&r.own),
            "the transaction must be paid and signed by us alone"
        );
        let mut e = Effects { costs: BASE_FEE, ..Default::default() };
        // Without a limit, the runtime grants at most this many units.
        let (mut units, mut price) = (None, None);
        for ix in &m.instructions {
            let account = |i: usize| -> Result<Pubkey> {
                let key = ix.accounts.get(i).context("an instruction lacks accounts")?;
                Ok(m.keys[usize::from(*key)])
            };
            let program = m.keys[usize::from(ix.program)];
            let data = ix.data;
            if program == COMPUTE_BUDGET_PROGRAM {
                match (data.split_first(), data.len()) {
                    (Some((2, v)), 5) if units.is_none() => {
                        units = Some(u32::from_le_bytes(v.try_into().expect("4 bytes")));
                    }
                    (Some((3, v)), 9) if price.is_none() => {
                        price = Some(u64::from_le_bytes(v.try_into().expect("8 bytes")));
                    }
                    _ => bail!("unexpected compute budget instruction"),
                }
            } else if program == SYSTEM_PROGRAM {
                ensure!(data.len() == 12 && data[..4] == [2, 0, 0, 0], "only plain SOL transfers are allowed");
                ensure!(ix.accounts.len() == 2 && account(0)? == r.own, "the transfer must be ours");
                ensure!(e.transfer.is_none(), "more than one transfer");
                e.transfer = Some((account(1)?, u64::from_le_bytes(data[4..].try_into().expect("8 bytes"))));
            } else if program == r.program_id {
                let (name, args) = data.split_at_checked(8).context("not an escrow instruction")?;
                let is = |n: &str| name == ix_discriminator(n);
                if is("lock_native") || is("lock_token") {
                    ensure!(e.lock.is_none(), "more than one lock");
                    ensure!(args.len() == LOCK_ARGS, "malformed lock");
                    ensure!(is("lock_token") == r.mint.is_some(), "this wallet does not trade that asset");
                    if let Some(mint) = r.mint {
                        ensure!(account(3)? == mint, "this wallet does not trade that token");
                    }
                    let id = args[..32].try_into().expect("32 bytes");
                    let recipient = Pubkey::new_from_array(args[32..64].try_into().expect("32 bytes"));
                    let amount = u64::from_le_bytes(args[64..72].try_into().expect("8 bytes"));
                    e.lock = Some((id, recipient, amount));
                    e.costs += LOCK_RENT;
                } else if is("settle_token") {
                    e.costs += TOKEN_ACCOUNT_RENT;
                } else {
                    // `settle_token_to` pays a token account of the caller's
                    // choice: never through a signer.
                    let harmless = ["ready", "claim", "refund", "settle_native", "close"];
                    ensure!(harmless.into_iter().any(is), "this escrow instruction is not allowed");
                }
            } else {
                bail!("program {program} is not allowed");
            }
        }
        let units = units.unwrap_or(1_400_000);
        let priority = (u128::from(units) * u128::from(price.unwrap_or(0))).div_ceil(1_000_000);
        ensure!(priority <= u128::from(URGENT_MAX_PRIORITY), "a priority fee of {priority} lamports is too high");
        e.costs += priority as u64;
        Ok(e)
    }
}

/// A legacy transaction message, read strictly: every byte is accounted for,
/// and every length is written in its only valid form.
pub(crate) struct Message<'a> {
    pub signers: u8,
    pub keys: Vec<Pubkey>,
    pub instructions: Vec<CompiledInstruction<'a>>,
}

pub(crate) struct CompiledInstruction<'a> {
    pub program: u8,
    pub accounts: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut r = Bytes(bytes);
        // A versioned message has the high bit set here, so it is refused too.
        let signers = r.take(3)?[0];
        let n = r.length()?;
        let keys: Vec<Pubkey> =
            r.take(n * 32)?.as_chunks::<32>().0.iter().copied().map(Pubkey::new_from_array).collect();
        r.take(32)?; // blockhash
        let mut instructions = Vec::new();
        for _ in 0..r.length()? {
            let program = r.take(1)?[0];
            let n = r.length()?;
            let accounts = r.take(n)?;
            let n = r.length()?;
            let data = r.take(n)?;
            ensure!(
                accounts.iter().chain([&program]).all(|i| usize::from(*i) < keys.len()),
                "an instruction names an account that is not there"
            );
            instructions.push(CompiledInstruction { program, accounts, data });
        }
        ensure!(r.0.is_empty(), "bytes left over after the message");
        Ok(Self { signers, keys, instructions })
    }
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).context("the message is cut short")?;
        self.0 = rest;
        Ok(head)
    }

    /// Solana's compact length: 7 bits per byte, at most 3 bytes.
    fn length(&mut self) -> Result<usize> {
        let mut n = 0usize;
        for i in 0..3 {
            let b = self.take(1)?[0];
            n |= usize::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                ensure!(i == 0 || b != 0, "a length is not in its shortest form");
                return Ok(n);
            }
        }
        bail!("a length is too long")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{
        lock_with_top_up, set_compute_unit_limit, set_compute_unit_price, system_transfer, AccountMeta, Escrow,
        Instruction, LockParams, TOKEN_PROGRAM,
    };
    use solana_transaction::Transaction;

    const PROGRAM: Pubkey = Pubkey::new_from_array([7; 32]);
    const MINT: Pubkey = Pubkey::new_from_array([8; 32]);
    const COLD: Pubkey = Pubkey::new_from_array([9; 32]);
    const PEER: Pubkey = Pubkey::new_from_array([10; 32]);
    const NOW: Duration = Duration::from_secs(10_000);

    fn rules(own: Pubkey, mint: Option<Pubkey>) -> Rules {
        Rules {
            own,
            program_id: PROGRAM,
            mint,
            max_lock: 100,
            max_locked_per_hour: 250,
            max_gas_top_up: 5_000_000,
            max_costs_per_hour: 100_000_000,
            cold: Some(COLD),
        }
    }

    fn message(ixs: &[Instruction], payer: &Pubkey) -> Vec<u8> {
        Transaction::new_with_payer(ixs, Some(payer)).message.serialize()
    }

    fn params(id: u8, amount: u64) -> LockParams {
        LockParams {
            swap_id: [id; 32],
            recipient: PEER,
            amount,
            claim_point: [1; 32],
            refund_point: [2; 32],
            t0: 1,
            t1: 2,
            ready_required: false,
            depositor_memo: [0; MEMO_LEN],
            recipient_memo: [0; MEMO_LEN],
        }
    }

    /// Every transaction the driver sends is accepted, in both kinds of maker.
    #[test]
    fn every_step_of_a_swap_is_signed() {
        let own = Pubkey::new_unique();
        let e = Escrow::new(PROGRAM);
        let swap = e.swap(&own, &[1; 32]);
        let budget = |v: &[Instruction]| {
            let mut all = vec![set_compute_unit_limit(200_000), set_compute_unit_price(250_000)];
            all.extend_from_slice(v);
            message(&all, &own)
        };
        let steps = [
            lock_with_top_up(&own, &PEER, 5_000_000, e.lock_native(&own, &params(1, 100))),
            lock_with_top_up(&own, &PEER, 0, e.lock_native(&own, &params(2, 100))),
            vec![e.ready(&own, &swap)],
            vec![e.claim(&swap, &[3; 32])],
            vec![e.refund(&swap, &[3; 32])],
            vec![e.settle_native(&swap, &PEER)],
            vec![e.close(&own, &swap, &own)],
            vec![system_transfer(&own, &COLD, u64::MAX)],
        ];
        let mut p = Policy::new(rules(own, None));
        for (i, s) in steps.iter().enumerate() {
            p.allow(&budget(s), NOW).unwrap_or_else(|e| panic!("step {i}: {e}"));
        }
        let mut p = Policy::new(rules(own, Some(MINT)));
        let lock = e.lock_token(&own, &MINT, &TOKEN_PROGRAM, &PEER, &params(1, 100));
        assert_eq!(p.allow(&budget(&lock_with_top_up(&own, &PEER, 1, lock)), NOW).unwrap(), "lock");
        p.allow(&budget(&[e.settle_token(&own, &swap, &MINT, &TOKEN_PROGRAM, &own, &PEER)]), NOW).unwrap();
    }

    #[test]
    fn nothing_else_is() {
        let own = Pubkey::new_unique();
        let e = Escrow::new(PROGRAM);
        let swap = e.swap(&own, &[1; 32]);
        let lock = |id, amount| e.lock_native(&own, &params(id, amount));
        let raw = |program_id, accounts, data: &[u8]| Instruction { program_id, accounts, data: data.to_vec() };
        let mine = || vec![AccountMeta::new(own, true), AccountMeta::new(PEER, false)];
        let refused: Vec<(&str, Vec<Instruction>)> = vec![
            ("SOL may not be sent", vec![system_transfer(&own, &PEER, 1)]),
            ("own recipient", vec![system_transfer(&own, &COLD, 1), lock(1, 1)]),
            ("above the limit", lock_with_top_up(&own, &PEER, 5_000_001, lock(1, 1))),
            ("above the limit", vec![lock(1, 101)]),
            ("more than one lock", vec![lock(1, 1), lock(2, 1)]),
            ("more than one transfer", vec![system_transfer(&own, &COLD, 1), system_transfer(&own, &COLD, 1)]),
            ("does not trade", vec![e.lock_token(&own, &MINT, &TOKEN_PROGRAM, &PEER, &params(1, 1))]),
            // Redirects a payout to any account.
            ("not allowed", vec![e.settle_token_to(&own, &swap, &MINT, &TOKEN_PROGRAM, &PEER, &PEER)]),
            ("not allowed", vec![Escrow::new(PEER).claim(&swap, &[3; 32])]),
            ("not allowed", vec![raw(TOKEN_PROGRAM, mine(), &[3, 1, 0, 0, 0, 0, 0, 0, 0])]),
            // System program: assign, create account, advance nonce.
            ("only plain", vec![raw(SYSTEM_PROGRAM, mine(), &[1; 36])]),
            ("only plain", vec![raw(SYSTEM_PROGRAM, mine(), &[4, 0, 0, 0])]),
            ("malformed", vec![raw(PROGRAM, mine(), &ix_discriminator("lock_native"))]),
            ("priority fee", vec![set_compute_unit_price(1_000_000), e.claim(&swap, &[3; 32])]),
            ("compute budget", vec![set_compute_unit_limit(1), set_compute_unit_limit(2)]),
        ];
        for (why, ixs) in refused {
            let mut p = Policy::new(rules(own, None));
            let err = p.allow(&message(&ixs, &own), NOW).unwrap_err().to_string();
            assert!(err.contains(why), "{why}: {err}");
            assert!(p.locks.is_empty() && p.costs.is_empty(), "a refusal counts nothing");
        }
        // Someone else pays, or signs too.
        let mut p = Policy::new(rules(own, None));
        assert!(p.allow(&message(&[e.claim(&swap, &[3; 32])], &PEER), NOW).is_err());
        let both = vec![AccountMeta::new(own, true), AccountMeta::new(PEER, true)];
        assert!(p.allow(&message(&[raw(PROGRAM, both, &ix_discriminator("ready"))], &own), NOW).is_err());
        // A token maker never locks SOL, nor another token.
        let mut p = Policy::new(rules(own, Some(MINT)));
        assert!(p.allow(&message(&[lock(1, 1)], &own), NOW).is_err());
        assert!(p
            .allow(&message(&[e.lock_token(&own, &COLD, &TOKEN_PROGRAM, &PEER, &params(1, 1))], &own), NOW)
            .is_err());
    }

    #[test]
    fn the_hour_has_a_budget_and_a_retry_counts_once() {
        let own = Pubkey::new_unique();
        let e = Escrow::new(PROGRAM);
        let lock = |id, amount, top_up| {
            message(&lock_with_top_up(&own, &PEER, top_up, e.lock_native(&own, &params(id, amount))), &own)
        };
        let at = |s| NOW + Duration::from_secs(s);
        let mut p = Policy::new(rules(own, None));
        for _ in 0..3 {
            p.allow(&lock(1, 100, 0), at(0)).unwrap();
        }
        p.allow(&lock(2, 100, 0), at(1_800)).unwrap();
        assert!(p.allow(&lock(3, 100, 0), at(1_900)).unwrap_err().to_string().contains("within the hour"));
        // The same swap for less does not free anything.
        p.allow(&lock(2, 1, 0), at(1_900)).unwrap();
        p.allow(&lock(3, 50, 0), at(1_900)).unwrap();
        assert!(p.allow(&lock(4, 1, 0), at(1_900)).is_err());
        p.allow(&lock(4, 100, 0), at(3_601)).unwrap();
        // Rent, fees and top-ups of seven locks fit 100M lamports, not of eight.
        let mut p = Policy::new(Rules { max_locked_per_hour: u64::MAX, ..rules(own, None) });
        let signed = (0..20).filter(|i| p.allow(&lock(*i, 1, 5_000_000), NOW).is_ok()).count();
        assert_eq!(signed, 7);
        // The swaps in progress still get their claims and refunds, though not
        // without end.
        let dear = [set_compute_unit_limit(200_000), set_compute_unit_price(200_000), e.claim(&PEER, &[3; 32])];
        let claim = message(&dear, &own);
        let steps = (0..10_000).take_while(|_| p.allow(&claim, NOW).is_ok()).count();
        assert!((100..10_000).contains(&steps), "{steps}");
        assert!(p.allow(&lock(50, 1, 0), NOW).is_err());
        p.allow(&lock(100, 1, 0), NOW + HOUR).unwrap();
    }

    /// Whatever the bytes, no panic; and one changed byte never turns a
    /// refused message into an accepted one without changing what it does.
    #[test]
    fn malformed_messages_are_refused() {
        let own = Pubkey::new_unique();
        let good = message(&[Escrow::new(PROGRAM).claim(&PEER, &[3; 32])], &own);
        let allow = |m: &[u8]| Policy::new(rules(own, None)).allow(m, NOW).map(|_| ());
        allow(&good).unwrap();
        for n in 0..good.len() {
            assert!(allow(&good[..n]).is_err(), "cut at {n}");
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(allow(&longer).is_err());
        let mut versioned = vec![0x80];
        versioned.extend_from_slice(&good);
        assert!(allow(&versioned).is_err());
        for i in 0..good.len() {
            for flip in [1u8, 0x80, 0xff] {
                let mut m = good.clone();
                m[i] ^= flip;
                let _ = allow(&m);
            }
        }
        // 3 keys written as `0x83 0x00`.
        let mut padded = good.clone();
        assert_eq!(padded[3], 3);
        padded.splice(3..4, [0x83, 0x00]);
        assert!(allow(&padded).unwrap_err().to_string().contains("shortest"));
    }
}
