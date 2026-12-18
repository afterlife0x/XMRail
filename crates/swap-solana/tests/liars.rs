//! S8 with real HTTP: three endpoints, of which the first one lies.

use std::collections::HashMap;

use anchor_lang::AccountSerialize;
use base64::{prelude::BASE64_STANDARD, Engine};
use serde_json::{json, Value};
use swap_core::escrow::EscrowView;
use swap_solana::{
    account::decode_swap,
    program::{Escrow, MEMO_LEN},
    rpc::{SolanaRpc, SubmitError},
    Pubkey, Signature, Transaction,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use xmr_sol_escrow as onchain;

const NOW: i64 = 1_800_000_000;
const CLOCK: &str = "SysvarC1ock11111111111111111111111111111111";

/// What one endpoint says.
#[derive(Clone, Default)]
struct Node {
    clock: i64,
    /// Open escrows, by address.
    escrows: HashMap<Pubkey, Vec<u8>>,
    /// What a simulation says, and whether transactions are confirmed.
    fails_with: Option<&'static str>,
    confirms: bool,
    height: u64,
}

impl Node {
    fn account(&self, program: &Pubkey, address: &str) -> Value {
        let (owner, data) = if address == CLOCK {
            let mut sysvar = vec![0; 40];
            sysvar[32..].copy_from_slice(&self.clock.to_le_bytes());
            ("Sysvar1111111111111111111111111111111111111".to_string(), sysvar)
        } else {
            match self.escrows.get(&address.parse().unwrap()) {
                Some(data) => (program.to_string(), data.clone()),
                None => return Value::Null,
            }
        };
        json!({
            "owner": owner, "lamports": 2_000_000_000, "executable": false, "rentEpoch": 0, "space": data.len(),
            "data": [BASE64_STANDARD.encode(data), "base64"],
        })
    }

    fn answer(&self, program: &Pubkey, method: &str, params: &Value) -> Value {
        let with_slot = |value: Value| json!({ "context": { "slot": 100 }, "value": value });
        match method {
            "getAccountInfo" => with_slot(self.account(program, params[0].as_str().unwrap())),
            "getMultipleAccounts" => {
                let asked = params[0].as_array().unwrap().iter();
                with_slot(asked.map(|a| self.account(program, a.as_str().unwrap())).collect())
            }
            "getProgramAccounts" => self
                .escrows
                .keys()
                .map(|a| json!({ "pubkey": a.to_string(), "account": self.account(program, &a.to_string()) }))
                .collect(),
            "getSignaturesForAddress" => json!([]),
            "getMinimumBalanceForRentExemption" => json!(1_000_000),
            "getLatestBlockhash" => with_slot(json!({ "blockhash": key(1).to_string(), "lastValidBlockHeight": 150 })),
            "getBlockHeight" => json!(self.height),
            "sendTransaction" => json!(bs58::encode([7; 64]).into_string()),
            "simulateTransaction" => with_slot(json!({ "err": self.fails_with, "logs": [], "unitsConsumed": 1 })),
            "getSignatureStatuses" => with_slot(json!([self.confirms.then(|| {
                json!({ "slot": 100, "confirmations": 1, "err": null, "status": { "Ok": null },
                        "confirmationStatus": "confirmed" })
            })])),
            "getVersion" => json!({ "solana-core": "3.0.0", "feature-set": 1 }),
            other => panic!("unexpected call to {other}"),
        }
    }

    async fn serve(self, program: Pubkey) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut request, mut buf) = (vec![], [0u8; 4096]);
                let call = loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let body = request.windows(4).position(|w| w == b"\r\n\r\n").map(|i| &request[i + 4..]);
                    if let Some(v) = body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                        break v;
                    }
                    assert!(n > 0, "request cut short");
                };
                let result = self.answer(&program, call["method"].as_str().unwrap(), &call["params"]);
                let body = json!({ "jsonrpc": "2.0", "id": call["id"], "result": result }).to_string();
                let head = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
                stream.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
            }
        });
        url
    }
}

fn program() -> Pubkey {
    Pubkey::new_from_array(onchain::ID.to_bytes())
}

async fn endpoints(nodes: [&Node; 3]) -> SolanaRpc {
    let mut urls = vec![];
    for n in nodes {
        urls.push(n.clone().serve(program()).await);
    }
    SolanaRpc::new(&urls, program()).unwrap()
}

fn key(n: u8) -> Pubkey {
    Pubkey::new_from_array([n; 32])
}

/// An open escrow from `key(n)` to `key(2)`: its address and content.
fn escrow(n: u8, change: impl FnOnce(&mut onchain::Swap)) -> (Pubkey, Vec<u8>) {
    let a = |k: Pubkey| anchor_lang::prelude::Pubkey::new_from_array(k.to_bytes());
    let mut swap = onchain::Swap {
        version: 1,
        bump: 255,
        vault_bump: 0,
        phase: onchain::SwapPhase::Locked,
        settled: false,
        depositor: a(key(n)),
        recipient: a(key(2)),
        mint: a(Pubkey::default()),
        token_program: a(Pubkey::default()),
        amount: 1_000_000_000,
        swap_id: [n; 32],
        claim_point: [3; 32],
        refund_point: [4; 32],
        t0: NOW + 5_400,
        t1: NOW + 16_200,
        created_at: NOW,
        ready_required: false,
        secret: [0; 32],
        revealed_at: 0,
        depositor_memo: [5; MEMO_LEN],
        recipient_memo: [6; MEMO_LEN],
    };
    change(&mut swap);
    let mut data = vec![];
    swap.try_serialize(&mut data).unwrap();
    (Escrow::new(program()).swap(&key(n), &[n; 32]), data)
}

fn view((address, data): &(Pubkey, Vec<u8>)) -> EscrowView {
    decode_swap(address, data).unwrap().0
}

#[tokio::test]
async fn one_lying_clock_neither_moves_nor_stops_us() {
    let honest = Node { clock: NOW, ..Default::default() };
    for lie in [i64::MIN, i64::MAX, -1, 0, NOW + 100_000] {
        let sol = endpoints([&Node { clock: lie, ..Default::default() }, &honest, &honest]).await;
        assert_eq!(sol.now().await.unwrap(), NOW, "{lie}");
    }
    // Alone it is an error, not a time to count with.
    let liar = Node { clock: i64::MAX, ..Default::default() };
    assert!(endpoints([&liar, &liar, &liar]).await.now().await.is_err());
}

#[tokio::test]
async fn one_endpoint_cannot_hide_alter_or_invent_a_swap() {
    let real = escrow(1, |_| {});
    let honest = Node { clock: NOW, escrows: HashMap::from([real.clone()]), ..Default::default() };
    let lies = [
        ("hidden", vec![]),
        ("with a memo that does not open", vec![escrow(1, |s| s.recipient_memo = [0; MEMO_LEN])]),
        ("with times that overflow", vec![escrow(1, |s| (s.t0, s.t1) = (i64::MIN, i64::MAX))]),
        ("beside one that does not exist", vec![escrow(7, |_| {}), real.clone()]),
    ];
    for (lie, escrows) in lies {
        let liar = Node { clock: NOW, escrows: escrows.into_iter().collect(), ..Default::default() };
        let found = endpoints([&liar, &honest, &honest]).await.find_swaps(&key(2), |_| true).await.unwrap();
        let [one] = &found.swaps[..] else { panic!("{lie}: {} swaps", found.swaps.len()) };
        let want = EscrowView { escrowed_balance: one.escrowed_balance, ..view(&real) };
        assert_eq!(*one, want, "{lie}");
    }
}

/// A buyer's lock that the maker sends (§8.5, C4): its XMR waits for seconds
/// when the buyer moves the funds away, and for no longer than the lock can
/// land otherwise.
#[tokio::test]
async fn a_lock_that_cannot_land_is_given_up_at_once() {
    let mut tx = Transaction::new_with_payer(&[Escrow::new(program()).ready(&key(1), &key(2))], Some(&key(1)));
    tx.signatures = vec![Signature::from([7; 64])];
    let fine = Node { clock: NOW, height: 100, ..Default::default() };
    let outcome = |n: Node| {
        let tx = tx.clone();
        async move {
            let sol = endpoints([&n, &n, &n]).await;
            let start = std::time::Instant::now();
            let landed = tokio::time::timeout(std::time::Duration::from_secs(8), sol.bring_in(&tx)).await;
            (landed, start.elapsed().as_secs())
        }
    };
    assert!(outcome(Node { confirms: true, ..fine.clone() }).await.0.unwrap().is_ok());
    let (gone, secs) = outcome(Node { fails_with: Some("InsufficientFundsForFee"), ..fine.clone() }).await;
    assert!(matches!(gone.unwrap(), Err(SubmitError::Failed(_))) && secs < 5, "{secs} s");
    let expired = outcome(Node { height: 151, ..fine.clone() }).await.0.unwrap();
    assert!(matches!(expired, Err(SubmitError::Expired)));
    // While it may still land, the XMR stays: also when the node lags behind.
    assert!(outcome(fine.clone()).await.0.is_err(), "given up too early");
    assert!(outcome(Node { fails_with: Some("BlockhashNotFound"), ..fine }).await.0.is_err(), "given up too early");
}
