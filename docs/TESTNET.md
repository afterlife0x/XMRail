# Trying it on test networks

This guide runs real swaps between **Solana devnet** and **Monero stagenet**. Coins on
both networks have no value, so nothing is at risk.

There are two ways to do it:

- [The scripted way](#the-scripted-way): one machine plays both parties. It is the
  fastest way to see a full swap.
- [Two parties by hand](#two-parties-by-hand): a maker and a taker, on the same machine
  or on two.

## Prerequisites

| Tool | Version | Used for |
|---|---|---|
| Rust | 1.89 or newer | building the client |
| Solana CLI (Agave) | tested with 4.1 | `solana-keygen`, `solana airdrop`, balances |
| Monero CLI tools | 0.18 | `monero-wallet-rpc` (and optionally `monerod`) |
| `python3`, `curl`, `perl` | any recent | the helper script |

The escrow program is already deployed on devnet. Its id is in
`onchain/programs/xmr-sol-escrow/src/lib.rs` and is the client's default:

```
3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU
```

This test deployment can still be upgraded by its deployer. The client accepts that on
devnet and refuses it on mainnet.

## Getting test coins

**Devnet SOL.** Use `solana airdrop 2 <ADDRESS> -u devnet`, or the web faucet at
<https://faucet.solana.com>. The faucet is rate-limited: if one request fails, wait and
try again.

**Stagenet XMR.** Use a stagenet faucet, or ask in the Monero community channels. You
can also mine it yourself: stagenet difficulty is low enough for a CPU.

```sh
monerod --stagenet --detach
# once synced, in another terminal:
monerod --stagenet start_mining <YOUR_STAGENET_ADDRESS> 2
```

Mined coins unlock after 60 blocks, about two hours.

## The scripted way

`scripts/testnet.sh` creates two parties on one machine, Alice (holds SOL) and Bob
(holds XMR), and runs swaps between them. They use public stagenet nodes. That is fine
for a test, but a real party verifies Monero locks with its own node.

```sh
scripts/testnet.sh setup     # builds the client, creates keys, wallets and data dirs
```

`setup` prints the addresses to fund:

- Alice's Solana address needs about 1 devnet SOL: `scripts/testnet.sh airdrop 1`.
- Bob's stagenet address needs about 0.1 XMR.

```sh
scripts/testnet.sh status    # balances on both chains
```

Once both are funded and the XMR is unlocked (10 blocks after it arrives):

```sh
scripts/testnet.sh sell 0.05   # Bob, starting with 0 SOL, sells 0.05 XMR to Alice
scripts/testnet.sh buy 0.05    # Alice buys 0.05 XMR from Bob
```

In `sell`, Alice is the maker and Bob the taker. Bob has no SOL at all: the maker sends
him a gas top-up with its lock, and he pays for it in XMR. In `buy`, Bob is the maker.

Each run prints both parties' balances before and after. It keeps the logs in
`.testnet/runs/<date>-<mode>/`. A swap takes about an hour, mostly waiting for
stagenet confirmations.

### Over Tor

The same runs can go entirely through Tor, the way a wallet with built-in Tor would
use the protocol. Run a Tor client with an onion service for the maker:

```
SocksPort 127.0.0.1:9050
HiddenServiceDir /path/to/xss-test-maker/
HiddenServicePort 7070 127.0.0.1:7070
```

Then restart the wallet RPCs through Tor and swap:

```sh
scripts/testnet.sh down
export TOR_SOCKS=127.0.0.1:9050
export MAKER_ONION=$(cat /path/to/xss-test-maker/hostname)
scripts/testnet.sh sell 0.05
```

The taker reaches the maker through its onion service. Both clients send their Solana
RPC and attester requests through Tor, and the wallet RPCs reach their stagenet node
through it, over SSL (`--daemon-ssl-allow-any-cert`): `monero-wallet-rpc` reaches a
clearnet node through a proxy only that way, so `STAGENET_NODE` must serve SSL. The
default does. The clients also use that node as an attester, over plain HTTP: for a node
that serves only SSL, name the attesters yourself, e.g.
`ATTEST_NODES=http://node-a:38081,http://node-b:38081`. Every attester must answer, or
the XMR lock counts as unconfirmed. Only the script's own balance checks go direct.

When you are done, stop the Monero wallet RPCs:

```sh
scripts/testnet.sh down
```

The script's state lives in `.testnet/`: keys, wallets, data directories and logs.
Delete it to start over. It only ever held test coins.

## Two parties by hand

The steps below are for one party. The maker and the taker each do them, on their own
machine or on the same machine with different ports and directories.

### 1. Monero wallet RPC

Create a stagenet wallet with `monero-wallet-cli --stagenet`, or let the RPC create one.
Then start a wallet-rpc that only `xmr-sol-swap` will use:

```sh
mkdir -p ~/xss-stagenet/wallets
monero-wallet-rpc --stagenet --daemon-address node.monerodevs.org:38089 --untrusted-daemon \
  --wallet-dir ~/xss-stagenet/wallets --rpc-bind-ip 127.0.0.1 --rpc-bind-port 38083 \
  --rpc-login swap:CHANGE-ME --non-interactive
```

If you created the wallet with the CLI, put its files in the `--wallet-dir`. To create
one through the RPC instead:

```sh
curl -s -u swap:CHANGE-ME --digest http://127.0.0.1:38083/json_rpc \
  -d '{"jsonrpc":"2.0","id":"0","method":"create_wallet","params":{"filename":"main","password":"","language":"English"}}'
```

### 2. Client configuration

```sh
export XSS_DATA_DIR=~/xss-stagenet/data
export XSS_SOLANA_RPC=https://api.devnet.solana.com
export XSS_MONERO_NETWORK=stagenet
export XSS_WALLET_RPC=http://127.0.0.1:38083/json_rpc
export XSS_WALLET_RPC_LOGIN=swap:CHANGE-ME
export XSS_MONERO_ATTEST_NODES=http://stagenet.xmr-tw.org:38081
export XSS_KEYPAIR=~/xss-stagenet/solana.json
export XSS_POLL_SECS=10          # public devnet RPCs are rate-limited

solana-keygen new --no-bip39-passphrase -o ~/xss-stagenet/solana.json
xmr-sol-swap init
```

On devnet a single Solana RPC is accepted. On mainnet the client requires several.

### 3a. The maker

```sh
xmr-sol-swap identity            # give this to the taker, with your address
xmr-sol-swap maker --listen 0.0.0.0:7070 --price 1500000000
```

`--price 1500000000` is 1.5 SOL per XMR. A maker that buys XMR needs devnet SOL, and
one that sells XMR needs unlocked stagenet XMR in a single subaddress. Add
`--only-buy-xmr` or `--only-sell-xmr` to serve one direction.

### 3b. The taker

```sh
# Sell 0.05 XMR for at least 0.07 SOL
xmr-sol-swap sell-xmr --maker MAKER_HOST:7070 --maker-id MAKER_IDENTITY \
  --xmr 0.05 --min-receive 70000000

# Buy 0.05 XMR for at most 0.08 SOL
xmr-sol-swap buy-xmr --maker MAKER_HOST:7070 --maker-id MAKER_IDENTITY \
  --xmr 0.05 --max-pay 80000000
```

A seller needs no SOL: if it has none, it asks for a gas top-up and the maker includes
it in the upfront fee. A buyer needs the SOL it pays plus about 0.01 SOL for fees and
rent.

The taker prints each step. You can stop it at any time and continue with
`xmr-sol-swap resume`. To test recovery, stop the taker after it has locked, delete
the data directory, then run `xmr-sol-swap init` and `xmr-sol-swap recover`.

### 4. Afterwards

```sh
xmr-sol-swap list
```

You can check every escrow transaction on a devnet explorer, by your Solana address.
The Monero side shows only as ordinary stagenet transactions.

## Using your own deployment

To deploy your own copy of the program to devnet (it costs 2 to 4 devnet SOL, returned
if you close the program later):

```sh
cd onchain
anchor keys sync     # writes a new program id into lib.rs and Anchor.toml
anchor build
cd ..
scripts/testnet.sh deploy
```

`scripts/testnet.sh` picks up the new id from the keypair that `anchor build` wrote.
Elsewhere, pass it with `--program-id` or `XSS_PROGRAM_ID`. Both parties of a swap must
use the same program: a quote names it, and a taker refuses a quote for another one.

You need the Agave toolchain with `cargo-build-sbf`, and Anchor 1.2
(`avm install 1.2.2`).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `airdrop` fails | The devnet faucet's rate limit. Wait, or use the web faucet. |
| "no single subaddress holds ... unlocked" | The XMR has not unlocked yet (10 blocks), or it is spread over several subaddresses. |
| The taker waits a long time at "upfront fee" | The maker waits for the fee's confirmations: 1, or 10 (about 20 minutes) when your wallet holds a single output. |
| `429 Too Many Requests` in the logs | Rate-limited public RPC. Raise `--poll-secs`, or use your own devnet RPC. |
| "this Solana RPC has pruned the history this swap needs" | `recover` and fraud proofs need full history. The public devnet RPC keeps it for a limited time. |
| The attester node does not answer | Public stagenet nodes come and go. Use another one, or your own `monerod --stagenet`. |
