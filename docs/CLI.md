# CLI guide

`xmr-sol-swap` is the reference client. One binary runs both sides of a swap:

- a **maker**, the always-online server that quotes prices and runs swaps by itself;
- a **taker**, which asks one maker for a quote and runs a single swap.

The taker can also be a wallet that embeds the core crates instead of this binary.

This guide covers installation, the commands, and what to do when something goes wrong.
To try a swap on public test networks, follow [TESTNET.md](TESTNET.md). To operate a
maker, read [MAKER.md](MAKER.md) as well.

> The software is experimental and has not had an external audit. Use test networks.
> See [SECURITY.md](../SECURITY.md).

## Contents

- [Install](#install)
- [What the client needs](#what-the-client-needs)
- [Roles: Alice and Bob](#roles-alice-and-bob)
- [Commands](#commands)
- [Options shared by the swap commands](#options-shared-by-the-swap-commands)
- [Environment variables](#environment-variables)
- [Amounts and units](#amounts-and-units)
- [How long a swap takes](#how-long-a-swap-takes)
- [When something goes wrong](#when-something-goes-wrong)
- [The data directory](#the-data-directory)
- [Logging](#logging)

## Install

You need a Rust toolchain (1.89 or newer, through [rustup](https://rustup.rs)).

```sh
git clone https://github.com/afterlife0x/XMRail
cd XMRail
cargo build --release -p swap-cli
./target/release/xmr-sol-swap --version
```

Copy `target/release/xmr-sol-swap` to somewhere on your `PATH`, or use
`cargo install --path crates/swap-cli`.

To run swaps you also need Monero 0.18 (`monero-wallet-rpc`, and ideally your own
`monerod`). Building the Solana program is only needed to deploy your own copy (see
[TESTNET.md](TESTNET.md#using-your-own-deployment)).

## What the client needs

| Thing | Why | Option |
|---|---|---|
| A Monero wallet behind a **dedicated** `monero-wallet-rpc` | Sends and receives XMR, and holds the per-swap joint wallets. Its spend key is the root of every swap secret. | `--wallet-rpc`, `--wallet-name`, `--wallet-password`, `--wallet-rpc-login` |
| A Solana keypair file | Signs escrow transactions and receives SOL or tokens. | `--keypair` |
| Solana RPC endpoints, three or more from independent providers | Escrow state and the clock count only when a majority agrees. | `--solana-rpc` (repeatable) |
| At least one independent Monero node | A counterparty's XMR lock counts only once each of these nodes serves it from the same block. | `--monero-attest-node` (repeatable) |
| A data directory | Encrypted swap state, written before every step. | `--data-dir` |

The wallet-rpc must serve `xmr-sol-swap` alone. The client opens per-swap joint wallets
in it, and checks which wallet is open around every call. If another program uses the
same instance, both will fail in confusing ways. Start it on `127.0.0.1` with
`--rpc-login`:

```sh
monero-wallet-rpc --wallet-dir ~/xss-wallets --rpc-bind-ip 127.0.0.1 --rpc-bind-port 18083 \
  --rpc-login swap:CHANGE-ME --daemon-address 127.0.0.1:18081
export XSS_WALLET_RPC_LOGIN=swap:CHANGE-ME
```

The client reads the wallet's spend key. It therefore refuses a wallet-rpc on another
host unless it is reached over https.

## Roles: Alice and Bob

The protocol names the parties by what they sell. The specification and the logs use
these names.

| | Sells | Locks first? | Taker command |
|---|---|---|---|
| **Alice** | SOL or tokens | Yes, in the Solana escrow | `buy-xmr` (the taker buys XMR) |
| **Bob** | XMR | No: he locks after the escrow is funded | `sell-xmr` (the taker sells XMR) |

A maker plays whichever role the taker leaves. When a taker sells XMR, the maker is
Alice: it locks SOL first, so the taker pays a small upfront fee in XMR beforehand.

## Commands

| Command | Purpose |
|---|---|
| [`init`](#init) | Create the data directory from your Monero wallet |
| [`identity`](#identity) | Print the maker identity that takers pin |
| [`maker`](#maker) | Serve quotes and run swaps |
| [`maker-ctl`, `events`, `signer`](#maker-ctl-events-and-signer) | Operate a maker, export its records, keep its Solana key apart |
| [`descriptor`, `maker-list`](#descriptor-and-maker-list) | See what a maker offers; sign a list of makers |
| [`sell-xmr`](#sell-xmr-and-buy-xmr) | Sell XMR to a maker |
| [`buy-xmr`](#sell-xmr-and-buy-xmr) | Buy XMR from a maker |
| [`list`](#list) | List stored swaps and their outcome |
| [`resume`](#resume) | Continue unfinished swaps |
| [`recover`](#recover) | Rebuild every swap from the seed after losing the data directory |
| [`settle-to`](#settle-to) | Pay a token escrow out to another token account |
| [`fraud-proof`](#fraud-proof-and-verify-proof) | Write the proof that a maker claimed without paying |
| [`verify-proof`](#fraud-proof-and-verify-proof) | Check someone's fraud proof against your own nodes |

Every command accepts `--data-dir` (default `~/.xmr-sol-swap`) and `--help`.

### init

```sh
xmr-sol-swap init --wallet-rpc http://127.0.0.1:18083/json_rpc
```

Reads the private spend key of the wallet open in the wallet-rpc, and derives the data
directory's master secret from it (`HKDF-SHA256`, §14.1 of the specification). Every
swap key, the maker identity and the state encryption key come from that secret. As a
result:

- the Monero seed alone restores every swap (see [`recover`](#recover));
- the same wallet always gives the same maker identity;
- every later command checks that the data directory belongs to the wallet in use, and
  stops if it does not.

Running `init` again with the same wallet does nothing. With another wallet it fails:
use another `--data-dir`. A view-only wallet cannot be used, because it has no spend
key.

### identity

```sh
xmr-sol-swap identity
```

Prints the maker identity, a base58 ed25519 public key. A maker publishes it next to
its address, and takers pass it as `--maker-id`. The connection is authenticated
against it, so nobody can impersonate the maker or read the negotiation.

### maker

```sh
xmr-sol-swap maker --config maker.toml --listen 0.0.0.0:7070   # prices from the market
xmr-sol-swap maker --price 1500000000 --listen 0.0.0.0:7070    # a fixed price, for tests
```

Serves quotes on `--listen` and runs every accepted swap to the end. Swaps left
unfinished by a previous run are resumed first, in the background. With `--config` it
sets its own prices from several sources, keeps both sides stocked, and stops quoting
when something looks wrong. [MAKER.md](MAKER.md) explains all of it, and
[maker.example.toml](maker.example.toml) lists every setting. The options below win over
the file.

| Option | Default | Meaning |
|---|---|---|
| `--config` | none | The configuration file. |
| `--price` | none | A fixed price instead of the market's: atomic units of the asset per 1 XMR (lamports for SOL). `1500000000` is 1.5 SOL per XMR. Refused on mainnet. |
| `--listen` | `127.0.0.1:7070` | Address to accept takers on. |
| `--min-xmr`, `--max-xmr` | `0.01`, `10` | Swap size limits, in XMR. |
| `--confirmations` | `10` | Monero confirmations before the SOL side is released. A minimum: larger swaps get more (10 up to 1 XMR, 15 up to 5, 20 up to 25, then 30). |
| `--only-buy-xmr` | off | Only serve takers who sell XMR. |
| `--only-sell-xmr` | off | Only serve takers who buy XMR. |
| `--upfront-fee` | `0.0002` | XMR a selling taker pays before this maker locks. It covers a swap the taker abandons. It may be at most 2 % of a swap, so with the default no sale below 0.01 XMR is accepted. |
| `--min-fee-confirmations` | `1` | Monero confirmations of that fee before this maker locks, 1 to 10. A taker whose wallet cannot pay the fee and fund its XMR lock from separate outputs asks for 10 by itself. |
| `--max-gas-top-up` | `5000000` | Most lamports to give a selling taker that has no SOL, paid with the lock. `0` refuses such takers. |
| `--gas-price` | the market's | Lamports per XMR at which the taker pays for its top-up, inside the upfront fee. A token maker with a fixed price must set it to grant top-ups. |
| `--max-per-peer` | `2` | Negotiations one IPv4 address or IPv6 /64 may hold at once. |
| `--negotiations-per-minute` | `10` | New negotiations one peer may start per minute. |
| `--log-peer-addresses` | off | Log takers' network addresses instead of per-run pseudonyms. |
| `--token-mint`, `--token-program` | none | Trade an SPL Token or Token-2022 mint instead of SOL. |
| `--mirror-dir` | none | Keep a second copy of every swap file, for a standby machine. |
| `--start-paused` | off | Go on with the swaps in progress, and quote only after `maker-ctl resume`. |
| `--metrics-listen` | none | Serve Prometheus metrics, `/healthz` and `/readyz` here. `--metrics-public` allows an address that is not local. |
| `--descriptor-listen` | none | Serve the maker's signed descriptor over HTTP at `/v1/descriptor`. |

Behind a Tor onion service or a reverse proxy every taker arrives from the same local
address. There, set `--max-per-peer 0 --negotiations-per-minute 0` and limit at the
front end. [MAKER.md](MAKER.md) covers this and the rest of a production setup.

A maker never promises the same funds twice. It quotes only what its balance covers,
counting everything its open swaps may still spend, and reserves funds once the taker has
handed in its signed lock or upfront fee.

### maker-ctl, events and signer

Commands for whoever runs a maker. [MAKER.md](MAKER.md#operating-it) describes them.

```sh
xmr-sol-swap maker-ctl status          # prices, stock, exposure and swaps, as JSON
xmr-sol-swap maker-ctl pause           # also: resume, drain, reload, split-outputs, ...
xmr-sol-swap events --from 2026-01-01 > events.csv
xmr-sol-swap signer --keypair key.json --socket /run/xss-signer/socket \
  --max-lock 70000000000 --max-locked-per-hour 350000000000
```

- `maker-ctl` talks to the maker that runs on the same data directory.
- `events` exports its log: quotes, swaps and what each one earned, commands, breakers.
- `signer` holds the Solana key in a process of its own and signs only the steps of a
  swap, within limits. Any command that takes `--keypair` takes `--signer-socket`
  instead.

### descriptor and maker-list

```sh
xmr-sol-swap descriptor --maker maker.example:7070 --maker-id <IDENTITY>
xmr-sol-swap maker-list --key list-key.json --makers makers.toml --days 30 > makers.list
```

`descriptor` prints what a maker offers now: directions, limits, indicative prices and
fees. It checks the maker's signature first.

`maker-list` signs a list of makers for wallets to choose from. `makers.toml` has one
section per maker:

```toml
[[makers]]
label = "Example maker"
identity = "<IDENTITY>"
addresses = ["maker.example:7070", "....onion:7070"]
```

Whoever uses the list pins the public key of `--key`. Keep that key off line.

### sell-xmr and buy-xmr

```sh
# Sell 0.5 XMR, receiving at least 0.74 SOL
xmr-sol-swap sell-xmr --maker maker.example:7070 --maker-id <IDENTITY> \
  --xmr 0.5 --min-receive 740000000

# Buy 0.5 XMR, paying at most 0.76 SOL
xmr-sol-swap buy-xmr --maker maker.example:7070 --maker-id <IDENTITY> \
  --xmr 0.5 --max-pay 760000000
```

The taker asks for a quote, checks it against your limits, and runs the swap until it
ends. You can stop it at any time and continue with `resume`.

To choose among several makers, give a signed list instead of one maker. The client asks
all of them what they offer, gets a firm quote from the best five, and takes the best
one. If it backs out before anything is agreed, the next one serves:

```sh
xmr-sol-swap sell-xmr --maker-list makers.list --maker-list-key <LIST KEY> \
  --xmr 0.5 --min-receive 740000000
```

| Option | Default | Meaning |
|---|---|---|
| `--maker` | this or a list | `host:port` of the maker. An onion address works with `--proxy`. |
| `--maker-id` | with `--maker` | The maker identity, obtained from the maker over a channel you trust. |
| `--maker-list`, `--maker-list-key` | none | A signed list of makers, and the public key that must have signed it. |
| `--xmr` | required | Amount of XMR, for example `0.5`. |
| `--min-receive` (`sell-xmr`) | required | Least you accept, in atomic units of the asset. |
| `--max-pay` (`buy-xmr`) | required | Most you pay, in atomic units of the asset. |
| `--pay-to`, `--pay-xmr` (`buy-xmr`) | none | Pay this Monero address this much out of the XMR bought, the moment it is yours. The rest goes to your wallet. See below. |
| `--max-upfront-fee` | `0.005` | Most XMR you agree to pay up front when selling. Paid before the maker locks and not refunded. |
| `--always-online` | off | Accept the short deadlines meant for servers. Without it the client demands the windows of someone who is not always online: about 3 hours to confirm a purchase, 9 hours to collect a sale. |
| `--privacy` | `fast` | `fast` adds no delays. `private` adds random delays, 5 to 15 minutes in all, so that the swap's Monero transactions are harder to find from its Solana side. The maker is asked to do the same. |
| `--token-mint`, `--token-program` | none | Swap an SPL token instead of SOL. Must match the maker's. |

What happens when you **sell XMR** (you are Bob):

1. Your client signs the XMR lock and sets its outputs aside, then signs the maker's
   upfront fee from other outputs and hands it in. The maker reserves its SOL and sends
   the fee; if it has no SOL for you, it says so and sends nothing. It waits for 1
   confirmation, about 2 minutes.
   When your wallet holds a single output, the fee's change must be spendable first, and
   the maker waits for 10 (about 20 minutes). To avoid that, send yourself part of the
   balance at least 20 minutes before selling.
2. The maker locks SOL in the escrow. If you had no SOL, the lock also sends you a gas
   top-up, already priced into the fee.
3. You lock your XMR to a joint address that neither side can spend alone.
4. After the required confirmations the maker sends `ready`, and you claim the SOL.
   Claiming reveals the key share the maker needs to take the XMR.

If the maker never locks, you lose only the upfront fee. Once it has locked, you can
always claim the SOL or get your XMR back.

What happens when you **buy XMR** (you are Alice):

1. You sign the lock of your SOL and hand it to the maker. It sets its XMR aside and
   sends your lock to Solana. Without its word that the XMR is there, nothing is sent.
2. The maker locks XMR to a joint address. Your client verifies it with the joint view
   key and against your attester nodes.
3. You send `ready`. The maker claims the SOL, which reveals the key share you need,
   and your client sweeps the XMR to a fresh subaddress of your wallet.

**Spending it at once.** With `--pay-to ADDRESS --pay-xmr AMOUNT`, step 3 pays that address
straight from the XMR bought, in the same transaction that brings the rest to your wallet.
You save the 20 minutes that a transfer from your own wallet would wait for. `AMOUNT` must
be at least 0.001 XMR below `--xmr`, for the fee. The payment is made once or not at all:
if it cannot be, everything goes to your wallet. `list` tells which. The swap itself does
not depend on it. A swap rebuilt with `recover` has forgotten the payment, and makes none.

It has a price in privacy. The maker knows the output you bought, so it can tell which
transaction made the payment, though not how much it paid nor to whom. If it and the payee
compare notes, they can link the payment to this purchase. When that matters, leave the
option out and pay from your wallet later.

The maker cannot claim the SOL before your `ready`. If you go offline, nothing is lost:
come back within about 3 hours to finish the purchase, or later to get the SOL back. If
the maker does not lock XMR in time, your client refunds the SOL.

### list

```sh
xmr-sol-swap list
```

One line per swap: id, role, amounts and outcome. The outcomes are:

- `swapped`: both assets moved as agreed;
- `refunded`: each side got its own asset back;
- `aborted`: nothing was locked, or the lock was returned before any exchange;
- `defrauded`: the counterparty claimed without delivering (see
  [fraud proofs](#fraud-proof-and-verify-proof));
- `in progress`: the swap has not finished.

A purchase with `--pay-to` also shows whether the payment was made.

`list` needs no network access and does not take the data directory's lock, so it works
while a maker runs.

### resume

```sh
xmr-sol-swap resume            # every unfinished swap
xmr-sol-swap resume <SWAP_ID>  # one swap
```

Continues swaps after a crash, a reboot or a stopped taker. It reads the chains again
and carries on from the last step written to disk. It never repeats a payment: an XMR
send is recorded before and after, and a Solana transaction is only signed again once
the previous one can no longer land. A maker resumes its own swaps when it starts, so
it does not need this command.

### recover

```sh
# On a new device, after restoring the Monero wallet from its seed:
xmr-sol-swap init --wallet-rpc http://127.0.0.1:18083/json_rpc
xmr-sol-swap recover --keypair ~/.config/solana/id.json
```

Rebuilds swaps when the data directory is gone. It needs only the Monero wallet,
restored from its seed, and the Solana keypair. It finds every escrow of the Solana
address, including closed ones, through transaction history. It decrypts the recovery
memo stored in each escrow, rebuilds the swap and finishes it.

Use a Solana RPC that serves full transaction history. Pruned public endpoints can miss
older swaps. The client says so instead of reporting that there is nothing to recover.

### settle-to

```sh
xmr-sol-swap settle-to <SWAP_ID> <TOKEN_ACCOUNT>
```

For token swaps only. After a claim or a refund, anyone can pay the escrow out to the
beneficiary's associated token account. If that account is frozen, or requires memos
on incoming transfers, the payout fails. With this command the beneficiary signs and
names another token account of the same mint. It is safe to run while the swap's driver
runs: the escrow pays out exactly once.

### fraud-proof and verify-proof

A maker selling XMR signs the exact Monero address it must fund before the taker locks
anything. If it then claims the SOL without funding that address, the taker's client
records the swap as `defrauded`. It also writes a proof to
`<data-dir>/proofs/<SWAP_ID>.json`. To rewrite it later:

```sh
xmr-sol-swap fraud-proof <SWAP_ID> --solana-rpc https://full-history-rpc.example
```

Anyone can check a proof against their own nodes:

```sh
xmr-sol-swap verify-proof --wallet-rpc http://127.0.0.1:18090/json_rpc proof.json
```

The exit status is 0 when fraud is proven, 1 when the proof is invalid or shows no
fraud, and 2 when it cannot be decided yet (for example, the Monero side is not deep
enough). An honest maker cannot be framed: a proof verifies only if the claim happened
and the committed address really received less than agreed.

`verify-proof` creates a view-only wallet in the wallet-rpc it is given. Use a separate
instance, never the one a swap client uses. A proof contains the swap's joint Monero
address and view key, so publishing one reveals that swap to everyone.

## Options shared by the swap commands

`maker`, `sell-xmr`, `buy-xmr`, `resume` and `recover` accept these options.

| Option | Default | Meaning |
|---|---|---|
| `--solana-rpc URL` | `http://127.0.0.1:8899` | Repeat, or separate with commas. Give three or more independent providers. On mainnet a single endpoint is refused without `--allow-single-solana-source`. |
| `--program-id` | the devnet deployment | Escrow program id. |
| `--program-hash HEX` | none | SHA-256 of the verifiable build (`solana-verify get-program-hash`). Funds are committed only while the deployed program matches it. |
| `--allow-upgradeable-program` | off | Accept a program that can still be upgraded. Refused on mainnet without this flag. |
| `--keypair PATH` | `~/.config/solana/id.json` | Solana keypair. On mainnet a file readable by other users is refused. |
| `--signer-socket PATH` | none | Instead of `--keypair`: the socket of an `xmr-sol-swap signer`. |
| `--wallet-rpc URL` | `http://127.0.0.1:18083/json_rpc` | The dedicated wallet-rpc. |
| `--wallet-name` | `main` | Wallet file inside the wallet-rpc's `--wallet-dir`. |
| `--wallet-password` | empty | That wallet's password. |
| `--wallet-rpc-login USER:PASS` | none | Login of a wallet-rpc started with `--rpc-login`. Prefer the environment variable. |
| `--joint-wallet-rpc URL`, `--joint-wallet-rpc-login` | none | A second wallet-rpc, with its own `--wallet-dir`, for the swaps' joint wallets. Useful to a busy maker. Do not change it while a swap is open. |
| `--monero-network` | `mainnet` | `mainnet`, `stagenet` or `testnet`. Regtest uses mainnet addresses. |
| `--monero-attest-node URL` | none | Independent `monerod` RPC (daemon, not wallet). Repeatable. A maker that buys XMR needs at least one, to send the sellers' upfront fees. On mainnet at least one is required, unless `--allow-single-monero-source` is set. |
| `--proxy socks5h://HOST:PORT` | none | Send every remote connection through a SOCKS5 proxy such as Tor: the Solana RPCs, the attester nodes and the maker. Endpoints on this machine are reached directly. The wallet-rpc is never proxied; start it with `--proxy 127.0.0.1:9050` to send its node traffic through Tor, and give it an onion node, or a clearnet node that serves SSL with `--daemon-ssl-allow-any-cert`: through a proxy, `monero-wallet-rpc` refuses a clearnet node otherwise. |
| `--poll-secs` | `5` | Seconds between chain polls. Use 10 or more against rate-limited public RPCs. |
| `--monero-fork-height` | none | Height of an announced Monero hard fork the client does not know yet. Swaps whose lifetime would overlap it are refused. |

## Environment variables

Every option above has an environment variable, shown by `--help`. The ones you are
most likely to set:

| Variable | Option |
|---|---|
| `XSS_DATA_DIR` | `--data-dir` |
| `XSS_SOLANA_RPC` | `--solana-rpc` (comma-separated) |
| `XSS_PROGRAM_ID` | `--program-id` |
| `XSS_PROGRAM_HASH` | `--program-hash` |
| `XSS_KEYPAIR` | `--keypair` |
| `XSS_WALLET_RPC` | `--wallet-rpc` |
| `XSS_WALLET_NAME` | `--wallet-name` |
| `XSS_WALLET_PASSWORD` | `--wallet-password` |
| `XSS_WALLET_RPC_LOGIN` | `--wallet-rpc-login` |
| `XSS_MONERO_NETWORK` | `--monero-network` |
| `XSS_MONERO_ATTEST_NODES` | `--monero-attest-node` (comma-separated) |
| `XSS_PROXY` | `--proxy` |
| `XSS_POLL_SECS` | `--poll-secs` |
| `XSS_PRIVACY` | `--privacy` |
| `XSS_VERIFY_WALLET_RPC`, `XSS_VERIFY_WALLET_RPC_LOGIN` | `verify-proof --wallet-rpc`, `--wallet-rpc-login` |

Secrets passed as arguments are visible to other local users through the process
list. Pass passwords and logins through the environment.

## Amounts and units

- XMR amounts (`--xmr`, `--min-xmr`, `--upfront-fee`) are decimal XMR: `0.5`.
- Solana amounts (`--price`, `--min-receive`, `--max-pay`) are atomic units: lamports
  for SOL (1 SOL = 1 000 000 000 lamports), or the mint's smallest unit for a token.
  For a token with 6 decimals, 75 tokens are `75000000`.
- `--price` is atomic units per **whole** XMR. The amount of a swap is
  `xmr × price`, rounded down.

## How long a swap takes

The normal path is bounded by Monero confirmations:

- 10 confirmations for up to 1 XMR, about 20 minutes on average;
- when the taker sells XMR, 1 more for the upfront fee before the maker locks, or 10 if
  the wallet holds a single output;
- with `--privacy private`, a few minutes before the XMR lock, up to 4 more
  confirmations, and up to 30 minutes before the final sweep.

Larger swaps wait for more confirmations. A seller is needed at the start, for a few
minutes, until the XMR is sent; a buyer, once the XMR is confirmed. The windows of 3 and
9 hours are the time each has to come back for that.

## When something goes wrong

| Situation | What to do |
|---|---|
| The taker was stopped, crashed or lost the network | Run `xmr-sol-swap resume` with the same options. |
| The device or the data directory is lost | Restore the Monero wallet from its seed, run `init`, then `recover` with the same Solana keypair. |
| The maker vanished after you locked | Keep the client running, or start it again with `resume`. It refunds SOL, or recovers your XMR, by itself. |
| "outputs set aside for the XMR lock are still frozen" | The wallet was unreachable when the swap ended. Run `resume`: it releases them. |
| "the maker did not take our lock" | Nothing of yours was sent. The client waits for a minute or two, until the maker can no longer send it either, and ends with `aborted`. Then try again. |
| "the inputs of the XMR lock were spent" | Your wallet's node says so. Never send the XMR by hand: if the first transaction turns up, you would pay twice. Keep the client running; the swap completes or is refunded. |
| "ATTENTION: ... XMR were NOT paid" | The payment asked for with `--pay-to` was not made, and the XMR goes to your wallet. Wait until the swap ends, check `list`, and only then pay in another way. |
| The data directory is lost and the wallet shows less unlocked XMR than it holds | A swap had set outputs aside (frozen them) for a lock it never sent. `recover` names them. Give them back with the `thaw` command of `monero-wallet-cli`. |
| A token payout fails (frozen or memo-required account) | `settle-to <SWAP_ID> <OTHER_ACCOUNT>`. |
| `list` shows `defrauded` | Keep `<data-dir>/proofs/<SWAP_ID>.json`. Anyone can check it with `verify-proof`. `resume` checks the swap again, in case the XMR arrives late (a maker does so every hour). |
| "this Solana RPC has pruned the history this swap needs" | Use an RPC with full transaction history for `recover`, `fraud-proof` and `verify-proof`. |
| "was set up for another Monero wallet" | The data directory belongs to another wallet. Open the right wallet, or use another `--data-dir`. |
| "no single subaddress holds ... unlocked" | Move the funds to one subaddress first. Spending from several in one transaction would link them. |

## The data directory

```
~/.xmr-sol-swap/          mode 0700
  master.key              32 bytes, derived from the Monero spend key; a cache
  lock                    held by the one process that drives these swaps
  swaps/<id>.state        one encrypted record per swap (ChaCha20-Poly1305)
  proofs/<id>.json        fraud proofs, if any
  control.json            a maker's switches (paused, breakers), kept across restarts
  control.sock            where maker-ctl reaches a running maker
  events/                 a maker's encrypted log, one file per day
```

Only one process at a time may drive the swaps of a data directory. A second `maker`,
`resume` or taker on the same directory stops with an error. Read-only
commands (`list`, `identity`) work alongside it.

Swap records are kept after a swap ends. They are needed for recovery, fraud proofs and
re-checking a `defrauded` swap. Delete one only once you no longer need any of these.

The wallet-rpc's `--wallet-dir` also gains a few `swap-*` wallet files per swap: the
joint wallets used to verify and sweep the XMR. Each is encrypted under a password
derived from your key share. Delete them once the swap is finished and swept.

## Logging

Logs go to standard error. Set the level with `RUST_LOG`, for example
`RUST_LOG=info,swap_cli=debug`. At the default `info` level the logs never pair a swap
with its Monero addresses, and a maker names each taker by a pseudonym that changes on
every restart. `--log-format json` writes one JSON object per line.
