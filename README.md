# XMRail

[![CI](https://github.com/afterlife0x/XMRail/actions/workflows/ci.yml/badge.svg)](https://github.com/afterlife0x/XMRail/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV 1.89](https://img.shields.io/badge/MSRV-1.89-orange.svg)](https://www.rust-lang.org)

**Trustless atomic swaps between Monero (XMR) and Solana**: native SOL, SPL tokens and
Token-2022 tokens.

XMRail is an open protocol for non-custodial atomic swaps, with a Solana escrow program
and a Rust implementation of both sides of a swap: a library for wallets, and a
command-line client with an autonomous market maker. Users keep custody of their funds
throughout: there is no bridge, no wrapped XMR and no federation. Either both sides of a
swap complete, or each party keeps its own asset.

The architecture is chain-agnostic. The decision rules and the whole Monero side do not
depend on Solana, and [docs/CHAINS.md](docs/CHAINS.md) sets out what another escrow
chain, EVM chains included, must provide without changing the swap model.

> [!WARNING]
> **v0.1.0 is experimental and has not been externally audited.** Do not use it on
> mainnet or with funds you cannot afford to lose.

## How it works

Monero keys and Solana's `curve25519` syscalls share one group, ed25519, so the escrow
program can check a Monero key share directly and the protocol needs no cross-curve
proof.

**Alice** holds the Solana-side asset and wants XMR; **Bob** holds XMR. Each creates a
share of a Monero key, and the XMR is locked to the joint address `P_A + P_B`, which
neither can spend alone. The escrow pays Bob only against the secret of `P_B` and refunds
Alice only against the secret of `P_A`. Whichever secret appears on Solana completes the
other side.

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice<br/>(SOL → XMR)
    participant E as Escrow program<br/>(Solana)
    participant M as Monero
    participant B as Bob<br/>(XMR → SOL)

    A->>B: key share P_A, view share v_A, proof of knowledge
    B->>A: key share P_B, view share v_B, proof of knowledge
    A->>E: lock(amount, claim point P_B, refund point P_A, t0, t1)
    B->>M: send XMR to the joint address P_A + P_B
    A->>M: verify the XMR with the joint view key
    A->>E: ready()
    B->>E: claim(s_B)
    Note over E: checks s_B·G = P_B, stores s_B
    E-->>B: settle() pays Bob
    A->>E: read s_B
    A->>M: spend the XMR with s_A + s_B
```

If the XMR does not arrive, or Alice does not confirm it in time, Alice refunds instead:
`refund(s_A)` publishes her secret and Bob takes his XMR back with `s_A + s_B`. Two
disjoint deadlines, `t0` and `t1`, make sure that at most one of the two secrets is ever
revealed.

The protocol protects the wallet user in both directions. A user **buying** XMR cannot
lose their SOL by going offline: the maker can claim only after the user confirms the
XMR. A user **selling** XMR can claim even if the maker stops. The full design is in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Security model

| Property | How it is enforced |
|---|---|
| No custody | Funds sit in the escrow program, which has no admin key and takes no fee, or at a Monero address that needs both key shares. |
| Atomicity | At any escrow state and time at most one of `claim` and `refund` is admissible. Each reveals the secret that completes the other side. |
| Offline users | A buyer's escrow requires the buyer's `ready` before any claim. A seller may claim from `t0` without the maker. |
| Reveal, then settle | Instructions that reveal a secret move no funds, so they can fail only on the escrow's state and the clock, never on a token transfer. |
| On-chain validation | Points must be canonical, not the identity and free of torsion; scalars must be canonical. Token-2022 mints must pass an allowlist of extensions. |
| Untrusted infrastructure | Solana state and time count only when a majority of independent RPC endpoints agree. A Monero lock counts only once independent nodes serve it from the same block and the client has decoded it itself. |
| Maker fraud | A maker selling XMR signs the address it must fund. Claiming without funding it yields a proof anyone can verify from public chain data. |
| Reorgs | Confirmations scale with the amount, from 10 to 30. Deadlines come from the 99.9 % quantile of block times with a safety factor; a detected reorg raises the confirmations required. |
| Recovery | Swap keys derive from the Monero spend key and every escrow carries an encrypted recovery memo: the seed alone restores every swap. |
| Privacy | Noise channel with an authenticated maker and an anonymous taker, padded messages, Tor and onion makers, optional timing delays. |
| Monero upgrades | Only key operations that survive FCMP++ and Carrot; a guard refuses swaps that would span the hard fork. |
| Verification | The rules that decide when a secret may be published are proven with Kani for every input. Cross-implementation test vectors come with an independent verifier. |

## Architecture

```mermaid
flowchart LR
    W["<b>Wallet</b><br/>the user"]
    N(["<b>Negotiation</b><br/>encrypted channel, optionally over Tor"])
    E["<b>Escrow program</b> · Solana<br/>holds the SOL or token until<br/>one key share is revealed"]
    J["<b>Joint address</b> · Monero<br/>holds the XMR, spendable<br/>only with both key shares"]
    M["<b>Maker</b><br/>liquidity provider"]
    W <--> N <--> M
    W <--> E <--> M
    W <--> J <--> M
    classDef party fill:#1240e0,stroke:#1240e0,color:#ffffff
    classDef chain fill:#eef2ff,stroke:#1240e0,color:#0b1220
    classDef talk fill:#ffffff,stroke:#8b95a7,color:#0b1220,stroke-dasharray:4 3
    class W,M party
    class E,J chain
    class N talk
```

A wallet and a maker agree on the terms and exchange key shares over an encrypted
channel. From then on each acts on the two chains alone. Both run the same Rust crates:
pure decision tables that, given a swap's state and what both chains show, return the
next action, and a driver that records each action before taking it, so a swap survives
a crash at any point.

| Component | |
|---|---|
| [`onchain/programs/xmr-sol-escrow`](onchain/programs/xmr-sol-escrow) | Escrow program (Anchor): `lock`, `ready`, `claim`, `refund`, `settle`, `settle_to`, `close` |
| [`crates/swap-core`](crates/swap-core) | Protocol core: keys and proofs, terms, Monero lock verification, recovery memos, timing policy, fraud proofs, decision tables |
| [`crates/swap-solana`](crates/swap-solana) | Instruction builders, account decoding, majority-read RPC client |
| [`crates/swap-monero`](crates/swap-monero) | `MoneroBackend` trait, `monero-wallet-rpc` backend, multi-node attestation |
| [`crates/swap-cli`](crates/swap-cli) | `xmr-sol-swap`: taker, autonomous maker, Noise transport, signer process |
| [`crates/swap-proofs`](crates/swap-proofs) | Kani proofs of the secret-publication rules |

## For wallets

The core is designed to be embedded. A wallet derives the swap keys from its Monero spend
key, implements one trait over its own Monero stack, signs Solana instructions with its
own keys, and drives each swap with the decision tables. `swap-core` has no I/O, no async
and no `unsafe` code, so it binds cleanly through `flutter_rust_bridge` or a C ABI.

[docs/INTEGRATION.md](docs/INTEGRATION.md) walks through the integration step by step:
keys, backend, Solana, the driver loop, choosing a maker, deadlines and recovery.

## Autonomous maker

`xmr-sol-swap maker` is a market maker that runs on its own. It follows the market,
prices every quote for the risk it takes, manages its inventory and runs each swap to the
end, with no operator in the loop and no exchange account. It earns the difference
between its prices and the market's, and never holds anyone else's funds: in every swap
it locks its own SOL or XMR, and either completes the exchange or gets its asset back.

```mermaid
flowchart LR
    F(["<b>Market feeds</b><br/>several sources"])
    P["<b>Reference price</b><br/>median, outliers<br/>and stale prices out"]
    S["<b>Spread</b><br/>margin, size, option,<br/>inventory, costs"]
    C["<b>Capacity</b><br/>risk limits,<br/>no double promises"]
    Q["<b>Signed quote</b>"]
    B["<b>Breakers</b><br/>stop new quotes"]
    F --> P --> S --> C --> Q
    B -.-> Q
    classDef step fill:#eef2ff,stroke:#1240e0,color:#0b1220
    classDef out fill:#1240e0,stroke:#1240e0,color:#ffffff
    classDef ext fill:#ffffff,stroke:#8b95a7,color:#0b1220,stroke-dasharray:4 3
    classDef guard fill:#fff4e5,stroke:#b45309,color:#0b1220
    class P,S,C step
    class Q out
    class F ext
    class B guard
```

| | How it works |
|---|---|
| **Pricing** | The median of several sources (Kraken, Bitfinex and CoinGecko by default, or your own). Stale prices and sources too far from the median are left out, and a sudden jump pauses quoting. |
| **Spread** | A margin, plus a premium for size, plus a share of the option each taker holds (the right to walk away while the price moves, valued from volatility and the taker's window), plus an inventory skew; network costs on top. With the defaults and a balanced inventory, a wallet user pays about 75 bps above the market to buy 1 XMR, and receives about 95 bps below it to sell. |
| **Inventory** | Steers toward a target share of XMR by making the trades that rebalance it cheaper. Keeps a floor on each side, splits its XMR into several outputs to serve buyers in parallel, sends the excess to cold addresses, and reports what it lacks to a hook of your choice. |
| **Capacity and risk** | Never promises the same funds twice. Limits per swap, on open exposure in each asset, on XMR that only a buyer can free, per hour and per taker address. Quotes and agreements reserve nothing: funds are set aside only once the taker hands in something that costs it money, its signed lock or its signed fee. |
| **Breakers** | Stop new quotes when funds leave unexplained, transactions keep failing, state cannot be written, a deadline is near, or wallets, RPCs, the signer or the Monero nodes stop answering. Swaps in progress always go on. |
| **Keys** | The Solana key can live in a separate signer process, under another user, which signs only the steps of a swap within limits per swap and per hour. |
| **Failover** | Every swap step is mirrored before it is taken. Once the old machine is down, a standby takes over from the mirror with `recover`, and checks that an XMR lock is not already out before it would send one. |
| **Operations** | Prometheus metrics with health and readiness endpoints, alert rules, an encrypted event log with what each swap earned (CSV export), and `maker-ctl` to pause, drain, reload, resume and inspect it. |
| **Discovery** | Signed descriptors of what it offers, for wallets that compare makers; it can run as an onion service. |

Setup, every setting and day-to-day operation are in [docs/MAKER.md](docs/MAKER.md), with
an annotated [example configuration](docs/maker.example.toml).

## Usage

Solana RPC endpoints, the Solana keypair, the Monero wallet and the attesting Monero nodes
are given as options or environment variables (`XSS_SOLANA_RPC`, `XSS_KEYPAIR`,
`XSS_WALLET_RPC`, `XSS_MONERO_ATTEST_NODES`, ...). Then:

```sh
# Derive the swap keys from your Monero wallet.
xmr-sol-swap init

# Buy 0.5 XMR from a pinned maker, paying at most 60 SOL.
xmr-sol-swap buy-xmr --maker <host:port> --maker-id <identity> \
    --xmr 0.5 --max-pay 60000000000

# Sell 0.5 XMR to the best maker of a signed list, for at least 55 SOL.
xmr-sol-swap sell-xmr --maker-list <file> --maker-list-key <key> \
    --xmr 0.5 --min-receive 55000000000

# Continue unfinished swaps, for example after a restart.
xmr-sol-swap resume
```

Every command and option, including recovery from the seed and fraud proofs, is in
[docs/CLI.md](docs/CLI.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Specification: cryptography, messages, escrow rules, timing, threat model, privacy, recovery, fraud proofs |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | Integrating XMRail in a wallet |
| [docs/MAKER.md](docs/MAKER.md) | Running the autonomous maker |
| [docs/CLI.md](docs/CLI.md) | Command-line client reference |
| [docs/CHAINS.md](docs/CHAINS.md) | Requirements for escrow chains other than Solana |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) | Internal security review |
| [docs/test-vectors.json](docs/test-vectors.json) | Cross-implementation test vectors |

## Building

Requires Rust 1.89 or newer; the program needs the Agave CLI and Anchor 1.2.

```sh
git clone https://github.com/afterlife0x/XMRail
cd XMRail
cargo test --workspace
(cd onchain && anchor build && cargo test -p xmr-sol-escrow)
```

[CONTRIBUTING.md](CONTRIBUTING.md) covers the end-to-end suites, which run complete
swaps against a local Solana validator and Monero regtest.

## Status

The protocol, the escrow program, the Rust implementation and the reference maker are
complete for v1. Before mainnet the project needs an external audit of the program, the
client and the specification, and a verifiable build of the program deployed without an
upgrade authority.

## Donations

To support the development of XMRail:

**Monero (XMR)**

```
42KbdYM8PQ6fQFLEryJXnCiq9Jb1eCo66QXWVinDTkVDfJPvnGYRosqLsFcbrFR1g9dhoaFnuQCG85k9kCNNfUixQhwAUM7
```

**Solana (SOL)**

```
4dfaAFxD4BmAw3mGCcYYuxGVb2D12wxoFCPvBtPDqJzG
```

**Bitcoin (BTC)**

```
bc1qw4h67yyyelq9uwsx04t8439j3nt7wf9ae2cghn
```

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open
a public issue.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option. Unless you state otherwise, any contribution you submit for inclusion is
dual-licensed in the same way, without additional terms.
