# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may break the
terms encoding, the state format or the escrow program.

## [0.1.0] - 2026-12-18

First public release of XMRail. Experimental: tested on local networks and on Solana
devnet with Monero stagenet, not externally audited.

### Protocol

- Key-reveal atomic swap between XMR and SOL, SPL Token or Token-2022, on a single
  curve (ed25519), with disjoint `t0`/`t1` windows and reveal-then-settle.
- Upfront XMR fee before the maker locks, when the taker sells XMR.
- Gas top-up paid with the maker's lock, so a seller can start with no SOL.
- Value-scaled Monero confirmation depth and timelocks from the 99.9 % quantile of block
  times, with a reorg alert that doubles the depth after a recent deep reorg.
- A buyer who goes offline cannot lose funds: the escrow requires their `ready`
  (`ready_required`) before the maker can claim.
- Windows for a wallet user: about 3 hours to confirm a purchase, 9 hours to collect a
  sale; short deadlines for the always-online maker.
- The upfront fee needs 1 Monero confirmation when the seller's wallet can fund the XMR
  lock from other outputs, and 10 otherwise.
- Recovery from the Monero seed alone: keys derive from the wallet's spend key, and
  each escrow stores encrypted recovery memos.
- Fraud proofs against a maker that claims without delivering XMR.
- Optional privacy delays between the two chains (`--privacy private`).
- XMR bought can be spent the moment it is the buyer's, in the transaction that brings the
  rest to their wallet.
- Signed maker descriptors and maker lists, so that a wallet can choose among makers.
- Fork guard for Monero's FCMP++ / Carrot hard fork.
- A swap signs one XMR lock and one upfront fee, ever: a Monero node that lies about the
  first cannot make a seller pay twice.
- A buyer hands its signed lock to the maker, and a seller its signed upfront fee. The
  maker sets its own funds aside and sends either one. Nobody can hold up a maker's funds
  without paying for it.

### Solana program

- `lock_native`, `lock_token`, `ready`, `claim`, `refund`, `settle_native`,
  `settle_token`, `settle_token_to` and `close`.
- Canonical, torsion-free point checks and canonical scalar checks on chain.
- Token-2022 extension allowlist; native mints refused.
- A permanent closed-swap record, so a swap id can never be reused.
- Machine-checked proofs (Kani) of the admissibility table and of the client's timing
  rules.

### Client

- `xmr-sol-swap` maker and taker over a Noise channel, with an authenticated maker,
  an anonymous taker and padded messages.
- Majority reads across Solana RPC endpoints; multi-node attestation of Monero locks.
- Encrypted, write-ahead state store; `resume` and `recover`.
- Tor support through a SOCKS5 proxy; makers can run as onion services.
- Digest authentication for `monero-wallet-rpc --rpc-login`.
- A transaction the Monero wallet already lists as sent is never relayed again: `wallet2`
  would count its spent inputs as funds once more.
- A taker asks its wallet and Solana before it connects to the maker it names: a wallet on a
  slow remote node took longer than the 15 s a maker waits for the quote request.
- A buyer hands in its lock without asking its Monero node anything first: with a slow
  remote node it missed the two minutes the maker waits for it.
- `buy-xmr --pay-to`, to spend from the XMR bought at once; `--maker-list`, to take the
  best quote of several makers.

### Autonomous maker

- Prices from the median of several sources, with checks for stale, divergent and jumping
  ones; a spread that covers the taker's option, the size and the state of the stock.
- Limits on open swaps, on XMR that only a buyer can free and on new swaps per hour;
  breakers that stop quoting after an unexplained loss, failing transactions, a state that
  cannot be written or wallets that do not answer.
- `maker-ctl` to watch, pause, drain and reload it; Prometheus metrics, alerting rules,
  JSON logs and an encrypted event log that exports what each swap earned.
- Splitting of outputs to serve several buyers at once, sweeps to cold storage, and a hook
  to refill a side that runs low.
- A signer process that holds the Solana key and signs only the steps of a swap, within
  limits.
- A mirror of the swap state for a standby machine.
- Swaps its data directory took from other makers never count against a taker's address.

### Documentation

- Protocol specification, wallet integration guide, CLI, maker and testnet guides, an
  example maker configuration, internal security review (129 findings), and
  cross-implementation test vectors with an independent Python verifier.
- How to run the clients over Tor, the wallet RPC included: it reaches its Monero node
  through the proxy only with SSL, or at an onion address.

[0.1.0]: https://github.com/afterlife0x/XMRail/releases/tag/v0.1.0
