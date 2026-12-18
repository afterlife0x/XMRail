# Contributing

Thanks for taking the time to look at this project. Bug reports, reviews of the
specification, test results from your own setup and pull requests are all welcome.

**Security issues are the exception:** do not open a public issue. Follow
[SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first, so that the approach can be
  agreed before you spend time on it.
- Changes to the protocol start in [docs/PROTOCOL.md](docs/PROTOCOL.md). Code that does
  something the specification does not say is a bug, in one or the other.
- The project is at an early stage. Expect breaking changes to the terms encoding and the
  state format between 0.x releases.

## Setting up

You need:

- Rust 1.89 or newer (through rustup);
- for the Solana program: the Agave CLI with `cargo-build-sbf` (tested with 4.1) and
  Anchor 1.2 (`avm install 1.2.2`);
- for the integration and end-to-end tests: Monero 0.18 (`monerod` and
  `monero-wallet-rpc`), `python3`, `curl` and `perl`.

## Checks to run

Every pull request must pass:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/verify-vectors.py
```

If you touch `docs/maker-alerts.yml` or a metric that it uses, also
`promtool test rules scripts/maker-alerts-test.yml`.

If you touch the program:

```sh
cd onchain
cargo fmt --all --check
anchor build
cargo test -p xmr-sol-escrow
```

If you touch the driver, the adapters or anything that talks to a chain, also run the
end-to-end tests that cover it (below). Say in the pull request which ones you ran.

## End-to-end tests

These run complete swaps against a local Solana validator and Monero regtest:

```sh
scripts/local-stack.sh up                 # validator, regtest monerod, two wallet RPCs
MONERO_REGTEST=1 cargo test -p swap-monero --test regtest -- --nocapture
SWAP_STACK=1 cargo test -p swap-cli --test fraud_stack -- --nocapture
scripts/e2e.sh sell          # also: buy, refund, recover-buy, recover-sell, token-buy, token-sell
FRESH_SELLER=1 scripts/e2e.sh sell   # the seller starts with 0 SOL
scripts/maker-e2e.py         # the autonomous maker: prices, limits, outages, operation
scripts/maker-e2e.py crashes    # both parties die at every write and every send
scripts/maker-e2e.py failover   # a standby machine takes over
scripts/maker-e2e.py liars      # one of three Solana RPCs lies to everybody
scripts/maker-e2e.py cheats     # takers and nodes that try to take advantage
scripts/local-stack.sh down
```

`scripts/e2e.sh refund` takes about 25 minutes, because it waits out the real deadlines,
and `scripts/maker-e2e.py crashes` about an hour (`crashes buy` and `crashes sell` run one
half). Never run the regtest tests and `scripts/e2e.sh` at once: both use the stack's
wallets. Run `failover` alone: it stops the miner. `docs/TESTNET.md` runs the same swaps
on public test networks.

## Rules of the codebase

- **Every fix comes with a test that fails without it.** For protocol behaviour,
  prefer a case in the randomized simulation (`crates/swap-core/tests/simulation.rs`)
  or the fencing tests over a narrow unit test.
- **No panics on untrusted input.** Data from the network, a chain or a counterparty is
  parsed into types that are valid by construction. `unwrap` and `expect` are for
  invariants the code itself guarantees.
- **The decision tables stay pure.** `alice::decide` and `bob::decide` take an
  observation and return an action. All I/O lives in the driver.
- **Write before acting.** Any step that sends funds or reveals a secret is recorded in
  the state store before it is taken, and the driver must cope with a crash at any point.
  Mark each new step of this kind with `crash_point` (`crates/swap-solana/src/fault.rs`):
  `scripts/maker-e2e.py crashes` then kills the client there.
- **Reference the specification.** Comments name the rule they implement (`§8.1`, `S2`,
  `A5`, ...), so that a reviewer can check one against the other.

## Changing encodings or key derivation

Terms encoding, digests, key derivation, memos and signature domains are covered by
[docs/test-vectors.json](docs/test-vectors.json). After a deliberate change:

1. update the specification;
2. regenerate the vectors with `UPDATE_VECTORS=1 cargo test -p swap-core --test vectors`;
3. update `scripts/verify-vectors.py` **from the specification**, without looking at
   the Rust code, and check that it reproduces the new file.

The Python verifier exists to catch mistakes that the Rust code and its own tests share.
Changing both from the same understanding defeats it.

## Changing the program

- Admissibility rules live in `logic.rs` and must stay free of Anchor and Solana types.
- Any change to an account or instruction layout must be mirrored in
  `crates/swap-solana`. The layout tests (`crates/swap-solana/tests/layout.rs`) pin the
  client's encoding to the program's own types.
- Watch compute units: report the before and after of `claim` and `lock_native` in the
  pull request.

## Commit messages

Write the subject in the imperative ("Refuse a zero mint in token terms"), under about
70 characters. In the body, explain why the change is needed and what it affects. One
logical change per commit.

## Licence

The project is dual-licensed under MIT and Apache-2.0. Unless you state otherwise, any
contribution you submit for inclusion is licensed the same way, without additional
terms or conditions.
