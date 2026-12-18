# Adding an escrow chain

This document is for engineers who extend the protocol to a chain other than Solana:
another Monero ⇄ X swap that reuses this protocol, its code and its audit. It states:

- what is shared and what each chain must provide;
- the security requirements a chain must meet;
- the work and the tests an implementation needs.

Solana is the only chain implemented. Nothing here is a commitment to add another.

Normative references are to [`PROTOCOL.md`](PROTOCOL.md).

---

## 1. What is shared and what is per chain

| Part | Shared by every chain | Per chain |
|---|---|---|
| Monero side: joint address, lock verification (L1–L7), sweep, timing quantiles | `swap-core` (`xmr`, `monero`, `policy`), `swap-monero` | nothing |
| Keys, proofs, recovery memos, seed derivation | `swap-core` (`keys`, `setup`, `memo`) | key binding on the chain's curve (§2, C1) |
| Decision tables for Alice and Bob (§8) | `swap-core` (`alice`, `bob`, `machine`) | nothing: they read an `EscrowView` and the clock |
| Terms and digest | common fields, the `chain` tag, the digest | the chain fields under its tag |
| Parameters (bounds, tolerances, margins, gas) | the `ChainParams` structure (`swap-core::chain`) | its values |
| Escrow | the semantics of §6 | a contract or program |
| Adapter (observe the escrow, submit instructions, history) | the operations listed in §3 | an adapter crate, like `swap-solana` |
| Maker, negotiation, fraud proofs, seed recovery | `swap-cli` flow and messages | chain-specific lookups only |

The decision tables never name a chain. Solana appears only in the terms' chain fields,
in `escrow::EscrowView` (32-byte addresses), in `ChainParams::SOLANA`, and in
`swap-solana`.

## 2. Requirements a chain must meet

An implementation must show how its chain meets each requirement, and the audit
checks every one.

- **C1 Key binding.** The escrow must check on chain that a revealed secret `s`
  matches the committed point.
  - *Same curve (Solana):* the escrow computes `s·G` on Monero's curve and compares it
    with the claim or refund point (V1–V4 on chain).
  - *Other curve (EVM, Tron):* each party also commits to `P' = s·G'` on the chain's
    curve (secp256k1), and the escrow checks `s` against `P'`. Each party proves to the
    other, off chain, that `P` and `P'` have the same discrete log, with a
    cross-group DLEq proof. The counterparty verifies that proof before anything is
    locked, as part of V1–V8. Use a reviewed construction, the one BTC ⇄ XMR swaps use,
    and add its vectors to `docs/test-vectors.json`.
- **C2 Reveal, then settle.** A secret-revealing call moves no funds and can fail only
  because of the escrow's own state and the clock (§6.2). On EVM a reverted call
  still publishes its calldata, so this rule applies there too.
- **C3 One admissibility table.** `lock`, `ready`, `claim`, `refund`, `settle` and
  `close` follow §6.3 exactly, driven by the chain's own clock, with invariants I1–I8
  (§6.7).
- **C4 Finality before deadlines.** A reveal must be final before the counterparty's
  next deadline. `ChainParams` margins come from the chain's finality and reorg
  behaviour, and clients act only on final state.
- **C5 Permissionless, fixed payouts.** `claim`, `refund` and `settle` can be submitted
  by anyone. Funds go only to the addresses fixed at `lock`.
- **C6 History.** A claim or refund must stay retrievable after the escrow is closed
  (R7), and fraud proofs name it (§15). On EVM chains this means events, read from a
  node that keeps logs.
- **C7 Discovery.** A wallet restored from its seed must find its swaps by its own
  address, as depositor or recipient (§14.3). On EVM chains this means indexed event
  topics.
- **C8 Assets.** Every token risk the chain allows must be refused or disclosed: freeze
  and blacklist, fees on transfer, rebasing, hooks, upgradeable token contracts.
  Tokens whose issuer can freeze addresses (USDT, USDC) need the `settle_to` escape
  hatch.
- **C9 Users without native coin.** The gas top-up of §8.1 works unchanged; the chain
  sets its amounts. A relayer must never submit a user's `claim`, because it would see
  the secret first.
- **C10 Domain separation.** The chain gets a new tag (§4.3). Terms, quotes and fraud
  proofs carry it, and the cluster or network is bound in the terms (Solana: genesis
  hash; EVM: chain id).

## 3. What to implement

1. **Registry and parameters.** Add a `Chain` variant with its own tag (never reuse
   one) and a `ChainParams` value. Justify each field in a comment, as for `SOLANA`.
2. **Terms.** Define the chain fields under the tag: network id, escrow address, the
   parties' addresses and the asset. Their encoding is fixed width. The digest and the
   tag-first rule are unchanged.
3. **Escrow.** Write a contract with the semantics of §6, plus its own copy of the
   program tests: the admissibility table, every invariant, point validation and
   hostile tokens.
4. **Adapter crate**, `swap-<chain>`, providing what the driver uses today from
   `swap-solana`:

   | Operation | Purpose |
   |---|---|
   | `now` | the escrow's clock (decisions always use chain time) |
   | `network_id` | binds the cluster or network in the terms |
   | `balance`, `token_balance` | funding checks and gas top-up needs |
   | `fetch_escrow(depositor, swap_id)` | `EscrowView` at its canonical address only (E1) |
   | `lock`, `ready` (with top-up), `claim`, `refund`, `settle`, `close` | instruction builders and submission with bounded landing (S1) |
   | `find_reveal`, `history_reaches` | R7 after the account is closed, refusing pruned history |
   | `find_swaps` | seed recovery (§14.3) |
   | `reveal_in_transaction` | fraud-proof verification (§15.3) |

5. **Maker and taker.** Accept the tag in M1 and echo it in M2. A maker serving several
   chains runs one adapter per chain behind the same identity key.

### Tests an implementation must pass

- Layout tests that pin the client's encoding to the contract's ABI, byte for byte, as
  `swap-solana/tests/layout.rs` does for the program.
- The protocol simulation (`swap-core/tests/simulation.rs`) with the chain's
  parameters, including the randomized schedules and the fraud and recovery
  scenarios.
- End-to-end runs on a local chain and on its public testnet:
  - buy, sell and refund;
  - seed recovery for both roles;
  - tokens;
  - a seller with no native coin;
  - a fraud proof.
- Test vectors for every new encoding, reproduced independently
  (`scripts/verify-vectors.py`).
- Randomized malformed-input tests for every decoder of untrusted RPC data.

## 4. Chains on another curve

A chain whose virtual machine cannot do ed25519 arithmetic needs the cross-group proof
of C1. That changes the protocol's cryptography: it needs its own specification
section, test vectors and audit before any implementation, and is out of scope for
v1.

## 5. Versioning rules

- Tags in the chain registry are permanent: a tag is never reused or redefined.
- Terms of v1 are the Solana fields under tag `1`. They stay valid, unchanged, when
  other chains are added.
- A change to the shared fields or the decision tables is a protocol version change
  (`version`), and every chain's vectors must be regenerated.
- Domain tags (`xmr-sol-swap/v1/...`) are protocol identifiers, not chain names. They
  stay as they are for every chain: the chain is separated by the terms' tag and the
  digest.
