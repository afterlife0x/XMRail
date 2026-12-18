# XMR ⇄ SOL Atomic Swap Protocol: Specification

| | |
|---|---|
| Version | 1 (implemented by XMRail v0.1.0) |
| Date | 2026-12-18 |
| Status | Not externally reviewed or audited. Not for use with real funds. |
| Licence | MIT OR Apache-2.0 |

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in RFC 2119.

---

## 1. Overview

The protocol trades XMR for SOL, or for an SPL token, with no trusted party, no wrapped
asset and no operator-run infrastructure. It is a key-reveal swap: whoever claims or
refunds on Solana publishes a Monero key share. Because the Solana program can do ed25519
arithmetic natively, Monero keys and on-chain claim conditions share one group, and no
cross-curve (DLEq) proof is needed.

```
 Alice: has SOL, wants XMR                 Bob: has XMR, wants SOL
 ─────────────────────────────────────────────────────────────────
 1. agree terms, exchange key shares (P_A, v_A) ⇄ (P_B, v_B) + proofs
 2. lock SOL in escrow(P_A, P_B, t0, t1) ──►
                                       ◄── 3. send XMR to joint address (P_A+P_B, v_A+v_B)
 4. see XMR confirmed → ready() ──►
                                       ◄── 5. claim(s_B)      [reveals s_B on Solana]
 6. read s_B, sweep XMR with s_A+s_B           settle() → SOL to Bob
 ─────────────────────────────────────────────────────────────────
 Failure paths: refund(s_A) reveals s_A, so Bob sweeps his XMR back with s_A+s_B.
```

### 1.1 Goals

- **G1 Atomicity:** an honest party that meets the liveness requirements of §11 never
  ends up with neither asset.
- **G2 Minimal trust:** no admin keys, oracles, relayers, towers or servers that could
  steal or freeze funds. Any helper is optional and can be self-hosted.
- **G3 Privacy:** nothing on Solana identifies the Monero transaction (§12).
- **G4 Embeddability:** sans-io core, pluggable Monero and Solana backends, mobile-safe
  (§16).
- **G5 Recoverability:** a wallet restored from its seed can finish or recover any
  in-flight swap from chain data alone (§14).
- **G6 Auditability:** small on-chain surface (§6), explicit invariants (§6.7),
  machine-checkable decision tables (§8).

### 1.2 Non-goals

- Price discovery and market making. Makers quote prices; the protocol only executes.
- Hiding that a Solana address took part in a swap.
- Monero-first locking. XMR has no scripts, so the XMR side always locks second.

---

## 2. Roles, assets and notation

- **Alice (A)** holds the Solana-side asset: native SOL, or an SPL / Token-2022 token
  that passes the policy in §6.6. She deposits into the escrow.
- **Bob (B)** holds XMR. He receives the Solana-side asset.
- **Maker / taker** is a separate axis. Either role can be the maker (liquidity
  provider) or the taker (wallet user). A wallet user buying XMR is Alice. A wallet
  user selling XMR is Bob.

| Symbol | Meaning |
|---|---|
| `G`, `ℓ` | ed25519 base point; prime order of the subgroup `ℓ = 2^252 + 27742317777372353535851937790883648493` |
| `𝒪` | identity point |
| `s_A, s_B` | private spend-key shares (scalars in `[1, ℓ)`) |
| `P_A = s_A·G`, `P_B = s_B·G` | public spend-key shares. `P_A` is the escrow's **refund point**, `P_B` its **claim point** |
| `v_A, v_B` | private view-key shares |
| `K_s = P_A + P_B`, `k_v = v_A + v_B`, `K_v = k_v·G` | joint Monero keys |
| `T` | Solana on-chain time: `Clock::unix_timestamp` of the executing slot |
| `t0, t1` | absolute escrow deadlines (unix seconds, on-chain clock) |
| `N` | required XMR confirmation depth |
| `D` | terms digest (§4.2) |
| `‖` | concatenation. Integers are little-endian, fixed width |

---

## 3. Cryptography

### 3.1 Group and encodings

All keys are ed25519 points and scalars with standard encodings:

- 32-byte compressed Edwards Y for points.
- 32-byte little-endian for scalars, which is the Monero private-key format.

### 3.2 Validation rules (MUST be applied to every received key, and are mirrored on-chain)

A received public point `P` is valid if and only if:

- **V1** it decompresses to a curve point;
- **V2** its encoding is canonical: `compress(decompress(P)) == P`;
- **V3** `P ≠ 𝒪`;
- **V4** `P` is torsion-free: `ℓ·P == 𝒪`. On-chain this is checked as
  `(ℓ−1)·P + P == 𝒪`: the curve25519 syscalls accept only canonical scalars, and `ℓ`
  is not one, while `ℓ−1` is.

A received private scalar `x` is valid if and only if:

- **V5** it is canonical: `x < ℓ`;
- **V6** it is non-zero.

For the pair of shares, additionally:

- **V7** `P_A ≠ P_B`;
- **V8** `K_s = P_A + P_B` satisfies V3. For an honest peer this holds except with
  negligible probability; the check guards against a peer who picks `P_B = −P_A`.

Rationale: a torsioned share can make the joint output unspendable or give one secret
several valid encodings. A non-canonical scalar is an alias of a canonical one.

### 3.3 Key generation

Two modes are allowed. Implementations MUST use the same mode for all keys of one swap.

- **Random mode:** `s_i, v_i ← CSPRNG`, reduced with a wide (64-byte) reduction mod ℓ.
  Zero is rejected and resampled.
- **Recoverable mode (RECOMMENDED for wallets, §14):**

```
s_i = ScalarDerive(M_i; "xmr-sol-swap/v1/spend", D, role_i)
v_i = ScalarDerive(M_i; "xmr-sol-swap/v1/view",  D, role_i)
ScalarDerive(M; tag, D, role) = HMAC-SHA512(key = M,
                                  msg = len(tag) ‖ tag ‖ D ‖ role ‖ counter) mod ℓ
```

`len(tag)` is one byte, and `counter` is one byte starting at 0. If the result is 0
(probability about 2^-252), increment the counter and repeat. HMAC makes the derivation a
standard keyed PRF (RFC 2104) on the master secret, and the length prefix keeps every
tag's input domain apart.

Here `M_i` is the party's 32-byte **swap master secret**, provided by the wallet (§14),
and `role ∈ {0x01 = Alice, 0x02 = Bob}`. The digest `D` covers both parties' fresh
entropy (§4.1). A party therefore never derives the same key twice, even when the
counterparty picks the other terms adversarially.

### 3.4 Proof of knowledge (anti rogue-key, terms binding)

Each party proves knowledge of its spend share with a Schnorr proof bound to `D` and to
its role:

```
prove:   a ← CSPRNG (32 bytes)
         r = SHA-512(len(ntag) ‖ ntag ‖ s ‖ D ‖ role ‖ P ‖ a) mod ℓ,   ntag = "xmr-sol-swap/v1/spend-key-proof-nonce"
         R = r·G
         c = SHA-512(len(tag) ‖ tag ‖ D ‖ role ‖ P ‖ R) mod ℓ,   tag = "xmr-sol-swap/v1/spend-key-proof"
         z = r + c·s
proof  = (R, z)
verify:  R decodes; z canonical; z·G − c·P == R
```

The nonce is *hedged*, as with BIP-340's auxiliary randomness. It mixes the secret, the
statement and fresh randomness, so a broken or repeating CSPRNG, a real risk on mobile,
cannot reuse `r` across two statements and leak `s`. A working CSPRNG still keeps `r`
unpredictable. Verifiers cannot tell how `r` was chosen, so this is a prover-side rule only.

The proof:

- prevents rogue-key attacks such as `P_B = X − P_A`, where one party would learn the
  joint key alone;
- prevents replaying setup messages across swaps;
- makes any disagreement on terms fail loudly, because a proof made over a different `D`
  does not verify.

View-key shares are exchanged as private scalars. They must pass V5 and V6, and no proof
is needed.

### 3.5 Joint Monero wallet

The swap uses a standard **legacy** main address `(K_s, K_v)` on the agreed network
(mainnet 18, stagenet 24, testnet 53). Whoever learns both `s_A` and `s_B` controls the
funds through the private spend key `s_A + s_B` and private view key `k_v`. Under Carrot
/ FCMP++ this remains spendable: outputs to legacy addresses become
`K_o = K_s + k_g·G + k_t·T`, and `k_g`, `k_t` are derived from data the view key
recovers ([Carrot specification](https://github.com/jeffro256/carrot/blob/master/carrot.md)).

### 3.6 Why no DLEq proof

The Solana program checks `s·G == P` directly on ed25519 (`sol_curve_group_op`,
`MUL`, 2 177 CU). The same `P` is a Monero key share. The bitcoin and ethereum versions
need a cross-group DLEq proof only because their script or contract curve is secp256k1.
Here there is nothing to bridge, and that removes the most delicate part of those
protocols.

---

## 4. Terms

### 4.1 Fields

| Field | Type | Description |
|---|---|---|
| `version` | u16 | `1` |
| `chain` | u8 | escrow chain (§4.3): `1` Solana. Selects how the chain fields below are read |
| `solana_genesis` | [u8;32] | genesis hash of the cluster (binds mainnet vs devnet) |
| `program_id` | [u8;32] | escrow program address |
| `monero_network` | u8 | 0 mainnet, 1 stagenet, 2 testnet |
| `alice_sol` | [u8;32] | depositor; refunds always go here |
| `bob_sol` | [u8;32] | recipient; claims always go here |
| `mint` | [u8;32] | all-zero for native SOL |
| `token_program` | [u8;32] | all-zero for native SOL |
| `sol_amount` | u64 | base units (lamports or token units) |
| `xmr_amount` | u64 | piconero Bob must lock (net of his fees) |
| `xmr_confirmations` | u16 | `N`, ≥ 10 (§9) |
| `lock_window` | u32 | seconds from escrow creation within which Bob must send the XMR lock (§9) |
| `t0_delay` | u32 | seconds from escrow creation to `t0` |
| `t1_delay` | u32 | seconds from `t0` to `t1` |
| `ready_required` | u8 | `1` if the escrow pays Bob only after Alice's `ready` (§6.3); `0` otherwise. `1` exactly when Alice is the wallet user (§9) |
| `xmr_restore_height` | u64 | Monero height at or below which neither party has broadcast the lock |
| `expires_at` | i64 | latest on-chain time at which the escrow may be created; with an upfront fee, the latest time at which Bob may pay it, and the escrow may be created until `lock_deadline` (§9) |
| `gas_top_up` | u32 | lamports Alice sends to `bob_sol` in her `lock` transaction (A1); `0` or within [1 000 000, 5 000 000] |
| `upfront_fee_xmr` | u64 | piconero Bob pays Alice before she locks, in a transaction of its own (§8.1); non-zero when `gas_top_up` is; at most `xmr_amount / 50` |
| `upfront_fee_confirmations` | u16 | confirmations of that fee before Alice locks: `1` to `10`, and `0` exactly when `upfront_fee_xmr` is `0` (§8.1) |
| `upfront_fee_address` | 65 bytes | kind (`0` none, `1` standard, `2` subaddress), spend key, view key of Alice's address for the fee, on `monero_network`; none exactly when `upfront_fee_xmr` is `0` |
| `alice_entropy` | [u8;32] | fresh random bytes from Alice |
| `bob_entropy` | [u8;32] | fresh random bytes from Bob |

Destination XMR addresses are **not** terms. Each party chooses them locally at sweep
time.

### 4.2 Digest

```
D = SHA-256( "xmr-sol-swap/v1/terms" ‖ canonical_encoding(terms) )
```

The canonical encoding is the fields above in table order, each fixed width and
little-endian, with no padding. `D` doubles as the escrow's `swap_id`.

### 4.3 Chains

The decision tables (§8) and the whole Monero side are independent of the chain that
holds the escrow. A chain enters the protocol through four things:

1. **A tag** in a registry: `1` is Solana. Tags are never reused, and an unknown tag is
   refused when parsed.
2. **A parameter set**, every value justified by a rule of this document:
   - the escrow's timelock bounds (§6.4);
   - the timing tolerance and the landing window (S1);
   - the minimum native amount;
   - the gas top-up needs and bounds (§8.1);
   - the default margins (§8).
3. **An escrow** with the semantics of §6: the admissibility table, reveal-then-settle,
   permissionless reveal and settle, and payouts only to addresses fixed at lock.
4. **An adapter** that observes the escrow and submits its instructions.

The tag is the field right after `version`, so `D` commits to one chain. Terms agreed
for one chain can never be read as terms for another, even where the remaining bytes
coincide. M1 names the chain the taker wants, and M2 echoes it under the maker's
signature.

In v1 the chain fields (`solana_genesis` through `token_program`, and the 32-byte
addresses) are Solana's. Another chain defines its own fields under its own tag. The
requirements a chain must meet, and what an implementation must provide, are in
`docs/CHAINS.md`.

---

## 5. Message flow

The protocol is transport-agnostic. The channel MUST authenticate the maker and encrypt
every message: M5 and M6 carry private view-key shares. The maker's long-term ed25519
**identity key**, which the wallet pins, authenticates the channel and signs every
message that commits the maker. Reference transport: the Noise channel of §5.2, over TCP
or a Tor onion service.

| # | Message | From → To | Content |
|---|---|---|---|
| M0 | `DescriptorRequest`, `Descriptor` | taker → maker, and back | optional: what the maker offers now; signed by identity key (§5.1) |
| M1 | `QuoteRequest` | taker → maker | direction, asset, amount, taker's Solana address |
| M2 | `Quote` | maker → taker | rate, limits, `N`, delays, expiry; signed by identity key |
| M3 | `TermsProposal` | taker → maker | full terms with the taker's entropy |
| M4 | `TermsAccept` | maker → taker | the maker's entropy. `D` is now fixed |
| M5 | `KeySetup(A)` | Alice → Bob | `D, P_A, v_A, proof_A` |
| M6 | `KeySetup(B)` | Bob → Alice | `D, P_B, v_B, proof_B, recipient_memo` (§14.2) |
| M6a | `FeeTransaction` | seller as Bob → maker as Alice | with an upfront fee: the signed transaction that pays it, which nobody has sent (§8.1) |
| M7 | `LockCommitment` | maker as Bob → Alice | identity signature over the address Bob must fund (§15) |
| M7 | `SetupAck` | maker as Alice → Bob | identity signature over `D`: the swap is on the maker's disk, its SOL is reserved, it has sent the fee, and it locks once the fee is confirmed (§5.1) |
| M8 | `LockTransaction` | buyer as Alice → maker as Bob | the signed `lock`, which nobody has sent (§8.5, C4) |
| M9 | `LockAccepted` | maker as Bob → buyer as Alice | its XMR is signed and set aside, and it is sending the `lock` |

On receiving M5 or M6, a party MUST:

- verify V1–V8 and the proof;
- recompute `D` from its own copy of the terms;
- reject the message if any check fails.

M6a exists only when the taker sells XMR and the terms carry an upfront fee, M8 and M9
only when it buys. Afterwards nothing is exchanged: parties
MUST act on chain state alone.

### 5.1 Reference maker protocol

The reference binding sends one JSON object per line (UTF-8, `\n`-terminated, at most
64 KiB per line). Every message has a `type` field: `quote_request`, `quote`,
`terms_proposal`, `terms_accept`, `key_setup`, `fee_transaction`, `lock_commitment`, `setup_ack`,
`lock_transaction`, `lock_accepted`, `descriptor_request`, `descriptor` or `error`. Byte strings are lowercase hex; Solana addresses and identity
keys are base58.

**Roles from direction.** `direction` is the taker's intent. With `buy_xmr` the taker is
Alice and the maker is Bob. With `sell_xmr` the taker is Bob and the maker is Alice.

**Identity.** The maker's identity is an ed25519 key. The reference client derives it
as `HKDF-SHA256(M, info = "xmr-sol-swap/v1/identity")`, used as the ed25519 seed, and
displays it in base58. The taker pins it out of band. It MUST reject a small-order (weak)
key, under which signatures would be forgeable and therefore repudiable. It MUST also
reject a key with a torsion component: cofactored and cofactorless verifiers can disagree
about signatures under such a key. A key derived from a seed never has one.

**Signed envelope.** `quote`, `terms_accept` and `descriptor` carry `{payload, signature}`:

- `payload` is the JSON text of the message body.
- `signature` is `Ed25519(identity, domain ‖ payload)`, where `domain` is
  `"xmr-sol-swap/v1/quote\0"` for `quote`, `"xmr-sol-swap/v1/terms-accept\0"` for
  `terms_accept` and `"xmr-sol-swap/v1/descriptor\0"` for `descriptor`. A signed message of
  one type therefore never verifies as another.

The taker MUST verify the signature strictly over the exact `payload` bytes before parsing
them. Strict means a canonical `s`, and neither `R` nor the key of small order (RFC 8032
§5.1.7 plus the checks of `verify_strict`). The signature therefore never depends on JSON
canonicalization, and every conforming verifier reaches the same verdict on it.

| Step | Body | Taker checks before continuing |
|---|---|---|
| M0 | none; the answer is the descriptor below | signature; version `1`; `maker` is the identity that signed; `issued_at ≤ now + 60 s`, `now < expires_at`, and at most 10 min between the two; its own chain, program, network and asset |
| M1 | `{chain, direction, xmr_amount, gas_top_up, fee_confirmations, privacy}` | — (the maker checks that a top-up is asked only by a selling taker, and within its own limit). `fee_confirmations` is the least a selling taker needs before the maker locks (§8.1), `0` when buying; `privacy` is `fast` or `private` (§12.1) |
| M2 | `{quote_id, chain, direction, asset, xmr_amount, sol_amount, xmr_confirmations, lock_window, t0_delay, t1_delay, ready_required, maker_sol, monero_network, solana_genesis, program_id, xmr_restore_height, expires_at, gas_top_up, upfront_fee_xmr, upfront_fee_confirmations, upfront_fee_address}` | signature; echoes M1 (the top-up included); **`ready_required` is `1` when buying XMR and `0` when selling it** (§6.3); the upfront fee and its address within the bounds of §4.1 and the user's limit, none when buying, and its confirmations at least what M1 asked; when selling, `lock_window ≥ 20 min`, before any fee is paid; asset, network, program id and genesis match the taker's configuration; price within the user's limit; `N ≤ 60`, `t0_delay ≤` the taker's profile + 1 h, `t1_delay ≤ 24 h`; the taker's own window is at least the one of §9 (`t0_delay` as Alice, `t1_delay` as Bob) unless it declares itself always online; `restore_height ≤` own Monero height and at most 720 blocks below it |
| M3 | `{quote_id, terms}` with the taker's address and entropy, and the maker's entropy slot zero | (maker) terms equal the quote field by field; the taker's address differs from the maker's |
| M4 | `{quote_id, maker_entropy, digest}` | signature; `D` recomputed from the completed terms equals `digest`; `validate_terms` (§9) |
| M5/M6 | `KeySetup` (§3, §14.2) | V1–V8, proof bound to `D` and role |
| M6a | `{transaction}`, the serialized Monero transaction, at most 30 000 bytes. Sales with an upfront fee only | (maker) C5, §8.5 |
| M7 | `{signature}` from the maker: the lock commitment when the maker is Bob, the setup acknowledgement when it is Alice | strict ed25519 verification against the maker identity: as Alice, of the commitment recomputed from the taker's own joint keys (§15.1), required before `lock`; as Bob, of `Ed25519(identity, "xmr-sol-swap/v1/setup-ack\0" ‖ D)`, required before Bob sends the upfront fee himself (B0) |
| M8 | `{transaction}`, the serialized legacy transaction. Purchases only | (maker) C4, §8.5 |
| M9 | no body | Only now does the buyer send the transaction as well. On an error or silence it MUST NOT send it, nor sign another for this swap: it watches until the transaction has provably expired, since the maker could still land it, and then aborts |

**Anonymous quotes.** M1 and M2 name no taker. A wallet can ask for prices without
revealing an address, and the taker's Solana address first appears in M3, when it
commits. Over the channel of §5.2, which gives the taker no identity, a quote reveals
only the requested direction and amount.

**Descriptor (M0).** A taker may first ask what the maker offers. The maker answers with
`{version, maker, issued_at, expires_at, addresses, chain, solana_genesis, program_id,
monero_network, asset, offers, upfront_fee_xmr, upfront_fee_rate, min_fee_confirmations,
max_gas_top_up}`. `offers` has, for each direction, `{direction, open, min_xmr, max_xmr,
prices}`, and each price is `{xmr, amount}`: what that much XMR costs or pays now.
`upfront_fee_rate` is in hundredths of a basis point.

- A descriptor is **indicative**. Only a quote (M2) binds the maker. A taker MUST NOT
  treat its numbers as trustworthy: a maker can claim anything in one.
- It holds for 5 minutes. The maker signs it with its identity, so anyone can pass a copy
  on, and a service can collect them (§16).
- It MUST NOT reveal more than the maker's quotes would: no balances, and a direction is
  closed whatever the reason.
- After M0 the taker may stay silent for up to 60 s before M1, instead of the 15 s of
  §5.2, while it compares makers.

**Errors.** Either side may end negotiation with `error {message}`. The maker's message
says only why it refuses the request (unknown quote, amount outside its limits, terms that
differ from the quote and so on). Any internal failure goes to the taker as one generic
message, and its details stay in the maker's log. RPC endpoints, which often carry API
keys, balances and paths never reach an anonymous peer.

`sol_amount = ⌊xmr_amount · price / 10¹²⌋`, computed in integers. `expires_at` is set
from the Solana clock, never from local time. After M7 the connection may close: both
parties continue from chain state alone (§8). When the terms carry an upfront fee, both
send it on Monero around M7, and Alice locks only once it is confirmed (§8.1).

**Persist before committing others.** Each party saves the swap before sending the
message that lets the other commit anything. Bob saves before M6, and again before he
hands in his fee (M6a). The maker saves before it sends that fee, or the buyer's `lock`,
and before M7. A taker sends nothing on its own before the maker's M7: as Alice no
`lock`, which only the maker sends (M8, M9), and as Bob no fee. A maker that fails before
its swap is on disk therefore never leaves a taker paying for, or waiting on, a lock that
cannot come. A saved swap is driven even if the connection then drops, and the deadlines
of §8 end it if the peer never acts. As Bob, a taker without M7 looks for the fee that the
maker may have sent, and aborts at `expires_at` if it never went out (B0); one that the
maker refused aborts at once. Without a fee it still watches for the escrow until
`lock_deadline + 2 min` (B2).

### 5.2 Transport

The reference channel is `Noise_NX_25519_ChaChaPoly_SHA256` with the prologue
`"xmr-sol-swap/v1/noise"`. The taker initiates.

```
-> e
<- e, ee, s, es    payload: Ed25519(identity, "xmr-sol-swap/v1/noise-static\0" ‖ s)
```

- **Taker anonymity.** The taker has no static key and uses a fresh ephemeral key per
  connection. Two connections from the same wallet cannot be linked by the channel.
- **Maker authentication.** The maker's static key `s` is X25519, derived from its master
  secret (`HKDF-SHA256(M, info = "xmr-sol-swap/v1/noise-static")`). The handshake payload
  is the identity's signature over `s`. The taker verifies it strictly against the pinned
  identity before sending anything else, and closes the connection otherwise. `es` proves
  that the maker holds `s`, and the signature proves that `s` belongs to the identity.
  This is the pattern of libp2p's Noise handshake. `s` travels encrypted, so a passive
  observer does not learn which maker the taker talks to.
- **Messages.** After the handshake, each message is one Noise transport message carrying
  one JSON message (§5.1). It is framed as `len (u16, big-endian) ‖ ciphertext`, at most
  65 535 bytes. Before encryption the JSON is padded with spaces to a multiple of
  512 bytes, so a message's size reveals neither its amounts nor its addresses. A frame
  that fails authentication ends the connection.
- **Forward secrecy.** Every message after the handshake is encrypted under `ee` and `es`.
  A later compromise of the maker's keys does not reveal the view shares of past
  negotiations.
- **Bounds.** The maker closes a connection that has not completed the handshake and sent
  M0 or M1 within 15 seconds, has not sent M1 within 60 seconds of M0, or that has not finished M7 within 5 minutes. Every read and
  write is bounded in time. A taker therefore asks its wallet and Solana what it needs for
  M1 before it connects: a wallet on a remote node can take longer than 15 seconds.

---

## 6. Escrow program

### 6.1 Accounts

`Swap` is a PDA with seeds `["swap", depositor, swap_id]` and is owned by the program.

| Field | Type | Notes |
|---|---|---|
| `version`, `bump`, `vault_bump`, `state`, `settled` | u8 ×5 | `vault_bump` is 0 for native SOL; `state ∈ {Locked, Ready, Claimed, Refunded}` |
| `depositor` | Pubkey | Alice; signer of `lock` and `ready` |
| `recipient` | Pubkey | Bob |
| `mint`, `token_program` | Pubkey ×2 | `Pubkey::default()` for native SOL |
| `amount` | u64 | |
| `swap_id` | [u8;32] | `= D` |
| `claim_point` | [u8;32] | `P_B` |
| `refund_point` | [u8;32] | `P_A` |
| `t0`, `t1`, `created_at` | i64 ×3 | on-chain clock |
| `ready_required` | bool | fixed at `lock`; selects the row of `Locked` in §6.3 |
| `secret` | [u8;32] | zero until revealed |
| `revealed_at` | i64 | |
| `depositor_memo`, `recipient_memo` | [u8;72] ×2 | opaque encrypted recovery data (§14.2) |

`close` turns `Swap` into a `ClosedSwap` record at the same address, which the program
keeps forever (§6.5):

| Field | Type | Notes |
|---|---|---|
| `version`, `state` | u8 ×2 | `state ∈ {Claimed, Refunded}` |
| `secret` | [u8;32] | `s_B` after a claim, `s_A` after a refund |
| `revealed_at` | i64 | |

Funds are held as follows:

- **Native SOL** is kept as excess lamports of `Swap` itself, which the program owns and
  can debit directly.
- **Tokens** are kept in `Vault`, a token account PDA with seeds `["vault", swap]`. Its
  authority is `Swap`.

### 6.2 Instructions

| Instruction | Signer | Effect |
|---|---|---|
| `lock(swap_id, recipient, amount, claim_point, refund_point, t0, t1, ready_required, memos)` | depositor (also pays rent) | Validates everything in §6.4, creates `Swap` (and `Vault`), moves exactly `amount` in, and sets state `Locked` |
| `ready()` | depositor | `Locked → Ready`; only if `T < t0`. Sets `t1 := min(t1, T + (t1 − t0))` (§6.3) |
| `claim(secret)` | **anyone** | if admissible (§6.3) and `secret·G == claim_point`: store the secret, set state `Claimed` |
| `refund(secret)` | **anyone** | if admissible and `secret·G == refund_point`: store the secret, set state `Refunded` |
| `settle()` | **anyone** | if state is `Claimed` or `Refunded` and the swap is not settled: pay the escrow to the beneficiary's canonical destination (recipient if `Claimed`, depositor if `Refunded`). Tokens: pay the whole vault balance (at least `amount`; anything donated to the vault goes along), create the beneficiary's ATA idempotently (the caller pays) and close the vault (its rent goes to the depositor). Native SOL: pay exactly `amount`; lamports donated to the `Swap` account go to the depositor at `close` |
| `settle_to(destination)` | beneficiary | same, but pays to any destination of the same mint (an escape hatch for frozen or memo-required ATAs) |
| `close()` | see §6.5 | once settled, shrinks `Swap` to its `ClosedSwap` record; the lamports above the record's rent go to the depositor |

**Reveal-then-settle.** `claim` and `refund` never move funds. Moving funds can fail
for reasons outside the escrow's own state, such as a frozen destination, a missing
account, a memo requirement or rent limits. Because failed transactions are public on
Solana, instruction data included, a payout that failed inside a secret-bearing
instruction would publish the secret *without* the state change. That is exactly the asset-loss case for the revealing
party. With reveal-then-settle, a secret-bearing instruction can only fail because of the
escrow's own state and the on-chain clock, and the client controls both through the
margins in §8.

### 6.3 Admissibility (the core safety table)

For on-chain time `T`:

| State | `T < t0` | `t0 ≤ T < t1` | `T ≥ t1` |
|---|---|---|---|
| `Locked`, `ready_required = 0` | **refund** (and `ready` by the depositor) | **claim** | **refund** |
| `Locked`, `ready_required = 1` | **refund** (and `ready` by the depositor) | **refund** | **refund** |
| `Ready` | **claim** | **claim** | **refund** |
| `Claimed` / `Refunded` | — (settle, close) | — | — |

At every `(state, T)` **at most one** of claim and refund is admissible. Windows never
overlap, so a revealed secret can never be followed by a successful opposite action.

**`ready_required` decides who bears an absence.** One rule cannot protect both parties
when Alice does not come back, so the terms choose, and the wallet user is the one
protected:

- **`1`, when the user buys XMR** (the user is Alice). The maker can never claim without
  the user's `ready`. A user who locks and disappears loses nothing: whenever they come
  back they refund, or find that they confirmed and sweep the XMR. `t0` is only their
  deadline to confirm. The cost falls on the maker: its XMR stays in the joint address
  until the user refunds, with no time limit (T28).
- **`0`, when the user sells XMR** (the user is Bob). The user can claim from `t0` even if
  the maker never sends `ready`, so a maker that stops cannot hold the user's XMR. The
  maker is Alice, always online, and refunds in time if the XMR does not arrive.

With `1` and Alice gone, nothing Bob can do frees his XMR. A claim for him after some
time would bring back the theft that the flag removes. Both parties check the flag:
Alice in M2, Bob in the escrow itself (E6).

**`ready` moves `t1` forward.** `ready` at time `T` sets `t1 := min(t1, T + (t1 − t0))`.
The recipient keeps a claim window as long as the negotiated one, but it starts at
`ready` instead of at `t0`. Without this, an early `ready` would give the recipient a
free option: the right to claim, or not, at any time until the original `t1`, while
the depositor's SOL stays locked and the XMR price moves (§10.2, T17). The new `t1` can
fall before `t0`; in `Ready` only `t1` matters.

### 6.4 `lock` validation

The program rejects the instruction unless all of the following hold:

1. `claim_point` and `refund_point` satisfy V1–V4 (validate, then `(ℓ−1)·P + P == 𝒪`)
   and V7.
2. `T + 600 ≤ t0`, `t0 + 600 ≤ t1`, and `t1 ≤ T + 30 days`. These are on-chain sanity
   bounds only; the real policy is enforced by the counterparty (§8.2).
3. `amount > 0`. For native SOL, `amount ≥ 1 000 000` lamports, so the first credit to a
   fresh recipient account always exceeds the rent-exempt minimum.
4. `recipient ≠ depositor` and `recipient ≠ Pubkey::default()`, and the `recipient`
   account passed to the instruction is that address. The account is never read or
   written. Listing it places every lock in the recipient's transaction history, which
   is how a recipient restoring from its seed finds swaps whose account has been
   closed (§14.3).
5. For tokens: the mint passes §6.6, and after the transfer the vault holds exactly
   `amount`. The vault is created by this instruction, so the absolute balance is checked;
   a transfer fee or hook that changed it fails the lock.

### 6.5 `close` rules

`close` requires the swap to be settled, plus one of:

- the signer is the party who *needs* the revealed secret (the depositor if `Claimed`,
  the recipient if `Refunded`); or
- `T ≥ revealed_at + 7 days`.

`close` does not delete the account. It shrinks it to a `ClosedSwap` record holding the
terminal state, the secret and `revealed_at`, and returns everything above the record's
rent to the depositor. The record is 50 bytes; its rent, about 0.00046 SOL on mainnet
in December 2026, is the depositor's permanent cost per swap. It serves two purposes:

- **The address is single-use (I9).** An account at the swap's address always exists
  from `lock` on, so `lock` can never create a second swap with the same `swap_id`.
  Without the record, a closed swap could be locked again at the same address, with
  another amount and deadlines. A party returning to a re-created account would act on
  the wrong swap, for example a recipient sending XMR a second time.
- **The secret stays readable in account state.** A party that was away needs one
  account read, not a history scan (R7). The secret also stays in transaction history.

`close` verifies the account itself: it must be owned by the program, carry the `Swap`
discriminator, and sit at the canonical PDA of its own `depositor` and `swap_id`.

### 6.6 Token policy

- `token_program` MUST be SPL Token or Token-2022.
- For Token-2022 mints, every extension MUST be in this **allowlist**: `MetadataPointer`,
  `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`,
  `TokenGroupMember`, `MintCloseAuthority`, `InterestBearingConfig`, `ScaledUiAmount`.
- The wrapped-SOL mints of both token programs are rejected: native SOL uses
  `lock_native`. A wrapped-SOL vault would hold lamports outside the token balance.
- Any other extension, including extensions introduced in the future, is rejected. That
  includes `TransferFeeConfig`, `TransferHook`, `PermanentDelegate`, `Pausable`,
  `DefaultAccountState`, `NonTransferable` and the confidential-transfer family.
- A mint **freeze authority** cannot be removed by policy without excluding USDC and
  USDT. Clients MUST show it and SHOULD use an off-chain allowlist of mints by default.

### 6.7 Invariants (targets for property tests and formal verification)

- **I1** `Claimed` and `Refunded` are absorbing. At most one of claim and refund ever
  succeeds per swap.
- **I2** For every `(state, ready_required, T)`, claim and refund are never both
  admissible (§6.3). With `ready_required`, no claim is admissible in `Locked`.
- **I3** A claim succeeds only with a canonical `s` such that `s·G == claim_point`. A
  refund succeeds only with a canonical `s` such that `s·G == refund_point`.
- **I4** `Locked → Ready` happens only when the depositor signs and `T < t0`. No other
  transitions exist besides those in §6.3.
- **I5** Stored terms (parties, amount, mint, points, deadlines, `ready_required`, memos) are immutable
  after `lock`. The one exception is `ready`, which can only move `t1` earlier (§6.3).
- **I6** Conservation: the escrowed balance is at least `amount` from `lock` until
  `settle`. A balance above `amount` can only come from a third party's donation.
  `settle` and `settle_to` pay only the beneficiary determined by the terminal state,
  and at most once: the whole token vault, which is then closed, or exactly `amount` of
  native SOL. Lamports donated to a native escrow go to the depositor at `close`.
- **I7** The secret is readable from account state from the reveal on, forever: in
  `Swap` until `close`, then in `ClosedSwap`. `close` obeys §6.5.
- **I8** There are no privileged accounts. No instruction depends on an admin key.
- **I9** Each address `["swap", depositor, swap_id]` hosts at most one swap, ever.
  Once locked, the address holds a `Swap` or its `ClosedSwap` record.

### 6.8 Governance

There is no admin and no fee. The program is deployed with an upgrade authority during
testnet. **For mainnet it is made immutable after the audit**, with a verifiable build
(`solana-verify`) whose hash is published in the repository.

Clients do not take this on trust. Right before committing funds (Alice's `lock`, Bob's
XMR lock), and at startup, a client reads the program and its `ProgramData` account
through agreed reads (S8). It then checks:

- the upgrade authority is revoked. On mainnet a client refuses an upgradeable program
  unless its operator explicitly accepts it;
- when the operator pins the audited build's hash, the deployed executable matches it.
  The hash is SHA-256 of the program data without its trailing zero padding, which is
  how `solana-verify` computes it.

While a program can be upgraded, its authority could replace the code and take every
escrow (T15).

---

## 7. Monero-side rules

### 7.1 Lock verification by Alice

Alice runs a **view-only** wallet for `(K_s, k_v)` that starts scanning at
`xmr_restore_height`. She treats the XMR as locked only when **all** of these hold:

- **L1** there is an output to the joint main address with amount ≥ `xmr_amount`, in a
  single output;
- **L2** that output's one-time key `K_o` is unique among outputs seen by the wallet
  (burning-bug defence);
- **L3** the containing transaction has ≥ `N` confirmations on the node's best chain;
- **L4** pre-fork only: `unlock_time == 0`;
- **L5** the output is not known to be spent. This is informational: neither party can
  spend it alone;
- **L6** every **attester** (independent `monerod` nodes, ideally including her own)
  agrees with L1–L4. Alice fetches the transaction from each one, without any wallet, and
  decodes it herself with `k_v`:
  - she computes `D = 8·k_v·R` for each transaction key `R` (main and additional);
  - she rebuilds the one-time key `Hs(D ‖ i)·G + K_s` and matches the view tag;
  - she decrypts the amount and checks it against the output's commitment,
    `Hs("commitment_mask" ‖ Hs(D ‖ i))·G + amount·H`;
  - every attester must place the transaction in the same block (height and hash), and
    the confirmations used for L3 are the smallest any source reports.

  A forged `ecdhInfo` cannot pass the commitment check, and a single lying node can only
  delay the swap. A client with no attester trusts its wallet's daemon alone. That is
  refused on mainnet unless the operator opts in, since one remote node could fake a lock.

Bob's lock transaction carries the swap amount and his change only. The upfront fee is a
transaction of its own, settled before Alice locks (§8.1), so the lock has the shape of
any other Monero payment.

### 7.2 Sweep

The party that learns the other share builds a wallet from
`(spend = s_A + s_B, view = k_v)` at `xmr_restore_height`, waits until the output is
spendable (10-block consensus age, already satisfied by `N ≥ 10`), and sweeps everything
to its own address. The sweeper pays the network fee. Only one party can ever sweep:
after a claim only Alice knows both shares, after a refund only Bob.

- **W1 Decide from the wallet, not from a txid.** Each pass reads the joint wallet with
  the full key: what it received, what is unspent and spendable, and every transaction
  spending from it (including sweeps by an earlier device). A sweep that is dropped or
  reorged out puts the outputs back, and they are swept again. So is a second output
  that arrives later.
- **W2 Final only when buried.** The sweep is done once every spend is 10 blocks deep
  and nothing worth sweeping is left. A relayed sweep is not done.
- **W3 Dust is left alone.** Unspent amounts below 0.0001 XMR are not swept, because the
  fee would take about as much as they hold. Dust never stalls a swap.
- **W4 Fenced and two-phase.** The sweep is built without relaying it. The wallet must
  be the joint wallet before and after, and the transactions may spend no more than its
  unlocked balance; only then are they relayed. A wallet RPC switched by another client
  can therefore never sweep the wrong wallet or record a foreign transaction.

**Spending at once.** After the claim, the joint output already has `N ≥ 10`
confirmations, so Alice can spend it before any sweep. A wallet that lets the user pay
from it:

- **W5 Empties it.** One transaction spends every joint output: the payment to its
  destination, all the rest to Alice's own wallet. Change MUST NOT return to the joint
  address. Bob holds its view key, and would see that a payment was made and its amount.
  He still knows the joint output, and so can tell which transaction spends it right
  after the claim. He learns neither the amount nor the destination, but together with
  the payee he could link the payment to the swap. The wallet SHOULD say so; a sweep,
  and a payment from the wallet later, put one more transaction in between.
- **W6 Pays at most once.** The transaction is signed, saved, and then relayed. Only that
  transaction is ever relayed for the payment, again if it is dropped. Alice signs none
  if the joint outputs were spent before: an earlier device may have paid.
- **W7 Gives up into the sweep.** If it cannot be made, the sweep takes everything. Both
  spend the same outputs, so never do both happen. If the signed payment confirms after
  all, the wallet MUST say so, or the user may pay again.

---

## 8. Party behaviour

Both parties run a deterministic decision function

```
decide(persistent_state, observation{ T, escrow, xmr }) → action
```

The function is evaluated repeatedly (sans-io). Every irreversible action MUST be
**persisted before it is executed** (write-ahead), and every action MUST be idempotent
on retry. `T` is always taken from the chain (Clock sysvar of a recent slot), never from
the local clock.

Margins (defaults, §9): `Δ_ready = 5 min`, `Δ_refund = 10 min`, `Δ_claim = 30 min`,
`Δ_lock` from §9.

### 8.1 Alice

**Upfront fee.** When the taker sells XMR, the maker is Alice and locks first. If that
cost the taker nothing, it could make the maker lock again and again without ever
locking XMR (T18). Each attempt would cost the maker fees and tie up its SOL until it can
refund. The taker therefore pays an upfront fee in XMR before the maker commits
anything.

- **Pricing.** M2 carries `upfront_fee_xmr` and `upfront_fee_address`, a fresh
  subaddress of the maker used for this swap only. (The address of a quote may go into
  another as long as no fee paid to it reached a node: C5.) The fee covers what an
  abandoned swap costs the maker, plus the gas top-up if any. It is at most 2 % of
  `xmr_amount`, and the taker checks it against the user's limit.
- **Payment.** Bob pays the fee in its own Monero transaction, which holds the fee and
  his change. He signs it after M6, persists it (R2), and hands it to the maker (M6a)
  instead of sending it. The maker checks it, reserves the SOL, saves the swap, sends the
  transaction itself and answers M7 (C5). So the fee is paid exactly when there is SOL for
  it. After M7 Bob sends the same transaction too, while `T < expires_at − 5 min`: it can
  only be paid once.
- **Without M7.** If the maker refuses, the swap is over. If it says nothing, it may have
  sent the fee and lost the connection: Bob looks for the transaction until `expires_at`,
  and goes on with the swap if it appears. He never sends it himself, and never signs
  another for this swap. A Monero transaction does not expire, so a dishonest maker could
  still send a fee that it refused. Bob loses that fee and nothing else (T27).
- **Verification.** Alice locks only once `upfront_fee_address` has received at least
  `upfront_fee_xmr` with `upfront_fee_confirmations` and `unlock_time == 0`, each
  transaction counted once. She waits for the confirmations until
  `lock_deadline = expires_at + W_fee` (§9). A
  fee relayed in time reaches them by then with 99.9 % probability, even with the
  hashrate safety factor. If no payment at all is in sight at `expires_at + 3 min`, pool
  included, and Monero was observed, she aborts at once. While `T < expires_at − 5 min`,
  as long as Bob may send it, a maker sends the transaction it was handed again whenever
  she does not see it, also after a restart; never later, since Bob gives it up at
  `expires_at`. If a node refuses it, because its inputs were spent elsewhere, she aborts
  then.

**How many confirmations: coin control.** Monero locks every new output for 10 blocks,
the change of the fee transaction included. What decides the number is therefore Bob's
wallet, not the safety of the fee:

- **1 confirmation**, when Bob can fund the XMR lock from outputs that the fee does not
  touch. After M6 he builds and signs the lock (the joint address is known by then),
  persists it, and has his wallet set its inputs aside. Only then does he sign the fee,
  from other outputs (B0). When the escrow appears, the lock goes out at once. The
  seller is needed for a few minutes instead of 20 to 40.
- **10 confirmations**, when he cannot, as with a wallet that holds a single output. By
  then the change of the fee is spendable and can fund the lock. Fewer would let Alice
  lock while he cannot send, and he would lose the fee.

Bob states what he needs in M1, and the maker answers with that number or a higher one.
Bob refuses a lower one. A wallet can split a large output ahead of time, so that the
short path is available when the user sells.

What one confirmation risks is the maker's: a fee reversed by a reorg, after the maker
has locked. That costs the maker what the fee was there to cover: the fees of `lock` and
`refund`, the rent of the closed record and the gas top-up, if any. It does not touch
the atomicity of the swap. A reorg made to save a fee of cents costs far more than the
fee, and one that happens by itself is rare and puts only those cents at stake. An
unconfirmed fee is not accepted: while a transaction is in the pool, a conflicting one
sent to other nodes can still take its place, at no cost. A maker can ask for more
confirmations (`--min-fee-confirmations`).

The fee is never refunded. Bob hands it over after verifying the terms and the key setup,
before the maker has committed anything. A maker that takes the fee and never locks
keeps it. That is the taker's only exposure, and it is bounded by the fee. The taker
keeps the maker's signed M4 and M7, and can make a payment proof (`get_tx_proof`), as
public evidence (T27). The fee's confirmations add about 2 minutes
before the maker locks, or 20 with a wallet that needs 10.

A maker may quote no fee when it grants no top-up. It then locks at once and accepts
T18.

**Gas top-up.** A user selling XMR may hold no SOL at all, which is the usual case for a
fresh Solana wallet. Without SOL it cannot pay the fee for `claim`. The fee payer must
be Bob himself: a relayer would see `s_B` before it lands. If that relayer colluded with
Alice, it could withhold the claim while Alice sweeps the XMR.

The selling taker therefore asks in M1 for what it lacks:

- the rent-exempt minimum of an empty account (890 880 lamports) plus the fees of its
  `claim` and `settle` at the highest priority fees the client bids (S7), rounded up to
  1 000 000 lamports;
- for a token swap where it has no token account, that account's rent as well, in case
  it has to `settle` by itself.

The amount becomes the terms field `gas_top_up`:

- **Price.** The top-up is priced into the upfront fee, so the user pays for it with the
  asset it holds, as with the "gas refuel" of cross-chain bridges.
- **Delivery.** Alice pays it in her `lock` transaction, as a transfer to `bob_sol` placed
  before `lock`. `lock` succeeds once per escrow address (I9), so the top-up is paid at
  most once.
- **Why at lock.** Bob then holds SOL from the start, so he can claim from `t0` even if
  Alice never sends `ready`.
- **Bob's check.** Bob locks XMR only once his SOL covers `claim`, plus his token
  account's rent for a token swap where he has none (B4).

A taker that abandons the swap has already paid for the top-up in the upfront fee
(T21). The floor of 1 000 000 lamports keeps the transfer to an empty account above the
rent-exempt minimum, so the top-up can never make `lock` fail. A restored Alice has
nothing left to pay: the top-up went out with the lock.

| # | Condition | Action |
|---|---|---|
| A1 | keys exchanged, no escrow, the upfront fee (if any) confirmed (§8.1), `T < lock_deadline` | after the privacy delay (§12.1), `lock` (t0 = T + t0_delay, t1 = t0 + t1_delay), preceded in the same transaction by a transfer of `gas_top_up` lamports to `bob_sol` when non-zero. A buyer sends it only through its maker (M8, M9), once |
| A2 | no escrow, and `T ≥ lock_deadline`; or an upfront fee is due, none is in sight with Monero observed, and either `T ≥ expires_at + 3 min` or a node refused the one handed in | abort (nothing at risk) |
| A3 | `Locked`, XMR verified (§7.1), `T < t0 − Δ_ready` | after the privacy delay (§12.1), `ready` |
| A4 | `Locked`, `ready_required = 0`, XMR not verified, `T ≥ t0 − Δ_refund` (and `T < t0`) | **`refund(s_A)` (mandatory)** |
| A4′ | `Locked`, `ready_required = 1`, `T ≥ t0 − Δ_ready` | `refund(s_A)`, at any later time: it is too late for `ready`, and the refund stays admissible for good |
| A5 | `Locked`, no valid XMR lock (none seen, or only outputs failing L1–L4), `T > D_lock + 3 min` | `refund(s_A)` (Bob missed his deadline; SHOULD — keeps aborts fast under a long `t0`) |
| A6 | `Locked`, `ready_required = 0`, `t0 ≤ T < t1` | wait (Bob's claim window) |
| A7 | `Locked` or `Ready`, `T ≥ t1` | `refund(s_A)` |
| A8 | `Ready`, `T < t1` | wait |
| A9 | `Claimed`, a valid lock (L1–L4, any confirmations) | read `s_B`, check `s_B·G == P_B`, **sweep XMR** (§7.2) after the privacy delay (§12.1) |
| A10 | `Refunded`, not settled | `settle` |
| A11 | `Claimed`, no valid lock, `T ≥ revealed_at + 3 min` | settle, close; outcome **defrauded**, fraud proof (§15). The verdict does not wait for any sweep, so dust or an unsweepable shortfall cannot hide the fraud. The swap is re-evaluated: what did arrive (above dust) is swept, and a late full payment turns it into **swapped**. Makers re-check such swaps hourly |

Bob's lock deadline is `D_lock = min(created_at + lock_window, t0 − Δ_lock)`.

### 8.2 Bob

| # | Condition | Action |
|---|---|---|
| B0 | keys exchanged, an upfront fee in the terms, not known to be sent | During setup: if the fee needs fewer than 10 confirmations, first **set the lock aside** (sign it, persist it with its inputs, then freeze them in the wallet); then **sign the fee**, persist it and hand it in (M6a). Afterwards: with the maker's M7 and while `T < expires_at − 5 min`, send the fee as well. Otherwise only look for it, in the wallet and at the independent nodes, and abort at `expires_at` if it never went out. Abort at once if it was refused or never signed. The inputs are released when the lock is relayed, or when the swap ends without it |
| B1 | no escrow, `T < lock_deadline + 2 min` | wait |
| B2 | no escrow, `T ≥ lock_deadline + 2 min` | abort. If the fee was paid, the maker kept it (T27) |
| B3 | escrow seen at **finalized** commitment; any check E1–E9 fails | **abort; never lock XMR** |
| B4 | E1–E9 pass, XMR not sent, `T ≤ D_lock`, and Bob's SOL covers `claim` (and his token account's rent when he has none) | after the privacy delay (§12.1), **send XMR** (write-ahead). Without that SOL, Bob does not lock: he could not claim. With a lock set aside (B0), it is that transaction that goes out |
| B4′ | the send was started, and whether it went out is unknown (a crash, or a node that answered with an error) | while `Locked` and `T ≤ D_lock`, relay the same transaction again. After that never relay it, only look for it: in his wallet, at the joint address (pool included) and at the attester nodes. Conclude that it never went out only 30 min after Alice's refund |
| B5 | E1–E9 pass, XMR not sent, `T > D_lock` | abort (lock deadline passed) |
| B6 | XMR sent, (`Ready`, or `ready_required = 0` and `T ≥ t0`), `T < t1 − Δ_claim` | **`claim(s_B)`**, then `settle`. In `Ready`, seeing the lock is enough (Alice verified it). Without `ready`, only once the lock meets L1–L4 with `N` confirmations: a lock still in the pool could be dropped, leaving Bob both assets and an honest maker accused |
| B7 | XMR sent, `T ≥ t1 − Δ_claim`, not claimed | **do not claim**; wait for Alice's refund (alarm) |
| B7′ | XMR sent, `Locked`, `ready_required = 1`, `T ≥ t0` | wait for Alice's refund (B9), however long it takes: without her `ready` there is no claim (T28) |
| B8 | `Claimed`, not settled | `settle` |
| B9 | `Refunded`, XMR sent | read `s_A`, **sweep XMR back** (§7.2) after the privacy delay (§12.1). If the joint wallet never received anything and Bob's own wallet holds his lock transaction as failed (dropped or double-spent), and no independent node knows it, nothing left his wallet: done |

Escrow checks E1–E9 (Bob):

- **E1** the account is owned by the canonical program, and its PDA is
  `["swap", alice_sol, D]`.
- **E2** `depositor == alice_sol` and `recipient == bob_sol`.
- **E3** mint, token program and amount match the terms, and the vault holds `amount`.
- **E4** `refund_point == P_A` and `claim_point == P_B`.
- **E5** `created_at ≤ lock_deadline` (§9).
- **E6** `t0 − created_at ≤ t0_delay + 120 s`, `t1 − t0 ≥ t1_delay`, and
  `ready_required` is the one of the terms. With the wrong value, Bob would lock XMR
  into an escrow he cannot claim from at `t0`.
- **E7** state is `Locked` (or `Ready`).
- **E8** `recipient_memo` is byte-identical to the memo Bob sent in M6.
- **E9** the mint passes Bob's off-chain allowlist, and Bob accepts the mint's freeze
  authority, if any.

### 8.3 Submission rules for secret-bearing transactions

- **S1** Use a *recent blockhash*, never a durable nonce. This bounds inclusion to about
  150 slots after signing.
- **S2** Do not sign or broadcast a `claim` after `t1 − Δ_claim`, or a `refund(s_A)`
  in state `Locked` after `t0 − Δ_refund/2`. With `ready_required` the second limit does
  not apply: a refund in `Locked` is admissible at any time, so it cannot land late.
- **S3** Submit through several independent paths (at least two RPC providers, or a
  direct TPU/bundle path). Do not rely on a single RPC operator.
- **S4** Treat the action as done only at **finalized** commitment. Re-submit only once
  the previous attempt **provably** cannot land: on a majority of endpoints (S8), the
  finalized block height is past its `last_valid_block_height` and a status lookup over
  the whole history does not know its signature. An RPC error after broadcasting proves
  nothing; the transaction may still land. A client that cannot settle the outcome
  within a few minutes stops watching, treats it as unknown, and decides again from the
  next observation.
- **S5** Never have a `ready` and a `refund` in flight together. In `Locked` before `t0`
  both are admissible, and whichever lands second fails, in public. A failed refund
  publishes `s_A`. The driver persists the signing time of each before sending it, and
  does not sign the other until the landing window (R3) of the first has passed or the
  first provably failed. A party restored from its seed does not know what the lost
  device had just signed: it counts both as signed at the time of the restore.
- **S6** Sign a `claim` or `refund` only while the cluster is producing blocks (the
  confirmed slot advances within a few seconds). A transaction signed just before a
  halt can land after the restart, possibly past a deadline the margins were sized
  for.
- **S7** Pay a priority fee from recent fees for the transaction's writable accounts,
  with a compute-unit limit from simulation, and raise it on each retry, under a cap.
  A transaction priced too low expires, and an expired claim costs part of the claim
  window. The reference client caps one attempt at 50 000 lamports of priority fee for
  a transaction with a deadline, and at 10 000 for `settle` and `close`, which can wait
  out congestion. A gas top-up (§8.1) covers one `claim` and one `settle` at these caps.
- **S8** Base every decision on state that a majority of independent RPC endpoints
  agree on: the escrow (read with its vault in one snapshot) and the clock. A single
  lying node could otherwise show the escrow as `Ready`, or the clock past `t0`. The
  client would then sign a claim that fails on chain and publishes `s_B`. Checking the
  signed transaction elsewhere does not help, since any node that receives it can
  broadcast it. So the state is agreed before anything is signed:
  - escrow reads must come back identical from a strict majority;
  - clock readings agree when a majority lie within 20 s of each other, and the median
    of that group is used;
  - each read passes the slot of the last agreed one as `minContextSlot`, so no endpoint
    can serve an older state;
  - without a majority, nothing is decided and the driver tries again (R8 applies to
    Solana too);
  - **whatever one node answers, the client goes on.** Times, heights and amounts from a
    node can be any number: refuse the impossible ones, never let arithmetic on them
    overflow, and bound the size of an answer. A client that stops cannot refund before
    `t0`, and the seller of SOL would lose it to a counterparty that sent nothing. The
    same holds for the Monero nodes of L6.

  In seed recovery any endpoint can name an open swap, and the agreed read says what is
  in it, so one node can neither hide nor alter a swap (§14.3). Mainnet clients refuse a single endpoint unless the operator opts
  in. With two endpoints both must agree, so one outage pauses swaps; three or more are
  recommended.

### 8.4 Driver obligations

The decision tables are pure functions of the persisted state and one observation. A
driver that executes them MUST also:

- **R1 Observe consistently.** Read the escrow at finalized commitment and the clock
  from the Clock sysvar. Never use local time for protocol deadlines.
- **R2 Write ahead.** Persist intent before every irreversible step: the lock's signing
  time before submitting `lock`, the signing times of `ready` and `refund` (S5), and the
  XMR lock as a **signed transaction** before relaying it. The wallet builds and signs
  the transfer without relaying it; the driver persists it, then relays it. After a
  crash the driver relays the same transaction again, which can never pay twice. It does
  so through the wallet only while the wallet does not list it as mined or pending. A
  node accepts a mined transaction again without a word, and `wallet2` would then keep a
  pending copy of it that never confirms; once it marks that copy failed, it counts the
  spent inputs as funds again.
  **A swap never signs a second XMR lock, nor a second upfront fee, once the first may
  have left the device**, whatever the wallet's node says became of it. A node that lies
  could hold the first lock back, let the wallet sign another from other outputs, and
  send both to the joint address, for the counterparty to claim (T32). If the first is
  refused, the driver sends the same one again until the deadline and looks for it until
  long after the refund; Alice calls the swap off by herself (A5). A step whose
  write-ahead record cannot be persisted is not taken. Choosing outputs, and spending them or setting them aside, is one exclusive step among
  the swaps that share a wallet.
- **R3 Lock landing window.** A `lock` signed at time `T` with a recent blockhash (S1)
  cannot land after `T + 180 s`. Only then may an unseen lock be retried. A duplicate
  cannot land anyway: the escrow address hosts one swap, ever (I9).
- **R4 Remember terminal states.** On first sight of `Claimed` or `Refunded`, record the
  phase and the validated secret. After settlement the account may be closed (§6.5). A
  missing account is then resolved from the record: sweep if still owed, otherwise
  done. It MUST NOT be treated as an anomaly.
- **R5 Tolerate lag.** Preflight runs against confirmed state, which is ahead of the
  finalized view of R1. A rejected non-secret transaction, such as `settle` after the
  peer has settled, is expected. The driver re-evaluates after the next observation.
- **R6 Re-check S2 at signing time.** Re-read the clock immediately before signing a
  `claim` or `refund`, on every attempt, and drop it if its deadline has passed.
- **R7 Read the closed record.** A party that was away may find the account already
  closed: by the consumer at once, or by anyone after `CLOSE_DELAY` (7 days, §6.5). The
  `ClosedSwap` record at the same address gives the terminal state, the secret and
  `revealed_at`. The secret MUST be validated against the expected point before use.
  Transaction history is only needed to name the `claim` transaction in a fraud proof
  (§15). A history parser MUST accept instruction data longer than the arguments,
  because Anchor ignores trailing bytes. An empty history result counts only if the
  node's history provably reaches back to `expires_at − 15 min`: pruned nodes forget
  transactions.
- **R8 Monero outages are not evidence.** If the Monero side cannot be observed (node
  down, timeout), the observation is marked unavailable. No decision may rest on the
  absence of a Monero transfer then: Alice does not conclude fraud, does not settle a
  claim's outcome and does not abort early (A5), and a restored Bob does not conclude
  he never locked. Solana-side actions, such as refunds and settlement, go on: a slow
  Monero node never delays a Solana deadline.
- **R9 One driver per swap.** Exactly one process drives a given set of swaps. The
  reference client holds an exclusive lock on its data directory; a second process
  refuses to start. Within the process, a swap already being driven is never started
  again, for example by a periodic re-check. Two drivers could each sign and send, for
  example a second XMR lock. A wallet RPC is dedicated to one client: fraud-proof
  verification uses its own instance, with no default shared with swaps.
- **R10 Persistence failures are not fatal.** A failed write is reported and retried;
  it never stops the driver, because a stopped driver misses deadlines. Every swap is
  driven independently, so one stuck swap never delays another.

### 8.5 Maker capacity

A maker serves many takers at once. Every swap it has accepted may still need funds
from the same wallet: SOL for fees (refund, claim, settle, close), the gas top-up paid
with `lock`, or XMR for a lock not yet relayed. If concurrent negotiations could commit
more than the wallet holds, a swap could find nothing left to pay its refund with, and
a counterparty who never locked XMR would claim at `t0` (T24). So a maker:

- **C1 Reserves in one step.** A swap is served only if the current balances (XMR
  unlocked only) cover it plus every outstanding commitment. Reading the balances,
  checking and reserving are atomic. Quotes and agreements only check: funds are
  reserved once the taker has handed in something that costs it money (C4, C5).
- **C2 Counts what each swap may still spend**, from its persisted state:

  | Maker's role | Before its funds move | After |
  |---|---|---|
  | depositor (Alice) | amount, rent, fees and top-up | fees |
  | XMR seller (Bob) | XMR amount and its network fee; claim fees | fees |

  A swap with an outcome commits nothing.
- **C3 Updates after every step.** Each persisted step recomputes the swap's share. A
  failed negotiation releases its reservation. At startup, every unfinished swap is
  counted before the first quote is served.
- **C4 Takes the buyer's lock in hand.** Asking, agreeing and exchanging keys cost a
  buyer nothing, so they MUST NOT reserve anything: otherwise anyone could hold up the
  maker's XMR for free, again and again (T33). The buyer instead hands in its signed
  `lock` (M8), and the maker:

  1. checks that it is exactly the agreed `lock`, byte for byte: one signature, the
     buyer's; its accounts and arguments; `t0` within a minute of `T + t0_delay`, and
     `t1 − t0 = t1_delay`; and nothing else in the transaction but a compute limit and
     price, so no transfer and no durable nonce;
  2. simulates it: the SOL is there now;
  3. reserves the XMR (C1), and builds, signs and saves its own lock, with the outputs
     set aside. A balance that is large enough is not enough: two swaps could count on the
     same output, and the change of the first is locked for 10 blocks;
  4. answers M9, sends the buyer's transaction to the cluster itself until it is
     confirmed, and gives the XMR free at once if it can no longer succeed.

  So no XMR is held without SOL that is really being locked, and no buyer locks SOL for
  XMR that the maker cannot send. Steps 2 to 4 take seconds. Another buyer who arrives
  meanwhile waits for their outcome instead of being refused.

  The `lock` must reach the maker before the quote expires, two minutes after M2. A
  buyer therefore asks its Monero node nothing from M1 to M8: it reads the height before
  connecting, and reads it again at M3 only if the quote's restore height is past it. Its
  decision to lock does not rest on Monero, and the fork guard (§13) uses that height
  plus one block more than the time since allows. A node that takes a minute to answer,
  as a phone's remote node may, must not cost the buyer the swap.
- **C5 Takes the seller's fee in hand.** The same holds for a taker that sells XMR and the
  maker's SOL. The seller hands in the signed transaction that pays the upfront fee
  (M6a), and the maker:

  1. reads it, with its own view key: it pays `upfront_fee_address` at least
     `upfront_fee_xmr`, in an output whose commitment matches, and `unlock_time = 0`;
  2. takes its turn. Sellers pass steps 3 to 5 one at a time, first come, first served;
  3. reserves the SOL (C1) and saves the swap, the transaction included;
  4. sends the transaction through a Monero node. Only a node can tell whether the
     signatures are valid and the inputs unspent. If it refuses, the maker releases the
     SOL, erases the swap and refuses. Otherwise the fee address belongs to this swap for
     good;
  5. answers M7.

  A transaction that a node will refuse costs its author nothing, which is why they go in
  turn: each holds the SOL for one request to a node, and an honest seller waits its turn
  but is never turned away for it. A maker that buys XMR for a fee therefore needs a
  Monero node of its choice. Without a fee there is nothing to hand in: the maker
  reserves at M6 and accepts T18.

The reservation errs on the safe side: a share shrinks only once the spend is persisted.
A share that is too large only lowers the maker's capacity for a moment.

---

## 9. Timing parameters

The time for `N` Monero blocks follows `Gamma(N, 120 s)`. Its 99.9 % quantile is
`Q(N) = 60·χ²₀.₉₉₉(2N)` seconds:

| N | mean | Q(N) |
|---|---|---|
| 10 | 20 min | 45.3 min |
| 15 | 30 min | 59.7 min |
| 20 | 40 min | 73.4 min |

The parameters are derived from that quantile:

```
Δ_lock   = ⌈1.25·Q(N)⌉ + Δ_refund + 3 min (scan latency)     # hashrate safety factor 1.25
lock_window = 20 min (bounds 5 min – 2 h)                      # Bob's time to see the escrow finalized and send
t0_delay ≥ ⌈lock_window + Δ_lock⌉;  + 90 min when Alice is a wallet user
t1_delay ≥ Δ_claim + 30 min; default 3 h (4 h for N ≥ 20);  ≥ 9 h when Bob is a wallet user
W_fee    = ⌈1.25·Q(n)⌉ + 3 min, n = upfront_fee_confirmations  # 21 min for 1, 60 min for 10
lock_deadline = expires_at without an upfront fee, expires_at + W_fee with one
```

| N | Δ_lock | t0_delay | t0_delay, user buys | t1_delay | t1_delay, user sells |
|---|---|---|---|---|---|
| 10 | 70 min | 90 min | 180 min | 3 h | 9 h |
| 15 | 88 min | 108 min | 198 min | 3 h | 9 h |
| 20 | 105 min | 125 min | 215 min | 4 h | 9 h |
| 30 | 138 min | 158 min | 248 min | 4 h | 9 h |

**Windows of a wallet user.** The maker is an always-online server; the taker is usually
a phone that may be closed for hours. The maker keeps the short windows, and the taker
gets a longer one, in which the user has to open the app once:

- **Buying XMR** (the user is Alice), `t0_delay` is 90 min longer than the shortest one
  for `N`: about 3 h for swaps of up to 1 XMR. That is the time to confirm the XMR with
  `ready`. The swap requires it (§6.3), so a user who comes back later loses nothing:
  they refund, and the trade is off.
- **Selling XMR** (the user is Bob), `t1_delay` is 9 h: the time to claim once the maker
  sent `ready`. It covers a night's sleep.

`lock_window` keeps Bob's deadline short whatever `t0` is, and rule A5 lets an online
Alice abort after `lock_window` instead of waiting for `t0`. A long window does not slow
the normal path: Alice sends `ready` as soon as the XMR has `N` confirmations. The cost
is that the window is also the user's option to delay (§10 T17), which the maker prices
into its spread. Both windows are as short as their purpose allows for that reason.

**What the option is worth.** From the quote until the last moment at which it can still
walk away, the taker trades only if the price did not move against it. For a swap of
value `V`, and a volatility `σ` per square root of a year, that is worth about
`0.4·V·σ·√T`. For a buyer, `T` runs from the quote to its last moment to send `ready`; for
a seller, to the end of its time to claim. At `σ = 0.675` and up to 1 XMR, that is about
50 bps for a wallet user who buys and 89 bps for one who sells. The reference maker
charges half of it by default, since most users never use it
([MAKER.md](MAKER.md#spread)).

Values are rounded to the minute; `cargo run -p swap-core --example profiles` prints
them from the reference implementation.

**Value-scaled floor.** A reorg deeper than `N` after `ready` lets Bob double-spend his
lock, and Qubic's selfish mining caused a reorg of 18 blocks in 2025 (see References). Both parties therefore
reject terms whose `N` is below the floor for `xmr_amount`, and a maker quotes at least
the floor:

| `xmr_amount` | minimum `N` |
|---|---|
| ≤ 1 XMR | 10 |
| ≤ 5 XMR | 15 |
| ≤ 25 XMR | 20 |
| above | 30 |

Every amount above 5 XMR needs more than 18 confirmations. A party may demand more.

**Reorg alert.** Alice's attester nodes (L6) also report reorgs. Each one compares the
hashes of its last 60 blocks with those seen before, at most once a minute. A node that
serves `get_alternate_chains` (unrestricted, such as her own) also reports its
alternate chains. After a reorg of depth `d ≥ 3` in the last 24 hours, Alice requires
`max(N, 2d)` confirmations before `ready`. If they do not arrive in time she refunds
(A4), which is safe for both parties.

---

## 10. Threat model and security analysis

**Adversary.** The adversary fully controls the counterparty. It can observe and delay
the network (not indefinitely), run RPC nodes, front-run Solana transactions, and mine
Monero blocks up to a bounded reorg depth `< N`. It cannot break discrete log on
ed25519, SHA-2 or ChaCha20-Poly1305, and cannot censor a transaction on Solana for
longer than `Δ_claim` when that transaction is submitted per S3.

### 10.1 Outcomes when one party is dishonest

| Scenario | Honest party's outcome | Why |
|---|---|---|
| Bob never locks XMR | Alice refunds (A4/A5) | refund is admissible while `T < t0` |
| Bob locks less, late, or with too few confirmations | Alice refunds; Bob recovers XMR with the revealed `s_A` | L1–L3, A4 |
| Alice never sends `ready` | without `ready_required`, Bob claims after `t0` (B6). With it, Bob recovers his XMR when Alice refunds; until then **it stays locked** (T28) | §6.3 |
| Alice refunds before `t0` after Bob locked | Bob sweeps his XMR back with `s_A` (B9) | refund reveals `s_A` |
| Bob claims | Alice learns `s_B` and sweeps the XMR (A9) | claim reveals `s_B` |
| Bob misses the claim window | Alice refunds after `t1`, revealing `s_A`; Bob recovers XMR | A7, B9 |
| Alice offline before `t0` and Bob never locked | with `ready_required`, as in every purchase by a wallet user, nothing is lost: Alice refunds whenever she returns. Without it, **Alice can lose her SOL** (Bob claims after `t0`); she is then the maker, an always-online server | §6.3, §11 |
| Bob offline during the claim window and Alice never refunds | **both assets stay locked** (mutual hostage; Alice loses too) | residual risk, §11 |

### 10.2 Specific attacks

| # | Attack | Mitigation |
|---|---|---|
| T1 | Rogue key `P_B = X − P_A` | proof of knowledge, §3.4 |
| T2 | Torsioned or small-order shares | V1–V4, enforced off-chain and on-chain |
| T3 | Scalar aliasing (`s + ℓ`) | canonical-scalar check (also enforced by the runtime) |
| T4 | Secret published by a failed transaction | reveal-then-settle; disjoint windows; margins; S1, S2 |
| T5 | RPC or leader sees the secret and censors the claim | S3, S4; `Δ_claim` ≫ blockhash lifetime; censorship would have to persist until `t1` |
| T6 | Solana fork rolls back a reveal | the secret is already public; act at finalized commitment; re-submit (S4) |
| T7 | Monero reorg double-spends Bob's lock after `ready` | `N` has a value-scaled floor both parties enforce (§9). Alice watches recent reorgs through her attester nodes and, after one of depth `d ≥ 3` in the last 24 h, waits for `max(N, 2d)` confirmations before `ready`; if that cannot happen before `t0`, she refunds |
| T8 | Duplicate one-time keys (burning bug) | L2; Carrot removes the bug after the fork |
| T9 | Clock drift between local time and Solana | all decisions on the on-chain clock; margins exceed drift within a blockhash lifetime |
| T10 | Hostile Token-2022 mint (hook, delegate, pause, fee) | on-chain extension allowlist §6.6; off-chain mint allowlist |
| T11 | Freeze authority freezes the vault or destination | disclosed; `settle_to` escape hatch; off-chain allowlist |
| T12 | Corrupted recovery memo | Bob verifies E8 before locking; each party authenticates its own memo with an AEAD tag |
| T13 | MITM on quotes or setup | Noise channel authenticated by the pinned identity (§5.2); identity-signed quotes; `D` binds both Solana addresses; proofs bind `D` |
| T14 | Key reuse across swaps | `D` contains both parties' entropy; derivation is keyed by `D` |
| T15 | Program upgrade or admin abuse | no admin; immutable after audit; verifiable build; clients check the upgrade authority and the executable hash before committing funds (§6.8) |
| T16 | Swap straddles the FCMP++ fork | fork guard, §13 |
| T17 | Free option: either side stalls to gain on price moves | economic risk, not a safety risk. Short `expires_at` and `lock_window`; `ready` moves `t1` forward, so the recipient's option after `ready` lasts one claim window, not until the original `t1` (§6.3); the maker's windows stay short; a wallet user's window (§9) is also that user's option: about 3 h when buying, 9 h when selling, priced into the maker's spread; rate limits |
| T18 | Griefing: a selling taker makes the maker lock, again and again, and never locks XMR | the upfront fee, confirmed before the maker locks, prices every attempt (§8.1); a maker that quotes no fee accepts the risk and rate-limits |
| T19 | History spam: transactions that merely mention the escrow address or a party's address, to slow history scans | the swap state never depends on history: a closed swap leaves its record (§6.5, R7). Seed recovery returns every open swap and warns when the scan of closed ones was cut at 5 000 signatures; fraud proofs name the claim transaction directly |
| T20 | Framing: a taker forges a fraud proof against an honest maker | impossible: the address is fixed by the maker's signature; the view key is checked against it; incoming outputs stay visible after being swept; the claim must open the committed share (§15.3) |
| T21 | Gas farming: a taker asks for a top-up and abandons the swap | the top-up is priced into the upfront fee, which is confirmed before the maker locks and pays it; a taker who walks away has paid for what it keeps |
| T22 | Re-lock: create a second swap at a closed swap's address, with the same `swap_id` and new amounts or deadlines, so that a returning party acts on it | impossible: the closed record keeps the address occupied forever (I9) |
| T23 | Donation to a token vault, so that its balance exceeds `amount` and a strict payout check fails forever | `settle` pays the whole balance and closes the vault (I6) |
| T24 | Over-commitment: many takers negotiate with a maker at once, so that the locks it accepts exceed its balance and a swap finds no SOL left to refund or claim with; the counterparty then claims at `t0` without having locked XMR | a maker serves a swap only if its balances cover the new swap plus what every swap in progress or under negotiation may still spend (amount, rent, top-up, fees with priority, XMR plus its fee); the check and the reservation are atomic, and each swap's share shrinks as it spends (§8.5) |
| T25 | A lying Monero node reports a lock that does not exist, a larger amount, or more confirmations, so that Alice sends `ready` | L6: every attester node is queried directly and must serve the transaction from the same block; the client decodes the output itself with the joint view key and checks its commitment against the amount; the confirmations counted are the smallest reported. A wallet-only setup is refused on mainnet unless explicitly allowed |
| T26 | A lying Solana RPC shows the escrow as `Ready` or the clock past `t0`, so that the client signs a secret-bearing transaction that fails on chain; or it hides a swap from seed recovery | S8: the escrow and the clock count only when a majority of independent endpoints agree, reads never go back to an older slot, and recovery takes every open swap that any endpoint names and reads it by majority |
| T27 | A maker takes the upfront fee and never locks, or sends a fee it refused | the taker loses the fee only: at most 2 % of the amount, and within the user's limit. With the maker's signed M4 and M7 and a payment proof it has public evidence against the maker's identity. Without M7 the evidence is weaker: it shows that the maker got the fee, and not that it was asked for a lock in time. The fee is the price of protecting makers from T18. If the taker's next swap spends the same output, a fee sent that late can also make that swap fail, and be refunded |
| T28 | Freezing: a buyer locks SOL, lets the maker lock XMR, and neither confirms nor refunds. The maker's XMR stays in the joint address until the buyer refunds, for good if the buyer lost the keys | the buyer's SOL, worth as much, stays locked just as long, so the attack costs the attacker what it costs the maker. It cannot be prevented without giving up the protection of §6.3. A maker bounds it: it caps the XMR it has at risk in purchases, per swap, per payer and in total, refuses new purchases at the cap, and prices the risk into its spread (`docs/MAKER.md`) |
| T29 | Selling taker whose node reports an error but broadcasts the XMR lock, or whose client dies in between | B4′: the client relays only the same transaction, only in time, and keeps looking for it until long after Alice's refund, also at independent nodes |
| T30 | A maker advertises a price it does not honour, or a list names dishonest makers | a descriptor decides only who is asked; the firm quote (M2) is checked against the user's limits, and every swap is verified whoever the maker is (§16) |
| T31 | A payment from the joint output is made twice: after a crash, from a second device, or because the wallet said that it had failed | one signed transaction that is saved first; payment and sweep spend the same outputs; W6, W7 |
| T32 | The seller's wallet uses a node that belongs to the buyer. It refuses the XMR lock, makes the wallet believe that its inputs were spent, waits for a second lock, and sends both | R2: a swap signs one lock, ever. After a refund, the independent nodes must not know the lock either before Bob concludes that it never left his wallet (B9) |
| T33 | Holding a maker's funds for free: agree to swaps and never lock the SOL or pay the fee | nothing is reserved until the maker holds the buyer's signed `lock` (C4) or the seller's signed fee (C5), and the maker sends either itself. A buyer who moves the SOL away at that moment needs the full amount each time, pays for a transaction, and holds the XMR for seconds. A seller whose fee a node refuses holds the SOL for one request. One who manages to spend the fee's input elsewhere pays a network fee and has an output locked for 10 blocks each time; the SOL is free once a node refuses the fee |

---

## 11. Liveness requirements and watchtowers

Each party has to come online **once** within its window. After its last action a party
has no deadline: sweeping the XMR opened by the counterparty's secret can wait
indefinitely.

| Party | Must do, once | Window (N = 10) | If it does not |
|---|---|---|---|
| Alice, wallet user (`ready_required`) | `ready` if the XMR is verified | from its `N`-th confirmation to `t0 − Δ_ready`: ~20 min – 2 h 55 min | **nothing is lost, whoever Bob is:** the trade is off, and she refunds whenever she returns |
| Alice, maker | `ready` if the XMR is verified, otherwise `refund` | from `D_lock` to `t0 − Δ_refund/2`: ~20–85 min | with an honest Bob, nothing is lost: Bob claims at `t0` and Alice sweeps later. A malicious Bob who never locked can take her SOL |
| Bob | send XMR within `lock_window`; claim in `[ready, t1 − Δ_claim)`, or from `t0` without `ready_required` | claim window of 8 h 30 min for a wallet user | the trade fails; his XMR is recoverable once Alice refunds, which she does to recover her SOL |

**No punishment for absence.** If the counterparty is honest, an absent party never
loses funds. This differs from designs with a punish path, where an absent party loses
its coins even to an honest counterparty. The only loss requires both an absent maker
selling SOL and a malicious seller of XMR. The simulation suite checks this. It contains
a thief that never locks XMR and claims as soon as the program allows. It asserts that no
theft ever succeeds against a swap that requires `ready`, however long Alice is away, and
that any other theft involved an Alice absent beyond her window.

**What an absence can cost the counterparty** is time, not money, with one exception: a
buyer who never returns leaves the maker's XMR locked (T28).

**Watchtowers (optional).** A watchtower can run the decision tables on a party's behalf
to cover the liveness gap. It needs that party's spend share (to refund or claim) and the
joint view key. A watchtower that colludes with the counterparty can steal. It is
therefore a **trusted** component and MUST be operated by the user or by someone the
user already trusts, such as the wallet vendor. It is never required by the protocol.
This is unlike designs that depend on operator-run refund servers.

---

## 12. Privacy

- **On Solana:** the escrow reveals `P_A`, `P_B`, one secret, both Solana addresses and
  the SOL amount. `K_s = P_A + P_B` is computable by anyone. However, Monero outputs are
  one-time keys derived with the view key, which never appears on Solana; the memos are
  AEAD-encrypted. **An observer cannot locate the Monero lock transaction.** The XMR
  amount is not published.
- **Between counterparties:** each sees the other's Solana address. Alice sees Bob's lock
  output (amount and the containing transaction). Neither learns the other's wider
  Monero wallet. After the swap, the sweep goes to an address only its owner knows.
- **Timing correlation.** Every escrow action is public, with its time. A Monero
  transaction sent, or counted, at a fixed time from one of them points at its block:
  - Bob's lock follows the escrow's creation;
  - `ready` follows the lock's N-th confirmation;
  - Alice's `lock` follows the upfront fee's last required confirmation;
  - each sweep follows the claim or refund that allows it.

  An observer who also watches the Monero pool could narrow such a transaction down to
  the few dozen in one block. §12.1 can spread each of these signals over several blocks.
- **Negotiation.** It runs over the Noise channel of §5.2: the taker is anonymous, the
  view shares and terms are encrypted, and message sizes are padded.
- **Choosing among makers** (§16) tells each maker asked the direction, and the best few
  the amount as well. Only the one chosen learns the taker's Solana address. Makers who
  compare notes can tell that the same amount was asked of them at the same time. Use Tor,
  or they also see the same network address.

### 12.1 Privacy delays

The taker chooses between two modes, and asks the maker in M1 to follow the same one:

- **`fast`** (default): no added delays. A swap takes about what 10 Monero confirmations
  take. Each Monero transaction hides among those of one block.
- **`private`**: the delays below. They add about 5 to 15 minutes before the user has the
  funds, and each transaction hides among those of a few blocks.

The taker cannot check that the maker complies, and nothing depends on it: the maker's
own delays protect only what the maker's actions reveal. In both modes an observer of
Solana alone learns neither the XMR amount nor the transaction.

In `private` mode each party waits a delay of its own before these actions. The delay is drawn uniformly
from a hash of the party's secret spend share, the swap id and the action, so observers
cannot predict it and a restart cannot re-draw it towards zero. Each delay is capped so
that it never costs liveness.

| Action | Delay |
|---|---|
| Bob's XMR lock (B4) | up to 5 min after the escrow's creation, and within the first half of his time to send (§9) |
| Alice's `lock` (A1) | up to 4 confirmations of the upfront fee beyond the required ones, unless `lock_deadline − 15 min` comes first |
| Alice's `ready` (A3) | up to 4 confirmations of Bob's lock beyond `N`, unless `t0 − Δ_ready − 15 min` comes first |
| Every sweep (A9, B9) | up to 30 min after the reveal that allows it. Only the sweeping party holds both shares, so waiting is safe |

Delays reduce the timing signal but do not remove it: the
anonymity set of one transaction grows from one block to a few. Under FCMP++ (§13), a
transaction that is located still links to none of the wallet's earlier outputs.

---

## 13. FCMP++ / Carrot compatibility

- Legacy joint keys remain receivable and spendable after the fork (Carrot
  specification).
- **Fork guard:** clients MUST refuse to create or accept a swap when
  `[now, t1 + sweep_window]` overlaps `[H_fork − 30 blocks, H_fork + 30 blocks]` in
  estimated time, with `sweep_window = 2 h`. The guard runs again right before funds
  are committed, so a swap resumed after a restart, or negotiated before a fork height
  was configured, never locks into the fork window. A sweep pending across the fork MUST
  use fork-aware wallet software.
- **Required before mainnet:** the full end-to-end test suite passes on the FCMP++
  stressnet, and a local fork-transition test passes (lock pre-fork, sweep post-fork).

---

## 14. Recovery

### 14.1 Swap master secret

```
M = HKDF-SHA256(ikm = k_s, info = "xmr-sol-swap/v1/master")
```

`k_s` is the private spend key (32 bytes, canonical) of the user's Monero wallet. Every
Monero seed format encodes it: 25 words, Polyseed, and the rest. All swap keys derive
from `M` and `D` (§3.3), and so do the memo keys (§14.2).

Wallets MUST derive `M` this way, and MUST NOT derive it from a Solana or other seed
that users import into other wallets. The recovery memos stay on chain forever. Whoever
learns `M` can open every one of them, and so learn the Monero side of every past swap.
Tied to `k_s`, that exposure comes only with the theft of the Monero wallet itself,
which already shows its whole history. A wallet that cannot read `k_s`, such as a
hardware wallet, cannot use recoverable mode.

### 14.2 Recovery memos

Each party stores a 72-byte AEAD record in the escrow:

```
role = 0x01 (Alice, depositor_memo) or 0x02 (Bob, recipient_memo)
k    = HKDF-SHA256(ikm = M_i, info = "xmr-sol-swap/v1/memo-key" ‖ role ‖ D)   # unique per party and swap
aad  = "xmr-sol-swap/v1/memo-aad" ‖ role ‖ D ‖ program_id ‖ depositor ‖ recipient
       ‖ mint ‖ token_program ‖ amount (u64 LE) ‖ refund_point ‖ claim_point ‖ ready_required (u8)
plaintext (56 B) = v_other (32) ‖ xmr_amount (8) ‖ xmr_restore_height (8) ‖ N (2) ‖ monero_network (1) ‖ reserved (5, zero)
memo = ChaCha20-Poly1305(k, nonce = 0^96, plaintext, aad)                     # 56 + 16 = 72 bytes
```

`mint` and `token_program` are 32 zero bytes for native SOL, as in the account.

Alice writes `depositor_memo`. Bob sends `recipient_memo` in M6, Alice includes it in
`lock`, and Bob verifies it (E8) before locking XMR.

**Why the associated data covers the escrow.** Memos are public, and anyone can create
an escrow with any `swap_id` under their own address. A memo bound only to `D` could be
copied, with Bob's claim point, into a fake escrow from another depositor or with a
smaller amount. A wallet restored from its seed would find both escrows, open the memo
in each, and might claim the fake one, revealing `s_B`. With the associated data above,
a memo opens only in the escrow it was written for. The deadlines are not covered:
`t0` is fixed when `lock` lands, after the memo is sealed, and `ready` moves `t1`. The
role in both `k` and `aad` keeps one party's memo from being read as the other's. A
restored wallet also refuses to resume any swap id for which more than one escrow
opens.

The all-zero nonce is safe because a key never encrypts two different plaintexts: `k` is
unique per `(M_i, role, D)`, `D` contains this party's fresh entropy, and every plaintext
field is fixed by the terms or by the counterparty's view share accepted in M5/M6. A
party never seals two memos under one `D`. Test vectors: `docs/test-vectors.json`.

### 14.3 Procedure

A wallet restored from its seeds has its Monero wallet, hence `M` (§14.1), and its Solana
address, and no swap state at all.

1. **Find.** List the escrows that name the address:
   - live accounts, through `getProgramAccounts` with a memcmp filter on `depositor`
     (offset 13) or `recipient` (offset 45);
   - closed ones, through the `lock` instructions in the address's own transaction
     history. The depositor signed them, and the recipient is listed (§6.4). The
     instruction data carries everything the account held at creation, the memos
     included.

   Ask every endpoint for the live ones, and take from the answers only which swaps
   there are: their content comes from an agreed read (S8). One endpoint's copy could
   carry a memo that does not open, or false times, which the memo does not cover.
   Checking the key first (step 2) keeps the list short: anyone can lock funds in an
   escrow that names the address.
2. **Claim the role.** The role is Alice if `depositor` is the address, Bob if
   `recipient` is. Derive `s_i, v_i` from `(M, swap_id, role)` and require
   `s_i·G` to equal the escrow's refund point (Alice) or claim point (Bob). Anything
   else is another wallet's swap.
3. **Open the memo** with `M`, which yields the counterparty's view share and the Monero
   parameters, and rebuild the joint wallet.
4. **Resume** the decision table from chain state. A closed account is resolved from
   its record (R7).

The original terms cannot be rebuilt, because the parties' entropy is not on chain. A
restored state therefore carries `swap_id` explicitly and fills the missing fields
conservatively:

- `lock_window` is the maximum, so A5 never fires earlier than on the original terms;
- `expires_at` is the creation time, so a restored Alice never locks again;
- **a restored Bob never sends XMR.** He cannot tell whether he already did, except by
  looking at the joint address. He treats any output there as his lock: he claims with
  it, or sweeps it back after a refund;
- **a restored Alice** counts a `ready` and a `refund` as just signed (S5): the lost
  device may have sent one that is about to land. She waits one landing window before
  either.

A sweep that finds every received output already spent is recorded as done: the lost
device swept earlier. No local state is needed. Swaps a restored wallet cannot verify
(foreign keys, or a memo that does not open) are skipped.

---

## 15. Fraud proofs

A maker that sells XMR can claim only after the buyer's `ready` (§6.3), and the buyer
sends it only for XMR with its confirmations. What remains is a claim without the XMR in
two cases: a Monero reorg deeper than `N` that removes the maker's lock after `ready`
(T7), and a client or an integration that sends `ready` without verifying the XMR, or
accepts an escrow without `ready_required`. When Bob is a maker with a pinned identity,
such a claim leaves public evidence. A wallet vendor or a maker directory can verify it
and delist the maker.

### 15.1 Lock commitment (M7)

After M6, a maker acting as Bob sends:

```
signature = Ed25519(identity, "xmr-sol-swap/v1/lock-commitment\0" ‖ D ‖ P_B ‖ K_s ‖ K_v)
```

`P_B` is Bob's spend share, which is also the escrow's claim point. `K_s = P_A + P_B` is
the joint spend key, and `K_v = (v_A + v_B)·G` is the joint public view key. Alice
recomputes the message from her own keys and verifies it strictly (canonical `S`,
non-weak key). She MUST NOT lock without a valid commitment. The domain prefix differs
from that of the §5.1 envelope, so the maker's other signatures cannot be replayed as
commitments.

### 15.2 Proof

When A11 fires, Alice's client writes a JSON proof with these fields:

| Field | Content |
|---|---|
| `version` | `1` |
| `terms` | the full terms; `D` is recomputed from them |
| `maker` | identity key (base58) |
| `bob_spend`, `joint_spend` | `P_B`, `K_s` |
| `joint_view_secret` | `v_A + v_B` |
| `signature` | the M7 signature |
| `claim_transaction` | signature of the Solana transaction carrying the claim |

The proof discloses the view key of one single-use address. It discloses nothing else
that is not already public: the claim has published `s_B`, and `s_A` stays secret. If the
maker pays late, Alice can still sweep.

The view key shows every output the maker sent to that address. When the maker
delivered part of the amount, Alice has already swept it. Before FCMP++, anyone holding
the proof can then find the transaction that spent those outputs as a ring member, and
so find Alice's sweep. Clients therefore keep the proof private (mode 0600) and print
this warning. Alice should churn the swept funds, or wait, before publishing the proof.
A proof with no partial delivery reveals nothing about Alice.

### 15.3 Verification

Anyone with their own nodes can run these steps (`xmr-sol-swap verify-proof`):

1. Recompute `D` from `terms`, and `K_v = joint_view_secret·G`. Verify the signature
   over the commitment, and reject weak identity keys.
2. Check that the Solana node's genesis is `terms.solana_genesis`.
3. Fetch `claim_transaction` at finalized commitment. It must have succeeded, and it
   must contain a `claim` instruction of `terms.program_id` on the account
   `PDA("swap", alice_sol, D)`, top-level or through CPI.
4. The secret in that instruction must satisfy `s·G = P_B`. Only the maker knew it, and
   it can only have been published by the maker's own claim.
5. Scan the address `(K_s, K_v)` from `xmr_restore_height` with a view-only wallet. Sum
   the incoming outputs that are confirmed and unlocked, counting each one-time key once.
   Outputs that are time-locked count as missing (L4).
6. The verdict is **proven** if the sum is below `xmr_amount`, **not proven yet** if
   mempool outputs could cover the shortfall, and **not fraud** otherwise.

Step 5 counts outputs that were later swept, so an honest maker cannot be framed by
Alice sweeping and then reporting. Split payments count in full, which favours the
maker. Every step depends only on public chain data and the proof itself.

A fraud proof does not return the funds. It makes theft by an identified maker costly:
reputation, delisting, and any bond a directory chooses to require. It does not cover
an anonymous Bob, such as a taker selling XMR. There Alice is the maker, an always-online
service, and as §10.1 shows only an absent one can be robbed.

---

## 16. Integration profile (wallets)

- **Core:** `swap-core`, a Rust library with no I/O. It provides key handling, terms and
  digest, message validation, and the decision functions of §8.
- **Backends:** traits for Monero (view-only verification, send, sweep), Solana (read
  escrow and clock, submit instructions) and persistence. The reference implementations
  are `monero-wallet-rpc` and Solana RPC. A wallet implements the traits over its own
  stack (for example a Flutter wallet built on `monero_c`, the wallet2 C API).
- **Bindings:** `flutter_rust_bridge` (built with `cargokit` in Flutter wallets), plus a
  C ABI.
- **Users without SOL:** a fresh Solana wallet can sell XMR. It asks for a gas top-up,
  which the maker pays with `lock` (§8.1). `settle`, `refund` and `close` are
  permissionless, and funds go only to addresses fixed at lock, so any fee payer can
  submit them. `claim` is also permissionless, but it carries `s_B`. Submitting it
  through a relayer is safe only if that relayer cannot collude with the maker.
- **Buyers without SOL:** the depositor pays the escrow's rent and the `lock` fee, so a
  user who pays with a token needs about 0.01 SOL. Removing this needs a separate rent
  payer in `lock`, which v1 does not have.
- **Composability:** "any SPL token → XMR" works by placing a Jupiter swap (exact-out)
  and `lock` in one transaction.
- **Choosing a maker.** A wallet can ship with one maker, or with the key of a **maker
  list**: `{version, issued_at, expires_at, makers}`, each maker being
  `{identity, addresses, label}`, in the signed envelope of §5.1 with the domain
  `"xmr-sol-swap/v1/maker-list\0"`. It names 1 to 64 makers, each with up to 8
  `host:port` addresses. The wallet:
  1. verifies the list against the pinned key, and refuses one that has expired. It SHOULD
     also refuse a list issued before the last one it accepted, so that nobody can bring a
     removed maker back;
  2. asks every maker for its descriptor (M0), over Tor if it can;
  3. asks the best few, five at most, for a firm quote (M1). Each of them sets funds aside
     for it, so asking more would cost the others capacity;
  4. takes the best one, counting the upfront fee as part of the price, and turns to the
     next only while it has sent no keys (M5).

  Whoever signs the list decides which makers a user sees, not what they can do: every
  swap is verified in the same way, whoever the maker is.
- **Available at once.** After the claim the XMR bought is spendable (§7.2). The wallet
  should show it as available, sweep it to its main wallet in the background without being
  asked, and let the user pay from it under W5–W7 meanwhile. The joint output has its own
  spend key, so with wallet2 this needs a second wallet open beside the main one. Sweep
  promptly: until then the Monero seed alone does not restore that XMR. Recovery also
  needs the escrow, or its transaction history once it is closed (§14).
- **Network privacy:** nothing in the protocol depends on network addresses. The wallet
  authenticates the maker by its pinned identity key (§5.2), so the maker can be an
  onion service and the channel can run over any byte stream, such as a SOCKS5 proxy or
  a Tor client built into the app. Solana RPCs and Monero nodes are plain HTTP and can
  use the same Tor client. Endpoints on the device itself are reached directly, since
  Tor refuses local addresses. Allow for onion latency: the reference client gives a
  connection through a proxy 120 s to open, the handshake 30 s and each message 120 s.

---

## 17. Open items before freezing v1.0

1. Stressnet validation (§13) on v0.19. *Done on v0.18 regtest:* `generate_from_keys`
   accepts the joint address with the non-derived view key `v_A + v_B`, and the joint
   output is detected (L1–L4) and swept with `s_A + s_B` (`swap-monero` regtest test).
2. ~~LiteSVM test of the on-chain torsion check with all eight torsion points.~~ Done:
   all eight are rejected by the deployed program using the real syscalls.
3. ~~Decide whether to add a beneficiary-signed relayer fee to `claim`/`settle`.~~
   Decided: no program change. A seller without SOL gets a gas top-up paid with `lock`
   (§8.1). A separate rent payer in `lock`, for buyers holding only tokens, is deferred
   to a later version.
4. ~~Encrypted, authenticated transport.~~ Done: the Noise channel of §5.2, reachable
   over Tor (clients take a SOCKS5 proxy; makers can be onion services). Open: an HTTP
   binding.
5. Formal verification. *Done for the rules that decide when a secret is published*
   (`crates/swap-proofs`, `cargo kani -p swap-proofs`), over every phase, deadline and
   time, for the program's own `logic.rs` and the client's timing rules:
   - at most one of claim and refund is admissible (I2), and one of them always is while
     the escrow is live;
   - with `ready_required` no claim is admissible before `ready`, and the refund always is;
   - `ready` gives the agreed claim window and never extends it (I5);
   - every `claim`, `refund` and `ready` the client signs is admissible from signing until
     its transaction can no longer land, so none can fail in public (S1, S2, S5);
   - the client's mirror of the table equals the program's.

   The same properties run on a grid in the ordinary tests. Not covered by proofs: the
   curve arithmetic, account handling and token transfers (I3, I6–I9), which the program
   tests exercise. Already in place besides:
   - exhaustive tests of the admissibility table;
   - byte-for-byte tests pinning the client's instruction and account encoding to the
     program's own types;
   - cross-implementation test vectors (`docs/test-vectors.json`), reproduced by an
     independent Python implementation;
   - randomized malformed-input tests of every decoder of untrusted data.
6. ~~Prepare for chains other than Solana without changing v1's behaviour.~~ Done:
   - the terms carry a chain tag that the digest commits to (§4.3);
   - every chain-specific parameter lives in one place;
   - the requirements and the work for a new chain are in `docs/CHAINS.md`.
7. External review of this document before implementation is frozen; full audit before
   mainnet.

## References

- Carrot specification, https://github.com/jeffro256/carrot/blob/master/carrot.md
- Agave syscalls, https://github.com/anza-xyz/agave/blob/master/syscalls/src/lib.rs
- solana-curve25519, https://github.com/anza-xyz/solana-sdk/tree/master/curve25519
- Inside Qubic's Selfish Mining Campaign on Monero, https://arxiv.org/abs/2512.01437
