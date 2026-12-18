# Integrating XMRail in a wallet

This guide is for wallet developers who want to offer XMR ⇄ Solana swaps inside their
app. It explains what the wallet embeds, what it must implement, and how a swap looks to
the user. The normative rules are in the [specification](PROTOCOL.md); section numbers
below (§) refer to it.

## Contents

- [What a wallet embeds](#what-a-wallet-embeds)
- [Roles](#roles)
- [Step 1: swap keys from the Monero wallet](#step-1-swap-keys-from-the-monero-wallet)
- [Step 2: the Monero backend](#step-2-the-monero-backend)
- [Step 3: Solana](#step-3-solana)
- [Step 4: driving a swap](#step-4-driving-a-swap)
- [Step 5: choosing a maker](#step-5-choosing-a-maker)
- [Negotiation](#negotiation)
- [Deadlines and the user](#deadlines-and-the-user)
- [Recovery](#recovery)
- [Network privacy](#network-privacy)
- [Checklist](#checklist)

## What a wallet embeds

```mermaid
flowchart TB
    UI["<b>Wallet app</b>"]
    D["<b>Swap driver</b><br/>observe → decide → act<br/>records every step before taking it"]
    C["<b>swap-core</b><br/>decides the next step<br/>pure Rust, no I/O"]
    S["<b>swap-solana</b><br/>builds escrow instructions"]
    B["<b>MoneroBackend</b><br/>over the wallet's<br/>own Monero stack"]
    R(["Solana RPC endpoints"])
    N(["Monero nodes"])
    K(["Maker<br/>encrypted channel"])
    UI --> D
    D --> C
    D --> S
    D --> B
    D <--> K
    S --> R
    B --> N
    classDef own fill:#1240e0,stroke:#1240e0,color:#ffffff
    classDef lib fill:#eef2ff,stroke:#1240e0,color:#0b1220
    classDef ext fill:#ffffff,stroke:#8b95a7,color:#0b1220,stroke-dasharray:4 3
    class UI,D,B own
    class C,S lib
    class R,N,K ext
```

Solid blue: the wallet's own code. Light: XMRail crates. Outlined: outside services.

- **`swap-core`** holds everything that decides: key shares and proofs, terms and their
  digest, Monero lock verification, recovery memos, timing policy, fraud proofs, and the
  two decision tables. It has no I/O, no async and no `unsafe` code, so it can be exposed
  through `flutter_rust_bridge` or a C ABI. Bindings are not part of this release.
- **`swap-solana`** builds every escrow instruction and decodes the escrow accounts.
- **`swap-monero`** defines the `MoneroBackend` trait. Its `monero-wallet-rpc`
  implementation is the reference for a wallet's own.
- **The driver** is the wallet's code: it observes both chains, asks the decision table
  what to do, records the step, and takes it. The reference driver is
  [`crates/swap-cli/src/driver.rs`](../crates/swap-cli/src/driver.rs).

## Roles

Every swap has two parties. **Alice** deposits the Solana-side asset into the escrow and
receives XMR. **Bob** locks XMR and receives the Solana-side asset. A wallet user is the
**taker** and trades with a **maker**, an always-online liquidity provider:

| The user | is | Escrow | What protects the user |
|---|---|---|---|
| buys XMR | Alice | `ready_required = 1` | The maker can claim only after the user confirms the XMR with `ready`. A user who goes offline loses nothing. |
| sells XMR | Bob | `ready_required = 0` | The user can claim from `t0` even if the maker stops. The maker signs, before anything is locked, the address it will be paid from on Monero: a claim without funding it is provable fraud. |

When the user sells XMR, the maker locks first, so the user pays a small **upfront fee**
in XMR before the maker commits. A user with no SOL can still sell: the maker sends a
**gas top-up** with its lock, and the user pays for it in XMR (§8.1).

## Step 1: swap keys from the Monero wallet

Derive the swap master secret from the Monero wallet's spend key, never from a Solana
seed. The Monero seed alone then restores every swap (§14.1):

```rust
use swap_core::keys::MasterSecret;

let master = MasterSecret::from_monero_spend_key(&spend_key);
```

Each swap's key shares derive from the master secret and the swap's terms digest, so the
wallet stores no per-swap secret that a backup could miss.

## Step 2: the Monero backend

Implement `swap_monero::MoneroBackend` over the wallet's own Monero stack, for example
wallet2 through `monero_c`. It covers:

| Group | Methods | Used for |
|---|---|---|
| Chain | `height` | Heights for terms and the fork guard |
| Joint address, view-only | `joint_outputs`, `joint_height` | Verifying the XMR lock with the joint view key |
| Sending with coin control | `prepare_send`, `relay`, `send`, `can_fund_apart`, `set_aside`, `release` | The XMR lock and the upfront fee, signed apart from each other and never spent twice |
| Receiving | `fresh_subaddress`, `received_at` | The maker's upfront fee and payouts |
| Reconciliation | `find_sent`, `transfer_state` | Finding a transfer sent just before a crash |
| Joint address, full key | `joint_funds`, `sweep`, `prepare_joint_payment` | Taking the XMR once the other share is revealed |

Three properties matter more than the rest:

- `relay` is idempotent: a transaction the wallet already lists as mined or pending is
  never relayed again.
- `set_aside` is durable before it returns: outputs reserved for a swap are never spent
  by another transfer, even after a crash.
- The joint output has its own spend key. With wallet2 this means a second wallet,
  opened beside the main one, for the joint address.

## Step 3: Solana

Build instructions with `swap_solana::program::Escrow` and sign them with the wallet's
own Solana keys:

| Instruction | Sent by | Effect |
|---|---|---|
| `lock` | Alice | Creates the escrow and deposits the amount |
| `ready` | Alice | Confirms the XMR; lets Bob claim |
| `claim(s_B)` | anyone | Publishes Bob's secret |
| `refund(s_A)` | anyone | Publishes Alice's secret |
| `settle`, `settle_to` | anyone, beneficiary | Pays out a claimed or refunded escrow |
| `close` | see §6.5 | Leaves a permanent record of the revealed secret |

Read the escrow and the clock from several independent RPC endpoints and act only on
what a majority returns (§8). Secret-bearing transactions use a recent blockhash, never a
durable nonce, and are never signed close to a deadline (§8.3).

`settle`, `refund` and `close` pay only to addresses fixed at `lock`, so any fee payer
can submit them. `claim` carries Bob's secret: submit it through a relayer only if that
relayer cannot collude with the maker (§16).

## Step 4: driving a swap

The decision tables are pure functions. Given the swap's state and an observation of both
chains, they return the next action. On every launch, resume each unfinished swap and
loop:

```rust
use swap_core::alice::{self, AliceAction};
use swap_core::policy::Margins;

let margins = Margins::default();
loop {
    let obs = observe(&state).await?;   // escrow and clock, joint outputs
    state.absorb(&obs);
    match alice::decide(&state, &obs, &margins) {
        AliceAction::Wait { until, .. } => sleep_until(until).await,
        AliceAction::Done(outcome) => break outcome,
        AliceAction::Alert(reason) => return Err(attention(reason)),
        // Lock, Ready, Refund, Settle, SweepXmr, Close, SendFee:
        // record the step durably, then take it.
        action => perform(&mut state, action).await?,
    }
}
```

`bob::decide` does the same for the XMR side. The driver's obligations (§8.4):

- **Write before acting.** Record every step that sends funds or reveals a secret before
  taking it, and cope with a crash at any point.
- **Never conclude from an outage.** When Monero cannot be observed, set
  `xmr_unavailable` in the observation; the tables then wait instead of deciding on the
  absence of a transfer.
- **Stop on `Alert`.** It means an invariant was violated. Show it to the user; never
  resolve it automatically.

## Step 5: choosing a maker

A wallet can ship with one pinned maker identity, or with the key of a signed **maker
list** (§16). With a list, the wallet:

1. verifies the list against the pinned key and refuses an expired or older one;
2. asks each maker for its signed descriptor, which is indicative only;
3. asks the best few, five at most, for a firm quote;
4. takes the best one, counting the upfront fee as part of the price, and moves to the
   next only while it has sent no keys.

Whoever signs the list decides which makers a user sees, not what they can do: every swap
is verified the same way, whoever the maker is.

## Negotiation

Negotiation runs over `Noise_NX_25519_ChaChaPoly_SHA256` (§5.2). The taker has no static
key, so its connections cannot be linked. The maker proves the ed25519 identity the
wallet pinned.

```mermaid
sequenceDiagram
    participant T as Wallet (taker)
    participant M as Maker

    T->>M: QuoteRequest (direction, amount)
    M->>T: Quote (signed, binding, names no taker)
    T->>M: TermsProposal (full terms, taker's entropy)
    M->>T: TermsAccept (maker's entropy, signed, fixes swap id D)
    T->>M: KeySetup
    M->>T: KeySetup
    alt user sells XMR
        T->>M: FeeTransaction (signed upfront fee, sent by the maker)
        M->>T: SetupAck (signed: the maker locks once the fee confirms)
    else user buys XMR
        M->>T: LockCommitment (signed address the maker must fund)
        T->>M: LockTransaction (signed lock, not yet sent)
        M->>T: LockAccepted (its XMR is set aside, it sends the lock)
    end
    Note over T,M: from here both act on chain state alone
```

- Messages that commit the maker are signed under domain-separated tags, so a signature
  of one kind never verifies as another.
- Messages are padded to multiples of 512 bytes: their size reveals neither amounts nor
  addresses.
- The maker closes a connection that sends no request within 15 seconds. Ask the wallet
  and Solana what the request needs **before** connecting.
- Quotes reserve nothing. The maker reserves funds only once the taker hands in
  something that costs it money: the buyer's signed lock, or the seller's signed fee.

## Deadlines and the user

The escrow has two deadlines. At any state and time at most one of `claim` and `refund`
is admissible (§6.3):

| Escrow state | before `t0` | from `t0` to `t1` | after `t1` |
|---|---|---|---|
| `Locked`, `ready_required = 0` | refund | claim | refund |
| `Locked`, `ready_required = 1` | refund | refund | refund |
| `Ready` | claim | claim | refund |

For swaps of up to 1 XMR this gives the user (§9):

- **Buying XMR:** about 3 hours to open the app once and confirm the XMR. Otherwise the
  trade is undone and the SOL refunded the next time the app runs. **The wallet must
  refund on its own at the first launch after `t0`**: until then the maker's XMR stays
  locked.
- **Selling XMR:** a few minutes to sign the XMR lock, then 9 hours to collect once the
  maker confirms.
- **XMR bought is spendable at once.** The joint output already has its confirmations.
  Show it as available, let the user pay from it, and sweep it to the main account in the
  background. Until it is swept, the seed alone does not restore it (§7.2).

Larger amounts need more confirmations and slightly longer windows; the maker's quote
states them and the wallet checks them against its own limits.

## Recovery

Every escrow carries an encrypted recovery memo for each party (§14.2). A wallet restored
from its Monero seed derives the same master secret, finds its escrows on Solana and
finishes each swap from chain data alone (§14.3). The reference client does this with
`xmr-sol-swap recover`.

## Network privacy

Nothing in the protocol depends on network addresses. Makers can be onion services, and
the Noise channel, the Solana RPCs and the Monero nodes can all run over the wallet's Tor
client. Allow for onion latency: the reference client gives a connection through a proxy
120 seconds to open, the handshake 30 seconds and each message 120 seconds. Optional
privacy delays keep escrow events from pointing at their Monero transactions (§12.1).

## Checklist

- [ ] Master secret from the Monero spend key.
- [ ] `MoneroBackend` with idempotent relay and durable coin control.
- [ ] Solana reads from several endpoints, acted on by majority.
- [ ] Every unfinished swap resumed at launch; automatic refund after `t0`.
- [ ] Each step recorded before it is taken.
- [ ] Maker identities pinned, or a signed maker list.
- [ ] Quotes checked against the user's limits: price, fee, confirmations, deadlines.
- [ ] Bought XMR shown as available and swept in the background.
- [ ] Implementation checked against [test-vectors.json](test-vectors.json).
