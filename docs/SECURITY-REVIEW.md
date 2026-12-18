# Security review: findings and status

This is the record of an **internal pre-audit review** of the protocol, the escrow
program and the reference client. It ran in December 2026. It is not an independent
audit: one is still required before mainnet (see [SECURITY.md](../SECURITY.md)).

The review covered:

- the on-chain program (ONC);
- the protocol and its decision tables (PRO);
- cryptography (CRY);
- the reference client (CLI);
- the autonomous maker (MKR);
- race conditions and unplanned scenarios (RACE);
- privacy (PRIV).

Every fix comes with a test that fails without it: a unit test, a case in the randomized
protocol simulation, a program test, or an end-to-end run on real software (Solana
validator, Monero regtest, devnet and stagenet).

**Status values**

- **Fixed**: the defect is gone and covered by tests.
- **Partly fixed**: the dangerous part is fixed; the rest is listed.
- **Open**: not fixed yet.
- **Accepted**: a documented property or residual risk, not a defect to fix.

Section references (§) are to [PROTOCOL.md](PROTOCOL.md).

## Summary

| Severity | Findings | Fixed | Partly fixed | Open | Accepted |
|---|---|---|---|---|---|
| Critical | 5 | 5 |  |  |  |
| High | 28 | 26 | 2 |  |  |
| Medium | 47 | 43 | 1 |  | 3 |
| Low | 37 | 33 | 1 |  | 3 |
| Info | 12 | 7 | 2 |  | 3 |
| **Total** | **129** | **114** | **6** | **0** | **9** |

Every Critical finding is fixed, and so is every finding through which a party could
lose a swap's funds. No High finding is open. PRIV-2, timing correlation between the two
legs, is mitigated by privacy delays. Its residue is inherent to any cross-chain swap
until Monero's FCMP++ upgrade. No finding remains open.

## On-chain program (ONC)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| ONC-1 | Critical | One token unit sent to a vault locks every token escrow forever | Fixed | `settle` pays the whole vault balance and closes the vault (I6, T23) |
| ONC-2 | High | After `close`, the depositor re-creates the escrow and tricks Bob into revealing `s_B` | Fixed | `close` leaves a permanent `ClosedSwap` record: one swap per address, ever (I9, T22) |
| ONC-3 | Medium | Padded claim data accepted by the program but ignored by the client | Fixed | History parsers accept trailing bytes (R7) |
| ONC-4 | Low | Wrapped SOL accepted as a mint; a pre-funded vault blocks the lock | Fixed | Native mints refused (§6.6) |
| ONC-5 | Low | `security.txt` has placeholder contacts | Fixed | Points to the repository and its private vulnerability reporting |
| ONC-6 | Info | Clients never check that the program is immutable | Fixed | Upgrade authority and executable hash checked before funds are committed (§6.8) |
| ONC-7 | Info | Native SOL settlement has no escape hatch | Accepted | Fails only for addresses the parties chose themselves |
| ONC-8 | Info | A CPI Guard on the depositor's Token-2022 account blocks `lock_token` | Accepted | Usability only; the user disables the guard or uses another account |
| ONC-9 | Info | Spec and code disagree | Fixed | §6.1, §6.4, I6 and R3 aligned with the code |
| ONC-10 | Info | Test gaps | Partly fixed | Added: donation, re-lock, padded data, wSOL, close validation, late `ready`. Open: each Token-2022 extension, frozen ATA with `settle_token_to`, compute ceilings |
| ONC-11 | Info | The admissibility table and the client's timing rules rested on tests alone | Fixed | Kani proves them for every input (`crates/swap-proofs`, §17.5): at most one of claim and refund, and no secret signed into a window that can close before the transaction lands. The proofs run in CI |

## Protocol (PRO)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| PRO-1 | Critical | Alice re-creates a closed escrow and steals the XMR of a Bob who has not swept back | Fixed | Closed record (I9) |
| PRO-2 | High | Alice records `Aborted` while her SOL is in the escrow or still landing | Fixed | Resets only on provable non-landing, from finality and full-history status (S4, R3) |
| PRO-3 | High | A seed-restored Bob cannot recover XMR from a refunded, closed escrow | Fixed | The closed record keeps the secret (R7) |
| PRO-4 | High | Secret-bearing transactions have no hard bound on when they can land | Fixed | S2 on every attempt, live-cluster check, recent blockhash only (S1, S2, S6) |
| PRO-5 | High | One RPC and one Monero node, possibly the maker's, decide everything | Fixed | Monero locks attested and decoded locally (L6); Solana state agreed by a majority (S8) |
| PRO-6 | High | `N` not scaled by value: a reorg deeper than 10 blocks lets maker-Bob double-spend | Fixed | Value-scaled floor enforced by both parties; reorg alert raises Alice's requirement (§9, T7) |
| PRO-7 | Medium | Maker-as-Bob holds a free option until `t1` | Fixed | `ready` moves `t1` forward (§6.3, T17) |
| PRO-8 | Medium | In sells the maker locks first, so a taker ties up its liquidity for free | Fixed | Upfront XMR fee, 10 blocks deep before the maker locks (§8.1, T18) |
| PRO-9 | Medium | The taker never bounds the gas fee; a maker withholds `ready` and keeps it | Fixed | The taker bounds the upfront fee; the top-up is paid with `lock`, so withholding `ready` gains nothing (T27) |
| PRO-10 | Medium | Reconciling an interrupted XMR send locks twice or records `Aborted` | Fixed | Two-phase send: persist the signed transaction, then relay (R2) |
| PRO-11 | Medium | A dust payment from a thief blocks `Defrauded` and the fraud proof | Fixed | Verdict before any sweep; dust is never swept (A11, W3) |
| PRO-12 | Medium | `ready` not written ahead; A3 and A4 overlap | Fixed | Write-ahead and S5 fencing |
| PRO-13 | Medium | Honest Bob claims at `t0` against a lock with 0 confirmations | Fixed | Without `ready`, Bob claims only at `N` confirmations (B6) |
| PRO-14 | Medium | Recovery fails above 5 000 transactions; spam blocks the history lookup | Fixed | Partial results; closed record; reveal search bounded by the recorded time (T19) |
| PRO-15 | Low | Irreversible actions use a clock read before slow Monero calls | Fixed | Clock re-read before relaying the XMR lock; landing from signature status |
| PRO-16 | Low | A restored Alice loses the M7 commitment and skips the gas fee check | Partly fixed | The fee is settled before the lock, so nothing is left to check. Without M7, a restored Alice still cannot write a fraud proof |
| PRO-17 | Info | L2 inert with wallet2; spec and code disagreements | Partly fixed | B6, L6 and §9 now in spec and code; T18 now rests on the upfront fee |
| PRO-18 | Low | A seed-restored Alice never sends `ready`, so Bob waits until `t0` (found by the end-to-end runs) | Fixed | The top-up is paid with `lock`, so a restored Alice has nothing to check and sends `ready` |
| PRO-19 | Low | A gas top-up could not pay one `claim` and one `settle` at the client's highest priority fees: 109 120 lamports above rent against up to 110 000, so under congestion a seller that started with no SOL could not settle by itself until fees fell (final pass) | Fixed | `settle` and `close` bid at most 10 000 lamports of priority fee (S7); a test checks that the top-up covers rent plus one `claim` and one `settle` at the caps |
| PRO-20 | Info | The specification said native `settle` pays the whole balance; the program pays exactly `amount`, and donated lamports reach the depositor at `close` (external read-through) | Fixed | Specification aligned with the program (§6.2, I6): only a token vault must be emptied to be closed |
| PRO-21 | High | A wallet user who buys XMR and does not come back before `t0` loses the SOL to a maker that never locked XMR. Documented until now as a liveness requirement, with a 12 h window and a fraud proof as the only answer | Fixed | Purchases carry `ready_required`: the program refuses every claim without the buyer's `ready` (§6.3). The taker refuses a quote without it, and a seller refuses one with it. Proven with Kani; a thief never succeeds in the simulation, however long the buyer is away |
| PRO-22 | Medium | With `ready_required`, a buyer who never returns leaves the maker's XMR locked with no time limit | Accepted | The other side of PRO-21: one of the two must bear an absence, and a server can plan for it. The buyer's SOL is locked as long (T28) |
| PRO-23 | Medium | An XMR lock whose relay was interrupted was relayed again after any delay. Sent after `D_lock`, it waits for the refund of an Alice who may be away | Fixed | After the deadline Bob only looks for the transaction, and never relays it (B4′) |
| PRO-24 | High | A Monero node that answers the relay with an error may still broadcast the lock. Bob looked three times, recorded `Aborted` and stopped watching, so nothing would recover his XMR (found while re-reading the driver) | Fixed | He keeps looking, in his wallet, at the joint address and at every attester node, until 30 min after Alice's refund (T29). The simulation covers hidden, refused and interrupted relays, and fails with the old rule |
| PRO-25 | Low | A seed-restored Alice did not know that the lost device had just signed a `ready` or a `refund`, and could sign the opposite while it was landing | Fixed | She counts both as signed at the time of the restore, and waits one landing window (S5) |
| PRO-26 | Info | The upfront fee is final after 1 confirmation when the seller's wallet allows it | Accepted | A reversed fee costs the maker two transaction fees, a rent of about 0.0005 SOL and the gas top-up, never the swap. Makers can require up to 10 (§8.1) |
| PRO-27 | Medium | A maker could lock while the change of the seller's fee was still locked, so that the seller could not send the XMR and lost the fee | Fixed | The number of confirmations is a term. The seller signs the lock and sets its outputs aside before paying for fewer than 10, and refuses a quote below what its wallet needs (B0) |
| PRO-28 | Medium | A payment made from the joint output could be reported as failed and confirm later, so the user might pay twice; and a crash right after the agreement forgot it | Fixed | The payment is saved with the swap, before any funds move. Once signed, the client says to wait until the swap ends, and corrects itself if the payment confirms (W6, W7). Tested against a real wallet-rpc, and by killing the client at every step |

## Cryptography (CRY)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| CRY-1 | High | A fake escrow with a copied memo tricks a seed-restored Bob | Fixed | Memo bound to every escrow field (§14.2) |
| CRY-2 | Medium | View shares travel in plaintext; setup not fully authenticated | Fixed | Noise NX channel whose static key the pinned identity signs; forward secrecy; frames authenticated before parsing (§5.2) |
| CRY-3 | Low | The memo key ignores the role | Fixed | Role and swap id in the key derivation |
| CRY-4 | Low | Fraud verdict counts the first-seen duplicate one-time key | Fixed | A duplicated key counts once, at its largest amount, in any listing order |
| CRY-5 | Low | Schnorr nonce purely random | Fixed | Hedged nonce from the secret, the statement and fresh randomness (§3.4) |
| CRY-6 | Low | Non-strict signature verification; mixed-order keys | Fixed | `verify_strict` on every maker signature, torsion-free identity keys, one domain per message type (§5.1) |
| CRY-7 | Low | Secret hygiene outside the core | Fixed | Data directory 0700 and private proof files. Each joint wallet file has its own password, derived from the client's secret share, which the counterparty never learns. Wallet-rpc cannot delete files, so the operator deletes them after a swap (README) |
| CRY-8 | Info | Minor items | Fixed | Key proofs need a canonical `R`. Monero addresses are parsed as strictly as Monero does: no overlong varints, only canonical keys. A token with a zero mint or program is refused, so the terms encoding is injective. `ScalarDerive` is now HMAC-SHA512 keyed by `M`. The Python verifier hard-codes the spec's domain tags, refuses negative zero and checks 12 negative vectors |

## Reference client (CLI)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| CLI-1 | Critical | One Monero node confirms the XMR lock | Fixed | L6 attestation |
| CLI-2 | High | One Solana RPC trusted for every read | Fixed | S8 majority reads, `minContextSlot` |
| CLI-3 | High | Bob sends the XMR lock twice after a crash | Fixed | Two-phase send (R2) |
| CLI-4 | High | `resume` drives swaps one by one and stops at the first error | Fixed | Every swap driven concurrently |
| CLI-5 | High | Lock bookkeeping records `Aborted` while the lock lands | Fixed | See PRO-2 |
| CLI-6 | High | Any Monero problem blocks Solana safety actions | Fixed | R8 |
| CLI-7 | High | A persistence error stops a driver for good | Fixed | R10 |
| CLI-8 | High | Two processes can drive one data directory | Fixed | Exclusive lock (R9) |
| CLI-9 | Medium | No priority fees; retries skip S2 | Fixed | S7, S2 per attempt |
| CLI-10 | Medium | `ready` not persisted before sending | Fixed | Write-ahead |
| CLI-11 | Medium | Plaintext wire protocol | Fixed | See CRY-2 |
| CLI-12 | Medium | Negotiation endpoint easy to exhaust | Fixed | Atomic fund reservation (§8.5); per-peer concurrency and rate limits (IPv4 address or IPv6 /64); a 15-second first message, a 5-minute negotiation deadline, and timed writes. Fee subaddresses are created per quote, so their rate is bounded by the per-peer limit |
| CLI-13 | Medium | Internal errors, including RPC URLs with keys, sent to takers | Fixed | Takers get only refusal reasons about their request; anything else is a generic failure, with details kept in the maker's log |
| CLI-14 | Medium | Value-scaled confirmations not enforced | Fixed | See PRO-6 |
| CLI-15 | Medium | History lookups not spam-resistant | Fixed | See PRO-14 |
| CLI-16 | Medium | Maker key management | Partly fixed | Digest login for wallet-rpc `--rpc-login`, tested against a real wallet-rpc. A wallet-rpc on another host is refused unless reached over https; mainnet refuses a maker whose wallet-rpc has no login, and a keypair file others can read. The Solana key can live in a signer process of another Unix user, which signs only the steps of a swap, up to an amount per swap and per hour. Open: HSM or KMS signing, and the Monero spend key, which stays on the machine |
| CLI-17 | Low | Smaller hardening items | Fixed | A missing, frozen or foreign token vault counts as unfunded. The decision tables refuse implausible times, and RPC arithmetic saturates. The maker binds before resuming and survives `accept` errors. Sweeps pay a fresh subaddress per swap. The proof file is private and written atomically. Transfers use wallet2's automatic priority, which rises under backlog. Bob's guard counts any valid output to the joint address: whoever sent it, Alice can sweep it |
| CLI-18 | Low | The maker's default `--min-xmr` (0.001) was below the smallest sale its default upfront fee allows (0.01, from the 2 % bound), so smaller sales were refused with a reason about the fee (final pass) | Fixed | Default 0.01. The maker refuses to start when no sale could meet the bound, and warns when its minimum is below it |
| CLI-19 | Info | Release hygiene (final pass): the client's copies of the program's bounds were not tied to the program by a test; `scripts/testnet.sh` needed the deployer's program keypair; unused constants and dependency; a misplaced doc comment | Fixed | Layout test compares every shared bound; the script uses the deployed program id; dead code removed |
| CLI-20 | Low | With `--proxy`, requests to endpoints on the same machine also went to the proxy. Tor refuses private addresses, so a party running its own node could not swap over Tor (found while testing over Tor) | Fixed | Endpoints on this machine are reached directly by the Solana client, the attester client and the dialler; tests cover both paths |
| CLI-21 | Medium | The driver never recognised a conflicting XMR lock: `monero-wallet-rpc` reports every refused transaction as "Failed to commit tx.". It relayed a transaction that could never be mined until the deadline, and the swap was lost (found with a real wallet-rpc) | Fixed | The wallet is asked whether the inputs are spent. Covered by a test against a real wallet-rpc. Since CLI-26 no other lock is signed then |
| CLI-22 | Low | Two swaps of one wallet could pick the same outputs before either spent them, and one of the two locks then failed | Fixed | Choosing outputs, and spending them or setting them aside, is one exclusive step (R2) |
| CLI-23 | High | One lying Solana RPC could stop a client, however many others agreed. It only had to answer with a clock far outside any real time: comparing it with the others overflowed, and the driver ended each time it looked. Kept up until `t0`, the seller of SOL could not refund, and a counterparty that had sent no XMR could claim | Fixed | Clock readings are compared without overflow. Times no cluster can have reached are refused where they are read: the clock, the escrow, its closing record and `lock` instructions. `tests/liars.rs` runs three endpoints over HTTP, the first of them lying (S8) |
| CLI-24 | High | The same from one Monero attester: block heights at the two ends of the range made the reorg check overflow, and an answer without end filled the memory. L6 lets a lying node delay a swap, never stop the client | Fixed | Heights outside the range asked for are dropped, and an answer is read up to 8 MiB. The library that talks to Solana sets no limit of its own: each of its reads ends after 10 s |
| CLI-25 | Medium | `recover` took the content of an open swap from the first endpoint that named it. A lying one could show our swap with a memo that does not open, and the honest copies were then dropped as duplicates: the swap looked like somebody else's. With false times, it was rebuilt with the wrong terms | Fixed | Any endpoint can name a swap, and an agreed read says what is in it. If that read fails, `recover` says so and asks to be run again. Only escrows with our own key are read, since anyone can create others that name our address |
| CLI-26 | High | When the wallet said that another transaction had spent the inputs of the XMR lock, the driver signed a second lock from other outputs. That rested on the word of the wallet's node, which for many users is somebody else's. A node working with the buyer could hold the first lock back and then send both. The buyer would claim twice the XMR. The upfront fee had the same flaw, and could also be signed again if the clock stepped back over its deadline | Fixed | A swap signs one lock and one upfront fee, ever (R2, T32). After a refund, the independent nodes must agree that the lock never went out. Reproduced against the previous client with a node that hides the lock (`scripts/maker-e2e.py cheats`) |
| CLI-27 | Low | A seller did not check `lock_window`. A maker could leave 5 minutes instead of 20 to send the XMR, and keep the upfront fee of whoever did not make it | Fixed | A quote with less than 20 minutes is refused before any fee is paid |
| CLI-28 | Medium | Relaying a transaction again after it was mined (after a restart, on a retry, or a seller's fee that the maker had sent) made `monero-wallet-rpc` list it as pending a second time. That copy never confirms: a few refreshes later the wallet marks it failed and counts the spent inputs as funds again. A maker would then quote and reserve XMR that is not there, and the buyer whose lock it could not fund would wait for `t0` to refund; a user's wallet showed a balance it does not have. Found by the crash battery | Fixed | A transaction the wallet lists as mined or pending is never relayed again (R2). A block that lands between that check and the relay still leaves a copy; the client then logs it, and `rescan_spent` corrects the balance. Reproduced and tested against a real `monero-wallet-rpc` (`a_mined_transaction_is_never_relayed_again`) |
| CLI-29 | Low | A taker that named one maker (`--maker`) connected first and only then asked its wallet and Solana what to request. A maker waits 15 s for the quote request, and a wallet on a remote node (a phone's, or the public stagenet node) can take longer to refresh and build the test transfer that coin control needs: the maker closed the connection every time, so that such a taker could never trade with it. Found on devnet and stagenet | Fixed | The taker asks everything before it connects, as it already did with a list of makers. `maker-e2e.py cheats slow`: a seller whose wallet answers 20 s late is served |
| CLI-30 | Low | A buyer asked its Monero node for the height between M2 and M3, and its driver asked it twice more before handing in its signed lock (M8): once to observe and once for the fork guard, each with up to 90 s to answer. The lock must reach the maker within two minutes of M2, when the quote expires. With a slow remote node, a phone's or the public stagenet node, every purchase ended `Aborted`: nothing was lost, but such a buyer could not buy. Found on devnet and stagenet | Fixed | From M1 to M8 the buyer asks Monero nothing: it reads the height before connecting, and again at M3 only if the quote's restore height is past it; the decision to lock does not rest on Monero, and the fork guard uses that height plus one block more than the time since allows (C4). `maker-e2e.py cheats slow`: a buyer whose wallet answers every call 45 s late buys |

## Autonomous maker (MKR)

Found while building and testing the maker that sets its own prices
([MAKER.md](MAKER.md)).

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| MKR-1 | High | A maker that prices itself loses money to a wrong price: a broken or compromised source, an outage, a flash crash | Partly fixed | Median of at least two fresh sources that agree; one that disagrees is left out; a fast move stops quoting; limits per hour and on open swaps bound the loss. Open by nature: a wrong price that most sources share, moving slower than the limit. `min_price` and `max_price` bound it |
| MKR-2 | Medium | Two buyers could be promised the same XMR output. The second one locked its SOL for an XMR lock that the maker could not send, and had to refund | Fixed | The maker signs its XMR lock and sets its outputs aside before it sends its keys (C4) |
| MKR-3 | Medium | Pricing a quote held the lock that swaps in progress need to record a step: a wallet that did not answer stopped them too | Fixed | Swaps in progress never wait for a quote |
| MKR-4 | Medium | A panic in one task poisoned the locks it held, and stopped every swap of the maker | Fixed | The state behind each lock is valid at every moment, and is used on |
| MKR-5 | Medium | After a panic, a swap had no driver until the next restart, and could miss a deadline | Fixed | The health check looks for swaps without a driver and starts one |
| MKR-6 | Medium | The end of the health or price task ended the process, with swaps in progress | Fixed | The first starts again. Without the second the maker stops quoting, and finishes its swaps |
| MKR-7 | Medium | If the health check hung on a wallet, no breaker could trip | Fixed | No quotes when the last check is older than 5 minutes; every call has a time limit |
| MKR-8 | Medium | After the machine had slept, a price from before looked fresh: the clock that measured its age had stood still | Fixed | Its age is the larger of two clocks |
| MKR-9 | Medium | Two internal locks were taken in different orders, so that a cold sweep and a swap could wait for each other for ever | Fixed | One order everywhere |
| MKR-10 | Medium | With a second wallet-rpc for the joint wallets, the sweep was built in the maker's own wallet. The check of W4 discarded it every time, so nothing was lost, but the XMR stayed in the joint wallet | Fixed | Every step on a joint wallet goes through one place. A test runs them against two wallet-rpcs, and an alert watches for swaps that do not end |
| MKR-11 | Low | An absurd amount in a hostile maker's descriptor overflowed the comparison of offers | Fixed | Saturating arithmetic |
| MKR-12 | Low | Amounts of XMR with a sign inside were accepted and misread (`1.+5`) | Fixed | Digits only |
| MKR-13 | Low | The signer counts what it signed per hour in memory, so restarting it resets the count | Accepted | Its user must not be the maker's, who then cannot restart it. Documented in MAKER.md |
| MKR-14 | Low | Two alerting rules were broken: one made Prometheus refuse the whole file, and the one for a swap that ended `defrauded` could never fire for the first such swap | Fixed | Every rule is now tested: it fires on its condition, and a healthy maker fires none (`scripts/maker-alerts-test.yml`) |
| MKR-15 | Medium | The signer had one hourly budget for fees. A run of new locks could use it up, and the signer would then refuse a claim or a refund of a swap in progress | Fixed | New locks stop at the budget; the steps of swaps in progress have as much again |
| MKR-16 | Low | Every price asked for a sale created a subaddress in the maker's wallet. Behind Tor, without limits per peer, anyone could grow that wallet without end | Fixed | The address of a quote goes into the next one unless a Monero node took a fee paid to it: an agreement alone, or a forged fee, no longer uses one up. One that may have been paid is never used again (RACE-15) |
| MKR-17 | Low | A maker could sign a descriptor with times so far apart that checking them overflowed. The CLI only left that maker out, but a wallet built to abort on a panic would crash whenever it asked the makers on its list | Fixed | Saturating arithmetic; test with the extreme values |
| MKR-18 | Medium | Agreeing to a purchase cost nothing and made the maker sign and freeze its XMR for about 4 minutes. With one output, as by default, one false agreement for 0.01 XMR every 4 minutes stopped all purchases. Limits per address did not help, least of all behind Tor. An unanswered quote reserved funds for up to 5 minutes as well | Fixed | Nothing is reserved until the buyer hands in its signed `lock`, which the maker checks, simulates and sends itself (C4, T33). Reproduced against the previous maker; tested with buyers that vanish and with one that moves its SOL away (`scripts/maker-e2e.py cheats`) |
| MKR-19 | Medium | The same for sales: a quote reserved the maker's SOL, and an agreement kept it until 3 minutes after the quote expired, about 10 minutes in all. A seller who never paid the upfront fee could hold up the maker's SOL for free, again and again | Fixed | The seller hands in the signed fee, and the maker checks it, reserves, and sends it itself (C5, T33). Transactions that only a node can tell are invalid go in turn. Reproduced against the previous maker; tested with sellers that vanish and with one that double-spends the fee (`scripts/maker-e2e.py cheats`), and with a forged signature against a real `monerod` |
| MKR-20 | Low | A maker's book read every swap in its data directory, also those it had taken from other makers. When one of those ended refunded, the book took the other maker for a taker that had walked away, and refused that address for a day; it also counted those swaps against that address's limits. Only a data directory used both to make and to take had them. Found over Tor, on devnet and stagenet | Fixed | A swap holding the other maker's lock commitment or signed terms has no taker of ours and blames nobody; its amounts still count toward the caps. Unit test `a_swap_taken_from_another_maker_blames_nobody` |

## Races and unplanned scenarios (RACE)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| RACE-1 | Critical | Concurrent quotes drain the maker; the taker claims at `t0` | Fixed | Atomic reservation ledger (§8.5, T24) |
| RACE-2 | Critical | Two drivers on one swap | Fixed | Data-directory lock and in-process registry (R9) |
| RACE-3 | High | Re-lock after `close` | Fixed | I9 and escrow identity check |
| RACE-4 | High | Bob's recovery clears the write-ahead marker and sends again | Fixed | Two-phase send |
| RACE-5 | High | Re-signing without S2; landing bounded in blocks only | Fixed | S2 per attempt, S6 |
| RACE-6 | High | Write-ahead record erased on any non-success | Fixed | See PRO-2 |
| RACE-7 | High | A Monero failure blocks every Solana action; no timeouts | Fixed | R8, timeouts on every Monero call |
| RACE-8 | Medium | Shared wallet-rpc not fenced for irreversible calls | Fixed | Fenced two-phase sweep (W4); verification uses its own instance |
| RACE-9 | Medium | A sweep is final when relayed, not when confirmed | Fixed | W1, W2; makers re-check `Defrauded` swaps |
| RACE-10 | Medium | A persistence failure abandons the swap | Fixed | R10 |
| RACE-11 | Medium | The maker over-commits its XMR | Fixed | XMR reserved against the unlocked balance |
| RACE-12 | Medium | Single primary RPC; no priority fees; unbounded submit loop | Fixed | Majority reads (S8), priority fees (S7), a 5-minute bound on the landing monitor, and expiry agreed by a majority (S4) |
| RACE-13 | Low | Negotiation-level denial of service | Fixed | See CLI-12. Behind Tor, the onion service's DoS defences and proof of work take the per-peer role |
| RACE-14 | Low | Key setup persisted only after M6/M7 are sent | Fixed | Each side saves before the message that lets the other commit; a maker acting as Alice signs an M7 acknowledgement, and Bob sends the fee himself only after verifying it (§5.1). Since MKR-19 the maker sends it too, after saving the swap |
| RACE-15 | Low | Gas-fee subaddress reuse | Fixed | The wallet is stored before a fee subaddress is handed out, and a subaddress already on record is refused |
| RACE-16 | Low | A dropped XMR lock makes Bob's sweep-back retry forever | Fixed | Bob's wallet reports the lock as failed; nothing to sweep back (B9) |
| RACE-17 | Info | Unplanned external events | Fixed | Immutability check and fork guard on resume. `xmr-sol-swap settle-to` lets the beneficiary pay a token escrow to another account of the mint. It runs alongside the driver, which then closes the escrow |

## Privacy (PRIV)

| ID | Severity | Finding | Status | Resolution |
|---|---|---|---|---|
| PRIV-1 | High | Negotiation in plaintext, including view shares | Fixed | Noise channel with an anonymous taker, the maker's static key encrypted, and padded message sizes (§5.2) |
| PRIV-2 | High | Timing links both legs from public data | Partly fixed | With `--privacy private`, delays before every Monero transaction and every action that points at one, unpredictable and stable across restarts, capped so they never cost liveness (§12.1). The signal shrinks from one block to a few; FCMP++ removes the rest of its value. The default is `fast`, without delays: product decision, since they make a swap 5 to 15 minutes longer. The user chooses per swap |
| PRIV-3 | High | The seller's lock transaction is fingerprinted (three outputs) | Fixed | The upfront fee is a transaction of its own; the lock has the amount and change only |
| PRIV-4 | Medium | The central maker can trace funds across swaps (shared view key) | Accepted | Inherent before FCMP++; documented |
| PRIV-5 | Medium | One public Solana address per user | Accepted | Product decision: each user swaps with the Solana address they choose. Separating swaps is their choice. The client takes any keypair, including one with no SOL, since the maker's gas top-up pays the claim |
| PRIV-6 | Medium | RPC and node operators see everything | Fixed | `--proxy socks5h://…` routes every Solana RPC, attester node and maker connection through Tor, with no DNS leaks and onion makers supported. Endpoints on this machine are reached directly (CLI-20). Providers still see the queries, not who makes them; own nodes hide both |
| PRIV-7 | Medium | Maker logs and data retention | Fixed | Takers logged by a per-run pseudonym, a keyed hash of their address; addresses only on request. Swap ids are never logged with Monero addresses at `info`. Retention documented: what is kept and why (README) |
| PRIV-8 | Medium | On-chain memos are a permanent archive under one secret | Fixed | `M` must derive from the Monero wallet's private spend key (§14.1), never from a Solana seed. Opening the memos then takes the Monero wallet itself, which already shows its history. The client derives its data directory from the wallet and refuses a mismatch. Seed-only recovery is kept, and tested end to end after deleting the whole data directory |
| PRIV-9 | Low | Quote requests reveal identity and intent | Fixed | M1 and M2 name no taker: the Solana address first appears in M3, at commitment. Over the anonymous Noise channel, a quote reveals only direction and amount (§5.1) |
| PRIV-10 | Low | The XMR amount can be recovered from public data | Accepted | Inherent to the swap |
| PRIV-11 | Low | A fraud proof after a partial delivery exposes Alice's sweep | Fixed | The proof stays private (0600). Writing it prints a warning to churn or wait before sharing (§15.2) |
| PRIV-12 | Low | Wallet hygiene in the reference client | Fixed | Each transfer spends from one subaddress; a swap is refused rather than merging subaddresses. Each swap is swept to its own fresh subaddress, saved before the sweep. Transfers use the wallet's automatic fee priority |
| PRIV-13 | Low | The maker echoes internal errors to peers | Fixed | See CLI-13 |
| PRIV-14 | Low | `--pay-to` did not say that the maker can tell which transaction made the payment, since it knows the joint output | Accepted | Inherent to spending the output at once. It learns neither the amount nor the destination. The help, CLI.md and W5 now say so; without the option there is one more transaction in between |
| PRIV-15 | Low | The documentation said to start `monero-wallet-rpc` with `--proxy` to reach its node through Tor. With a clearnet node it then refuses to open any wallet, so a user who followed it could swap only by dropping Tor for the wallet's traffic. Found by the first end-to-end run over Tor | Fixed | CLI.md, MAKER.md, TESTNET.md and `testnet.sh`: an onion node, or a clearnet node that serves SSL with `--daemon-ssl-allow-any-cert`. The certificate is not checked, but the client trusts no node anyway |
