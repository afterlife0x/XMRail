# Security policy

## Status

This software is **experimental** and has **not had an external audit**. Version 0.1.0
is published for review and testing on test networks: a local validator with Monero
regtest, and Solana devnet with Monero stagenet. Until an independent audit is complete
and its report is published, do not use it on mainnet or with funds you cannot afford
to lose.

The escrow program deployed on devnet for testing can still be upgraded by its
deployer. A mainnet deployment must be a verifiable build with no upgrade authority
(§6.8 of the specification); the client refuses anything else on mainnet unless told
otherwise.

| Component | Audit |
|---|---|
| `xmr-sol-escrow` (Solana program) | not yet audited |
| `swap-core`, `swap-solana`, `swap-monero`, `swap-cli` | not yet audited |
| Protocol specification (`docs/PROTOCOL.md`) | not yet externally reviewed |

An internal pre-audit review is recorded in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md): every finding, its severity and its
status.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **"Report a vulnerability"**
feature (Security tab → Advisories) on this repository. Do not open a public issue for a
suspected vulnerability.

Include a description, the affected component and version or commit, and steps to
reproduce. We aim to acknowledge reports within 72 hours and to agree on a disclosure
timeline with the reporter. Coordinated disclosure is the default: we publish an
advisory after a fix is available.

The program embeds a `security.txt` (via `solana-security-txt`) pointing to this policy.

## Scope

In scope:

- Loss or theft of escrowed SOL or SPL tokens, or of XMR locked to a joint address.
- Any way for a counterparty or a third party to break atomicity: obtaining both the
  asset and the XMR, or causing a party that follows the protocol to lose funds.
- Secret leakage: key shares, view keys, the master secret, or memo plaintexts.
- Bypassing on-chain validation: point or scalar checks, admissibility windows, the
  Token-2022 extension allowlist, or close and settle rules.
- Denial of service that prevents an honest party from refunding or claiming within its
  window.

Out of scope:

- Attacks requiring control of the user's device or keys.
- Monero or Solana consensus failures beyond the reorg depths assumed in the
  specification (§9, §10).
- Price risk: the free option inherent to atomic swaps (§10 of the specification)
  is a documented economic property, not a vulnerability.

## Security model in brief

The threat model, attack list (T1–T33), invariants (I1–I9) and liveness assumptions are
in `docs/PROTOCOL.md` §6.7, §10 and §11. Key points:

- **Liveness.** A wallet user who buys XMR cannot be robbed while away: the maker can
  claim only after that user's `ready` (§6.3). A maker that sells SOL must be online in
  the windows of §11, like each party of any HTLC-style swap: absent past its deadline,
  it can lose funds to a dishonest counterparty.
- **A maker that sells XMR can have it frozen.** A buyer who locks SOL and never comes
  back leaves the maker's XMR locked for as long as the SOL (T28). The maker caps that
  exposure, and refuses purchases when it is full.
- **Monero reorgs.** Both parties enforce a value-scaled floor for the confirmation
  depth: 10 up to 1 XMR, 30 above 25 XMR (§9). After a recent deep reorg, Alice waits for
  twice its depth before `ready`.
- **Sweeps are final only when buried.** A sweep counts once it is 10 blocks deep and
  nothing worth sweeping is left. Dust never stalls a swap or hides a fraud (§7.2).
- **Failed Solana transactions are public.** Secret-bearing transactions follow
  submission rules S1–S8: recent blockhash only, deadlines checked on every attempt,
  multiple paths, finalized commitment, a live cluster, priority fees, and state agreed
  by a majority of independent RPCs.
- **Monero nodes are not trusted.** A counterparty's XMR lock counts only once every
  configured attester node serves it from the same block and the client has decoded it
  itself (L6). On mainnet the client refuses to run without an attester unless the
  operator opts in.
- **Upfront fee.** A user selling XMR pays the maker a small fee before the maker
  locks (T18). A maker that takes it and never locks keeps it (T27): the user's loss is
  bounded by the fee and its own limit, and it keeps signed evidence.
- **Makers never over-commit.** Concurrent negotiations reserve funds atomically against
  everything the maker's swaps may still spend (§8.5).
- **Timing privacy.** A public escrow event tells roughly when a Monero transaction was
  sent. By default it hides among those of one block. With `--privacy private`, delays
  spread it over several blocks (§12.1).
- **A maker's keys are hot.** Whoever takes over the machine of a maker can take its XMR,
  and can lock its SOL in swaps of their own. A separate signer bounds the second, and
  `risk` and `[cold]` settings bound how much is there to lose (docs/MAKER.md).
- **Negotiation cannot be pinned.** Each negotiation has hard deadlines and per-peer
  limits, so one peer cannot hold every slot or every fund reservation. Each side saves
  a swap before the message that lets the other commit (§5.1). Takers see refusal
  reasons only, never internal errors.
- **Immutability.** The program has no admin. The upgrade authority is to be revoked
  after the audit. Clients check the upgrade authority, and the executable hash when
  pinned, before committing funds (§6.8).
