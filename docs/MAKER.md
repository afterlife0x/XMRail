# Running a maker

A maker is an always-online server that quotes prices and runs swaps against takers by
itself, and earns the difference between its prices and the market's. It never holds
anyone else's funds: in every swap it locks its own SOL or XMR, and either completes the
exchange or gets its asset back.

This guide is for people who want to run one. Read [CLI.md](CLI.md) first for the
commands and options.

> [!WARNING]
> The software is experimental and has not had an external audit. Run makers on test
> networks only. See [SECURITY.md](../SECURITY.md).

## Contents

- [What a maker does](#what-a-maker-does)
- [Requirements](#requirements)
- [Setup](#setup)
- [The configuration file](#the-configuration-file)
- [Prices](#prices)
- [Spread](#spread)
- [Inventory](#inventory)
- [Limits on risk](#limits-on-risk)
- [When it stops quoting](#when-it-stops-quoting)
- [Operating it](#operating-it)
- [Being found](#being-found)
- [Network exposure](#network-exposure)
- [Running as a service](#running-as-a-service)
- [Keys and hot funds](#keys-and-hot-funds)
- [Monitoring](#monitoring)
- [Records](#records)
- [Restarts, upgrades and failover](#restarts-upgrades-and-failover)
- [Current limitations](#current-limitations)

## What a maker does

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

Each quote comes out of this pipeline: [Prices](#prices), [Spread](#spread),
[Inventory](#inventory), [Limits on risk](#limits-on-risk) and
[When it stops quoting](#when-it-stops-quoting) describe each stage. For each taker:

1. It accepts a connection over an encrypted channel (Noise `NX`), authenticated by
   its identity.
2. It prices the swap from the market, its inventory and the risk it takes, and signs
   the quote. The taker does not reveal its Solana address until it accepts.
3. It reserves the funds the swap may need, counting everything its open swaps may still
   spend, and never promises the same funds twice. It does so once it holds something
   that costs the taker money, and sends that itself: a buyer's signed lock of the SOL, or
   the signed transaction with a seller's upfront fee. Asking for prices, or agreeing and
   leaving, holds up none of your funds.
4. It runs the swap to the end. Every step is written to disk before it is taken, so a
   crash or a restart picks up where it stopped.

When the taker **sells XMR**, the maker is Alice and locks SOL first. To keep that
from being abused, the taker first pays a small fee in XMR (`--upfront-fee`). The maker
locks only once that fee is confirmed: 1 block deep, or 10 when the taker's wallet
cannot fund its XMR lock while the fee's change is locked. A taker that then disappears has paid
for the maker's wasted lock. The maker refunds itself after the deadlines and keeps the
fee.

When the taker **buys XMR**, the maker is Bob. The taker locks SOL first and the maker
locks XMR after it. The maker can claim only once the taker confirms the XMR with
`ready`. A taker that does not confirm in time refunds its SOL, and the maker then takes
its XMR back. **Until the taker does one or the other, the maker's XMR stays locked, with
no time limit.** The taker's SOL stays locked just as long. This is what protects a buyer
whose phone is off, and it is the maker's main risk when it sells XMR.

A maker selling XMR signs the exact Monero address it must fund before the taker locks
anything. If it claimed without funding it, the taker would hold a fraud proof that
anyone can verify. An honest maker cannot be framed.

## Requirements

| Component | Notes |
|---|---|
| A host that stays online | Deadlines are in hours, but a maker that goes offline mid-swap can lose funds once its own deadline passes. |
| `monerod` | Your own node, synced. It is used for the wallet and as one of the attesters. |
| A dedicated `monero-wallet-rpc` | Bound to `127.0.0.1`, started with `--rpc-login`, used by nothing else. |
| A second Monero node | An independent attester (`--monero-attest-node`). A counterparty's lock counts only once every attester serves it from the same block. To buy XMR a maker needs at least one: it sends the sellers' upfront fees through it. |
| Three or more Solana RPC endpoints | From independent providers. Escrow state and the clock count only when a majority agrees. One of them should keep full history, for recovery and fraud proofs. |
| A Solana keypair | Holds the SOL float and receives SOL proceeds. |
| Tor (optional) | To run as an onion service. |

## Setup

```sh
# 1. Wallet RPC, dedicated to the maker
monero-wallet-rpc --wallet-dir /var/lib/xss/wallets \
  --rpc-bind-ip 127.0.0.1 --rpc-bind-port 18083 --rpc-login maker:CHANGE-ME \
  --daemon-address 127.0.0.1:18081 --non-interactive

# 2. Data directory, derived from the Monero wallet
export XSS_WALLET_RPC_LOGIN=maker:CHANGE-ME
xmr-sol-swap --data-dir /var/lib/xss/data init --wallet-name maker

# 3. The identity to publish next to your address
xmr-sol-swap --data-dir /var/lib/xss/data identity

# 4. Run it
xmr-sol-swap --data-dir /var/lib/xss/data maker --config /etc/xss/maker.toml
```

The identity derives from the Monero wallet. Restoring the wallet from its seed, and
running `init` again, gives back the same identity and every swap.

**A second wallet-rpc.** One wallet-rpc holds one open wallet at a time, and every swap
has joint wallets of its own. A maker with several swaps at once works better with a
second instance for those: start another `monero-wallet-rpc` with its own `--wallet-dir`
and pass `--joint-wallet-rpc`. Do not add or remove it while swaps are open.

## The configuration file

[`maker.example.toml`](maker.example.toml) lists every setting with its default. A file
with nothing in it is valid, except on mainnet, where `risk.max_open_xmr` and
`risk.max_open_asset` must be set. An option on the command line wins over the file.

`maker-ctl reload`, or a SIGHUP, reads the file again. Everything is checked before
anything changes: a file with a mistake leaves the maker as it was. Quotes already
agreed keep their terms. `[feeds]`, `[cold]` and switching `[fixed]` on or off need a
restart.

## Prices

The maker asks several sources for XMR and SOL prices and takes the median.

| Setting | Default | Meaning |
|---|---|---|
| `feeds.sources` | Kraken, Bitfinex, CoinGecko | Add your own with `[[feeds.json]]`. |
| `feeds.max_age_secs` | 60 (180 for CoinGecko) | An older price does not count. |
| `price.min_sources` | 2 | Fewer usable ones: no quotes. Never below 2 on mainnet. |
| `price.max_divergence_bps` | 200 | A source further than this from the median is left out. |
| `price.jump_bps` | 500 in 60 s | A faster move stops quoting for `jump_cooldown_secs`. |
| `price.min_price`, `max_price` | none | Never quote outside. |

A price is a reference for your own quotes, nothing else: no swap in progress depends on
one. If every source is down the maker stops quoting and finishes its swaps.

The sources see your maker's address, or the proxy's with `--proxy`. Some exchanges
refuse Tor; name those in `feeds.direct` to reach them without the proxy.

`--price` (or `[fixed]`) replaces all this with a price that never moves. It is for test
networks, and refused on mainnet: anyone could trade against it once the market moved.

## Spread

```
spread = base + direction + size + option + skew      (min_spread ≤ spread ≤ max_spread)
```

| Part | Default | Why |
|---|---|---|
| `base_bps` | 50 | Your margin. |
| `direction_bps` | 0 | Different margins for buys and sales. |
| `size_tiers` | +15 above 1 XMR, +40 above 5 | Larger swaps cost more to replace. |
| `option_weight` | 0.5 | See below. |
| skew | −100 to +150 | Leans towards trades that refill the low side. |

Network costs (rent, transactions, the XMR transfer) are added on top.

**The option.** After the quote a taker can still walk away for a while, and will only
trade if the market did not move against it: a wallet user buying XMR has up to 3 hours
to say that the XMR arrived. That right is worth money, more the longer it lasts and the
more the price moves (`sigma_annual`). `option_weight` is the share that is charged:
most people are not playing that game. 0 gives it away, 1 charges it whole.

With the defaults and balanced stock, 1 XMR costs about 75 bps above the market to a
wallet user who buys, and pays about 95 bps below it to one who sells.

## Inventory

`inventory.target_xmr_share` says how much of your value to hold in XMR. Off target, the
skew makes the trades that bring you back cheaper and the others dearer. It follows what
you **own**, which only finished swaps change, so nobody can tilt the price by asking
for quotes. Each side also has a floor (`inventory.floor`, 15 % of its target): no quote
may take it below, counting what open swaps may still need.

**Outputs.** A Monero output can fund one swap, and its change is locked for about 20
minutes. With one big output the maker serves one buyer at a time. Set `float.outputs`
to the number of purchases to serve at once: while idle, the maker splits its XMR into
that many outputs of `float.output_xmr`. `maker-ctl split-outputs` does it now.

A maker spends from **one subaddress per transaction**: spending from several would show
on chain that they belong to the same wallet. Keep the XMR float in one subaddress.
Proceeds are swept to a fresh subaddress for each swap; moving them to the one you sell
from links those two, like any consolidation.

**Refilling.** The maker never trades on an exchange and never holds an exchange's keys.
When a side falls under `rebalance.trigger` of its target, it logs that, and runs
`rebalance.command` with the side (`xmr` or `asset`) and the amount missing. The program
gets no environment but `PATH`, and 30 seconds. Once funds are on their way, tell the
maker, so that its prices already count them:

```sh
xmr-sol-swap --data-dir /var/lib/xss/data maker-ctl incoming --xmr 5 --minutes 60
```

**Withdrawing.** Money that leaves the wallets and belongs to no swap looks like a theft,
and stops the maker. Let it send the excess itself, to the addresses in `[cold]`
(`maker-ctl sweep-cold` does it now). To withdraw by hand: `maker-ctl pause`, withdraw,
and `maker-ctl resume`.

## Limits on risk

| Setting | Default | Counts |
|---|---|---|
| `quotes.max_xmr` | 10 | One swap. The rest follows from it. |
| `risk.max_open_xmr` | 5 × | XMR in swaps that have not ended. |
| `risk.max_open_asset` | none; needed on mainnet | The same for SOL or the token. |
| `risk.max_open_ready_required_xmr` | 3 × | XMR that only the buyer can free. |
| `risk.max_frozen_xmr` | 2 × | XMR of buyers past their time to confirm. |
| `risk.max_open_fast_fee_xmr` | 2 × | Sales that rest on a fee 1 block deep. |
| `risk.max_new_xmr_per_hour` | 10 × | New swaps in the last hour, per direction. |
| `risk.max_new_swaps_per_hour` | 60 | The same, by number. |
| `risk.max_open_per_address` | 2 | Open swaps of one Solana address. |
| `risk.walkaway_cooldown_secs` | 86 400 | An address that left a swap waits this long. |

Why XMR can freeze: a buyer who neither confirms nor takes its SOL back leaves your XMR
locked, and its own SOL with it, for as long as it likes. It gains nothing, and nothing
is lost for good, but you cannot use that XMR. When the cap of such XMR is full, the
maker refuses purchases and goes on buying.

A taker that meets a limit is told only that the maker cannot serve it now.

**Confirmations.** `quotes.confirmations` (default 10) is a minimum. The protocol raises
it with the amount: 15 above 1 XMR, 20 above 5, 30 above 25. A deep Monero reorg after
`ready` would let a dishonest seller double-spend its lock, and an 18-block reorg
happened in 2025. When an attester has recently seen a reorg of depth `d ≥ 3`, the maker
waits for `max(N, 2d)` confirmations before `ready`.

**Upfront fee.** `quotes.upfront_fee` (default 0.0002 XMR) should cover what a lock that
is never used costs you: two Solana transactions, and capital locked for the swap's
lifetime. `quotes.upfront_fee_bps` adds a share of the amount. Takers refuse fees above
their own limit (0.005 XMR by default), and above 2 % of the swap.
`quotes.min_fee_confirmations` (default 1) is how deep the fee must be before you lock. A
fee reversed after that costs you only what the fee covers. Raise it if you grant large
gas top-ups.

The maker sends the fee of each seller through the first `--monero-attest-node` that
answers, so put your own `monerod` first. It must be in sync: a node that is behind
refuses valid transactions, and with them the sellers. With `quotes.upfront_fee = 0`
anyone can make you lock SOL for nothing.

**Gas top-ups.** A taker selling XMR may have no SOL at all. Up to
`quotes.max_gas_top_up` lamports go to it with the lock: 0.001 SOL, or about 0.003 for a
token it has no account for. It pays for them in XMR, at the market price, inside the
upfront fee.

**Timing.** The deadlines are not settings. They follow from the confirmations and from
which party is a wallet user. Run `cargo run -p swap-core --example profiles` to print
them.

**Screening.** Off by default. `screen.file` names a list of Solana addresses that the
maker does not serve: a first line `# YYYY-MM-DD`, then one address per line. The
address is known only once the taker accepts the quote, before anything is locked. Such a
list says nothing about Monero, and it is easy to evade: whether you need one is between
you and your lawyer.

## When it stops quoting

Breakers stop new quotes. Swaps in progress always go on.

| Breaker | Trips when | Clears |
|---|---|---|
| `balance` | More than 2 % of a side leaves, and no swap explains it | by you |
| `failed_actions` | 5 Solana transactions fail within 10 minutes | by you |
| `persistence` | The state of a swap could not be written | by you |
| `deadline` | A swap is close to a deadline and has not acted | by itself |
| `wallets` | Wallets, Solana RPCs or the signer do not answer | by itself |
| `attesters` | No independent Monero node answers (stops sales only) | by itself |
| `health` | The task that watches all this does not run | by itself |

Those that wait for you can be a theft or a bug. They survive a restart. Look into it,
then run `maker-ctl resume`.

## Operating it

`maker-ctl` talks to the maker that runs on the same data directory, through a socket
that only its user can open.

| Command | What it does |
|---|---|
| `status` | Prices, stock, exposure, breakers and swaps, as JSON, with the reasons for not quoting |
| `pause [buy-xmr\|sell-xmr]` | Stops quoting, one way or both, across restarts |
| `resume [buy-xmr\|sell-xmr]` | Undoes it; without a side it also clears the breakers |
| `drain [--exit]` | No new swaps; with `--exit` the maker ends when its last swap does |
| `reload` | Reads the configuration again |
| `split-outputs`, `sweep-cold` | Do now what the maker does while idle |
| `incoming --xmr N --asset N --minutes N` | Counts funds on their way; without amounts, forgets them |

## Being found

Takers need your address and your identity. Wallets can also choose among several
makers, with two signed documents (§5.1 and §16 of the [specification](PROTOCOL.md)):

- **Your descriptor** says what you offer now: directions, limits, indicative prices,
  fees and where you are. The maker signs a new one for whoever asks over the encrypted
  channel. Put your public addresses in `descriptor.addresses`. See what yours says with
  `xmr-sol-swap descriptor --maker HOST:PORT --maker-id IDENTITY`. A service that gathers
  descriptors can read the same document over HTTP, if you pass `--descriptor-listen` and
  put a TLS proxy in front.
- **A maker list** names makers that somebody vouches for, such as a wallet's developers.
  They sign it with `xmr-sol-swap maker-list`, and wallets pin their key. The wallet asks
  every maker listed, gets firm quotes from the best five, and takes the best one.

A descriptor shows what your quotes would show to anyone who asks for them. It does not
say how much you hold.

## Network exposure

**Direct TCP.** `--listen 0.0.0.0:7070`. The per-peer limits apply: 2 concurrent
negotiations and 10 new ones per minute for each IPv4 address or IPv6 /64. Beyond
that, the maker serves at most 32 negotiations at once. Each must open within 15
seconds and end within 5 minutes.

**Tor onion service.** Takers then need no DNS and reveal no address. A `torrc`
fragment:

```
HiddenServiceDir /var/lib/tor/xss-maker/
HiddenServicePort 7070 127.0.0.1:7070
HiddenServicePoWDefensesEnabled 1
```

Every taker then arrives from `127.0.0.1`. Turn the per-peer limits off with
`--max-per-peer 0 --negotiations-per-minute 0`, and rely on Tor's own defences.
Proof of work for onion services needs Tor 0.4.8 or newer built with its `pow` module:
`tor --list-modules` must show `pow: yes`. A build without it, such as Homebrew's,
refuses to start with the last line; remove the line there. Takers reach the maker with
`--proxy socks5h://127.0.0.1:9050 --maker <address>.onion:7070`.

A maker can also send its own traffic through Tor. `--proxy` covers the Solana RPCs and
the attester nodes. Endpoints on the same machine, such as your own `monerod`, are
reached directly, since Tor refuses local addresses. The wallet-rpc talks to its node
by itself: start it with `--proxy 127.0.0.1:9050` to send that traffic through Tor too.
Give it an onion node, or a clearnet node that serves SSL with
`--daemon-ssl-allow-any-cert`: through a proxy, `monero-wallet-rpc` refuses a clearnet
node otherwise. The certificate is not checked, but nothing here trusts the node.
RPC providers then still see which accounts are queried, but not from where. Some
providers refuse connections from Tor, so check each endpoint before relying on it.

## Running as a service

A systemd unit, with secrets kept out of the command line:

```ini
# /etc/systemd/system/xss-maker.service
[Unit]
Description=xmr-sol-swap maker
After=network-online.target xss-signer.service
Wants=network-online.target

[Service]
User=xss
Group=xss
EnvironmentFile=/etc/xss/maker.env
ExecStart=/usr/local/bin/xmr-sol-swap --data-dir /var/lib/xss/data --log-format json maker \
  --config /etc/xss/maker.toml --listen 127.0.0.1:7070 --metrics-listen 127.0.0.1:9184
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/xss

[Install]
WantedBy=multi-user.target
```

```sh
# /etc/xss/maker.env  (owner xss, mode 600)
XSS_SOLANA_RPC=https://rpc-a.example,https://rpc-b.example,https://rpc-c.example
XSS_MONERO_ATTEST_NODES=http://127.0.0.1:18081,https://node.example:18089
XSS_WALLET_RPC=http://127.0.0.1:18083/json_rpc
XSS_WALLET_NAME=maker
XSS_WALLET_PASSWORD=...
XSS_WALLET_RPC_LOGIN=maker:...
XSS_SIGNER_SOCKET=/run/xss-signer/socket
XSS_PROGRAM_ID=...
XSS_PROGRAM_HASH=...
```

Run `monero-wallet-rpc` as its own unit, under the same user, and order the maker after
it.

## Keys and hot funds

A maker's keys are hot by necessity:

- the Solana keypair, which can move the SOL float;
- the Monero wallet, which can move the XMR float. The data directory's master secret
  derives from its spend key, so a stolen wallet also exposes every swap secret;
- the data directory, encrypted under that master secret.

Keep on the maker only the float its open swaps need. With `[cold]` set, the maker sends
what exceeds `max_xmr` and `max_lamports` to addresses whose keys are elsewhere. They
change only with a restart: whoever could write the file could otherwise redirect the
money.

**A separate signer.** The Solana key can live in a process of its own, under another
Unix user, which signs only what a swap needs:

```sh
# as the user xss-signer, who alone can read the key
xmr-sol-swap signer --keypair /var/lib/xss-signer/keypair.json \
  --socket /run/xss-signer/socket --client-uid "$(id -u xss)" \
  --max-lock 70000000000 --max-locked-per-hour 350000000000 \
  --cold-address COLD_SOL_ADDRESS
```

The maker then runs with `--signer-socket` instead of `--keypair`. The signer reads every
transaction and refuses all but the steps of a swap on one escrow program, for one asset,
up to an amount per swap and per hour, and transfers to the cold address. Set the limits
from `quotes.max_xmr` and `risk.max_new_xmr_per_hour` at a price well above today's.

What that gives you: whoever takes over the maker cannot simply send the SOL away. What
it does not: they can still take it by locking it in escrows of their own making, up to
the hourly limit, and they have the Monero wallet. `--max-costs-per-hour` bounds fees and
rent: at that limit it refuses new locks, and keeps as much again for the swaps in
progress. Alert on refusals in the signer's log. Its hourly count starts again when it
restarts, so its user must not be the maker's.

**Files.** Run the maker as a dedicated user, with the data directory and the wallet
files readable by that user alone. On mainnet it refuses a keypair that others can read,
and a wallet-rpc without a login.

## Monitoring

`--metrics-listen 127.0.0.1:9184` serves Prometheus metrics at `/metrics`, `/healthz`
(the maker looks after itself) and `/readyz` (it quotes; if not, why). The numbers tell
what you hold, so other addresses are refused without `--metrics-public`.

[`maker-alerts.yml`](maker-alerts.yml) has alerting rules. The ones that cannot wait are
about deadlines, funds that left, state that cannot be written, and swaps that do not
end.

`--log-format json` writes one JSON object per line. The lines worth reading:

| Line | Meaning |
|---|---|
| `maker ready` | Started; shows the identity, Solana address and listen address. |
| `ATTENTION: ...` | Something needs you. |
| `... finalized` | A Solana transaction (lock, ready, claim, refund, settle, close) is final. |
| `swap ... finished` | A swap ended, with its outcome. |
| `failed on-chain` | Usually benign: the counterparty acted first. Repeated failures are not. |
| `Monero reorg observed` | An attester saw a Monero reorg. Confirmation requirements went up. |
| `endpoints needed to agree` | The Solana RPCs disagree or are down. The maker waits; it never acts on one source. |

`xmr-sol-swap --data-dir ... list` prints every swap and its outcome without disturbing
the running maker.

## Records

The maker keeps an encrypted log of quotes, swaps, transfers, commands and breakers for
`events.retention_days` (90), without takers' addresses. Export it for your accounts:

```sh
xmr-sol-swap --data-dir /var/lib/xss/data events --from 2026-01-01 --to 2026-03-31 > q1.csv
```

For a finished swap, `edge` is what you earned against the market price at the time of
the quote, in atomic units of the asset, before network fees. `--format json` gives every
field.

The log links amounts, times and swaps. Keep it no longer than you must, and set
`retention_days = 0` to keep none. Swap records themselves are not deleted.

## Restarts, upgrades and failover

Stopping and starting a maker is safe at any point. On start it binds its port, then
goes on with every unfinished swap before serving new quotes. Never run two makers on
the same data directory: the second one refuses to start.

**Upgrades.** Read the release notes for changes to the terms encoding or the state
format. Within the 0.x series either may change, and unfinished swaps should end first:
`maker-ctl drain --exit`, upgrade, start, `maker-ctl resume`.

**Failover.** `--mirror-dir` keeps a second copy of every swap file on another disk or a
replicated volume. It is written before the step it describes is taken; if the mirror is
slower than 2 seconds, the maker goes on without it, says so, and reports
`mirror_behind` until it has caught up. To move to a standby machine:

1. **Make sure that the old maker is dead and stays dead**: power it off, or take its
   wallets and network away. Two makers with the same keys can fund a swap twice. No
   software on the new machine can check this for you.
2. On the new machine restore the Monero wallet, with the same name and password, and the
   Solana key. Run `init`, with a wallet-rpc used by nothing else.
3. Copy the mirror's `swaps/` into the new data directory.
4. Run `recover`. It finds swaps on chain that are missing from the copy, and goes on
   with all of them.
5. Stop it once it says that it is running them, and start the maker with
   `--start-paused`. Compare `maker-ctl status` with what you expect, then
   `maker-ctl resume`.

If the last copy was behind, a purchase may have an XMR lock that the copy does not know
about. The maker looks for it in its wallet and on the attester nodes before it would
send another.

Try all this once before you need it.

## Current limitations

- **One asset per process.** Run one maker per SOL or token market, each with a data
  directory and wallets of its own.
- **No automatic refills.** The maker says what it lacks; buying it is up to you.
- **No HSM or KMS** for the Solana key. The signer above is where one would go.
- **The Monero spend key is on the machine.** The protocol derives its secrets from it.
