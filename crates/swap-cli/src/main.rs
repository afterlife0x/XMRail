//! `xmr-sol-swap`: reference client for XMR ⇄ SOL / SPL atomic swaps.

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use solana_commitment_config::CommitmentConfig;
use solana_keypair::Keypair;
use swap_core::{
    escrow::{EscrowPhase, EscrowView},
    fraud::{FraudProof, Verdict},
    keys::MasterSecret,
    monero::{format_xmr, Address, Network},
    policy::{Margins, Privacy},
    recovery::{own_side, restore, RestoredState},
    terms::{Asset, SolPubkey},
    xmr::{Payment, PAYMENT_FEE_RESERVE},
};
use swap_monero::{attest::DaemonRpc, digest::Login, WalletRpc};
use swap_solana::{
    account::EscrowAccount,
    program::{is_mainnet, TOKEN_PROGRAM},
    rpc::{SolanaRpc, SubmitOpts},
    signer::{Policy, RemoteSigner, Rules, TxSigner},
    to_pubkey, to_sol,
};
use tracing::{error, info, warn};

use swap_cli::{
    discovery::{Descriptor, ListedMaker, MakerList},
    driver::{self, Env, ProgramPolicy},
    fraud,
    ledger::Ledger,
    maker::{
        config::{FixedPrice, MakerConfig, Xmr},
        control, events, run,
    },
    negotiate::{self, TakerIntent},
    signer,
    store::{Access, Store, SwapRecord},
    wire::{identity_from_str, identity_to_string, parse_proxy, Direction, Signed},
};

/// A wallet-rpc login, kept as text so that clap can clone it.
#[derive(Clone)]
struct LoginArg(String);

impl LoginArg {
    fn login(&self) -> Login {
        Login::parse(&self.0).expect("validated by parse_login")
    }
}

fn parse_login(s: &str) -> Result<LoginArg, String> {
    Login::parse(s).map(|_| LoginArg(s.to_string())).ok_or_else(|| "expected user:password".to_string())
}

/// A secret file must not be readable by other users (CLI-16): refused on
/// mainnet, a warning elsewhere.
fn check_secret_file(path: &std::path::Path, what: &str, mainnet: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            let msg = format!(
                "{what} {} is readable by other users (mode {:o}); run `chmod 600` on it",
                path.display(),
                mode & 0o777
            );
            if mainnet {
                bail!(msg);
            }
            warn!("{msg}");
        }
    }
    Ok(())
}

#[derive(Parser)]
#[command(name = "xmr-sol-swap", version, about = "Trustless XMR ⇄ SOL / SPL atomic swaps")]
struct Cli {
    /// Directory holding the master secret and swap state.
    #[arg(long, env = "XSS_DATA_DIR", default_value = "~/.xmr-sol-swap", global = true)]
    data_dir: String,
    /// Logs as text, or as one JSON object per line.
    #[arg(long, env = "XSS_LOG_FORMAT", value_enum, default_value = "text", global = true)]
    log_format: LogFormat,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// The user's own Monero wallet, behind a dedicated monero-wallet-rpc.
#[derive(Args, Clone)]
struct WalletOpts {
    /// monero-wallet-rpc JSON-RPC endpoint (started with --wallet-dir).
    #[arg(long, env = "XSS_WALLET_RPC", default_value = "http://127.0.0.1:18083/json_rpc")]
    wallet_rpc: String,
    /// Your Monero wallet file inside the wallet-rpc --wallet-dir.
    #[arg(long, env = "XSS_WALLET_NAME", default_value = "main")]
    wallet_name: String,
    /// Password of that wallet file. Prefer the environment variable.
    #[arg(long, env = "XSS_WALLET_PASSWORD", default_value = "", hide_env_values = true)]
    wallet_password: String,
    /// `user:password` of a wallet-rpc started with `--rpc-login`. Prefer the
    /// environment variable: arguments are visible to other local users.
    #[arg(long, env = "XSS_WALLET_RPC_LOGIN", hide_env_values = true, value_parser = parse_login)]
    wallet_rpc_login: Option<LoginArg>,
}

/// The client sends and reads spend keys (§14.1): never in the clear over a
/// network.
fn check_wallet_url(url: &str) -> Result<()> {
    ensure!(
        swap_monero::is_loopback_url(url) || url.starts_with("https://"),
        "the wallet-rpc must run on this machine, or be reached over https (--rpc-ssl)"
    );
    Ok(())
}

impl WalletOpts {
    fn rpc(&self) -> Result<WalletRpc> {
        check_wallet_url(&self.wallet_rpc)?;
        let mut xmr = WalletRpc::new(&self.wallet_rpc, &self.wallet_name, &self.wallet_password);
        if let Some(login) = &self.wallet_rpc_login {
            xmr = xmr.with_login(login.login());
        }
        Ok(xmr)
    }

    /// The swap master secret of this wallet (§14.1).
    async fn master(&self, xmr: &WalletRpc) -> Result<MasterSecret> {
        Ok(MasterSecret::from_monero_spend_key(&xmr.spend_key().await?))
    }
}

#[derive(Args, Clone)]
struct ChainOpts {
    /// Solana RPC endpoint; repeat to use several independent providers. The
    /// escrow and the clock count only when a majority agrees (S8), and
    /// transactions go through all of them (S3). Three or more recommended.
    #[arg(long = "solana-rpc", env = "XSS_SOLANA_RPC", value_delimiter = ',', default_value = "http://127.0.0.1:8899")]
    solana_rpc: Vec<String>,
    /// SOCKS5 proxy for every remote connection: Solana RPCs, attester nodes
    /// and the maker (onion addresses included), e.g. a local Tor client at
    /// `socks5h://127.0.0.1:9050`. Endpoints on this machine, such as your own
    /// node, are reached directly. The wallet RPC is never proxied: run it on
    /// this machine.
    #[arg(long, env = "XSS_PROXY", value_parser = parse_proxy)]
    proxy: Option<String>,
    /// SHA-256 of the audited, verifiable build of the escrow program
    /// (`solana-verify get-program-hash`). Funds are committed only while
    /// the deployed program matches it.
    #[arg(long, env = "XSS_PROGRAM_HASH")]
    program_hash: Option<String>,
    /// Commit funds to an escrow program that can still be upgraded. Refused
    /// on mainnet unless set: the upgrade authority could take every escrow.
    #[arg(long, env = "XSS_ALLOW_UPGRADEABLE_PROGRAM")]
    allow_upgradeable_program: bool,
    /// Trust a single Solana RPC. Refused on mainnet unless set: one lying
    /// node could make the client publish a secret in a failing transaction.
    #[arg(long, env = "XSS_ALLOW_SINGLE_SOLANA_SOURCE")]
    allow_single_solana_source: bool,
    /// Escrow program id.
    #[arg(long, env = "XSS_PROGRAM_ID", default_value = "3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU")]
    program_id: SolPubkey,
    /// Solana keypair file (solana-keygen format).
    #[arg(long, env = "XSS_KEYPAIR", default_value = "~/.config/solana/id.json")]
    keypair: String,
    /// Instead of a keypair file: the socket of an `xmr-sol-swap signer`,
    /// which holds the key and signs only what a swap needs.
    #[arg(long, env = "XSS_SIGNER_SOCKET", conflicts_with = "keypair")]
    signer_socket: Option<PathBuf>,
    #[command(flatten)]
    wallet: WalletOpts,
    /// A second monero-wallet-rpc, with a --wallet-dir of its own, for the
    /// swaps' joint wallets. A busy maker then never waits for its own wallet
    /// while a swap is being checked. Not to be changed while swaps are open.
    #[arg(long, env = "XSS_JOINT_WALLET_RPC")]
    joint_wallet_rpc: Option<String>,
    /// `user:password` of that wallet-rpc, if started with `--rpc-login`.
    #[arg(long, env = "XSS_JOINT_WALLET_RPC_LOGIN", hide_env_values = true, value_parser = parse_login, requires = "joint_wallet_rpc")]
    joint_wallet_rpc_login: Option<LoginArg>,
    /// Monero network (regtest uses mainnet addresses).
    #[arg(long, env = "XSS_MONERO_NETWORK", value_enum, default_value = "mainnet")]
    monero_network: NetArg,
    /// Seconds between chain polls.
    #[arg(long, env = "XSS_POLL_SECS", default_value_t = 5)]
    poll_secs: u64,
    /// Independent monerod RPCs (e.g. `http://node:18081`) that must each
    /// serve the counterparty's XMR lock from the same block before it counts
    /// as confirmed; the client decodes it itself (§7.1, L6). Repeatable.
    #[arg(long = "monero-attest-node", env = "XSS_MONERO_ATTEST_NODES", value_delimiter = ',')]
    monero_attest_nodes: Vec<String>,
    /// Accept a lock confirmed by the wallet RPC's daemon alone. Refused on
    /// mainnet unless set: one remote node could fake a lock.
    #[arg(long, env = "XSS_ALLOW_SINGLE_MONERO_SOURCE")]
    allow_single_monero_source: bool,
    /// Height of an upcoming Monero hard fork not yet built in. Swaps whose
    /// lifetime would overlap it are refused (§13 guard).
    #[arg(long, env = "XSS_MONERO_FORK_HEIGHT")]
    monero_fork_height: Option<u64>,
}

#[derive(Args, Clone)]
struct AssetOpts {
    /// SPL mint to trade instead of native SOL.
    #[arg(long)]
    token_mint: Option<SolPubkey>,
    /// Token program of the mint (SPL Token or Token-2022).
    #[arg(long, requires = "token_mint")]
    token_program: Option<SolPubkey>,
}

impl AssetOpts {
    fn asset(&self) -> Asset {
        match self.token_mint {
            None => Asset::Native,
            Some(mint) => Asset::Token { mint, token_program: self.token_program.unwrap_or(to_sol(&TOKEN_PROGRAM)) },
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum NetArg {
    Mainnet,
    Stagenet,
    Testnet,
}

impl From<NetArg> for Network {
    fn from(n: NetArg) -> Self {
        match n {
            NetArg::Mainnet => Network::Mainnet,
            NetArg::Stagenet => Network::Stagenet,
            NetArg::Testnet => Network::Testnet,
        }
    }
}

/// Speed against timing privacy (§12.1).
#[derive(Clone, Copy, ValueEnum)]
enum PrivacyArg {
    /// No added delays.
    Fast,
    /// Random delays and extra confirmations that hide each Monero
    /// transaction among a few blocks; about 5 to 15 minutes more.
    Private,
}

impl From<PrivacyArg> for Privacy {
    fn from(p: PrivacyArg) -> Self {
        match p {
            PrivacyArg::Fast => Privacy::Fast,
            PrivacyArg::Private => Privacy::Private,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the data directory. Its master secret derives from your Monero
    /// wallet's spend key (§14.1): that wallet's seed alone restores every
    /// swap. Run it again after restoring the wallet on a new device.
    Init {
        #[command(flatten)]
        wallet: WalletOpts,
    },
    /// Print this node's maker identity (pin it on the taker side).
    Identity,
    /// Serve quotes and run swaps as a maker.
    Maker {
        #[command(flatten)]
        chain: ChainOpts,
        #[command(flatten)]
        asset: AssetOpts,
        /// Address to accept takers on, e.g. `0.0.0.0:7070`.
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: String,
        /// Configuration file (docs/MAKER.md). The options below win over it.
        #[arg(long, env = "XSS_MAKER_CONFIG")]
        config: Option<PathBuf>,
        /// A fixed price in atomic units of the asset per 1 XMR (lamports for
        /// SOL), instead of the market's. Test networks only.
        #[arg(long)]
        price: Option<u64>,
        /// Smallest swap, in XMR. A selling taker's upfront fee may be at
        /// most 2 % of its amount, so smaller sales than 50 × --upfront-fee
        /// are refused whatever this says. [default: 0.01]
        #[arg(long)]
        min_xmr: Option<String>,
        /// Largest swap, in XMR. [default: 10]
        #[arg(long)]
        max_xmr: Option<String>,
        /// Monero confirmations required before the SOL side is released. A
        /// minimum: larger swaps get the protocol's value-scaled floor (§9).
        /// [default: 10]
        #[arg(long)]
        confirmations: Option<u16>,
        /// Only buy XMR (taker sells XMR).
        #[arg(long, conflicts_with = "only_sell_xmr")]
        only_buy_xmr: bool,
        /// Only sell XMR (taker buys XMR).
        #[arg(long)]
        only_sell_xmr: bool,
        /// Largest gas top-up in lamports to grant a selling taker that has
        /// no SOL, paid with the lock; 0 refuses such takers.
        /// [default: 5000000]
        #[arg(long)]
        max_gas_top_up: Option<u32>,
        /// With --price: lamports per XMR at which a taker pays for its gas
        /// top-up (in XMR, within its upfront fee). Defaults to --price for
        /// native SOL; a token maker must set it to grant top-ups.
        #[arg(long, requires = "price")]
        gas_price: Option<u64>,
        /// XMR a selling taker pays before this maker locks, on top of the
        /// price of any gas top-up (§8.1). It prices a swap the taker abandons;
        /// 0 charges nothing unless a top-up is asked for. [default: 0.0002]
        #[arg(long)]
        upfront_fee: Option<String>,
        /// Monero confirmations of that fee before this maker locks, 1 to 10.
        /// A taker that cannot fund its XMR lock from other outputs asks for 10
        /// by itself (§8.1). [default: 1]
        #[arg(long)]
        min_fee_confirmations: Option<u16>,
        /// Serve Prometheus metrics, /healthz and /readyz here, e.g.
        /// `127.0.0.1:9184`.
        #[arg(long)]
        metrics_listen: Option<String>,
        /// Allow --metrics-listen on an address others can reach: the metrics
        /// tell what this maker holds.
        #[arg(long, requires = "metrics_listen")]
        metrics_public: bool,
        /// Serve the signed descriptor over plain HTTP too, at /v1/descriptor,
        /// for a service that gathers them. Takers get it in their encrypted
        /// channel without this.
        #[arg(long)]
        descriptor_listen: Option<String>,
        /// Keep a second, equally encrypted copy of every swap file here, on
        /// another disk or a replicated volume, for a standby machine
        /// (docs/MAKER.md).
        #[arg(long, env = "XSS_MIRROR_DIR")]
        mirror_dir: Option<PathBuf>,
        /// Quote nothing until `maker-ctl resume`; swaps in progress go on.
        #[arg(long)]
        start_paused: bool,
        /// Negotiations one peer (an IPv4 address or an IPv6 /64) may hold at
        /// once. 0 turns per-peer limits off, as behind a Tor onion service
        /// or a reverse proxy, where every peer shares one local address.
        #[arg(long, default_value_t = 2)]
        max_per_peer: usize,
        /// New negotiations one peer may start per minute; 0 for no limit.
        #[arg(long, default_value_t = 10)]
        negotiations_per_minute: u32,
        /// Write takers' network addresses in the logs. By default a taker
        /// appears as a pseudonym that changes on every restart (§12).
        #[arg(long)]
        log_peer_addresses: bool,
    },
    /// Hold the Solana key in a process of its own, and sign only what a swap
    /// needs, within limits. Run it as another user than the client's.
    Signer {
        /// Solana keypair file (solana-keygen format).
        #[arg(long, env = "XSS_KEYPAIR")]
        keypair: String,
        /// Unix socket to serve, for the client's --signer-socket.
        #[arg(long)]
        socket: PathBuf,
        /// Numeric user id of the client. By default, our own: good for tests
        /// only, since that user can read the keypair file.
        #[arg(long)]
        client_uid: Option<u32>,
        /// Escrow program id.
        #[arg(long, env = "XSS_PROGRAM_ID", default_value = "3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU")]
        program_id: SolPubkey,
        /// The token this wallet trades; SOL if left out.
        #[arg(long)]
        token_mint: Option<SolPubkey>,
        /// Most one swap may lock, in atomic units of the asset.
        #[arg(long)]
        max_lock: u64,
        /// Most that new swaps may lock within an hour, in the same units.
        #[arg(long)]
        max_locked_per_hour: u64,
        /// Most lamports that may go to a recipient along with a lock.
        #[arg(long, default_value_t = 5_000_000)]
        max_gas_top_up: u64,
        /// Most lamports for fees, rent and gas top-ups within an hour.
        #[arg(long, default_value_t = 1_000_000_000)]
        max_costs_per_hour: u64,
        /// The only address SOL may be sent to: the maker's cold.sol_address.
        #[arg(long)]
        cold_address: Option<SolPubkey>,
    },
    /// Control the maker running on this data directory.
    MakerCtl {
        #[command(subcommand)]
        command: MakerCommand,
    },
    /// Export a maker's event log: quotes, swaps and what each one earned,
    /// operator commands and breakers.
    Events {
        /// First day, YYYY-MM-DD (UTC).
        #[arg(long)]
        from: Option<String>,
        /// Last day, included.
        #[arg(long)]
        to: Option<String>,
        #[arg(long, value_enum, default_value = "csv")]
        format: EventFormat,
    },
    /// Ask a maker what it offers now, and print it once its signature checks.
    Descriptor {
        /// Maker address (host:port).
        #[arg(long)]
        maker: String,
        /// Pinned maker identity.
        #[arg(long)]
        maker_id: String,
        /// SOCKS5 proxy to reach it, e.g. `socks5h://127.0.0.1:9050`.
        #[arg(long, env = "XSS_PROXY", value_parser = parse_proxy)]
        proxy: Option<String>,
    },
    /// Sign a list of makers for wallets to choose from (§16), and print it.
    MakerList {
        /// Key that signs it, in solana-keygen format. Wallets pin its public
        /// key: keep it off line, and use it for nothing else.
        #[arg(long)]
        key: String,
        /// TOML file with a `[[makers]]` section for each: `identity`,
        /// `addresses` and, if you like, `label`.
        #[arg(long)]
        makers: PathBuf,
        /// Days until wallets refuse the list.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u16).range(1..=366))]
        days: u16,
    },
    /// Buy XMR from a maker, paying SOL or an SPL token.
    BuyXmr {
        #[command(flatten)]
        taker: TakerOpts,
        /// Maximum to pay, in atomic units of the asset.
        #[arg(long)]
        max_pay: u64,
        /// Pay this Monero address straight from the XMR bought, as soon as it
        /// is ours, without waiting for it to reach our wallet. The rest goes
        /// to our wallet. The maker can then tell which transaction made the
        /// payment, though not its amount nor its destination.
        #[arg(long, requires = "pay_xmr")]
        pay_to: Option<String>,
        /// How much XMR to pay it: at least 0.001 less than is bought.
        #[arg(long, requires = "pay_to")]
        pay_xmr: Option<String>,
    },
    /// Sell XMR to a maker for SOL or an SPL token.
    SellXmr {
        #[command(flatten)]
        taker: TakerOpts,
        /// Minimum to receive, in atomic units of the asset.
        #[arg(long)]
        min_receive: u64,
    },
    /// List stored swaps.
    List,
    /// Resume unfinished swaps (all, or one by id).
    Resume {
        #[command(flatten)]
        chain: ChainOpts,
        /// Swap id (hex, as `list` prints it); all unfinished swaps if omitted.
        swap_id: Option<String>,
    },
    /// Rebuild every swap of this wallet from the seed alone (master secret
    /// and Solana keypair, no swap files) and finish them (§14.3).
    Recover {
        #[command(flatten)]
        chain: ChainOpts,
    },
    /// Pay a token escrow you are the beneficiary of to another token account
    /// of the same mint: the escape hatch for a frozen or memo-required
    /// account (`settle_to`, §6.2). Safe while the swap's driver runs.
    SettleTo {
        #[command(flatten)]
        solana: SolanaRpcOpt,
        /// Solana keypair of the beneficiary.
        #[arg(long, env = "XSS_KEYPAIR", default_value = "~/.config/solana/id.json")]
        keypair: String,
        /// Swap id (hex, as `list` prints it).
        swap_id: String,
        /// Token account, of the escrow's mint, to receive the payout.
        destination: String,
    },
    /// Write the fraud proof of a swap in which the maker claimed without
    /// delivering the XMR (§15).
    FraudProof {
        #[command(flatten)]
        solana: SolanaRpcOpt,
        /// Swap id (hex, as `list` prints it).
        swap_id: String,
    },
    /// Check a fraud proof against your own Solana and Monero nodes.
    /// Exit status: 0 fraud proven, 1 not fraud or invalid, 2 not proven yet.
    VerifyProof {
        #[command(flatten)]
        solana: SolanaRpcOpt,
        /// A monero-wallet-rpc dedicated to this check: it creates a view-only
        /// wallet for the committed address in its --wallet-dir. Never the
        /// instance a swap client uses, so it has no default and its own
        /// variable: switching wallets there would disturb running swaps.
        #[arg(long, env = "XSS_VERIFY_WALLET_RPC")]
        wallet_rpc: String,
        /// `user:password` of that wallet-rpc, if started with `--rpc-login`.
        #[arg(long, env = "XSS_VERIFY_WALLET_RPC_LOGIN", hide_env_values = true, value_parser = parse_login)]
        wallet_rpc_login: Option<LoginArg>,
        /// The proof file, as written by `fraud-proof`.
        proof: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum EventFormat {
    Csv,
    /// One JSON object per line.
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum SideArg {
    /// Takers that buy XMR.
    BuyXmr,
    /// Takers that sell XMR.
    SellXmr,
    All,
}

impl From<SideArg> for control::Side {
    fn from(s: SideArg) -> Self {
        match s {
            SideArg::BuyXmr => control::Side::BuyXmr,
            SideArg::SellXmr => control::Side::SellXmr,
            SideArg::All => control::Side::All,
        }
    }
}

#[derive(Subcommand, Clone)]
enum MakerCommand {
    /// Prices, inventory, exposure, breakers and swaps, as JSON.
    Status,
    /// Stop quoting, across restarts; swaps in progress go on.
    Pause {
        #[arg(value_enum, default_value = "all")]
        side: SideArg,
    },
    /// Quote again, and clear the breakers that wait for you.
    Resume {
        #[arg(value_enum, default_value = "all")]
        side: SideArg,
    },
    /// Take no new swaps; with --exit, stop when none is unfinished.
    Drain {
        #[arg(long)]
        exit: bool,
    },
    /// Read the configuration file again; new quotes use it.
    Reload,
    /// Split the XMR so that several swaps can be funded at once.
    SplitOutputs,
    /// Move what exceeds the configured float to cold storage now.
    SweepCold,
    /// Tell the maker about funds you have sent to it, so that its prices
    /// take them into account until they arrive. Without amounts, forget them.
    Incoming {
        /// XMR on its way, e.g. 2.5.
        #[arg(long, default_value = "0")]
        xmr: String,
        /// Atomic units of the asset on their way.
        #[arg(long, default_value_t = 0)]
        asset: u64,
        /// Minutes after which they no longer count.
        #[arg(long, default_value_t = 120)]
        minutes: u64,
    },
}

impl TryFrom<MakerCommand> for control::Command {
    type Error = anyhow::Error;

    fn try_from(c: MakerCommand) -> Result<Self> {
        Ok(match c {
            MakerCommand::Status => control::Command::Status,
            MakerCommand::Pause { side } => control::Command::Pause { side: side.into() },
            MakerCommand::Resume { side } => control::Command::Resume { side: side.into() },
            MakerCommand::Drain { exit } => control::Command::Drain { exit },
            MakerCommand::Reload => control::Command::Reload,
            MakerCommand::SplitOutputs => control::Command::SplitOutputs,
            MakerCommand::SweepCold => control::Command::SweepCold,
            MakerCommand::Incoming { xmr, asset, minutes } => {
                control::Command::Incoming { piconero: parse_xmr(&xmr)?, asset, secs: minutes.saturating_mul(60) }
            }
        })
    }
}

#[derive(Args, Clone)]
struct SolanaRpcOpt {
    /// Solana RPC endpoint with full transaction history for the escrow.
    #[arg(long = "solana-rpc", env = "XSS_SOLANA_RPC", value_delimiter = ',', default_value = "http://127.0.0.1:8899")]
    solana_rpc: Vec<String>,
    /// SOCKS5 proxy for the Solana RPCs (see the swap commands).
    #[arg(long, env = "XSS_PROXY", value_parser = parse_proxy)]
    proxy: Option<String>,
}

#[derive(Args, Clone)]
struct TakerOpts {
    #[command(flatten)]
    chain: ChainOpts,
    #[command(flatten)]
    asset: AssetOpts,
    /// Maker address (host:port).
    #[arg(long, requires = "maker_id", required_unless_present = "maker_list")]
    maker: Option<String>,
    /// Pinned maker identity (from `xmr-sol-swap identity` on the maker).
    #[arg(long, requires = "maker")]
    maker_id: Option<String>,
    /// Instead of one maker: a signed list of them (from `xmr-sol-swap
    /// maker-list`). The one with the best quote is taken.
    #[arg(long, env = "XSS_MAKER_LIST", conflicts_with_all = ["maker", "maker_id"], requires = "maker_list_key")]
    maker_list: Option<PathBuf>,
    /// The public key that list must be signed with.
    #[arg(long, env = "XSS_MAKER_LIST_KEY")]
    maker_list_key: Option<String>,
    /// XMR amount, e.g. 0.5.
    #[arg(long)]
    xmr: String,
    /// Accept the short deadlines meant for servers instead of demanding the
    /// windows of an intermittently online user (§9): about 3 h to confirm a
    /// purchase, 9 h to collect a sale.
    #[arg(long)]
    always_online: bool,
    /// Add random delays so that the swap's Monero transactions are harder to
    /// find from its Solana side, or go as fast as both chains allow (§12.1).
    /// The maker is asked to do the same.
    #[arg(long, env = "XSS_PRIVACY", value_enum, default_value = "fast")]
    privacy: PrivacyArg,
    /// Largest upfront fee in XMR to pay a maker when selling XMR (§8.1).
    /// It is paid before the maker locks and is not refunded.
    #[arg(long, default_value = "0.005")]
    max_upfront_fee: String,
}

fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(rest),
        None => PathBuf::from(p),
    }
}

fn parse_swap_id(id: &str) -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(id, &mut b).context("swap id must be 64 hex characters")?;
    Ok(b)
}

fn print_report(r: &fraud::Report) -> i32 {
    let (headline, code) = match r.verdict {
        Verdict::Proven { .. } => {
            ("FRAUD PROVEN: the maker claimed the escrow without funding the committed address", 0)
        }
        Verdict::InFlight { .. } => {
            ("NOT PROVEN YET: unconfirmed outputs could still cover the amount; check again later", 2)
        }
        Verdict::NotFraud { .. } => ("NOT FRAUD: the maker funded the committed address", 1),
    };
    let (delivered, required) = match r.verdict {
        Verdict::Proven { delivered, required }
        | Verdict::InFlight { delivered, required, .. }
        | Verdict::NotFraud { delivered, required } => (delivered, required),
    };
    println!("{headline}");
    println!("  maker identity   {}", r.maker);
    println!("  swap id          {}", hex::encode(r.statement.swap_id));
    println!("  claim            {} (slot {}, time {:?})", r.claim.signature, r.claim.slot, r.claim.block_time);
    println!("  Monero address   {}", r.statement.address);
    println!("  required         {} XMR", format_xmr(required));
    println!("  delivered        {} XMR (confirmed, scanned up to height {})", format_xmr(delivered), r.monero_height);
    code
}

fn parse_xmr(s: &str) -> Result<u64> {
    swap_core::monero::parse_xmr(s).ok_or_else(|| anyhow!("invalid XMR amount {s:?}"))
}

fn read_keypair(path: &str, mainnet: bool) -> Result<Keypair> {
    let file = expand(path);
    check_secret_file(&file, "Solana keypair", mainnet)?;
    solana_keypair::read_keypair_file(file).map_err(|e| anyhow!("cannot read Solana keypair {path}: {e}"))
}

/// Every upfront fee subaddress named by a swap on record, finished or not.
fn fee_addresses_on_record(store: &Store) -> Result<std::collections::HashSet<String>> {
    let listing = store.list()?;
    if !listing.unreadable.is_empty() {
        // One bad file never stops the maker (R10); the wallet hands
        // subaddresses out in order, so reuse also needs an old wallet backup.
        error!(count = listing.unreadable.len(), "unreadable swap files: their fee subaddresses are not tracked");
    }
    Ok(listing
        .records
        .iter()
        .filter_map(|r| match r {
            SwapRecord::Alice(s) => s.terms.upfront_fee_address,
            SwapRecord::Bob(s) => s.terms.upfront_fee_address,
        })
        .map(|a| a.to_string())
        .collect())
}

/// Swaps to resume. Unreadable files are reported, never skipped silently,
/// and never stop the others.
fn unfinished(store: &Store) -> Result<Vec<SwapRecord>> {
    let listing = store.list()?;
    for (id, e) in &listing.unreadable {
        error!(swap = %hex::encode(id), "swap file unreadable, not resumed: {e:#}");
    }
    Ok(listing.records.into_iter().filter(SwapRecord::unfinished).collect())
}

/// Drives every swap concurrently: one that waits for hours, or fails, never
/// delays another's deadline.
async fn drive_all(env: Arc<Env>, records: Vec<SwapRecord>) {
    let mut tasks = tokio::task::JoinSet::new();
    for r in records {
        println!("{}", describe(&r));
        let env = env.clone();
        tasks.spawn(async move { (r.swap_id(), driver::run(&env, r).await) });
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((id, Ok(outcome))) => println!("{}  outcome: {outcome:?}", hex::encode(id)),
            Ok((id, Err(e))) => error!(swap = %hex::encode(id), "swap driver stopped: {e:#}"),
            Err(e) => error!("swap driver panicked: {e}"),
        }
    }
}

async fn env(data_dir: &str, c: &ChainOpts) -> Result<Env> {
    let store = Store::open(&expand(data_dir), Access::Exclusive)?;
    let sol = SolanaRpc::with_proxy(&c.solana_rpc, to_pubkey(&c.program_id), c.proxy.as_deref())?;
    let mainnet = is_mainnet(&sol.genesis_hash().await.context("reading the Solana cluster")?);
    let signer: Box<dyn TxSigner> = match &c.signer_socket {
        Some(socket) => Box::new(RemoteSigner::connect(socket).await?),
        None => Box::new(read_keypair(&c.keypair, mainnet)?),
    };
    match sol.endpoints() {
        1 if mainnet && !c.allow_single_solana_source => bail!(
            "on mainnet, give at least two independent --solana-rpc endpoints (three recommended), \
             or --allow-single-solana-source to trust one"
        ),
        1 => warn!("trusting a single Solana RPC; add --solana-rpc endpoints from independent providers"),
        2 => warn!("with two Solana RPCs both must agree, so one outage pauses every swap; three are recommended"),
        _ => {}
    }
    let program_policy = ProgramPolicy {
        expected_hash: c
            .program_hash
            .as_deref()
            .map(|h| {
                let mut out = [0u8; 32];
                hex::decode_to_slice(h, &mut out).map(|()| out).context("--program-hash must be 64 hex characters")
            })
            .transpose()?,
        allow_upgradeable: c.allow_upgradeable_program || !mainnet,
    };
    driver::check_program(&sol, &program_policy).await?;
    let mut xmr = c.wallet.rpc()?;
    if let Some(url) = &c.joint_wallet_rpc {
        check_wallet_url(url)?;
        ensure!(*url != c.wallet.wallet_rpc, "--joint-wallet-rpc must be another wallet-rpc than --wallet-rpc");
        // It opens no wallet of ours, so it knows neither name nor password.
        let mut joint = WalletRpc::new(url, "", "");
        if let Some(login) = &c.joint_wallet_rpc_login {
            joint = joint.with_login(login.login());
        }
        xmr = xmr.with_joint(joint);
    }
    if mainnet && c.wallet.wallet_rpc_login.is_none() {
        warn!("the wallet-rpc has no login: any local process can spend from it; start it with --rpc-login");
    }
    // Swept XMR goes to a fresh subaddress of this wallet per swap (PRIV-12).
    let own = xmr.funding_address().await.context("opening the Monero wallet")?;
    let network: Network = c.monero_network.into();
    if own.network != network {
        bail!("Monero wallet is on {:?} but --monero-network is {:?}", own.network, network);
    }
    // Every swap key must derive from this wallet, or its seed would not
    // restore them (§14.1).
    let master = c.wallet.master(&xmr).await?;
    ensure!(
        master.as_bytes() == store.master().as_bytes(),
        "{data_dir} was set up for another Monero wallet than {}; use the matching --data-dir or --wallet-name",
        c.wallet.wallet_name
    );
    let attesters: Vec<DaemonRpc> = c
        .monero_attest_nodes
        .iter()
        .map(|url| DaemonRpc::with_proxy(url, c.proxy.as_deref()))
        .collect::<Result<_>>()?;
    if attesters.is_empty() {
        if network == Network::Mainnet && !c.allow_single_monero_source {
            bail!(
                "on mainnet, XMR locks are verified with at least one independent node: pass \
                 --monero-attest-node (or --allow-single-monero-source to trust the wallet's daemon alone)"
            );
        }
        warn!("XMR locks are verified by the wallet RPC's daemon alone; add --monero-attest-node");
    }
    Ok(Env {
        sol,
        xmr,
        signer,
        store,
        margins: Margins::default(),
        poll: Duration::from_secs(c.poll_secs),
        fork_height: c.monero_fork_height,
        ledger: None,
        ops: Default::default(),
        attesters,
        active: Default::default(),
        spending: Default::default(),
        program_policy,
        fee_addresses: Default::default(),
    })
}

fn describe(r: &SwapRecord) -> String {
    let (role, t) = match r {
        SwapRecord::Alice(s) => ("alice", &s.terms),
        SwapRecord::Bob(s) => ("bob", &s.terms),
    };
    format!(
        "{}  {role:5}  {} XMR ⇄ {} {}  {}{}",
        hex::encode(r.swap_id()),
        format_xmr(t.xmr_amount),
        t.sol_amount,
        if t.is_native() { "lamports".to_string() } else { format!("units of {}", t.asset.mint()) },
        r.outcome().map_or("in progress".into(), |o| format!("{o:?}").to_lowercase()),
        payment_state(r).map_or(String::new(), |p| format!("  ({p})"))
    )
}

/// What became of the payment asked for with a purchase (`--pay-to`).
fn payment_state(r: &SwapRecord) -> Option<String> {
    let SwapRecord::Alice(s) = r else { return None };
    let p = s.progress.payment.as_ref()?;
    let amount = format_xmr(p.amount);
    Some(match &p.prepared {
        Some(tx) if s.progress.xmr_swept.is_some() && !p.given_up => {
            format!("{amount} XMR paid in transaction {}", tx.txid)
        }
        _ if p.given_up || s.progress.outcome.is_some() => format!("{amount} XMR not paid"),
        _ => format!("{amount} XMR still to pay"),
    })
}

/// A swap that had set outputs aside for its XMR lock, and was lost with the
/// data directory before it sent it, leaves them frozen. They may also be
/// frozen on purpose, so the user decides.
async fn report_forgotten_outputs(env: &Env) -> Result<()> {
    let held: std::collections::HashSet<String> = (env.store.list()?.records.into_iter())
        .filter_map(|r| match r {
            SwapRecord::Bob(s) => Some(s.progress.reserved_inputs),
            SwapRecord::Alice(_) => None,
        })
        .flatten()
        .collect();
    for (key_image, amount) in env.xmr.frozen_outputs().await? {
        if !held.contains(&key_image) {
            let amount = format_xmr(amount);
            warn!(
                "an output of {amount} XMR is frozen in your wallet, and no swap here needs it. If you did not freeze \
                 it, a lost swap did: `thaw {key_image}` in monero-wallet-cli gives it back"
            );
        }
    }
    Ok(())
}

/// What to pay out of the XMR bought, checked before anything is agreed.
fn payment_of(to: &str, xmr: &str, t: &TakerOpts) -> Result<Payment> {
    let to: Address = to.parse().map_err(|e| anyhow!("--pay-to: {e}"))?;
    ensure!(to.network == t.chain.monero_network.into(), "--pay-to is on another Monero network");
    let (amount, bought) = (parse_xmr(xmr)?, parse_xmr(&t.xmr)?);
    ensure!(
        amount > 0 && amount.saturating_add(PAYMENT_FEE_RESERVE) <= bought,
        "--pay-xmr must be above 0 and at least {} XMR below --xmr, for the transaction's fee",
        format_xmr(PAYMENT_FEE_RESERVE)
    );
    Ok(Payment { to, amount, prepared: None, given_up: false })
}

async fn take(
    data_dir: &str,
    t: &TakerOpts,
    direction: Direction,
    price_limit: u64,
    payment: Option<Payment>,
) -> Result<()> {
    let env = env(data_dir, &t.chain).await?;
    let intent = TakerIntent {
        direction,
        asset: t.asset.asset(),
        xmr_amount: parse_xmr(&t.xmr)?,
        price_limit,
        monero_network: t.chain.monero_network.into(),
        require_mobile_window: !t.always_online,
        privacy: t.privacy.into(),
        max_upfront_fee: parse_xmr(&t.max_upfront_fee)?,
        payment,
    };
    let proxy = t.chain.proxy.as_deref();
    let taken = match (&t.maker, &t.maker_id, &t.maker_list, &t.maker_list_key) {
        (Some(address), Some(id), ..) => {
            let maker = identity_from_str(id)?;
            negotiate::take(&env, address, proxy, &maker, &intent).await?
        }
        (_, _, Some(file), Some(key)) => {
            let key = identity_from_str(key).context("--maker-list-key")?;
            let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
            let list = MakerList::open(&serde_json::from_str(&text)?, &key, env.sol.now().await?)?;
            negotiate::take_best(&env, &list.makers, proxy, &intent).await?
        }
        _ => bail!("name a maker with --maker and --maker-id, or a list with --maker-list and --maker-list-key"),
    };
    println!("{}", describe(&taken.record));
    let id = taken.record.swap_id();
    let outcome = driver::run_taken(&env, taken).await?;
    println!("outcome: {outcome:?}");
    if let Some(payment) = env.store.load(&id).ok().as_ref().and_then(payment_state) {
        println!("{payment}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Logs go to stderr (stdout carries results), colored only on a terminal.
    let logs = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .with_writer(std::io::stderr);
    match cli.log_format {
        LogFormat::Text => logs.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr())).init(),
        LogFormat::Json => logs.json().flatten_event(true).init(),
    }
    match &cli.cmd {
        Cmd::Init { wallet } => {
            let xmr = wallet.rpc()?;
            let master = wallet.master(&xmr).await?;
            let store = Store::init(&expand(&cli.data_dir), &master)?;
            println!("ready: {}", expand(&cli.data_dir).display());
            println!("maker identity: {}", identity_to_string(&store.identity().verifying_key()));
            println!("Every swap key derives from Monero wallet `{}`: its seed restores them all.", wallet.wallet_name);
        }
        Cmd::Identity => {
            let store = Store::open(&expand(&cli.data_dir), Access::ReadOnly)?;
            println!("{}", identity_to_string(&store.identity().verifying_key()));
        }
        Cmd::List => {
            let store = Store::open(&expand(&cli.data_dir), Access::ReadOnly)?;
            let listing = store.list()?;
            for r in &listing.records {
                println!("{}", describe(r));
            }
            for (id, e) in &listing.unreadable {
                println!("{}  unreadable: {e:#}", hex::encode(id));
            }
        }
        Cmd::Maker {
            chain,
            asset,
            listen,
            config,
            price,
            min_xmr,
            max_xmr,
            confirmations,
            only_buy_xmr,
            only_sell_xmr,
            max_gas_top_up,
            gas_price,
            upfront_fee,
            min_fee_confirmations,
            metrics_listen,
            metrics_public,
            descriptor_listen,
            mirror_dir,
            start_paused,
            max_per_peer,
            negotiations_per_minute,
            log_peer_addresses,
        } => {
            let xmr = |v: &Option<String>| v.as_deref().map(parse_xmr).transpose().map(|v| v.map(Xmr));
            let (min_xmr, max_xmr, upfront_fee) = (xmr(min_xmr)?, xmr(max_xmr)?, xmr(upfront_fee)?);
            let fixed = price.map(|price| FixedPrice { price, sol_price: *gas_price });
            let (confirmations, max_gas_top_up, min_fee) = (*confirmations, *max_gas_top_up, *min_fee_confirmations);
            let (only_buy, only_sell) = (*only_buy_xmr, *only_sell_xmr);
            // Applied again on every reload, so that the options keep winning.
            let overrides = move |c: &mut MakerConfig| -> Result<()> {
                let q = &mut c.quotes;
                q.min_xmr = min_xmr.unwrap_or(q.min_xmr);
                q.max_xmr = max_xmr.unwrap_or(q.max_xmr);
                q.upfront_fee = upfront_fee.unwrap_or(q.upfront_fee);
                q.confirmations = confirmations.unwrap_or(q.confirmations);
                q.max_gas_top_up = max_gas_top_up.unwrap_or(q.max_gas_top_up);
                q.min_fee_confirmations = min_fee.unwrap_or(q.min_fee_confirmations);
                // "Only buy" is the maker's side: its takers sell.
                q.buy_xmr &= !only_buy;
                q.sell_xmr &= !only_sell;
                c.fixed = fixed.or(c.fixed);
                Ok(())
            };
            let data_dir = expand(&cli.data_dir);
            let mut maker_env = env(&cli.data_dir, chain).await?;
            let mainnet = is_mainnet(&maker_env.sol.genesis_hash().await?);
            if mainnet && chain.wallet.wallet_rpc_login.is_none() {
                bail!(
                    "a maker's wallet-rpc must have a login on mainnet: any local process could spend from it; \
                     start it with --rpc-login and pass --wallet-rpc-login"
                );
            }
            if let Some(dir) = mirror_dir {
                maker_env.store.mirror_to(dir).context("--mirror-dir")?;
            }
            let ledger = Ledger::new();
            maker_env.ledger = Some(ledger.clone());
            let on_record = fee_addresses_on_record(&maker_env.store)?;
            maker_env.fee_addresses = std::sync::Mutex::new(negotiate::FeeAddresses::new(on_record));
            let unfinished = unfinished(&maker_env.store)?;
            let options = run::Options {
                asset: asset.asset(),
                mainnet,
                monero: chain.monero_network.into(),
                data_dir,
                config: config.clone(),
                overrides: Box::new(overrides),
                proxy: chain.proxy.clone(),
                listen: listen.clone(),
                metrics_listen: metrics_listen.clone(),
                metrics_public: *metrics_public,
                descriptor_listen: descriptor_listen.clone(),
                start_paused: *start_paused,
                max_per_peer: *max_per_peer,
                negotiations_per_minute: *negotiations_per_minute,
                log_peer_addresses: *log_peer_addresses,
                unfinished,
            };
            run::run(Arc::new(maker_env), ledger, options).await?;
        }
        Cmd::Signer {
            keypair,
            socket,
            client_uid,
            program_id,
            token_mint,
            max_lock,
            max_locked_per_hour,
            max_gas_top_up,
            max_costs_per_hour,
            cold_address,
        } => {
            use std::os::unix::fs::MetadataExt;
            // It cannot tell the cluster, so it is as strict as on mainnet.
            let key = read_keypair(keypair, true)?;
            let owner = std::fs::metadata(expand(keypair))?.uid();
            let client = client_uid.unwrap_or(owner);
            if client == owner {
                warn!("the client runs as the owner of the keypair file and can read it: the limits protect nothing");
            }
            let rules = Rules {
                own: key.pubkey(),
                program_id: to_pubkey(program_id),
                mint: token_mint.as_ref().map(to_pubkey),
                max_lock: *max_lock,
                max_locked_per_hour: *max_locked_per_hour,
                max_gas_top_up: *max_gas_top_up,
                max_costs_per_hour: *max_costs_per_hour,
                cold: cold_address.as_ref().map(to_pubkey),
            };
            let listener = signer::listen(socket, client)?;
            info!(address = %key.pubkey(), client_uid = client, socket = %socket.display(), "signer ready");
            signer::serve(listener, client, key, Policy::new(rules)).await?;
        }
        Cmd::Descriptor { maker, maker_id, proxy } => {
            let key = identity_from_str(maker_id)?;
            let (_, signed) = negotiate::describe(maker, &key, proxy.as_deref()).await?;
            // This machine's clock: nothing but a printout depends on it.
            let now = i64::try_from(swap_cli::maker::events::unix_now())?;
            println!("{}", serde_json::to_string_pretty(&Descriptor::open(&signed, &key, now)?)?);
        }
        Cmd::MakerList { key, makers, days } => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct File {
                makers: Vec<ListedMaker>,
            }
            let key = ed25519_dalek::SigningKey::from_bytes(read_keypair(key, true)?.secret_bytes());
            let text = std::fs::read_to_string(makers).with_context(|| format!("reading {}", makers.display()))?;
            let file: File = toml::from_str(&text).map_err(|e| anyhow!("{}: {e}", makers.display()))?;
            let now = i64::try_from(swap_cli::maker::events::unix_now())?;
            let list = MakerList::new(file.makers, now, now + i64::from(*days) * 86_400)?;
            println!("{}", serde_json::to_string(&Signed::sign(&key, &list)?)?);
            eprintln!("signed by {}", identity_to_string(&key.verifying_key()));
        }
        Cmd::MakerCtl { command } => {
            let answer = control::send(&expand(&cli.data_dir), &command.clone().try_into()?).await?;
            match answer {
                serde_json::Value::String(text) => println!("{text}"),
                other => println!("{}", serde_json::to_string_pretty(&other)?),
            }
        }
        Cmd::Events { from, to, format } => {
            for day in [from, to].into_iter().flatten() {
                events::check_day(day)?;
            }
            let store = Store::open(&expand(&cli.data_dir), Access::ReadOnly)?;
            let mut csv = events::Csv::default();
            if let EventFormat::Csv = format {
                println!("{}", events::COLUMNS.join(","));
            }
            let bad = events::read(&store, from.as_deref(), to.as_deref(), |v| match format {
                EventFormat::Csv => println!("{}", csv.line(&v)),
                EventFormat::Json => println!("{v}"),
            })?;
            if bad > 0 {
                warn!("{bad} lines could not be read: a crash cut them short, or another wallet's maker wrote them");
            }
        }
        Cmd::BuyXmr { taker, max_pay, pay_to, pay_xmr } => {
            let payment = pay_to.as_ref().zip(pay_xmr.as_ref());
            let payment = payment.map(|(to, xmr)| payment_of(to, xmr, taker)).transpose()?;
            take(&cli.data_dir, taker, Direction::BuyXmr, *max_pay, payment).await?
        }
        Cmd::SellXmr { taker, min_receive } => {
            take(&cli.data_dir, taker, Direction::SellXmr, *min_receive, None).await?
        }
        Cmd::Resume { chain, swap_id } => {
            let env = Arc::new(env(&cli.data_dir, chain).await?);
            let records: Vec<SwapRecord> = match swap_id {
                Some(id) => vec![env.store.load(&parse_swap_id(id)?)?],
                None => unfinished(&env.store)?,
            };
            drive_all(env, records).await;
        }
        Cmd::Recover { chain } => {
            let env = Arc::new(env(&cli.data_dir, chain).await?);
            let me = to_sol(&env.signer.pubkey());
            let genesis = env.sol.genesis_hash().await?;
            // From file names: a swap whose file is unreadable is still known.
            let known = env.store.ids()?;
            let mut found = vec![];
            let ours = |e: &EscrowView| own_side(env.store.master(), &me, e).is_ok();
            let discovery = env.sol.find_swaps(&env.signer.pubkey(), ours).await?;
            if discovery.unread > 0 {
                error!(swaps = discovery.unread, "open swaps could not be read: run `recover` again at once");
            }
            if !discovery.complete {
                warn!(
                    "some swaps may be missing: an endpoint did not answer, or the address has too long a history to \
                     find the oldest closed ones"
                );
            }
            if discovery.skipped > 0 {
                warn!(skipped = discovery.skipped, "some accounts or transactions could not be decoded");
            }
            let now = env.sol.now().await?;
            for view in discovery.swaps {
                if known.contains(&view.swap_id) {
                    continue;
                }
                match restore(env.store.master(), &me, &view, genesis, chain.program_id, now) {
                    Ok(RestoredState::Alice(s)) => found.push(SwapRecord::Alice(s)),
                    Ok(RestoredState::Bob(s)) => found.push(SwapRecord::Bob(s)),
                    Err(e) => info!(swap = %hex::encode(view.swap_id), "not recoverable with this seed: {e}"),
                }
            }
            // Our keys and memo for a swap open exactly one escrow (§14.2, I9).
            // Two that open for the same swap id mean something is wrong:
            // act on neither.
            let mut ids: Vec<[u8; 32]> = found.iter().map(SwapRecord::swap_id).collect();
            ids.sort_unstable();
            let dup: Vec<[u8; 32]> = ids.windows(2).filter(|w| w[0] == w[1]).map(|w| w[0]).collect();
            for id in &dup {
                error!(swap = %hex::encode(id), "several escrows claim this swap; not resuming it, inspect manually");
            }
            found.retain(|r| !dup.contains(&r.swap_id()));
            println!("recovered {} swap(s)", found.len());
            for r in &found {
                env.store.save(r)?;
            }
            if let Err(e) = report_forgotten_outputs(&env).await {
                warn!("cannot tell whether the wallet has outputs set aside: {e:#}");
            }
            drive_all(env, found).await;
        }
        Cmd::SettleTo { solana, keypair, swap_id, destination } => {
            // Read-only: a running driver keeps the data directory's lock.
            let store = Store::open(&expand(&cli.data_dir), Access::ReadOnly)?;
            let id = parse_swap_id(swap_id)?;
            let terms = match store.load(&id)? {
                SwapRecord::Alice(s) => s.terms,
                SwapRecord::Bob(s) => s.terms,
            };
            let keypair = solana_keypair::read_keypair_file(expand(keypair))
                .map_err(|e| anyhow!("cannot read Solana keypair {keypair}: {e}"))?;
            let destination: solana_pubkey::Pubkey =
                destination.parse().map_err(|e| anyhow!("destination is not a Solana address: {e}"))?;
            let sol = SolanaRpc::with_proxy(&solana.solana_rpc, to_pubkey(&terms.program_id), solana.proxy.as_deref())?;
            let depositor = to_pubkey(&terms.alice_sol);
            let Some(EscrowAccount::Open(e)) = sol.fetch_escrow(&depositor, &id, CommitmentConfig::finalized()).await?
            else {
                bail!("this swap has no open escrow: it is settled and closed, or was never locked");
            };
            ensure!(
                e.mint != SolPubkey([0; 32]),
                "a SOL escrow pays the beneficiary's address directly; nothing to redirect"
            );
            let beneficiary = match e.phase {
                EscrowPhase::Claimed => e.recipient,
                EscrowPhase::Refunded => e.depositor,
                EscrowPhase::Locked | EscrowPhase::Ready => {
                    bail!("the escrow is still {:?}: nothing to pay out", e.phase)
                }
            };
            ensure!(!e.settled, "the escrow is already paid out");
            ensure!(
                beneficiary == to_sol(&keypair.pubkey()),
                "only the beneficiary ({beneficiary}) can redirect the payout"
            );
            let ix = sol.escrow.settle_token_to(
                &keypair.pubkey(),
                &to_pubkey(&e.address),
                &to_pubkey(&e.mint),
                &to_pubkey(&e.token_program),
                &destination,
                &depositor,
            );
            let sig = sol
                .submit_with(&[ix], &keypair, &SubmitOpts::patient())
                .await
                .map_err(|e| anyhow!("settle_to: {e}"))?;
            println!("paid out to {destination}: {sig}");
        }
        Cmd::FraudProof { solana, swap_id } => {
            let store = Store::open(&expand(&cli.data_dir), Access::ReadOnly)?;
            let SwapRecord::Alice(state) = store.load(&parse_swap_id(swap_id)?)? else {
                bail!("only the party that locked the Solana side can be defrauded");
            };
            let sol =
                SolanaRpc::with_proxy(&solana.solana_rpc, to_pubkey(&state.terms.program_id), solana.proxy.as_deref())?;
            let path = fraud::export(&sol, &store, &state).await?;
            eprintln!("{}", fraud::PRIVACY_NOTICE);
            println!("{}", path.display());
        }
        Cmd::VerifyProof { solana, wallet_rpc, wallet_rpc_login, proof } => {
            let bytes = std::fs::read(proof).with_context(|| format!("reading {}", proof.display()))?;
            let proof: FraudProof = serde_json::from_slice(&bytes).context("parsing the fraud proof")?;
            let sol =
                SolanaRpc::with_proxy(&solana.solana_rpc, to_pubkey(&proof.terms.program_id), solana.proxy.as_deref())?;
            let mut xmr = WalletRpc::new(wallet_rpc, "", "");
            if let Some(login) = wallet_rpc_login {
                xmr = xmr.with_login(login.login());
            }
            let report = fraud::verify(&sol, &xmr, &proof).await?;
            let code = print_report(&report);
            if code != 0 {
                std::process::exit(code);
            }
        }
    }
    Ok(())
}
