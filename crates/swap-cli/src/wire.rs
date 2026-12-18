//! Reference maker/taker protocol (PROTOCOL.md §5, M1–M7): JSON messages in
//! a Noise channel (§5.2) that authenticates the maker by its pinned
//! identity and keeps the taker anonymous.
//!
//! Maker messages that state an offer (M0 `Descriptor`, M2 `Quote`, M4
//! `TermsAccept`), and the lists that name makers (§16), are
//! wrapped in a [`Signed`] envelope: an ed25519 signature by the maker's
//! pinned identity key over `domain ‖ payload`, where `payload` is the exact
//! JSON text and the domain names the message type. The taker verifies
//! strictly before parsing, so signatures never depend on JSON
//! re-serialization, and one message can never be read as the other.

use anyhow::{anyhow, bail, ensure, Context, Result};
use curve25519_dalek::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use swap_core::{
    monero::Network,
    setup::KeySetup,
    terms::{Asset, SolPubkey, SwapTerms},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant};
use zeroize::Zeroizing;

/// A message carried in a [`Signed`] envelope, with its own signature domain
/// (§5.1, CRY-6).
pub trait SignedMessage: Serialize + DeserializeOwned {
    const DOMAIN: &'static [u8];
}

impl SignedMessage for Quote {
    const DOMAIN: &'static [u8] = b"xmr-sol-swap/v1/quote\0";
}

impl SignedMessage for TermsAccept {
    const DOMAIN: &'static [u8] = b"xmr-sol-swap/v1/terms-accept\0";
}

/// What the *taker* wants to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Taker pays the asset and receives XMR: taker is Alice, maker is Bob.
    BuyXmr,
    /// Taker pays XMR and receives the asset: taker is Bob, maker is Alice.
    SellXmr,
}

/// M1.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuoteRequest {
    /// The escrow chain the taker wants to swap on (§4.3).
    #[serde(default)]
    pub chain: swap_core::chain::Chain,
    pub direction: Direction,
    pub xmr_amount: u64,
    /// Lamports a selling taker (Bob) without SOL asks to receive with the
    /// maker's `lock` (§8.1); zero otherwise.
    #[serde(default)]
    pub gas_top_up: u32,
    /// Confirmations the taker wants the maker to wait for its upfront fee
    /// (§8.1): 1 when its XMR lock is funded by outputs the fee does not
    /// touch, 10 when it may need the fee's change; 0 when buying.
    #[serde(default)]
    pub fee_confirmations: u16,
    /// Whether the maker should add privacy delays to its own actions (§12.1).
    #[serde(default)]
    pub privacy: swap_core::policy::Privacy,
}

/// M2 payload. Everything the taker needs to build the terms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quote {
    #[serde(with = "hex::serde")]
    pub quote_id: [u8; 16],
    #[serde(default)]
    pub chain: swap_core::chain::Chain,
    pub direction: Direction,
    pub asset: Asset,
    pub xmr_amount: u64,
    pub sol_amount: u64,
    pub xmr_confirmations: u16,
    pub lock_window: u32,
    pub t0_delay: u32,
    pub t1_delay: u32,
    /// The escrow pays only after the depositor's `ready` (§6.3): always when
    /// the taker buys XMR, never when it sells.
    pub ready_required: bool,
    pub maker_sol: SolPubkey,
    pub monero_network: Network,
    pub solana_genesis: SolPubkey,
    pub program_id: SolPubkey,
    pub xmr_restore_height: u64,
    pub expires_at: i64,
    #[serde(default)]
    pub gas_top_up: u32,
    /// Piconero the taker pays before the maker locks, and where (§8.1).
    #[serde(default)]
    pub upfront_fee_xmr: u64,
    /// Confirmations that fee needs before the maker locks.
    #[serde(default)]
    pub upfront_fee_confirmations: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upfront_fee_address: Option<swap_core::monero::Address>,
}

impl Quote {
    /// The terms this quote describes, with only the taker's entropy set.
    /// The terms of this quote for a taker. A quote names no taker (§5.1):
    /// the taker's address first appears in M3, when it commits.
    pub fn terms(&self, taker_sol: SolPubkey, taker_entropy: [u8; 32]) -> SwapTerms {
        let (alice_sol, bob_sol, alice_entropy, bob_entropy) = match self.direction {
            Direction::BuyXmr => (taker_sol, self.maker_sol, taker_entropy, [0u8; 32]),
            Direction::SellXmr => (self.maker_sol, taker_sol, [0u8; 32], taker_entropy),
        };
        SwapTerms {
            version: swap_core::terms::PROTOCOL_VERSION,
            chain: self.chain,
            solana_genesis: self.solana_genesis.0,
            program_id: self.program_id,
            monero_network: self.monero_network,
            alice_sol,
            bob_sol,
            asset: self.asset,
            sol_amount: self.sol_amount,
            xmr_amount: self.xmr_amount,
            xmr_confirmations: self.xmr_confirmations,
            lock_window: self.lock_window,
            t0_delay: self.t0_delay,
            t1_delay: self.t1_delay,
            ready_required: self.ready_required,
            xmr_restore_height: self.xmr_restore_height,
            expires_at: self.expires_at,
            gas_top_up: self.gas_top_up,
            upfront_fee_xmr: self.upfront_fee_xmr,
            upfront_fee_confirmations: self.upfront_fee_confirmations,
            upfront_fee_address: self.upfront_fee_address,
            alice_entropy,
            bob_entropy,
        }
    }
}

/// Sets the maker's entropy slot of `terms`.
pub fn with_maker_entropy(mut terms: SwapTerms, direction: Direction, entropy: [u8; 32]) -> SwapTerms {
    match direction {
        Direction::BuyXmr => terms.bob_entropy = entropy,
        Direction::SellXmr => terms.alice_entropy = entropy,
    }
    terms
}

/// M4 payload: the maker's entropy fixes `D`, which the maker signs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TermsAccept {
    #[serde(with = "hex::serde")]
    pub quote_id: [u8; 16],
    #[serde(with = "hex::serde")]
    pub maker_entropy: [u8; 32],
    #[serde(with = "hex::serde")]
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signed {
    pub payload: String,
    pub signature: String,
}

impl Signed {
    pub fn sign<T: SignedMessage>(key: &SigningKey, value: &T) -> Result<Self> {
        let payload = serde_json::to_string(value)?;
        let sig = key.sign(&[T::DOMAIN, payload.as_bytes()].concat());
        Ok(Self { payload, signature: hex::encode(sig.to_bytes()) })
    }

    /// Strict verification (`verify_strict`: canonical `s`, no small-order
    /// `R` or key), so every verifier agrees on what was signed.
    pub fn open<T: SignedMessage>(&self, signer: &VerifyingKey) -> Result<T> {
        let mut sig = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut sig).context("signature encoding")?;
        signer
            .verify_strict(&[T::DOMAIN, self.payload.as_bytes()].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| anyhow!("the signature is invalid: wrong signer or tampered message"))?;
        Ok(serde_json::from_str(&self.payload)?)
    }
}

/// The peer ended the negotiation, and said so.
#[derive(Debug)]
pub struct PeerError(pub String);

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer reported: {}", self.0)
    }
}

impl std::error::Error for PeerError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    /// M0, optional: what does this maker offer now? One per connection.
    DescriptorRequest,
    Descriptor(Signed),
    QuoteRequest(QuoteRequest),
    Quote(Signed),
    TermsProposal {
        #[serde(with = "hex::serde")]
        quote_id: [u8; 16],
        terms: SwapTerms,
    },
    TermsAccept(Signed),
    KeySetup(KeySetup),
    /// M7, maker as Bob → Alice: signature over the §15 lock commitment.
    LockCommitment {
        #[serde(with = "hex::serde")]
        signature: [u8; 64],
    },
    /// M6a, seller as Bob → maker as Alice, when there is an upfront fee: the
    /// signed transaction that pays it, which nobody has sent yet (§8.1).
    FeeTransaction {
        #[serde(with = "hex::serde")]
        transaction: Vec<u8>,
    },
    /// M7, maker as Alice → Bob: signature over the setup acknowledgement,
    /// sent once the swap is on the maker's disk and its SOL reserved (§5.1).
    SetupAck {
        #[serde(with = "hex::serde")]
        signature: [u8; 64],
    },
    /// M8, buyer → maker as Bob: the signed `lock`, which nobody has sent yet
    /// (§8.5, C4).
    LockTransaction {
        #[serde(with = "hex::serde")]
        transaction: Vec<u8>,
    },
    /// M9, maker as Bob → buyer: its XMR is signed and set aside, and it is
    /// sending the lock.
    LockAccepted,
    Error {
        message: String,
    },
}

pub fn identity_to_string(key: &VerifyingKey) -> String {
    swap_core::terms::SolPubkey(key.to_bytes()).to_string()
}

pub fn identity_from_str(s: &str) -> Result<VerifyingKey> {
    let k: SolPubkey = s.parse().map_err(|e| anyhow!("maker identity: {e}"))?;
    let key = VerifyingKey::from_bytes(&k.0).map_err(|_| anyhow!("maker identity is not a valid ed25519 key"))?;
    // A small-order or torsioned key would make the maker's signatures
    // repudiable (§15, CRY-6).
    ensure!(swap_core::fraud::is_sound_identity(&key), "maker identity is not a sound ed25519 key");
    Ok(key)
}

// ---------------------------------------------------------------- transport

/// The negotiation channel's Noise protocol (§5.2). NX: the taker is
/// anonymous, with a fresh ephemeral key per connection; the maker sends its
/// static key encrypted, signed by its pinned identity.
pub const NOISE_PARAMS: &str = "Noise_NX_25519_ChaChaPoly_SHA256";
/// Bound into the handshake hash: a peer speaking anything else fails it.
pub const NOISE_PROLOGUE: &[u8] = b"xmr-sol-swap/v1/noise";
/// Domain of the identity's signature over the maker's Noise static key.
pub const NOISE_STATIC_DOMAIN: &[u8] = b"xmr-sol-swap/v1/noise-static\0";
/// Plaintexts are padded with JSON whitespace to a multiple of this, so a
/// message's size reveals neither its amounts nor its addresses.
const PAD: usize = 512;
/// A Noise message, the largest frame.
const MAX_FRAME: usize = 65_535;
const TAG: usize = 16;
/// The largest plaintext; a KeySetup is < 1 KiB.
const MAX_PLAINTEXT: usize = MAX_FRAME - TAG;

/// Time a peer has to deliver each message.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(120);
/// Time a taker gives the maker to complete the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Opening a connection through a proxy: the first one to an onion service
/// builds circuits to it, which can take a minute. Tor gives up after two.
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// Time to deliver a closing error, deadline or not.
const ERROR_TIMEOUT: Duration = Duration::from_secs(5);

/// A maker's transport keys: a static X25519 key derived from its master
/// secret, and its identity's signature binding that key to it.
pub struct MakerTransport {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    signature: [u8; 64],
}

impl MakerTransport {
    pub fn new(identity: &SigningKey, secret: Zeroizing<[u8; 32]>) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
        let signature = identity.sign(&[NOISE_STATIC_DOMAIN, &public].concat()).to_bytes();
        Self { secret, public, signature }
    }

    /// The static X25519 public key.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// The identity's signature over the static key, the handshake payload.
    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }
}

/// An encrypted, authenticated negotiation channel (§5.2). Every read and
/// write is bounded in time, by `MESSAGE_TIMEOUT` and by the connection's
/// deadline if one is set, so a peer that stalls, or stops reading, cannot
/// hold a negotiation open.
pub struct Conn {
    read: OwnedReadHalf,
    write: OwnedWriteHalf,
    noise: snow::TransportState,
    deadline: Option<Instant>,
}

impl Conn {
    /// Taker side: opens the channel and authenticates the maker against its
    /// pinned identity before anything else is sent.
    pub async fn connect(stream: TcpStream, maker: &VerifyingKey) -> Result<Self> {
        let (mut read, mut write) = stream.into_split();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?).prologue(NOISE_PROLOGUE)?.build_initiator()?;
        let mut buf = vec![0u8; MAX_FRAME];
        let n = hs.write_message(&[], &mut buf)?;
        write_frame(&mut write, &buf[..n], deadline).await.context("maker handshake")?;
        let frame = read_frame(&mut read, deadline)
            .await
            .context("maker handshake (the maker may be busy or limiting new connections)")?;
        let mut payload = vec![0u8; MAX_FRAME];
        let n = hs.read_message(&frame, &mut payload).map_err(|_| anyhow!("maker handshake failed"))?;
        let static_key = hs.get_remote_static().context("maker handshake carries no static key")?;
        let signature: [u8; 64] =
            payload[..n].try_into().map_err(|_| anyhow!("maker handshake carries no identity signature"))?;
        maker
            .verify_strict(&[NOISE_STATIC_DOMAIN, static_key].concat(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("the maker's transport key is not signed by the pinned identity"))?;
        Ok(Self { read, write, noise: hs.into_transport_mode()?, deadline: None })
    }

    /// Maker side: answers a taker's handshake by `deadline`, which stays
    /// the connection's deadline.
    pub async fn accept(stream: TcpStream, keys: &MakerTransport, deadline: Instant) -> Result<Self> {
        let (mut read, mut write) = stream.into_split();
        let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?)
            .prologue(NOISE_PROLOGUE)?
            .local_private_key(&keys.secret[..])?
            .build_responder()?;
        let frame = read_frame(&mut read, deadline).await.context("taker handshake")?;
        let mut payload = vec![0u8; MAX_FRAME];
        let n = hs.read_message(&frame, &mut payload).map_err(|_| anyhow!("taker handshake failed"))?;
        ensure!(n == 0, "taker handshake carries an unexpected payload");
        let mut buf = vec![0u8; MAX_FRAME];
        let n = hs.write_message(&keys.signature, &mut buf)?;
        write_frame(&mut write, &buf[..n], deadline).await.context("taker handshake")?;
        Ok(Self { read, write, noise: hs.into_transport_mode()?, deadline: Some(deadline) })
    }

    /// Bounds every later read and write to end by `at`.
    pub fn set_deadline(&mut self, at: Instant) {
        self.deadline = Some(at);
    }

    fn budget(&self) -> Duration {
        self.deadline.map_or(MESSAGE_TIMEOUT, |d| d.saturating_duration_since(Instant::now()).min(MESSAGE_TIMEOUT))
    }

    pub async fn send(&mut self, msg: &Msg) -> Result<()> {
        let budget = self.budget();
        self.send_within(msg, budget).await
    }

    async fn send_within(&mut self, msg: &Msg, budget: Duration) -> Result<()> {
        let mut plain = serde_json::to_vec(msg)?;
        ensure!(plain.len() <= MAX_PLAINTEXT, "message too long");
        plain.resize(plain.len().div_ceil(PAD).saturating_mul(PAD).min(MAX_PLAINTEXT), b' ');
        let mut frame = vec![0u8; plain.len() + TAG];
        let n = self.noise.write_message(&plain, &mut frame)?;
        write_frame(&mut self.write, &frame[..n], Instant::now() + budget).await
    }

    /// Reads one message: at most one frame of `MAX_FRAME` bytes is ever
    /// buffered, and it must authenticate before it is parsed.
    pub async fn recv(&mut self) -> Result<Msg> {
        let deadline = Instant::now() + self.budget();
        let frame = read_frame(&mut self.read, deadline).await?;
        let mut plain = vec![0u8; frame.len()];
        let n = self.noise.read_message(&frame, &mut plain).map_err(|_| anyhow!("message failed authentication"))?;
        match serde_json::from_slice(&plain[..n])? {
            Msg::Error { message } => Err(PeerError(message).into()),
            m => Ok(m),
        }
    }

    pub async fn fail(&mut self, message: impl Into<String>) {
        let _ = self.send_within(&Msg::Error { message: message.into() }, ERROR_TIMEOUT).await;
    }
}

/// Opens a TCP connection to `address` (`host:port`), through a SOCKS5 proxy
/// when one is given. The proxy then resolves the name, so no DNS query
/// leaks it and onion addresses work (PRIV-6). An address on this machine is
/// dialled directly: Tor refuses private addresses.
pub async fn dial(address: &str, proxy: Option<&str>) -> Result<TcpStream> {
    match proxy.filter(|_| !swap_monero::is_loopback_url(&format!("tcp://{address}"))) {
        Some(proxy) => {
            let at = proxy.trim_start_matches("socks5h://").trim_end_matches('/');
            let stream =
                tokio::time::timeout(PROXY_CONNECT_TIMEOUT, tokio_socks::tcp::Socks5Stream::connect(at, address))
                    .await
                    .with_context(|| format!("connecting to {address} through {proxy}: timed out"))?
                    .with_context(|| format!("connecting to {address} through {proxy}"))?;
            Ok(stream.into_inner())
        }
        None => tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(address))
            .await
            .with_context(|| format!("connecting to {address}: timed out"))?
            .with_context(|| format!("connecting to {address}")),
    }
}

/// Accepts only `socks5h://host:port`: the proxy resolves names, so no DNS
/// query leaks an endpoint, and onion addresses work.
pub fn parse_proxy(s: &str) -> std::result::Result<String, String> {
    let rest = s.strip_prefix("socks5h://").ok_or_else(|| {
        if s.starts_with("socks5://") {
            "use socks5h:// so the proxy resolves names; socks5:// leaks DNS queries".to_string()
        } else {
            "the proxy must be a socks5h:// URL, e.g. socks5h://127.0.0.1:9050".to_string()
        }
    })?;
    match rest.trim_end_matches('/').rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0) => Ok(s.to_string()),
        _ => Err("the proxy must name a host and a port, e.g. socks5h://127.0.0.1:9050".into()),
    }
}

/// `len (u16, big-endian) ‖ frame`.
async fn write_frame(w: &mut OwnedWriteHalf, frame: &[u8], deadline: Instant) -> Result<()> {
    let len = u16::try_from(frame.len()).context("frame too long")?;
    let bytes = [&len.to_be_bytes()[..], frame].concat();
    tokio::time::timeout_at(deadline, w.write_all(&bytes)).await.context("peer is not reading")??;
    Ok(())
}

async fn read_frame(r: &mut OwnedReadHalf, deadline: Instant) -> Result<Vec<u8>> {
    let read = async {
        let mut len = [0u8; 2];
        r.read_exact(&mut len).await?;
        let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
        r.read_exact(&mut frame).await?;
        Ok::<_, std::io::Error>(frame)
    };
    match tokio::time::timeout_at(deadline, read).await.context("peer timed out")? {
        Ok(frame) if frame.is_empty() => bail!("empty frame"),
        Ok(frame) => Ok(frame),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => bail!("peer closed the connection"),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::OsRng, RngCore};

    #[test]
    fn envelope_rejects_tampering_and_wrong_key() {
        let k = SigningKey::generate(&mut OsRng);
        let accept = TermsAccept { quote_id: [1; 16], maker_entropy: [2; 32], digest: [3; 32] };
        let signed = Signed::sign(&k, &accept).unwrap();
        let back: TermsAccept = signed.open(&k.verifying_key()).unwrap();
        assert_eq!(back.digest, [3; 32]);

        let mut tampered = signed.clone();
        tampered.payload = tampered.payload.replacen("3", "4", 1);
        assert!(tampered.open::<TermsAccept>(&k.verifying_key()).is_err());

        let other = SigningKey::generate(&mut OsRng);
        assert!(signed.open::<TermsAccept>(&other.verifying_key()).is_err());

        // A terms acceptance never opens as a quote, even where the JSON
        // could parse as one: each message type has its own domain.
        let mut as_quote = signed.clone();
        as_quote.payload = signed.payload.clone();
        assert!(as_quote.open::<Quote>(&k.verifying_key()).unwrap_err().to_string().contains("signature"));

        let id = identity_to_string(&k.verifying_key());
        assert_eq!(identity_from_str(&id).unwrap(), k.verifying_key());
    }

    /// The envelope domains are the ones published in the test vectors.
    #[test]
    fn envelope_domains_match_the_test_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/test-vectors.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let tag = |k: &str| v["domain_tags"][k].as_str().unwrap().replace("\\0", "\0").into_bytes();
        assert_eq!(tag("quote_envelope"), Quote::DOMAIN);
        assert_eq!(tag("terms_accept_envelope"), TermsAccept::DOMAIN);
        assert_eq!(tag("descriptor_envelope"), crate::discovery::Descriptor::DOMAIN);
        assert_eq!(tag("maker_list_envelope"), crate::discovery::MakerList::DOMAIN);
    }

    /// CRY-6: a pinned identity must be torsion-free, not only of large order.
    #[test]
    fn torsioned_identities_are_refused() {
        // (0, −1), the point of order 2: y = p − 1, x even.
        let mut order_two = [0xffu8; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;
        let torsion = VerifyingKey::from_bytes(&order_two).unwrap().to_edwards();
        let k = SigningKey::generate(&mut OsRng);
        let torsioned = k.verifying_key().to_edwards() + torsion;
        let id = SolPubkey(torsioned.compress().to_bytes()).to_string();
        assert!(identity_from_str(&id).unwrap_err().to_string().contains("not a sound"));
        assert!(identity_from_str(&SolPubkey(order_two).to_string()).is_err());
    }

    fn maker_keys() -> (SigningKey, MakerTransport) {
        let identity = SigningKey::generate(&mut OsRng);
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(secret.as_mut());
        let keys = MakerTransport::new(&identity, secret);
        (identity, keys)
    }

    /// (taker, maker) over a real socket.
    async fn pair() -> (Conn, Conn) {
        let (identity, keys) = maker_keys();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let maker = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap().0;
            Conn::accept(stream, &keys, Instant::now() + Duration::from_secs(10)).await.unwrap()
        });
        let taker = Conn::connect(TcpStream::connect(addr).await.unwrap(), &identity.verifying_key()).await.unwrap();
        (taker, maker.await.unwrap())
    }

    #[tokio::test]
    async fn messages_round_trip_padded_and_authenticated() {
        let (mut taker, mut maker) = pair().await;
        let request = Msg::QuoteRequest(QuoteRequest {
            chain: Default::default(),
            direction: Direction::SellXmr,
            xmr_amount: 7,
            gas_top_up: 0,
            fee_confirmations: 1,
            privacy: Default::default(),
        });
        taker.send(&request).await.unwrap();
        assert!(matches!(maker.recv().await.unwrap(), Msg::QuoteRequest(r) if r.xmr_amount == 7));
        maker.fail("refused").await;
        assert!(taker.recv().await.unwrap_err().to_string().contains("peer reported: refused"));

        // Sizes come in 512-byte steps: a longer amount is not visible.
        let mut raw = [0u8; 2];
        taker.send(&request).await.unwrap();
        maker.read.read_exact(&mut raw).await.unwrap();
        assert_eq!(usize::from(u16::from_be_bytes(raw)), PAD + TAG);
    }

    #[test]
    fn only_socks5h_proxies_are_accepted() {
        assert!(parse_proxy("socks5h://127.0.0.1:9050").is_ok());
        assert!(parse_proxy("socks5h://tor:9050/").is_ok());
        assert!(parse_proxy("socks5://127.0.0.1:9050").unwrap_err().contains("leaks DNS"));
        assert!(parse_proxy("http://127.0.0.1:8080").is_err());
        assert!(parse_proxy("socks5h://127.0.0.1").is_err());
        assert!(parse_proxy("socks5h://:9050").is_err());
    }

    /// A minimal SOCKS5 proxy (no authentication, CONNECT): records the
    /// requested target and relays to the local maker.
    async fn socks5_proxy(maker: std::net::SocketAddr) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("socks5h://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            c.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; usize::from(head[1])];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 4];
            c.read_exact(&mut req).await.unwrap();
            assert_eq!((req[0], req[1], req[3]), (5, 1, 3), "CONNECT to a name, resolved by the proxy");
            let mut len = [0u8; 1];
            c.read_exact(&mut len).await.unwrap();
            let mut name = vec![0u8; usize::from(len[0]) + 2];
            c.read_exact(&mut name).await.unwrap();
            let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
            tx.send(format!("{}:{port}", String::from_utf8_lossy(&name[..name.len() - 2]))).unwrap();
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut upstream = TcpStream::connect(maker).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut upstream).await;
        });
        (url, rx)
    }

    #[tokio::test]
    async fn a_taker_reaches_the_maker_through_a_socks5_proxy() {
        let (identity, keys) = maker_keys();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let maker_at = listener.local_addr().unwrap();
        let maker = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap().0;
            let mut conn = Conn::accept(stream, &keys, Instant::now() + Duration::from_secs(10)).await.unwrap();
            // The taker's message arrives as a peer-reported error.
            conn.recv().await.unwrap_err().to_string()
        });
        let (proxy, requested) = socks5_proxy(maker_at).await;
        // A name, not an address: only the proxy may resolve it.
        let target = format!("maker.example.onion:{}", maker_at.port());
        let stream = dial(&target, Some(&proxy)).await.unwrap();
        let mut taker = Conn::connect(stream, &identity.verifying_key()).await.unwrap();
        taker.send(&Msg::Error { message: "over tor".into() }).await.unwrap();
        assert_eq!(requested.await.unwrap(), target);
        assert_eq!(maker.await.unwrap(), "peer reported: over tor");
    }

    #[tokio::test]
    async fn a_maker_on_this_machine_is_dialled_without_the_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        // Nothing listens on the proxy's port: the dial must not use it.
        for address in [at.to_string(), format!("localhost:{}", at.port())] {
            dial(&address, Some("socks5h://127.0.0.1:9")).await.unwrap();
        }
        let refused = dial("maker.example.onion:7070", Some("socks5h://127.0.0.1:9")).await.unwrap_err();
        assert!(format!("{refused:#}").contains("through socks5h://127.0.0.1:9"), "{refused:#}");
    }

    #[tokio::test]
    async fn a_tampered_frame_fails_authentication() {
        let (mut taker, mut maker) = pair().await;
        let mut frame = vec![0u8; PAD + TAG];
        taker.noise.write_message(&[b' '; PAD], &mut frame).unwrap();
        frame[7] ^= 1;
        write_frame(&mut taker.write, &frame, Instant::now() + Duration::from_secs(5)).await.unwrap();
        assert!(maker.recv().await.unwrap_err().to_string().contains("authentication"));
    }

    #[tokio::test]
    async fn a_maker_without_the_pinned_identity_is_refused() {
        let (_, keys) = maker_keys();
        let impostor_pin = SigningKey::generate(&mut OsRng).verifying_key();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let stream = listener.accept().await.unwrap().0;
            let _ = Conn::accept(stream, &keys, Instant::now() + Duration::from_secs(10)).await;
        });
        let err = Conn::connect(TcpStream::connect(addr).await.unwrap(), &impostor_pin).await.err().unwrap();
        assert!(err.to_string().contains("not signed by the pinned identity"), "{err}");
    }

    #[tokio::test]
    async fn a_stalled_or_plaintext_peer_ends_the_handshake() {
        let (_, keys) = maker_keys();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // A peer that sends half a length prefix and stalls.
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled.write_all(&[0]).await.unwrap();
        let stream = listener.accept().await.unwrap().0;
        let err = Conn::accept(stream, &keys, Instant::now() + Duration::from_millis(200)).await.err().unwrap();
        assert!(format!("{err:#}").contains("timed out"), "{err:#}");
        // A peer speaking the old plaintext protocol.
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain.write_all(b"{\"type\":\"quote_request\"}\n").await.unwrap();
        let stream = listener.accept().await.unwrap().0;
        assert!(Conn::accept(stream, &keys, Instant::now() + Duration::from_millis(500)).await.is_err());
    }
}
