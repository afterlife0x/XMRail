//! Cross-implementation test vectors (`docs/test-vectors.json`).
//!
//! Every value a second implementation (e.g. a wallet in Dart or C++) must
//! reproduce byte for byte: master secret, key derivation, terms encoding and
//! digest, recovery memo, spend-key proof, joint address and the maker's lock
//! commitment. This test regenerates them and compares with the committed
//! file; run with `UPDATE_VECTORS=1` to rewrite it after a deliberate change.

use std::path::PathBuf;

use curve25519_dalek::{constants::EIGHT_TORSION, edwards::CompressedEdwardsY, MontgomeryPoint};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use swap_core::{
    fraud::{LockCommitment, SetupAck},
    keys::{KeyProof, MasterSecret, PublicKey, SecretKey, SPEND_TAG, VIEW_TAG},
    memo::{MemoContext, RecoveryMemo},
    monero::Network,
    setup::{JointKeys, OwnKeys, PeerKeys},
    terms::{Asset, SolPubkey, SwapTerms, PROTOCOL_VERSION},
    Role,
};

/// Deterministic byte stream (SHA-512 in counter mode) so that the proof
/// vector is stable across `rand` versions. Never use outside tests.
struct FixedRng {
    seed: &'static [u8],
    counter: u64,
    buf: Vec<u8>,
}

impl FixedRng {
    fn new(seed: &'static [u8]) -> Self {
        Self { seed, counter: 0, buf: vec![] }
    }
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.buf.is_empty() {
                let mut h = Sha512::new();
                h.update(self.seed);
                h.update(self.counter.to_le_bytes());
                self.counter += 1;
                self.buf = h.finalize().to_vec();
            }
            *byte = self.buf.remove(0);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

fn h(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

/// A fixed subaddress for the gas fee (keys from fixed scalars).
fn fee_address() -> swap_core::monero::Address {
    swap_core::monero::Address {
        network: Network::Mainnet,
        kind: swap_core::monero::AddressKind::Subaddress,
        spend: SecretKey::from_bytes([0x0a; 32]).unwrap().public_key().to_bytes(),
        view: SecretKey::from_bytes([0x0b; 32]).unwrap().public_key().to_bytes(),
    }
}

/// A wallet user's sale: a fee at one confirmation, no `ready` required.
fn terms(asset: Asset) -> SwapTerms {
    SwapTerms {
        version: PROTOCOL_VERSION,
        chain: swap_core::chain::Chain::Solana,
        solana_genesis: [0x11; 32],
        program_id: SolPubkey([0x22; 32]),
        monero_network: Network::Mainnet,
        alice_sol: SolPubkey([0x33; 32]),
        bob_sol: SolPubkey([0x44; 32]),
        asset,
        sol_amount: 750_000_000,
        xmr_amount: 500_000_000_000,
        xmr_confirmations: 10,
        lock_window: 1_200,
        t0_delay: 5_400,
        t1_delay: 32_400,
        ready_required: false,
        xmr_restore_height: 3_100_000,
        expires_at: 1_800_000_300,
        gas_top_up: 1_000_000,
        upfront_fee_xmr: 666_667,
        upfront_fee_confirmations: 1,
        upfront_fee_address: Some(fee_address()),
        alice_entropy: [0x55; 32],
        bob_entropy: [0x66; 32],
    }
}

fn vectors() -> Value {
    // Master secrets from Monero wallets (§14.1).
    // Each party's Monero private spend key, canonical scalars below l.
    let mut alice_spend = [0xa1u8; 32];
    alice_spend[31] = 0x0a;
    let mut bob_spend: [u8; 32] = Sha256::digest(b"bob monero wallet").into();
    bob_spend[31] &= 0x0f;
    let ma = MasterSecret::from_monero_spend_key(&SecretKey::from_bytes(alice_spend).expect("canonical"));
    let mb = MasterSecret::from_monero_spend_key(&SecretKey::from_bytes(bob_spend).expect("canonical"));

    // Terms and digest (§4).
    let native = terms(Asset::Native);
    // A wallet user's purchase: no fee, `ready` required (§6.3).
    let token = SwapTerms {
        t0_delay: 10_800,
        t1_delay: 10_800,
        ready_required: true,
        gas_top_up: 0,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
        ..terms(Asset::Token {
            mint: SolPubkey([0x77; 32]),
            token_program: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb".parse().expect("valid base58"),
        })
    };
    let d = native.digest();

    // Per-swap keys (§3.3).
    let ka = OwnKeys::derive(&ma, &d, Role::Alice);
    let kb = OwnKeys::derive(&mb, &d, Role::Bob);
    let key_entry = |k: &OwnKeys| {
        json!({
            "spend_secret": h(k.spend.to_bytes().as_ref()),
            "view_secret": h(k.view.to_bytes().as_ref()),
            "spend_public": k.spend_public().to_hex(),
            "view_public": k.view.public_key().to_hex(),
        })
    };
    // Same tag, master and digest, other role: must differ.
    let alice_as_bob = SecretKey::derive(SPEND_TAG, &ma, &d, Role::Bob);

    // Joint wallet (§3.2).
    let peer_b = PeerKeys { spend_public: kb.spend_public(), view_secret: kb.view.clone() };
    let joint = JointKeys::combine(&ka, &peer_b).expect("valid shares");
    let addresses: Value = [Network::Mainnet, Network::Stagenet, Network::Testnet]
        .into_iter()
        .map(|n| (format!("{n:?}").to_lowercase(), json!(joint.address(n).to_string())))
        .collect::<serde_json::Map<_, _>>()
        .into();

    // Recovery memos (§14.2): each party seals the other's view share.
    let alice_memo = RecoveryMemo {
        counterparty_view: kb.view.clone(),
        xmr_amount: native.xmr_amount,
        xmr_restore_height: native.xmr_restore_height,
        xmr_confirmations: native.xmr_confirmations,
        monero_network: native.monero_network,
    };
    let bob_memo = RecoveryMemo { counterparty_view: ka.view.clone(), ..alice_memo.clone() };

    // Spend-key proof (§5.2) with a fixed nonce stream.
    let proof = KeyProof::prove(&kb.spend, &d, Role::Bob, &mut FixedRng::new(b"xmr-sol-swap test vector nonce"));

    // Maker lock commitment (§15.1) with a fixed ed25519 identity.
    let maker = SigningKey::from_bytes(&[0x99; 32]);
    let commitment = LockCommitment::new(d, kb.spend_public(), &joint);
    // Setup acknowledgement (M7 from a maker acting as Alice, §5.1).
    let ack = SetupAck { swap_id: d };

    // A maker's long-term keys from its master secret (§5.1, §5.2): the
    // identity and the Noise static key it signs.
    let derive = |info: &[u8]| {
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(None, ma.as_bytes()).expand(info, &mut out).expect("32 bytes");
        out
    };
    let identity_seed = derive(b"xmr-sol-swap/v1/identity");
    let identity = SigningKey::from_bytes(&identity_seed);
    let noise_secret = derive(b"xmr-sol-swap/v1/noise-static");
    let noise_public = MontgomeryPoint::mul_base_clamped(noise_secret).to_bytes();
    let noise_signature = identity.sign(&[&b"xmr-sol-swap/v1/noise-static\0"[..], &noise_public].concat());

    // Recovery memo contexts (§14.2): role, swap and the escrow's public fields.
    let alice_ctx = MemoContext::for_terms(&native, Role::Alice, &ka.spend_public(), &kb.spend_public());
    let bob_ctx = MemoContext { role: Role::Bob, ..alice_ctx };
    let context_entry = |c: &MemoContext| {
        json!({
            "role_byte": c.role as u8, "swap_id": h(c.swap_id), "program_id": h(c.program_id.0),
            "depositor": h(c.depositor.0), "recipient": h(c.recipient.0), "mint": h(c.mint.0),
            "token_program": h(c.token_program.0), "amount": c.amount,
            "refund_point": h(c.refund_point), "claim_point": h(c.claim_point),
            "ready_required": c.ready_required,
        })
    };

    json!({
        "description": "Test vectors for xmr-sol-swap v1 (docs/PROTOCOL.md). All byte strings are hex; integers are little-endian where encoded. Regenerate with UPDATE_VECTORS=1 cargo test -p swap-core --test vectors.",
        "protocol_version": PROTOCOL_VERSION,
        "domain_tags": {
            "terms": "xmr-sol-swap/v1/terms",
            "spend": String::from_utf8_lossy(SPEND_TAG),
            "view": String::from_utf8_lossy(VIEW_TAG),
            "master_hkdf_info": "xmr-sol-swap/v1/master",
            "memo_key_info_prefix": "xmr-sol-swap/v1/memo-key",
            "memo_aad_tag": "xmr-sol-swap/v1/memo-aad",
            "key_proof": "xmr-sol-swap/v1/spend-key-proof",
            "key_proof_nonce": "xmr-sol-swap/v1/spend-key-proof-nonce",
            "lock_commitment": "xmr-sol-swap/v1/lock-commitment\\0",
            "setup_ack": "xmr-sol-swap/v1/setup-ack\\0",
            "quote_envelope": "xmr-sol-swap/v1/quote\\0",
            "terms_accept_envelope": "xmr-sol-swap/v1/terms-accept\\0",
            "descriptor_envelope": "xmr-sol-swap/v1/descriptor\\0",
            "maker_list_envelope": "xmr-sol-swap/v1/maker-list\\0",
            "identity_hkdf_info": "xmr-sol-swap/v1/identity",
            "noise_static_hkdf_info": "xmr-sol-swap/v1/noise-static",
            "noise_static_signature": "xmr-sol-swap/v1/noise-static\\0",
            "noise_prologue": "xmr-sol-swap/v1/noise",
        },
        "master_secret": [
            { "monero_spend_key": h(alice_spend), "master": h(ma.as_bytes()) },
            { "monero_spend_key": h(bob_spend), "master": h(mb.as_bytes()) },
        ],
        "terms": [
            { "asset": "native", "json": native, "encoding": h(native.encode()), "digest": h(native.digest()) },
            { "asset": "token", "json": token, "encoding": h(token.encode()), "digest": h(token.digest()) },
        ],
        "keys": {
            "digest": h(d),
            "alice": { "master": h(ma.as_bytes()), "role_byte": Role::Alice as u8, "derived": key_entry(&ka) },
            "bob": { "master": h(mb.as_bytes()), "role_byte": Role::Bob as u8, "derived": key_entry(&kb) },
            "alice_master_with_bob_role_spend_secret": h(alice_as_bob.to_bytes().as_ref()),
        },
        "joint": {
            "spend_public": joint.spend_public.to_hex(),
            "view_secret": h(joint.view.to_bytes().as_ref()),
            "view_public": joint.view.public_key().to_hex(),
            "address": addresses,
        },
        "recovery_memo": [
            {
                "sealer": "alice", "master": h(ma.as_bytes()), "context": context_entry(&alice_ctx),
                "counterparty_view": h(kb.view.to_bytes().as_ref()),
                "xmr_amount": alice_memo.xmr_amount, "xmr_restore_height": alice_memo.xmr_restore_height,
                "xmr_confirmations": alice_memo.xmr_confirmations, "monero_network_byte": alice_memo.monero_network as u8,
                "sealed": h(alice_memo.seal(&ma, &alice_ctx)),
            },
            {
                "sealer": "bob", "master": h(mb.as_bytes()), "context": context_entry(&bob_ctx),
                "counterparty_view": h(ka.view.to_bytes().as_ref()),
                "xmr_amount": bob_memo.xmr_amount, "xmr_restore_height": bob_memo.xmr_restore_height,
                "xmr_confirmations": bob_memo.xmr_confirmations, "monero_network_byte": bob_memo.monero_network as u8,
                "sealed": h(bob_memo.seal(&mb, &bob_ctx)),
            },
        ],
        "key_proof": {
            "note": "Bob's proof of knowledge of his spend share; verifiers must accept it. Its nonce is hedged (§5.2): auxiliary randomness from a test-only stream.",
            "digest": h(d), "role_byte": Role::Bob as u8, "spend_public": kb.spend_public().to_hex(),
            "proof": serde_json::to_value(proof).expect("serializable"),
        },
        "lock_commitment": {
            "maker_secret": h([0x99u8; 32]),
            "maker_public": h(maker.verifying_key().to_bytes()),
            "message": h(commitment.message()),
            "signature": h(commitment.sign(&maker)),
        },
        "maker_keys": {
            "note": "From the first master_secret. The Noise static key is X25519 (RFC 7748); the identity signs it.",
            "noise_protocol": "Noise_NX_25519_ChaChaPoly_SHA256",
            "master": h(ma.as_bytes()),
            "identity_seed": h(identity_seed),
            "identity_public": h(identity.verifying_key().to_bytes()),
            "noise_static_secret": h(noise_secret),
            "noise_static_public": h(noise_public),
            "noise_static_signature": h(noise_signature.to_bytes()),
        },
        "setup_ack": {
            "note": "Signed with the lock_commitment maker key.",
            "message": h(ack.message()),
            "signature": h(ack.sign(&maker)),
        },
        "negative": negative_vectors(&kb.spend_public(), &d, &proof),
    })
}

/// Inputs every implementation must refuse (§3.1, §3.4).
fn negative_vectors(valid_public: &PublicKey, digest: &[u8; 32], proof: &KeyProof) -> Value {
    let point = CompressedEdwardsY(valid_public.to_bytes()).decompress().expect("valid point");
    let mut p_plus_1 = [0xffu8; 32];
    p_plus_1[0] = 0xee;
    p_plus_1[31] = 0x7f;
    let mut negative_zero = [0u8; 32];
    negative_zero[0] = 1;
    negative_zero[31] = 0x80;
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut order_two = [0xffu8; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    let off_curve = (2u8..)
        .map(|y| {
            let mut b = [0u8; 32];
            b[0] = y;
            b
        })
        .find(|b| CompressedEdwardsY(*b).decompress().is_none())
        .expect("some small y is off the curve");
    let torsioned = (point + EIGHT_TORSION[1]).compress().to_bytes();
    let points = [
        (p_plus_1, "non-canonical encoding (y >= p)"),
        (negative_zero, "negative zero: x = 0 with the sign bit set"),
        (identity, "the identity"),
        (order_two, "small order (torsion only)"),
        (off_curve, "not on the curve"),
        (torsioned, "a valid point plus a torsion component"),
    ];

    let mut ell = [0u8; 32];
    ell[..16].copy_from_slice(&hex::decode("edd3f55c1a631258d69cf7a2def9de14").expect("hex"));
    ell[31] = 0x10;
    let mut top = [0xffu8; 32];
    top[31] = 0x7f;
    let scalars = [([0u8; 32], "zero"), (ell, "not canonical: equal to l"), (top, "not canonical: above l")];

    // z + l: the same response modulo l, in a non-canonical encoding.
    let mut encoded = serde_json::to_value(proof).expect("serializable");
    let response = hex::decode(encoded["response"].as_str().expect("hex")).expect("hex");
    let half = |b: &[u8], i: usize| u128::from_le_bytes(b[16 * i..16 * (i + 1)].try_into().expect("16 bytes"));
    let (low, carry) = half(&response, 0).overflowing_add(half(&ell, 0));
    let high = half(&response, 1) + half(&ell, 1) + u128::from(carry);
    let mut stretched = [0u8; 32];
    stretched[..16].copy_from_slice(&low.to_le_bytes());
    stretched[16..].copy_from_slice(&high.to_le_bytes());
    encoded["response"] = json!(h(stretched));
    let stretched: KeyProof = serde_json::from_value(encoded).expect("a proof");
    let other_digest = Sha256::digest(digest).into();
    let proofs = [
        (digest, Role::Alice, proof, "bound to Bob's role, presented as Alice's"),
        (&other_digest, Role::Bob, proof, "bound to another swap digest"),
        (digest, Role::Bob, &stretched, "response not canonical (z + l)"),
    ];

    json!({
        "note": "Every implementation must refuse each of these. Points fail the rules V1-V4 (§3.1), scalars V5 (§3.1), proofs §3.4.",
        "points": points.iter().map(|(b, why)| json!({ "encoding": h(b), "reason": why })).collect::<Vec<_>>(),
        "scalars": scalars.iter().map(|(b, why)| json!({ "encoding": h(b), "reason": why })).collect::<Vec<_>>(),
        "key_proofs": proofs.iter().map(|(d, role, p, why)| json!({
            "digest": h(d), "role_byte": *role as u8, "spend_public": valid_public.to_hex(),
            "proof": serde_json::to_value(p).expect("serializable"), "reason": why,
        })).collect::<Vec<_>>(),
    })
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors.json")
}

#[test]
fn test_vectors_match_the_committed_file() {
    let fresh = vectors();
    let text = serde_json::to_string_pretty(&fresh).expect("serializable") + "\n";
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(path(), text).expect("write docs/test-vectors.json");
        return;
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(path()).expect("docs/test-vectors.json (generate with UPDATE_VECTORS=1)"),
    )
    .expect("valid JSON");
    assert_eq!(committed, fresh, "test vectors changed; if deliberate, rerun with UPDATE_VECTORS=1");
}

#[test]
fn committed_vectors_verify() {
    // The committed proof and signature verify on their own, independent of
    // how they were produced.
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path()).expect("vectors")).expect("JSON");
    let d: [u8; 32] = hex::decode(v["key_proof"]["digest"].as_str().unwrap()).unwrap().try_into().unwrap();
    let public = swap_core::keys::PublicKey::from_hex(v["key_proof"]["spend_public"].as_str().unwrap()).unwrap();
    let proof: KeyProof = serde_json::from_value(v["key_proof"]["proof"].clone()).unwrap();
    proof.verify(&public, &d, Role::Bob).expect("proof verifies");
    assert!(proof.verify(&public, &d, Role::Alice).is_err(), "role is bound into the proof");

    let memo: [u8; 72] = hex::decode(v["recovery_memo"][0]["sealed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let master: [u8; 32] = hex::decode(v["recovery_memo"][0]["master"].as_str().unwrap()).unwrap().try_into().unwrap();
    let native = terms(Asset::Native);
    let ka = OwnKeys::derive(&MasterSecret::from_bytes(master), &native.digest(), Role::Alice);
    let mb = MasterSecret::from_bytes(
        hex::decode(v["recovery_memo"][1]["master"].as_str().unwrap()).unwrap().try_into().unwrap(),
    );
    let kb = OwnKeys::derive(&mb, &native.digest(), Role::Bob);
    let ctx = MemoContext::for_terms(&native, Role::Alice, &ka.spend_public(), &kb.spend_public());
    let opened = RecoveryMemo::open(&memo, &MasterSecret::from_bytes(master), &ctx).expect("memo opens");
    assert_eq!(h(opened.counterparty_view.to_bytes().as_ref()), v["recovery_memo"][0]["counterparty_view"]);
    let as_bob = MemoContext { role: Role::Bob, ..ctx };
    assert!(RecoveryMemo::open(&memo, &MasterSecret::from_bytes(master), &as_bob).is_err(), "role is bound");

    let bytes = |v: &Value| -> [u8; 32] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() };
    let negative = &v["negative"];
    for p in negative["points"].as_array().unwrap() {
        assert!(PublicKey::from_bytes(bytes(&p["encoding"])).is_err(), "accepted point: {}", p["reason"]);
    }
    for s in negative["scalars"].as_array().unwrap() {
        assert!(SecretKey::from_bytes(bytes(&s["encoding"])).is_err(), "accepted scalar: {}", s["reason"]);
    }
    for p in negative["key_proofs"].as_array().unwrap() {
        let proof: KeyProof = serde_json::from_value(p["proof"].clone()).unwrap();
        let role = if p["role_byte"] == 1 { Role::Alice } else { Role::Bob };
        let public = PublicKey::from_hex(p["spend_public"].as_str().unwrap()).unwrap();
        assert!(proof.verify(&public, &bytes(&p["digest"]), role).is_err(), "accepted proof: {}", p["reason"]);
    }
}
