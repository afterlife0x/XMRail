//! Malformed input never panics and never verifies.
//!
//! Everything here reaches the core from outside: a counterparty (key setup,
//! proofs, memos sealed by the other side's wallet), an RPC node, a pasted
//! address or a fraud-proof file. Random and mutated inputs must produce an
//! error, never a panic, and never a false acceptance.

use rand::{rngs::StdRng, seq::SliceRandom, Rng, RngCore, SeedableRng};
use swap_core::{
    fraud::{FraudProof, LockCommitment},
    keys::{KeyProof, MasterSecret, PublicKey, SecretKey},
    memo::{MemoContext, RecoveryMemo, MEMO_LEN},
    monero::{self, Address, Network},
    setup::{JointKeys, KeySetup, OwnKeys, PeerKeys},
    terms::{SolPubkey, SwapTerms},
    Role,
};

const ROUNDS: usize = 20_000;
const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn rng() -> StdRng {
    StdRng::seed_from_u64(0x5eed)
}

fn bytes<const N: usize>(r: &mut StdRng) -> [u8; N] {
    let mut b = [0; N];
    r.fill_bytes(&mut b);
    b
}

/// Byte-level mutations: flip, overwrite, insert, delete, truncate.
fn mutate(r: &mut StdRng, input: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    for _ in 0..r.gen_range(1..4) {
        let i = r.gen_range(0..=v.len());
        match r.gen_range(0..5) {
            0 if i < v.len() => v[i] ^= 1 << r.gen_range(0..8),
            1 if i < v.len() => v[i] = r.gen(),
            2 => v.insert(i, r.gen()),
            3 if i < v.len() => {
                v.remove(i);
            }
            _ => v.truncate(i),
        }
    }
    v
}

#[test]
fn monero_addresses() {
    let mut r = rng();
    let keys = OwnKeys::random(&mut r);
    let valid = Address::standard(Network::Mainnet, &keys.spend_public(), &keys.view.public_key()).to_string();
    for _ in 0..ROUNDS {
        let len = r.gen_range(0..120);
        let s: String = (0..len).map(|_| *B58.choose(&mut r).unwrap() as char).collect();
        let _ = Address::parse(&s);
        let _ = monero::decode(&s);
        // One changed character must break the checksum.
        let mut m = valid.clone().into_bytes();
        let i = r.gen_range(0..m.len());
        let c = *B58.choose(&mut r).unwrap();
        if m[i] != c {
            m[i] = c;
            let m = String::from_utf8(m).unwrap();
            assert!(Address::parse(&m).is_err(), "mutated address accepted: {m}");
        }
        let junk = String::from_utf8_lossy(&mutate(&mut r, valid.as_bytes())).into_owned();
        let _ = Address::parse(&junk);
    }
}

#[test]
fn keys_and_proofs() {
    let mut r = rng();
    let d: [u8; 32] = bytes(&mut r);
    let own = OwnKeys::random(&mut r);
    let proof = KeyProof::prove(&own.spend, &d, Role::Bob, &mut r);
    let proof_json = serde_json::to_vec(&proof).unwrap();
    for _ in 0..ROUNDS / 4 {
        let _ = PublicKey::from_bytes(bytes(&mut r));
        let _ = SecretKey::from_bytes(bytes(&mut r));
        let _ = PublicKey::from_hex(&String::from_utf8_lossy(&mutate(&mut r, own.spend_public().to_hex().as_bytes())));
        if let Ok(p) = serde_json::from_slice::<KeyProof>(&mutate(&mut r, &proof_json)) {
            if p != proof {
                assert!(p.verify(&own.spend_public(), &d, Role::Bob).is_err(), "forged key proof accepted");
            }
        }
    }
}

#[test]
fn memos_never_open_without_the_key() {
    let mut r = rng();
    let master = MasterSecret::generate(&mut r);
    let d: [u8; 32] = bytes(&mut r);
    let memo = RecoveryMemo {
        counterparty_view: SecretKey::generate(&mut r),
        xmr_amount: 1,
        xmr_restore_height: 2,
        xmr_confirmations: 10,
        monero_network: Network::Mainnet,
    };
    let ctx = MemoContext {
        role: Role::Bob,
        swap_id: d,
        program_id: SolPubkey(bytes(&mut r)),
        depositor: SolPubkey(bytes(&mut r)),
        recipient: SolPubkey(bytes(&mut r)),
        mint: SolPubkey::ZERO,
        token_program: SolPubkey::ZERO,
        amount: 5_000_000,
        refund_point: bytes(&mut r),
        claim_point: bytes(&mut r),
        ready_required: true,
    };
    let sealed = memo.seal(&master, &ctx);
    for _ in 0..ROUNDS {
        let random: [u8; MEMO_LEN] = bytes(&mut r);
        assert!(RecoveryMemo::open(&random, &master, &ctx).is_err());
        let mut flipped = sealed;
        flipped[r.gen_range(0..MEMO_LEN)] ^= 1 << r.gen_range(0..8);
        assert!(RecoveryMemo::open(&flipped, &master, &ctx).is_err(), "tampered memo opened");
    }
    let mut other = ctx;
    other.swap_id[0] ^= 1;
    assert!(RecoveryMemo::open(&sealed, &master, &other).is_err(), "memo opened under another swap");
}

#[test]
fn counterparty_messages_and_proof_files() {
    let mut r = rng();
    let terms = sample_terms();
    let d = terms.digest();
    let (alice, bob) = (OwnKeys::random(&mut r), OwnKeys::random(&mut r));
    let setup = KeySetup::new(&bob, &d, Role::Bob, Some([7; MEMO_LEN]), &mut r);
    let setup_json = serde_json::to_vec(&setup).unwrap();
    let terms_json = serde_json::to_vec(&terms).unwrap();
    let peer = PeerKeys { spend_public: bob.spend_public(), view_secret: bob.view.clone() };
    let joint = JointKeys::combine(&alice, &peer).unwrap();
    let commitment = LockCommitment::new(d, bob.spend_public(), &joint);

    for _ in 0..ROUNDS / 4 {
        // A mutated key setup either fails to parse, fails to verify, or
        // carries the original spend share: the proof binds the spend share
        // only. A different view share merely moves the joint address (Alice
        // then never sees the lock and refunds); M7 signs the joint view key.
        if let Ok(m) = serde_json::from_slice::<KeySetup>(&mutate(&mut r, &setup_json)) {
            if m.verify(&d, Role::Bob, &alice).is_ok() {
                assert_eq!(m.spend_public, setup.spend_public, "a different spend share verified");
            }
        }
        if let Ok(t) = serde_json::from_slice::<SwapTerms>(&mutate(&mut r, &terms_json)) {
            let _ = t.digest();
        }
        let _ = serde_json::from_slice::<FraudProof>(&mutate(&mut r, &terms_json));
        let maker = swap_core::terms::SolPubkey(bytes(&mut r));
        assert!(commitment.verify(&maker, &[0; 64]).is_err());
        assert!(commitment
            .verify(&maker, &{
                let mut s = [0; 64];
                r.fill_bytes(&mut s);
                s
            })
            .is_err());
    }
}

fn sample_terms() -> SwapTerms {
    use swap_core::terms::{Asset, SolPubkey, PROTOCOL_VERSION};
    SwapTerms {
        version: PROTOCOL_VERSION,
        chain: swap_core::chain::Chain::Solana,
        solana_genesis: [1; 32],
        program_id: SolPubkey([2; 32]),
        monero_network: Network::Mainnet,
        alice_sol: SolPubkey([3; 32]),
        bob_sol: SolPubkey([4; 32]),
        asset: Asset::Native,
        sol_amount: 1_000_000_000,
        xmr_amount: 1_000_000_000_000,
        xmr_confirmations: 10,
        lock_window: 1_200,
        t0_delay: 5_400,
        t1_delay: 32_400,
        ready_required: false,
        xmr_restore_height: 3_000_000,
        expires_at: 1_800_000_000,
        gas_top_up: 1_000_000,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
        alice_entropy: [5; 32],
        bob_entropy: [6; 32],
    }
}
