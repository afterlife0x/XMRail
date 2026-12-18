//! Fraud proofs (PROTOCOL.md §15).
//!
//! The only theft the protocol allows is a Bob who claims the escrow without
//! having funded the joint Monero address, against an Alice who stays away
//! for her whole safety window. When Bob is a maker with a long-lived
//! identity, that theft is provable to anyone:
//!
//! 1. before Alice locks, the maker signs a [`LockCommitment`]: the swap id
//!    and the Monero address it must fund;
//! 2. the claim, a public Solana transaction, reveals the discrete log of the
//!    `bob_spend` share named in that commitment, so only the maker could
//!    have claimed;
//! 3. the joint private view key, which the [`FraudProof`] discloses, lets
//!    anyone scan that address and see that the agreed amount never arrived.
//!
//! The proof cannot frame an honest maker: the address is fixed by the
//! maker's own signature, the view key is checked against it, and incoming
//! outputs stay visible to the view key even after Alice has swept them.

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    alice::AliceState,
    keys::{PublicKey, SecretKey},
    monero::Address,
    setup::JointKeys,
    terms::{SolPubkey, SwapTerms},
    xmr::XmrOutput,
};

/// Domain separator of [`LockCommitment::message`]; distinct from the prefix
/// of every other message a maker signs.
pub const COMMITMENT_DOMAIN: &[u8] = b"xmr-sol-swap/v1/lock-commitment\0";
pub const PROOF_VERSION: u16 = 1;

/// Monero: `unlock_time` below this is a block height, above it a timestamp.
const MAX_BLOCK_NUMBER: u64 = 500_000_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FraudError {
    #[error("unsupported fraud proof version {0}")]
    UnsupportedVersion(u16),
    #[error("maker signature does not verify for this swap and address")]
    BadSignature,
    #[error("no maker commitment was recorded for this swap")]
    MissingCommitment,
    #[error("peer keys are missing")]
    MissingPeerKeys,
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("the revealed secret does not open the maker's committed spend share")]
    SecretMismatch,
}

/// What a maker acting as Bob signs after key setup and before Alice locks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockCommitment {
    pub swap_id: [u8; 32],
    /// Bob's spend share: the escrow's claim point.
    pub bob_spend: PublicKey,
    pub joint_spend: PublicKey,
    pub joint_view: PublicKey,
}

impl LockCommitment {
    pub fn new(swap_id: [u8; 32], bob_spend: PublicKey, joint: &JointKeys) -> Self {
        Self { swap_id, bob_spend, joint_spend: joint.spend_public, joint_view: joint.view.public_key() }
    }

    /// `COMMITMENT_DOMAIN ‖ swap_id ‖ bob_spend ‖ joint_spend ‖ joint_view`.
    pub fn message(&self) -> Vec<u8> {
        [
            COMMITMENT_DOMAIN,
            &self.swap_id,
            &self.bob_spend.to_bytes(),
            &self.joint_spend.to_bytes(),
            &self.joint_view.to_bytes(),
        ]
        .concat()
    }

    pub fn sign(&self, maker: &SigningKey) -> [u8; 64] {
        maker.sign(&self.message()).to_bytes()
    }

    pub fn verify(&self, maker: &SolPubkey, signature: &[u8; 64]) -> Result<(), FraudError> {
        verify_maker(maker, &self.message(), signature)
    }
}

/// Domain separator of [`SetupAck::message`].
pub const SETUP_ACK_DOMAIN: &[u8] = b"xmr-sol-swap/v1/setup-ack\0";

/// What a maker acting as Alice signs once a swap's key setup is on its disk
/// (M7, §5.1): it will lock once the upfront fee is final. Bob pays the fee
/// only after verifying it, so a maker that failed before saving the swap
/// never takes a fee it cannot honour (RACE-14). With the signed terms, it is
/// evidence that a maker who kept the fee had the swap (T27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupAck {
    pub swap_id: [u8; 32],
}

impl SetupAck {
    /// `SETUP_ACK_DOMAIN ‖ swap_id`.
    pub fn message(&self) -> Vec<u8> {
        [SETUP_ACK_DOMAIN, &self.swap_id].concat()
    }

    pub fn sign(&self, maker: &SigningKey) -> [u8; 64] {
        maker.sign(&self.message()).to_bytes()
    }

    pub fn verify(&self, maker: &SolPubkey, signature: &[u8; 64]) -> Result<(), FraudError> {
        verify_maker(maker, &self.message(), signature)
    }
}

/// Strict verification of a maker's signature: rejects unsound identity keys
/// and malleable signatures, so a maker cannot later claim the signature was
/// forgeable.
fn verify_maker(maker: &SolPubkey, message: &[u8], signature: &[u8; 64]) -> Result<(), FraudError> {
    let key = VerifyingKey::from_bytes(&maker.0).map_err(|_| FraudError::BadSignature)?;
    if !is_sound_identity(&key) {
        return Err(FraudError::BadSignature);
    }
    key.verify_strict(message, &Signature::from_bytes(signature)).map_err(|_| FraudError::BadSignature)
}

/// Whether `key` can serve as a maker identity (§5.1, §15): neither of small
/// order, under which signatures are forgeable, nor with a torsion component,
/// under which cofactored and cofactorless verifiers disagree on the same
/// signature (CRY-6; ZIP-215, "Taming the many EdDSAs"). Keys generated from a
/// seed are always sound.
pub fn is_sound_identity(key: &VerifyingKey) -> bool {
    !key.is_weak() && key.to_edwards().is_torsion_free()
}

/// A maker's verified signature, as kept in a swap record: the
/// [`LockCommitment`] in Alice's state, the [`SetupAck`] in Bob's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerCommitment {
    /// The maker's identity key.
    pub maker: SolPubkey,
    #[serde(with = "hex64")]
    pub signature: [u8; 64],
}

/// Self-contained evidence that a maker claimed without funding (§15).
/// Discloses the joint view key of one single-use address and nothing else
/// that is not already public.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FraudProof {
    pub version: u16,
    pub terms: SwapTerms,
    pub maker: SolPubkey,
    pub bob_spend: PublicKey,
    pub joint_spend: PublicKey,
    pub joint_view_secret: SecretKey,
    #[serde(with = "hex64")]
    pub signature: [u8; 64],
    /// Signature (base58) of the Solana transaction that carries the claim.
    pub claim_transaction: String,
}

/// What a valid proof commits the maker to.
#[derive(Clone, Debug)]
pub struct Statement {
    pub swap_id: [u8; 32],
    /// The address the maker had to fund with at least `required` piconero.
    pub address: Address,
    pub view: SecretKey,
    pub required: u64,
}

impl FraudProof {
    pub fn from_state(state: &AliceState, claim_transaction: String) -> Result<Self, FraudError> {
        let commitment = state.commitment.as_ref().ok_or(FraudError::MissingCommitment)?;
        let peer = state.peer.as_ref().ok_or(FraudError::MissingPeerKeys)?;
        let joint = JointKeys::combine(&state.keys, peer).map_err(|e| FraudError::InvalidKey(e.to_string()))?;
        let proof = Self {
            version: PROOF_VERSION,
            terms: state.terms.clone(),
            maker: commitment.maker,
            bob_spend: peer.spend_public,
            joint_spend: joint.spend_public,
            joint_view_secret: joint.view,
            signature: commitment.signature,
            claim_transaction,
        };
        proof.statement()?;
        Ok(proof)
    }

    /// Checks everything that needs no chain access: version, the view key
    /// against the committed address, and the maker's signature.
    pub fn statement(&self) -> Result<Statement, FraudError> {
        if self.version != PROOF_VERSION {
            return Err(FraudError::UnsupportedVersion(self.version));
        }
        let swap_id = self.terms.digest();
        let commitment = LockCommitment {
            swap_id,
            bob_spend: self.bob_spend,
            joint_spend: self.joint_spend,
            joint_view: self.joint_view_secret.public_key(),
        };
        commitment.verify(&self.maker, &self.signature)?;
        Ok(Statement {
            swap_id,
            address: Address::standard(self.terms.monero_network, &self.joint_spend, &commitment.joint_view),
            view: self.joint_view_secret.clone(),
            required: self.terms.xmr_amount,
        })
    }

    /// The secret revealed by the claim must open the committed spend share:
    /// then only the maker could have produced the claim.
    pub fn check_claim_secret(&self, secret: &[u8; 32]) -> Result<(), FraudError> {
        let secret = SecretKey::from_bytes(*secret).map_err(|_| FraudError::SecretMismatch)?;
        if self.bob_spend.matches_secret(&secret) {
            Ok(())
        } else {
            Err(FraudError::SecretMismatch)
        }
    }
}

/// Value that reached the joint address, as seen by the joint view key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    /// Mined, spendable-in-principle (unlocked), each one-time key once.
    pub confirmed: u64,
    /// Seen only in the mempool.
    pub in_flight: u64,
}

/// Sums incoming value conservatively in the maker's favour, except that
/// time-locked outputs (forbidden by L4) do not count, and a duplicated
/// one-time key counts once, at its largest amount: only one output per key
/// is spendable, and dust copying the maker's key (the burning bug) must not
/// replace the real output, whatever order a backend lists them in (CRY-4).
pub fn delivered(outputs: &[XmrOutput], height: u64, now: i64) -> Delivery {
    let unlocked = |o: &XmrOutput| match o.unlock_time {
        0 => true,
        t if t < MAX_BLOCK_NUMBER => t <= height,
        t => i64::try_from(t).is_ok_and(|t| t <= now),
    };
    let mut by_key: HashMap<[u8; 32], u64> = HashMap::new();
    let mut d = Delivery::default();
    for o in outputs.iter().filter(|o| unlocked(o)) {
        match o.one_time_key {
            Some(key) if o.confirmations > 0 => {
                let best = by_key.entry(key).or_default();
                *best = (*best).max(o.amount);
            }
            _ => d.in_flight = d.in_flight.saturating_add(o.amount),
        }
    }
    d.confirmed = by_key.values().fold(0u64, |sum, a| sum.saturating_add(*a));
    d
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The maker claimed and the address holds less than agreed.
    Proven { delivered: u64, required: u64 },
    /// Not proven yet: unconfirmed outputs could still cover the amount.
    InFlight { delivered: u64, in_flight: u64, required: u64 },
    /// The maker delivered.
    NotFraud { delivered: u64, required: u64 },
}

pub fn verdict(required: u64, d: Delivery) -> Verdict {
    if d.confirmed >= required {
        Verdict::NotFraud { delivered: d.confirmed, required }
    } else if d.confirmed.saturating_add(d.in_flight) >= required {
        Verdict::InFlight { delivered: d.confirmed, in_flight: d.in_flight, required }
    } else {
        Verdict::Proven { delivered: d.confirmed, required }
    }
}

mod hex64 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let s = String::deserialize(d)?;
        let mut out = [0u8; 64];
        hex::decode_to_slice(s, &mut out).map_err(D::Error::custom)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        alice::AliceState,
        setup::{OwnKeys, PeerKeys},
        terms::tests::sample,
    };
    use rand_core::OsRng;

    fn setup() -> (AliceState, OwnKeys, SigningKey) {
        let terms = sample();
        let d = terms.digest();
        let alice = OwnKeys::random(&mut OsRng);
        let bob = OwnKeys::random(&mut OsRng);
        let maker = SigningKey::generate(&mut OsRng);
        let peer = PeerKeys { spend_public: bob.spend_public(), view_secret: bob.view.clone() };
        let joint = JointKeys::combine(&alice, &peer).unwrap();
        let signature = LockCommitment::new(d, bob.spend_public(), &joint).sign(&maker);
        let state = AliceState {
            terms,
            keys: alice,
            peer: Some(peer),
            depositor_memo: None,
            recipient_memo: None,
            commitment: Some(MakerCommitment { maker: SolPubkey(maker.verifying_key().to_bytes()), signature }),
            privacy: Default::default(),
            restored: None,
            progress: Default::default(),
        };
        (state, bob, maker)
    }

    fn output(amount: u64, key: Option<u8>, confirmations: u64, unlock_time: u64) -> XmrOutput {
        XmrOutput { txid: "t".into(), amount, one_time_key: key.map(|k| [k; 32]), confirmations, unlock_time }
    }

    #[test]
    fn honest_proof_verifies_and_round_trips() {
        let (state, bob, _) = setup();
        let proof = FraudProof::from_state(&state, "sig".into()).unwrap();
        let json = serde_json::to_string(&proof).unwrap();
        let back: FraudProof = serde_json::from_str(&json).unwrap();
        let st = back.statement().unwrap();
        assert_eq!(st.swap_id, state.terms.digest());
        assert_eq!(st.required, state.terms.xmr_amount);
        back.check_claim_secret(&bob.spend.to_bytes()).unwrap();
    }

    #[test]
    fn tampering_is_rejected() {
        let (state, bob, _) = setup();
        let proof = FraudProof::from_state(&state, "sig".into()).unwrap();

        // A different view key would point the scan at another address.
        let mut p = proof.clone();
        p.joint_view_secret = SecretKey::generate(&mut OsRng);
        assert_eq!(p.statement().unwrap_err(), FraudError::BadSignature);

        // Different terms (e.g. a larger amount) change the swap id.
        let mut p = proof.clone();
        p.terms.xmr_amount += 1;
        assert_eq!(p.statement().unwrap_err(), FraudError::BadSignature);

        // Blaming another maker.
        let mut p = proof.clone();
        p.maker = SolPubkey(SigningKey::generate(&mut OsRng).verifying_key().to_bytes());
        assert_eq!(p.statement().unwrap_err(), FraudError::BadSignature);

        // Swapping in another spend share.
        let mut p = proof.clone();
        p.bob_spend = SecretKey::generate(&mut OsRng).public_key();
        assert_eq!(p.statement().unwrap_err(), FraudError::BadSignature);

        // A claim with any other secret is not the maker's.
        assert_eq!(proof.check_claim_secret(&bob.view.to_bytes()).unwrap_err(), FraudError::SecretMismatch);

        let mut p = proof;
        p.version = 2;
        assert_eq!(p.statement().unwrap_err(), FraudError::UnsupportedVersion(2));
    }

    #[test]
    fn weak_identity_keys_are_rejected() {
        let (state, _, _) = setup();
        let mut proof = FraudProof::from_state(&state, "sig".into()).unwrap();
        // The identity point: every signature with s·B = R would verify.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        proof.maker = SolPubkey(identity);
        assert_eq!(proof.statement().unwrap_err(), FraudError::BadSignature);
    }

    #[test]
    fn delivery_counts_conservatively() {
        let none = delivered(&[], 100, 0);
        assert_eq!(verdict(10, none), Verdict::Proven { delivered: 0, required: 10 });

        // Split payments still count; a duplicate one-time key counts once.
        let split = [output(6, Some(1), 3, 0), output(4, Some(2), 1, 0), output(4, Some(2), 1, 0)];
        assert_eq!(verdict(10, delivered(&split, 100, 0)), Verdict::NotFraud { delivered: 10, required: 10 });

        // Mempool outputs defer the verdict instead of proving fraud.
        let pending = [output(10, None, 0, 0)];
        assert_eq!(
            verdict(10, delivered(&pending, 100, 0)),
            Verdict::InFlight { delivered: 0, in_flight: 10, required: 10 }
        );

        // Time-locked outputs are not a delivery (L4) unless already unlocked.
        let locked = [output(10, Some(1), 5, 1_000)];
        assert_eq!(verdict(10, delivered(&locked, 999, 0)), Verdict::Proven { delivered: 0, required: 10 });
        assert_eq!(verdict(10, delivered(&locked, 1_000, 0)), Verdict::NotFraud { delivered: 10, required: 10 });
        let by_time = [output(10, Some(1), 5, 1_700_000_000)];
        assert_eq!(delivered(&by_time, 1, 1_699_999_999).confirmed, 0);
        assert_eq!(delivered(&by_time, 1, 1_700_000_000).confirmed, 10);

        // Too little is fraud for the shortfall.
        let short = [output(9, Some(1), 20, 0)];
        assert_eq!(verdict(10, delivered(&short, 100, 0)), Verdict::Proven { delivered: 9, required: 10 });

        // CRY-4: dust copying the maker's one-time key never frames it, in
        // whatever order the backend lists the two.
        for framed in [
            [output(1, Some(7), 3, 0), output(10, Some(7), 3, 0)],
            [output(10, Some(7), 3, 0), output(1, Some(7), 3, 0)],
        ] {
            assert_eq!(verdict(10, delivered(&framed, 100, 0)), Verdict::NotFraud { delivered: 10, required: 10 });
        }
    }
}
