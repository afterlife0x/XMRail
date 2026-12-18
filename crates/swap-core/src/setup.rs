//! Key exchange (PROTOCOL.md §3, §5 messages M5/M6).

use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    keys::{hex32, KeyError, KeyProof, MasterSecret, PublicKey, SecretKey, SPEND_TAG, VIEW_TAG},
    memo::MEMO_LEN,
    monero::{Address, Network},
    terms::PROTOCOL_VERSION,
    Role,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    #[error("unsupported protocol version {0}")]
    Version(u16),
    #[error("setup message is for a different swap")]
    WrongSwap,
    #[error("setup message claims role {found:?}, expected {expected:?}")]
    WrongRole { expected: Role, found: Role },
    #[error("invalid key material: {0}")]
    Key(#[from] KeyError),
    #[error("both parties use the same spend key share")]
    IdenticalShares,
    #[error("Bob's setup must carry a recipient memo, Alice's must not")]
    Memo,
}

/// A party's private key shares for one swap.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnKeys {
    pub spend: SecretKey,
    pub view: SecretKey,
}

impl OwnKeys {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self { spend: SecretKey::generate(rng), view: SecretKey::generate(rng) }
    }

    /// Recoverable mode (§3.3): keys are a function of the wallet's master
    /// secret and the terms digest.
    pub fn derive(master: &MasterSecret, digest: &[u8; 32], role: Role) -> Self {
        Self {
            spend: SecretKey::derive(SPEND_TAG, master, digest, role),
            view: SecretKey::derive(VIEW_TAG, master, digest, role),
        }
    }

    pub fn spend_public(&self) -> PublicKey {
        self.spend.public_key()
    }
}

/// Message M5 (Alice → Bob) / M6 (Bob → Alice).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySetup {
    pub version: u16,
    #[serde(with = "hex32")]
    pub swap_id: [u8; 32],
    pub role: Role,
    pub spend_public: PublicKey,
    /// Private view-key share (shared so both can watch the joint output).
    pub view_secret: SecretKey,
    pub proof: KeyProof,
    /// Bob's encrypted recovery memo, written into the escrow by Alice (§14.2).
    #[serde(default, with = "opt_memo", skip_serializing_if = "Option::is_none")]
    pub recipient_memo: Option<[u8; MEMO_LEN]>,
}

impl KeySetup {
    pub fn new<R: RngCore + CryptoRng>(
        own: &OwnKeys,
        digest: &[u8; 32],
        role: Role,
        recipient_memo: Option<[u8; MEMO_LEN]>,
        rng: &mut R,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            swap_id: *digest,
            role,
            spend_public: own.spend_public(),
            view_secret: own.view.clone(),
            proof: KeyProof::prove(&own.spend, digest, role, rng),
            recipient_memo,
        }
    }

    /// Validates a counterparty's message against our own view of the swap.
    /// `PublicKey`/`SecretKey` deserialization already enforced V1–V6.
    pub fn verify(&self, digest: &[u8; 32], expected_role: Role, own: &OwnKeys) -> Result<PeerKeys, SetupError> {
        if self.version != PROTOCOL_VERSION {
            return Err(SetupError::Version(self.version));
        }
        if self.swap_id != *digest {
            return Err(SetupError::WrongSwap);
        }
        if self.role != expected_role {
            return Err(SetupError::WrongRole { expected: expected_role, found: self.role });
        }
        if (expected_role == Role::Bob) != self.recipient_memo.is_some() {
            return Err(SetupError::Memo);
        }
        self.proof.verify(&self.spend_public, digest, self.role)?;
        // V7
        if self.spend_public == own.spend_public() {
            return Err(SetupError::IdenticalShares);
        }
        let peer = PeerKeys { spend_public: self.spend_public, view_secret: self.view_secret.clone() };
        // V8 and a non-zero joint view key.
        JointKeys::combine(own, &peer)?;
        Ok(peer)
    }
}

/// The validated counterparty contribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKeys {
    pub spend_public: PublicKey,
    pub view_secret: SecretKey,
}

/// Joint Monero wallet keys `(K_s, k_v)` (§3.5).
#[derive(Clone, Debug)]
pub struct JointKeys {
    pub spend_public: PublicKey,
    pub view: SecretKey,
}

impl JointKeys {
    pub fn combine(own: &OwnKeys, peer: &PeerKeys) -> Result<Self, KeyError> {
        Ok(Self { spend_public: own.spend_public().add(&peer.spend_public)?, view: own.view.add(&peer.view_secret)? })
    }

    pub fn address(&self, network: Network) -> Address {
        Address::standard(network, &self.spend_public, &self.view.public_key())
    }

    /// Full private spend key once the counterparty's share is revealed.
    pub fn full_spend_key(own: &SecretKey, revealed: &SecretKey) -> Result<SecretKey, KeyError> {
        own.add(revealed)
    }
}

pub(crate) mod opt_memo {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    use super::MEMO_LEN;

    pub fn serialize<S: Serializer>(v: &Option<[u8; MEMO_LEN]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(m) => s.serialize_some(&hex::encode(m)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; MEMO_LEN]>, D::Error> {
        let Some(s) = Option::<String>::deserialize(d)? else { return Ok(None) };
        let mut out = [0u8; MEMO_LEN];
        hex::decode_to_slice(s, &mut out).map_err(D::Error::custom)?;
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn honest_exchange_produces_matching_joint_keys() {
        let d = [42u8; 32];
        let alice = OwnKeys::random(&mut OsRng);
        let bob = OwnKeys::random(&mut OsRng);
        let m5 = KeySetup::new(&alice, &d, Role::Alice, None, &mut OsRng);
        let m6 = KeySetup::new(&bob, &d, Role::Bob, Some([1u8; MEMO_LEN]), &mut OsRng);

        // Round-trip through JSON as a transport would.
        let m5: KeySetup = serde_json::from_str(&serde_json::to_string(&m5).unwrap()).unwrap();
        let m6: KeySetup = serde_json::from_str(&serde_json::to_string(&m6).unwrap()).unwrap();

        let bob_view_of_alice = m5.verify(&d, Role::Alice, &bob).unwrap();
        let alice_view_of_bob = m6.verify(&d, Role::Bob, &alice).unwrap();
        let ja = JointKeys::combine(&alice, &alice_view_of_bob).unwrap();
        let jb = JointKeys::combine(&bob, &bob_view_of_alice).unwrap();
        assert_eq!(ja.spend_public, jb.spend_public);
        assert_eq!(ja.address(Network::Stagenet), jb.address(Network::Stagenet));

        // Revealing Bob's share lets Alice reconstruct the full spend key.
        let full = JointKeys::full_spend_key(&alice.spend, &bob.spend).unwrap();
        assert_eq!(full.public_key(), ja.spend_public);
    }

    #[test]
    fn rejects_mismatches() {
        let d = [42u8; 32];
        let alice = OwnKeys::random(&mut OsRng);
        let bob = OwnKeys::random(&mut OsRng);
        let m6 = KeySetup::new(&bob, &d, Role::Bob, Some([0u8; MEMO_LEN]), &mut OsRng);
        assert_eq!(m6.verify(&[0u8; 32], Role::Bob, &alice), Err(SetupError::WrongSwap));
        assert!(matches!(m6.verify(&d, Role::Alice, &alice), Err(SetupError::WrongRole { .. })));

        let mut no_memo = m6.clone();
        no_memo.recipient_memo = None;
        assert_eq!(no_memo.verify(&d, Role::Bob, &alice), Err(SetupError::Memo));

        // Proof made over different terms.
        let other = KeySetup::new(&bob, &[7u8; 32], Role::Bob, Some([0u8; MEMO_LEN]), &mut OsRng);
        let mut forged = other.clone();
        forged.swap_id = d;
        assert!(matches!(forged.verify(&d, Role::Bob, &alice), Err(SetupError::Key(KeyError::InvalidProof))));

        // Rogue key: Bob publishes X - P_A without knowing its discrete log.
        let x = SecretKey::generate(&mut OsRng).public_key();
        let neg_pa = PublicKey::from_bytes(
            (-curve25519_dalek::edwards::CompressedEdwardsY(alice.spend_public().to_bytes()).decompress().unwrap())
                .compress()
                .to_bytes(),
        )
        .unwrap();
        let rogue = x.add(&neg_pa).unwrap();
        let mut rogue_msg = m6.clone();
        rogue_msg.spend_public = rogue;
        assert!(matches!(rogue_msg.verify(&d, Role::Bob, &alice), Err(SetupError::Key(KeyError::InvalidProof))));

        // Copying the counterparty's share.
        let copycat = KeySetup::new(&alice, &d, Role::Bob, Some([0u8; MEMO_LEN]), &mut OsRng);
        assert_eq!(copycat.verify(&d, Role::Bob, &alice), Err(SetupError::IdenticalShares));
    }

    #[test]
    fn derived_keys_are_recoverable() {
        let master = MasterSecret::generate(&mut OsRng);
        let d = [5u8; 32];
        let a = OwnKeys::derive(&master, &d, Role::Alice);
        let b = OwnKeys::derive(&master, &d, Role::Alice);
        assert_eq!(a.spend, b.spend);
        assert_eq!(a.view, b.view);
        assert_ne!(a.spend, a.view);
    }
}
