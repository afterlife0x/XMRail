//! Ed25519 key material shared by Monero and the Solana escrow program.
//!
//! Monero spend keys and the escrow's claim/refund points live on the same
//! curve, so no cross-group (DLEq) proof is required: the Solana program checks
//! `s·G == P` directly with the curve25519 syscalls.
//!
//! Every public key received from a counterparty MUST go through
//! [`PublicKey::from_bytes`], which rejects non-canonical encodings, the
//! identity and any point with a torsion component. Accepting a torsioned key
//! would let a counterparty make the joint Monero output unspendable or give the
//! same secret two valid encodings.

use core::fmt;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Role;

/// Errors produced while parsing or validating key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("not a valid curve point encoding")]
    InvalidEncoding,
    #[error("point encoding is not canonical")]
    NonCanonical,
    #[error("point is the identity")]
    Identity,
    #[error("point has a torsion component")]
    Torsion,
    #[error("scalar is not canonical (>= group order)")]
    NonCanonicalScalar,
    #[error("scalar is zero")]
    ZeroScalar,
    #[error("proof of knowledge is invalid")]
    InvalidProof,
    #[error("invalid hex: {0}")]
    Hex(String),
}

/// A private ed25519 scalar (Monero spend or view key). Zeroized on drop and
/// never printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(Scalar);

impl SecretKey {
    /// Generates a uniformly random, non-zero scalar.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        loop {
            let mut wide = Zeroizing::new([0u8; 64]);
            rng.fill_bytes(wide.as_mut());
            let s = Scalar::from_bytes_mod_order_wide(&wide);
            if s != Scalar::ZERO {
                return Self(s);
            }
        }
    }

    /// Parses a canonical, non-zero little-endian scalar.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, KeyError> {
        let s: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
        let s = s.ok_or(KeyError::NonCanonicalScalar)?;
        if s == Scalar::ZERO {
            return Err(KeyError::ZeroScalar);
        }
        Ok(Self(s))
    }

    pub fn from_hex(s: &str) -> Result<Self, KeyError> {
        let bytes = Zeroizing::new(decode_hex32(s)?);
        Self::from_bytes(*bytes)
    }

    /// Little-endian encoding (the Monero private key format).
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.to_bytes()))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_point_unchecked(EdwardsPoint::mul_base(&self.0))
    }

    /// `self + other`. Used to rebuild the joint Monero spend/view key.
    pub fn add(&self, other: &SecretKey) -> Result<SecretKey, KeyError> {
        let s = self.0 + other.0;
        if s == Scalar::ZERO {
            return Err(KeyError::ZeroScalar);
        }
        Ok(SecretKey(s))
    }

    pub(crate) fn scalar(&self) -> &Scalar {
        &self.0
    }

    /// `ScalarDerive(M; tag, D, role)` from PROTOCOL.md §3.3 (recoverable
    /// mode): HMAC-SHA512 keyed by the master secret over
    /// `len(tag) ‖ tag ‖ D ‖ role ‖ counter`, reduced mod ℓ. The counter
    /// moves past a zero scalar, which has probability about 2^-252.
    pub fn derive(tag: &[u8], master: &MasterSecret, digest: &[u8; 32], role: Role) -> Self {
        let tag_len = u8::try_from(tag.len()).expect("derivation tags are short constants");
        for counter in 0..=u8::MAX {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(master.as_bytes()).expect("HMAC takes any key length");
            mac.update(&[tag_len]);
            mac.update(tag);
            mac.update(digest);
            mac.update(&[role as u8, counter]);
            let wide: Zeroizing<[u8; 64]> = Zeroizing::new(mac.finalize().into_bytes().into());
            let s = Scalar::from_bytes_mod_order_wide(&wide);
            if s != Scalar::ZERO {
                return Self(s);
            }
        }
        unreachable!("256 zero scalars in a row")
    }
}

/// Wallet-provided swap master secret `M` (PROTOCOL.md §14.1).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret([u8; 32]);

impl MasterSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    /// `M = HKDF-SHA256(ikm = k_s, info = "xmr-sol-swap/v1/master")`, where
    /// `k_s` is the private spend key of the user's Monero wallet (§14.1).
    /// Every Monero seed format encodes `k_s`, so the Monero seed alone
    /// restores `M`. Whoever learns `M` has learned that wallet already, so
    /// the recovery memos on chain expose nothing more (PRIV-8).
    pub fn from_monero_spend_key(spend: &SecretKey) -> Self {
        let ikm = spend.to_bytes();
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, ikm.as_ref());
        let mut out = [0u8; 32];
        hk.expand(b"xmr-sol-swap/v1/master", &mut out).expect("32 bytes is a valid HKDF length");
        Self(out)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecret(<redacted>)")
    }
}

/// Domain tags for derived keys.
pub const SPEND_TAG: &[u8] = b"xmr-sol-swap/v1/spend";
pub const VIEW_TAG: &[u8] = b"xmr-sol-swap/v1/view";

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle_eq::ct_eq;
        ct_eq(&self.0.to_bytes(), &other.0.to_bytes())
    }
}
impl Eq for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl Serialize for SecretKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SecretKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        SecretKey::from_hex(&s).map_err(D::Error::custom)
    }
}

/// A validated ed25519 point in the prime-order subgroup, never the identity,
/// with a canonical encoding.
#[derive(Clone, Copy)]
pub struct PublicKey {
    compressed: CompressedEdwardsY,
    point: EdwardsPoint,
}

impl PublicKey {
    /// Parses and fully validates an untrusted point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, KeyError> {
        let compressed = CompressedEdwardsY(bytes);
        let point = compressed.decompress().ok_or(KeyError::InvalidEncoding)?;
        if point.compress() != compressed {
            return Err(KeyError::NonCanonical);
        }
        Self::validate_point(point)?;
        Ok(Self { compressed, point })
    }

    pub fn from_hex(s: &str) -> Result<Self, KeyError> {
        Self::from_bytes(decode_hex32(s)?)
    }

    fn validate_point(point: EdwardsPoint) -> Result<(), KeyError> {
        if point.is_identity() {
            return Err(KeyError::Identity);
        }
        if !point.is_torsion_free() {
            return Err(KeyError::Torsion);
        }
        Ok(())
    }

    /// Only for points we derived ourselves from a non-zero scalar times `G`.
    fn from_point_unchecked(point: EdwardsPoint) -> Self {
        Self { compressed: point.compress(), point }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.compressed.to_bytes()
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// `self + other`, validated (the sum of two honest keys is never the
    /// identity except with negligible probability, but a malicious peer could
    /// pick `-P`).
    pub fn add(&self, other: &PublicKey) -> Result<PublicKey, KeyError> {
        let point = self.point + other.point;
        Self::validate_point(point)?;
        Ok(Self::from_point_unchecked(point))
    }

    /// Returns true when `secret·G == self`. This is the exact check the
    /// on-chain program performs.
    pub fn matches_secret(&self, secret: &SecretKey) -> bool {
        EdwardsPoint::mul_base(secret.scalar()) == self.point
    }

    pub(crate) fn point(&self) -> &EdwardsPoint {
        &self.point
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.compressed == other.compressed
    }
}
impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_hex())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PublicKey::from_hex(&s).map_err(D::Error::custom)
    }
}

/// Schnorr proof of knowledge of the discrete log of a spend public key,
/// bound to the swap terms digest and the prover's role.
///
/// Prevents rogue-key attacks (`P_b = X - P_a`) where a party would know the
/// joint Monero key alone, and makes both parties commit to identical terms:
/// a proof made over different terms does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyProof {
    #[serde(with = "hex32")]
    commitment: [u8; 32],
    #[serde(with = "hex32")]
    response: [u8; 32],
}

const PROOF_DOMAIN: &[u8] = b"xmr-sol-swap/v1/spend-key-proof";
const NONCE_DOMAIN: &[u8] = b"xmr-sol-swap/v1/spend-key-proof-nonce";

/// Hedged nonce (CRY-5): derived from the secret, the statement and fresh
/// randomness, as in BIP-340's `aux_rand` and RFC 8032 §5.1.6. A broken RNG
/// then cannot repeat a nonce across two statements, which would reveal the
/// secret; a working one keeps every nonce unpredictable.
fn proof_nonce(secret: &SecretKey, terms_digest: &[u8; 32], role: Role, aux: &[u8; 32]) -> Scalar {
    let mut h = Sha512::new();
    h.update((NONCE_DOMAIN.len() as u64).to_le_bytes());
    h.update(NONCE_DOMAIN);
    h.update(secret.scalar().as_bytes());
    h.update(terms_digest);
    h.update([role as u8]);
    h.update(secret.public_key().to_bytes());
    h.update(aux);
    Scalar::from_hash(h)
}

fn proof_challenge(terms_digest: &[u8; 32], role: Role, public: &PublicKey, commitment: &[u8; 32]) -> Scalar {
    let mut h = Sha512::new();
    h.update((PROOF_DOMAIN.len() as u64).to_le_bytes());
    h.update(PROOF_DOMAIN);
    h.update(terms_digest);
    h.update([role as u8]);
    h.update(public.to_bytes());
    h.update(commitment);
    Scalar::from_hash(h)
}

impl KeyProof {
    pub fn prove<R: RngCore + CryptoRng>(secret: &SecretKey, terms_digest: &[u8; 32], role: Role, rng: &mut R) -> Self {
        let mut aux = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(aux.as_mut());
        let nonce = Zeroizing::new(proof_nonce(secret, terms_digest, role, &aux));
        let commitment = EdwardsPoint::mul_base(&nonce).compress().to_bytes();
        let c = proof_challenge(terms_digest, role, &secret.public_key(), &commitment);
        let response = (*nonce + c * secret.scalar()).to_bytes();
        Self { commitment, response }
    }

    pub fn verify(&self, public: &PublicKey, terms_digest: &[u8; 32], role: Role) -> Result<(), KeyError> {
        let r = CompressedEdwardsY(self.commitment).decompress().ok_or(KeyError::InvalidProof)?;
        // One encoding per proof: `R` must be canonical (CRY-8).
        if r.compress().0 != self.commitment {
            return Err(KeyError::InvalidProof);
        }
        let z: Option<Scalar> = Scalar::from_canonical_bytes(self.response).into();
        let z = z.ok_or(KeyError::InvalidProof)?;
        let c = proof_challenge(terms_digest, role, public, &self.commitment);
        // z·G - c·P == R  (checked with cofactor-free equality; P is torsion-free)
        let lhs = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-c), public.point(), &z);
        if lhs == r {
            Ok(())
        } else {
            Err(KeyError::InvalidProof)
        }
    }
}

pub(crate) fn decode_hex32(s: &str) -> Result<[u8; 32], KeyError> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s.trim(), &mut out).map_err(|e| KeyError::Hex(e.to_string()))?;
    Ok(out)
}

pub(crate) mod hex32 {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        super::decode_hex32(&s).map_err(D::Error::custom)
    }
}

pub(crate) mod opt_hex32 {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(d)?.map(|s| super::decode_hex32(&s).map_err(D::Error::custom)).transpose()
    }
}

mod subtle_eq {
    /// Constant-time equality for fixed-size secrets.
    pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        core::hint::black_box(diff) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::EIGHT_TORSION;
    use rand::rngs::OsRng;

    /// An RNG that always returns zeros: a broken mobile RNG.
    struct BrokenRng;
    impl RngCore for BrokenRng {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0)
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            dest.fill(0);
            Ok(())
        }
    }
    impl CryptoRng for BrokenRng {}

    /// CRY-5: with a broken RNG, two proofs of one secret for different
    /// statements still use different nonces, and both verify.
    #[test]
    fn a_broken_rng_never_repeats_a_proof_nonce() {
        let s = SecretKey::generate(&mut OsRng);
        let (d1, d2) = ([1u8; 32], [2u8; 32]);
        let p1 = KeyProof::prove(&s, &d1, Role::Bob, &mut BrokenRng);
        let p2 = KeyProof::prove(&s, &d2, Role::Bob, &mut BrokenRng);
        let p3 = KeyProof::prove(&s, &d1, Role::Alice, &mut BrokenRng);
        assert_ne!(p1.commitment, p2.commitment);
        assert_ne!(p1.commitment, p3.commitment);
        p1.verify(&s.public_key(), &d1, Role::Bob).unwrap();
        p2.verify(&s.public_key(), &d2, Role::Bob).unwrap();
        // A working RNG still makes each proof unpredictable.
        let fresh = KeyProof::prove(&s, &d1, Role::Bob, &mut OsRng);
        assert_ne!(fresh.commitment, p1.commitment);
    }

    #[test]
    fn roundtrip_and_match() {
        let sk = SecretKey::generate(&mut OsRng);
        let pk = sk.public_key();
        assert!(pk.matches_secret(&sk));
        assert_eq!(PublicKey::from_bytes(pk.to_bytes()).unwrap(), pk);
        assert_eq!(SecretKey::from_hex(&sk.to_hex()).unwrap(), sk);
    }

    #[test]
    fn rejects_identity_and_torsion() {
        let id = EdwardsPoint::default().compress().to_bytes();
        assert_eq!(PublicKey::from_bytes(id), Err(KeyError::Identity));

        let sk = SecretKey::generate(&mut OsRng);
        for t in EIGHT_TORSION.iter().skip(1) {
            let bad = (EdwardsPoint::mul_base(sk.scalar()) + t).compress().to_bytes();
            assert_eq!(PublicKey::from_bytes(bad), Err(KeyError::Torsion));
            // pure small-order points are rejected too
            if !t.is_identity() {
                assert!(PublicKey::from_bytes(t.compress().to_bytes()).is_err());
            }
        }
    }

    #[test]
    fn rejects_non_canonical_point() {
        // y = p (2^255 - 19) encodes y = 0 non-canonically.
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0xed;
        bytes[31] = 0x7f;
        assert!(PublicKey::from_bytes(bytes).is_err());
    }

    #[test]
    fn rejects_non_canonical_scalar() {
        // group order l
        let l = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010").unwrap();
        let mut b = [0u8; 32];
        b.copy_from_slice(&l);
        assert_eq!(SecretKey::from_bytes(b).unwrap_err(), KeyError::NonCanonicalScalar);
        assert_eq!(SecretKey::from_bytes([0; 32]).unwrap_err(), KeyError::ZeroScalar);
    }

    #[test]
    fn proof_binds_terms_and_role() {
        let sk = SecretKey::generate(&mut OsRng);
        let pk = sk.public_key();
        let d = [7u8; 32];
        let proof = KeyProof::prove(&sk, &d, Role::Alice, &mut OsRng);
        proof.verify(&pk, &d, Role::Alice).unwrap();
        assert!(proof.verify(&pk, &[8u8; 32], Role::Alice).is_err());
        assert!(proof.verify(&pk, &d, Role::Bob).is_err());
        let other = SecretKey::generate(&mut OsRng).public_key();
        assert!(proof.verify(&other, &d, Role::Alice).is_err());
    }

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let m = MasterSecret::from_bytes([9u8; 32]);
        let d = [1u8; 32];
        let a = SecretKey::derive(SPEND_TAG, &m, &d, Role::Alice);
        assert_eq!(a, SecretKey::derive(SPEND_TAG, &m, &d, Role::Alice));
        assert_ne!(a, SecretKey::derive(VIEW_TAG, &m, &d, Role::Alice));
        assert_ne!(a, SecretKey::derive(SPEND_TAG, &m, &d, Role::Bob));
        assert_ne!(a, SecretKey::derive(SPEND_TAG, &m, &[2u8; 32], Role::Alice));
        assert_ne!(a, SecretKey::derive(SPEND_TAG, &MasterSecret::from_bytes([8u8; 32]), &d, Role::Alice));
        let spend = SecretKey::from_bytes([7u8; 32]).unwrap();
        let seed_m = MasterSecret::from_monero_spend_key(&spend);
        assert_eq!(seed_m.as_bytes(), MasterSecret::from_monero_spend_key(&spend).as_bytes());
        let other = SecretKey::from_bytes([6u8; 32]).unwrap();
        assert_ne!(seed_m.as_bytes(), MasterSecret::from_monero_spend_key(&other).as_bytes());
        assert_eq!(format!("{seed_m:?}"), "MasterSecret(<redacted>)");
    }

    #[test]
    fn debug_redacts_secret() {
        let sk = SecretKey::generate(&mut OsRng);
        assert_eq!(format!("{sk:?}"), "SecretKey(<redacted>)");
    }
}
