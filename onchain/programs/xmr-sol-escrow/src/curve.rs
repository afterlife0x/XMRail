//! Ed25519 checks backed by the `sol_curve_*` syscalls (PROTOCOL.md §3.2, §3.6).
//!
//! On-chain these call into the runtime (`sol_curve_validate_point`: 159 CU,
//! `sol_curve_group_op` add: 473 CU, mul: 2 177 CU). Off-chain the same API is
//! implemented with curve25519-dalek, so host unit tests exercise identical
//! arithmetic.

use solana_curve25519::{
    edwards::{add_edwards, multiply_edwards, validate_edwards, PodEdwardsPoint},
    scalar::PodScalar,
};

/// Compressed ed25519 base point `G`.
pub const BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Canonical compressed encoding of the identity point.
pub const IDENTITY: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
};

/// Group order `ℓ`, little-endian.
pub const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// `ℓ − 1`, little-endian. Canonical, so the runtime accepts it.
pub const GROUP_ORDER_MINUS_ONE: [u8; 32] = [
    0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// V5: `s < ℓ` (little-endian comparison, most significant byte first).
pub fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < GROUP_ORDER[i] {
            return true;
        }
        if s[i] > GROUP_ORDER[i] {
            return false;
        }
    }
    false // equal to ℓ
}

/// V1–V4: valid encoding, canonical, not the identity, torsion-free.
pub fn is_valid_public_point(p: &[u8; 32]) -> bool {
    let point = PodEdwardsPoint(*p);
    // V1: decompresses to a curve point.
    if !validate_edwards(&point) {
        return false;
    }
    // V2: canonical encoding. `P + 𝒪` returns the canonical compression of P.
    match add_edwards(&point, &PodEdwardsPoint(IDENTITY)) {
        Some(canonical) if canonical.0 == *p => {}
        _ => return false,
    }
    // V3: not the identity (after V2 the encoding is unique).
    if *p == IDENTITY {
        return false;
    }
    // V4: torsion-free: (ℓ−1)·P + P == ℓ·P == 𝒪. For P = P' + T with T of
    // order dividing 8, this yields ℓ·T = 5·T, which is 𝒪 only when T = 𝒪.
    let Some(lm1_p) = multiply_edwards(&PodScalar(GROUP_ORDER_MINUS_ONE), &point) else {
        return false;
    };
    matches!(add_edwards(&lm1_p, &point), Some(sum) if sum.0 == IDENTITY)
}

/// I3: `secret` is canonical and `secret·G == point`.
pub fn secret_matches(secret: &[u8; 32], point: &[u8; 32]) -> bool {
    if !is_canonical_scalar(secret) {
        return false;
    }
    matches!(
        multiply_edwards(&PodScalar(*secret), &PodEdwardsPoint(BASEPOINT)),
        Some(r) if r.0 == *point
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{
        constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
        edwards::EdwardsPoint,
        scalar::Scalar,
    };

    fn random_scalar(seed: u8) -> Scalar {
        let mut wide = [0u8; 64];
        for (i, b) in wide.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17);
        }
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    #[test]
    fn constants_match_dalek() {
        assert_eq!(BASEPOINT, ED25519_BASEPOINT_POINT.compress().to_bytes());
        assert_eq!(IDENTITY, EdwardsPoint::default().compress().to_bytes());
        assert_eq!(GROUP_ORDER_MINUS_ONE, (-Scalar::ONE).to_bytes());
        let mut l = GROUP_ORDER_MINUS_ONE;
        l[0] += 1; // no carry: low byte is 0xec
        assert_eq!(GROUP_ORDER, l);
        assert!(bool::from(Scalar::from_canonical_bytes(GROUP_ORDER).is_none()));
    }

    #[test]
    fn canonical_scalars() {
        assert!(is_canonical_scalar(&[0u8; 32]));
        assert!(is_canonical_scalar(&GROUP_ORDER_MINUS_ONE));
        assert!(!is_canonical_scalar(&GROUP_ORDER));
        assert!(!is_canonical_scalar(&[0xff; 32]));
        let mut l_plus_1 = GROUP_ORDER;
        l_plus_1[0] += 1;
        assert!(!is_canonical_scalar(&l_plus_1));
    }

    #[test]
    fn honest_points_are_valid() {
        for seed in 0..16u8 {
            let p = EdwardsPoint::mul_base(&random_scalar(seed)).compress().to_bytes();
            assert!(is_valid_public_point(&p));
        }
    }

    #[test]
    fn every_torsion_component_is_rejected() {
        let honest = EdwardsPoint::mul_base(&random_scalar(7));
        for (i, t) in EIGHT_TORSION.iter().enumerate() {
            // pure small-order points (includes the identity at i = 0)
            assert!(!is_valid_public_point(&t.compress().to_bytes()), "small-order {i}");
            if i == 0 {
                continue;
            }
            let mixed = (honest + t).compress().to_bytes();
            assert!(!is_valid_public_point(&mixed), "torsioned {i}");
        }
    }

    #[test]
    fn non_canonical_encodings_are_rejected() {
        // y = p + 1 (≡ 1): a non-canonical encoding of the identity.
        let mut y_p_plus_1 = [0xffu8; 32];
        y_p_plus_1[0] = 0xee;
        y_p_plus_1[31] = 0x7f;
        assert!(!is_valid_public_point(&y_p_plus_1));
        // Identity with the sign bit set ("negative zero" x).
        let mut neg_zero = IDENTITY;
        neg_zero[31] |= 0x80;
        assert!(!is_valid_public_point(&neg_zero));
        // Agreement with dalek on arbitrary encodings: valid iff decompresses,
        // canonical, non-identity and torsion-free.
        for y in 0u8..=255 {
            let mut enc = [0u8; 32];
            enc[0] = y;
            enc[7] = y.wrapping_mul(13);
            let expected = curve25519_dalek::edwards::CompressedEdwardsY(enc)
                .decompress()
                .map(|pt| pt.compress().to_bytes() == enc && pt != EdwardsPoint::default() && pt.is_torsion_free())
                .unwrap_or(false);
            assert_eq!(is_valid_public_point(&enc), expected, "encoding {y}");
        }
    }

    #[test]
    fn secret_matching() {
        let s = random_scalar(3);
        let p = EdwardsPoint::mul_base(&s).compress().to_bytes();
        assert!(secret_matches(&s.to_bytes(), &p));
        assert!(!secret_matches(&random_scalar(4).to_bytes(), &p));
        // s + ℓ is an alias of s and must be rejected.
        let mut alias = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = s.to_bytes()[i] as u16 + GROUP_ORDER[i] as u16 + carry;
            alias[i] = v as u8;
            carry = v >> 8;
        }
        if carry == 0 {
            assert!(!secret_matches(&alias, &p));
        }
        // zero never matches a valid point
        assert!(!secret_matches(&[0u8; 32], &p));
    }
}
