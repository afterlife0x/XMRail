//! Encrypted on-chain recovery memos (PROTOCOL.md §14.2).
//!
//! Each party stores 72 bytes in the escrow that only it can open with its
//! master secret. Together with its derived keys and the public escrow state,
//! the memo is enough to finish or recover the swap after a device loss.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    escrow::EscrowView,
    keys::{MasterSecret, PublicKey, SecretKey},
    monero::Network,
    terms::{SolPubkey, SwapTerms},
    Role,
};

pub const MEMO_LEN: usize = 72;
const PLAINTEXT_LEN: usize = 56;
const MEMO_KEY_INFO: &[u8] = b"xmr-sol-swap/v1/memo-key";
const MEMO_AAD_TAG: &[u8] = b"xmr-sol-swap/v1/memo-aad";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemoError {
    #[error("memo authentication failed (wrong master secret, swap, or corrupted data)")]
    Authentication,
    #[error("memo plaintext is malformed")]
    Malformed,
}

/// What a party needs, beyond public escrow state, to recover a swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMemo {
    /// The counterparty's private view-key share.
    pub counterparty_view: SecretKey,
    pub xmr_amount: u64,
    pub xmr_restore_height: u64,
    pub xmr_confirmations: u16,
    pub monero_network: Network,
}

/// The escrow a memo belongs to: the writer's role and every public escrow
/// field known when the memo is sealed (§14.2). A memo opens only under the
/// same context, so a copy placed in another escrow (another depositor,
/// recipient, asset, amount, points, program or rule on `ready`) fails
/// authentication.
/// The deadlines are left out: `t0` is fixed only when `lock` lands, and
/// `ready` changes `t1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoContext {
    pub role: Role,
    pub swap_id: [u8; 32],
    pub program_id: SolPubkey,
    pub depositor: SolPubkey,
    pub recipient: SolPubkey,
    pub mint: SolPubkey,
    pub token_program: SolPubkey,
    pub amount: u64,
    pub refund_point: [u8; 32],
    pub claim_point: [u8; 32],
    pub ready_required: bool,
}

impl MemoContext {
    /// At negotiation: `refund_point` is Alice's spend key, `claim_point` Bob's.
    pub fn for_terms(terms: &SwapTerms, role: Role, refund_point: &PublicKey, claim_point: &PublicKey) -> Self {
        Self {
            role,
            swap_id: terms.digest(),
            program_id: terms.program_id,
            depositor: terms.alice_sol,
            recipient: terms.bob_sol,
            mint: terms.asset.mint(),
            token_program: terms.asset.token_program(),
            amount: terms.sol_amount,
            refund_point: refund_point.to_bytes(),
            claim_point: claim_point.to_bytes(),
            ready_required: terms.ready_required,
        }
    }

    /// At recovery, from the escrow found on chain.
    pub fn for_escrow(escrow: &EscrowView, program_id: SolPubkey, role: Role) -> Self {
        Self {
            role,
            swap_id: escrow.swap_id,
            program_id,
            depositor: escrow.depositor,
            recipient: escrow.recipient,
            mint: escrow.mint,
            token_program: escrow.token_program,
            amount: escrow.amount,
            refund_point: escrow.refund_point,
            claim_point: escrow.claim_point,
            ready_required: escrow.ready_required,
        }
    }

    fn aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MEMO_AAD_TAG.len() + 1 + 32 * 8 + 8 + 1);
        out.extend_from_slice(MEMO_AAD_TAG);
        out.push(self.role as u8);
        out.extend_from_slice(&self.swap_id);
        for key in [self.program_id, self.depositor, self.recipient, self.mint, self.token_program] {
            out.extend_from_slice(&key.0);
        }
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.extend_from_slice(&self.refund_point);
        out.extend_from_slice(&self.claim_point);
        out.push(u8::from(self.ready_required));
        out
    }

    /// A key per `(master, role, swap_id)`: each key encrypts one message.
    fn cipher(&self, master: &MasterSecret) -> ChaCha20Poly1305 {
        let hk = Hkdf::<Sha256>::new(None, master.as_bytes());
        let mut info = Vec::with_capacity(MEMO_KEY_INFO.len() + 1 + 32);
        info.extend_from_slice(MEMO_KEY_INFO);
        info.push(self.role as u8);
        info.extend_from_slice(&self.swap_id);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, key.as_mut()).expect("valid HKDF length");
        ChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
    }
}

impl RecoveryMemo {
    fn to_plaintext(&self) -> Zeroizing<[u8; PLAINTEXT_LEN]> {
        let mut p = Zeroizing::new([0u8; PLAINTEXT_LEN]);
        p[..32].copy_from_slice(self.counterparty_view.to_bytes().as_ref());
        p[32..40].copy_from_slice(&self.xmr_amount.to_le_bytes());
        p[40..48].copy_from_slice(&self.xmr_restore_height.to_le_bytes());
        p[48..50].copy_from_slice(&self.xmr_confirmations.to_le_bytes());
        p[50] = self.monero_network as u8;
        // p[51..56] reserved, zero.
        p
    }

    fn from_plaintext(p: &[u8]) -> Result<Self, MemoError> {
        if p.len() != PLAINTEXT_LEN || p[51..].iter().any(|&b| b != 0) {
            return Err(MemoError::Malformed);
        }
        let mut view = Zeroizing::new([0u8; 32]);
        view.copy_from_slice(&p[..32]);
        Ok(Self {
            counterparty_view: SecretKey::from_bytes(*view).map_err(|_| MemoError::Malformed)?,
            xmr_amount: u64::from_le_bytes(p[32..40].try_into().expect("8 bytes")),
            xmr_restore_height: u64::from_le_bytes(p[40..48].try_into().expect("8 bytes")),
            xmr_confirmations: u16::from_le_bytes(p[48..50].try_into().expect("2 bytes")),
            monero_network: Network::from_u8(p[50]).ok_or(MemoError::Malformed)?,
        })
    }

    /// Encrypts under a key unique to `(master, role, swap_id)` and binds the
    /// escrow fields as associated data. The zero nonce is safe because each
    /// key encrypts exactly one message: the same party seals the same
    /// plaintext again on a retry, which yields the same ciphertext.
    pub fn seal(&self, master: &MasterSecret, ctx: &MemoContext) -> [u8; MEMO_LEN] {
        let pt = self.to_plaintext();
        let ct = ctx
            .cipher(master)
            .encrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: pt.as_ref(), aad: &ctx.aad() })
            .expect("encryption of a fixed-size buffer cannot fail");
        ct.try_into().expect("56-byte plaintext yields a 72-byte ciphertext")
    }

    pub fn open(memo: &[u8; MEMO_LEN], master: &MasterSecret, ctx: &MemoContext) -> Result<Self, MemoError> {
        let pt = Zeroizing::new(
            ctx.cipher(master)
                .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: memo, aad: &ctx.aad() })
                .map_err(|_| MemoError::Authentication)?,
        );
        Self::from_plaintext(&pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn context() -> MemoContext {
        MemoContext {
            role: Role::Bob,
            swap_id: [3; 32],
            program_id: SolPubkey([4; 32]),
            depositor: SolPubkey([5; 32]),
            recipient: SolPubkey([6; 32]),
            mint: SolPubkey::ZERO,
            token_program: SolPubkey::ZERO,
            amount: 1_000_000_000,
            refund_point: [7; 32],
            claim_point: [8; 32],
            ready_required: false,
        }
    }

    #[test]
    fn seal_open_roundtrip_and_binding() {
        let master = MasterSecret::generate(&mut OsRng);
        let ctx = context();
        let memo = RecoveryMemo {
            counterparty_view: SecretKey::generate(&mut OsRng),
            xmr_amount: 123_456_789,
            xmr_restore_height: 3_500_000,
            xmr_confirmations: 15,
            monero_network: Network::Stagenet,
        };
        let sealed = memo.seal(&master, &ctx);
        assert_eq!(RecoveryMemo::open(&sealed, &master, &ctx).unwrap(), memo);
        assert_eq!(
            RecoveryMemo::open(&sealed, &MasterSecret::generate(&mut OsRng), &ctx),
            Err(MemoError::Authentication)
        );
        let mut tampered = sealed;
        tampered[0] ^= 1;
        assert_eq!(RecoveryMemo::open(&tampered, &master, &ctx), Err(MemoError::Authentication));
    }

    /// A memo copied into any other escrow does not open (CRY-1), nor under
    /// the other role (CRY-3).
    #[test]
    fn memo_is_bound_to_every_escrow_field() {
        let master = MasterSecret::generate(&mut OsRng);
        let memo = RecoveryMemo {
            counterparty_view: SecretKey::generate(&mut OsRng),
            xmr_amount: 1,
            xmr_restore_height: 2,
            xmr_confirmations: 10,
            monero_network: Network::Mainnet,
        };
        let sealed = memo.seal(&master, &context());
        let changes: Vec<fn(&mut MemoContext)> = vec![
            |c| c.role = Role::Alice,
            |c| c.swap_id[0] ^= 1,
            |c| c.program_id.0[0] ^= 1,
            |c| c.depositor.0[0] ^= 1,
            |c| c.recipient.0[0] ^= 1,
            |c| c.mint.0[0] ^= 1,
            |c| c.token_program.0[0] ^= 1,
            |c| c.amount -= 1,
            |c| c.refund_point[0] ^= 1,
            |c| c.claim_point[0] ^= 1,
            |c| c.ready_required ^= true,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut ctx = context();
            change(&mut ctx);
            assert_eq!(RecoveryMemo::open(&sealed, &master, &ctx), Err(MemoError::Authentication), "change {i}");
        }
    }
}
