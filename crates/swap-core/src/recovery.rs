//! Seed-only recovery (PROTOCOL.md §14.3).
//!
//! A wallet restored from its seed has no local swap state. For every escrow
//! that names its Solana address (found live, or in the address's
//! transaction history once closed) it rebuilds a state the decision tables
//! can run, from three inputs only: the master secret, the escrow's public
//! fields, and its own encrypted recovery memo.
//!
//! The original terms cannot be rebuilt (both parties' entropy is not on
//! chain), so a restored state carries the swap id explicitly and fills the
//! terms fields that are not on chain conservatively:
//!
//! - `lock_window` is the maximum, so Alice's optional early refund (A5)
//!   fires no earlier than on the original terms;
//! - `expires_at` is the escrow's creation time, so a restored Alice never
//!   locks again;
//! - a restored Bob never sends XMR: he cannot know whether he already did,
//!   so he only acts on a lock he can see at the joint address;
//! - a restored Alice assumes that the lost device signed a `ready` and a
//!   `refund` just before: she sends neither while the other may land (S5).

use serde::{Deserialize, Serialize};

use crate::{
    alice::{AliceProgress, AliceState},
    bob::BobState,
    escrow::EscrowView,
    keys::{MasterSecret, PublicKey},
    memo::{MemoContext, RecoveryMemo},
    policy::MAX_LOCK_WINDOW,
    setup::{OwnKeys, PeerKeys},
    terms::{Asset, SolPubkey, SwapTerms, PROTOCOL_VERSION},
    Role,
};

/// Marks a state rebuilt by [`restore`] and carries its swap id, which the
/// placeholder terms do not hash to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restored {
    #[serde(with = "crate::keys::hex32")]
    pub swap_id: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("the escrow does not name this Solana address")]
    NotOurAddress,
    #[error("our key derived from this seed does not match the escrow: another wallet's swap")]
    NotOurKey,
    #[error("our recovery memo does not open with this seed")]
    Memo,
    #[error("invalid counterparty key in the escrow")]
    PeerKey,
    #[error("escrow timelocks are inconsistent")]
    Timelocks,
}

/// A rebuilt swap state.
#[derive(Clone, Debug)]
pub enum RestoredState {
    Alice(AliceState),
    Bob(BobState),
}

/// Our role and keys in the swap held in `escrow`, if it is ours: the key of
/// our side is the one our master secret gives for this swap id, which nobody
/// else can produce.
pub fn own_side(master: &MasterSecret, me: &SolPubkey, escrow: &EscrowView) -> Result<(Role, OwnKeys), RecoveryError> {
    let (role, own_point) = if escrow.depositor == *me {
        (Role::Alice, escrow.refund_point)
    } else if escrow.recipient == *me {
        (Role::Bob, escrow.claim_point)
    } else {
        return Err(RecoveryError::NotOurAddress);
    };
    let keys = OwnKeys::derive(master, &escrow.swap_id, role);
    if keys.spend_public().to_bytes() != own_point {
        return Err(RecoveryError::NotOurKey);
    }
    Ok((role, keys))
}

/// Rebuilds our side of the swap held in `escrow` (live, or decoded from its
/// `lock` transaction with the block time as `created_at`). `now` is the
/// on-chain time.
pub fn restore(
    master: &MasterSecret,
    me: &SolPubkey,
    escrow: &EscrowView,
    solana_genesis: [u8; 32],
    program_id: SolPubkey,
    now: i64,
) -> Result<RestoredState, RecoveryError> {
    let swap_id = escrow.swap_id;
    let (role, keys) = own_side(master, me, escrow)?;
    let (peer_point, own_memo) = match role {
        Role::Alice => (escrow.claim_point, &escrow.depositor_memo),
        Role::Bob => (escrow.refund_point, &escrow.recipient_memo),
    };
    let ctx = MemoContext::for_escrow(escrow, program_id, role);
    let memo = RecoveryMemo::open(own_memo, master, &ctx).map_err(|_| RecoveryError::Memo)?;
    let peer = PeerKeys {
        spend_public: PublicKey::from_bytes(peer_point).map_err(|_| RecoveryError::PeerKey)?,
        view_secret: memo.counterparty_view.clone(),
    };

    let delay = |d: i64| u32::try_from(d).map_err(|_| RecoveryError::Timelocks);
    let terms = SwapTerms {
        version: PROTOCOL_VERSION,
        chain: crate::chain::Chain::Solana,
        solana_genesis,
        program_id,
        monero_network: memo.monero_network,
        alice_sol: escrow.depositor,
        bob_sol: escrow.recipient,
        asset: if escrow.mint == SolPubkey::ZERO {
            Asset::Native
        } else {
            Asset::Token { mint: escrow.mint, token_program: escrow.token_program }
        },
        sol_amount: escrow.amount,
        xmr_amount: memo.xmr_amount,
        xmr_confirmations: memo.xmr_confirmations,
        lock_window: MAX_LOCK_WINDOW,
        t0_delay: delay(escrow.t0.saturating_sub(escrow.created_at))?,
        // After `ready` the account holds the shortened `t1` (§6.3), possibly
        // even before `t0`; decisions then use the account's own deadlines.
        t1_delay: delay(escrow.t1.saturating_sub(escrow.t0).max(0))?,
        ready_required: escrow.ready_required,
        xmr_restore_height: memo.xmr_restore_height,
        expires_at: escrow.created_at,
        // The top-up went out with the lock, and the fee was settled before it.
        gas_top_up: 0,
        upfront_fee_xmr: 0,
        upfront_fee_confirmations: 0,
        upfront_fee_address: None,
        alice_entropy: [0; 32],
        bob_entropy: [0; 32],
    };
    let restored = Some(Restored { swap_id });
    Ok(match role {
        Role::Alice => RestoredState::Alice(AliceState {
            terms,
            keys,
            peer: Some(peer),
            depositor_memo: Some(escrow.depositor_memo),
            recipient_memo: Some(escrow.recipient_memo),
            commitment: None,
            privacy: Default::default(),
            restored,
            progress: AliceProgress {
                lock_submitted: true,
                lock_submitted_at: Some(escrow.created_at),
                ready_submitted_at: Some(now),
                refund_submitted_at: Some(now),
                ..Default::default()
            },
        }),
        Role::Bob => RestoredState::Bob(BobState {
            terms,
            keys,
            peer: Some(peer),
            recipient_memo: Some(escrow.recipient_memo),
            privacy: Default::default(),
            restored,
            progress: Default::default(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{escrow::EscrowPhase, memo::MEMO_LEN, monero::Network, terms::tests::sample};
    use rand_core::OsRng;

    const NOW: i64 = 1_800_001_000;

    struct Fixture {
        alice_master: MasterSecret,
        bob_master: MasterSecret,
        terms: SwapTerms,
        escrow: EscrowView,
    }

    fn memo(
        master: &MasterSecret,
        role: Role,
        view: &crate::keys::SecretKey,
        t: &SwapTerms,
        a: &OwnKeys,
        b: &OwnKeys,
    ) -> [u8; MEMO_LEN] {
        RecoveryMemo {
            counterparty_view: view.clone(),
            xmr_amount: t.xmr_amount,
            xmr_restore_height: t.xmr_restore_height,
            xmr_confirmations: t.xmr_confirmations,
            monero_network: t.monero_network,
        }
        .seal(master, &MemoContext::for_terms(t, role, &a.spend_public(), &b.spend_public()))
    }

    fn fixture() -> Fixture {
        let terms = sample();
        let d = terms.digest();
        let (alice_master, bob_master) = (MasterSecret::generate(&mut OsRng), MasterSecret::generate(&mut OsRng));
        let a = OwnKeys::derive(&alice_master, &d, Role::Alice);
        let b = OwnKeys::derive(&bob_master, &d, Role::Bob);
        let created_at = 1_800_000_100;
        let escrow = EscrowView {
            address: SolPubkey([9; 32]),
            depositor: terms.alice_sol,
            recipient: terms.bob_sol,
            mint: SolPubkey::ZERO,
            token_program: SolPubkey::ZERO,
            amount: terms.sol_amount,
            swap_id: d,
            claim_point: b.spend_public().to_bytes(),
            refund_point: a.spend_public().to_bytes(),
            t0: created_at + i64::from(terms.t0_delay),
            t1: created_at + i64::from(terms.t0_delay) + i64::from(terms.t1_delay),
            created_at,
            ready_required: terms.ready_required,
            phase: EscrowPhase::Locked,
            settled: false,
            secret: [0; 32],
            revealed_at: 0,
            depositor_memo: memo(&alice_master, Role::Alice, &b.view, &terms, &a, &b),
            recipient_memo: memo(&bob_master, Role::Bob, &a.view, &terms, &a, &b),
            escrowed_balance: None,
        };
        Fixture { alice_master, bob_master, terms, escrow }
    }

    #[test]
    fn both_sides_rebuild_the_original_keys() {
        let f = fixture();
        let d = f.terms.digest();
        let (genesis, program) = (f.terms.solana_genesis, f.terms.program_id);

        let RestoredState::Alice(a) =
            restore(&f.alice_master, &f.terms.alice_sol, &f.escrow, genesis, program, NOW).unwrap()
        else {
            panic!("depositor restores as Alice")
        };
        let original = OwnKeys::derive(&f.alice_master, &d, Role::Alice);
        assert_eq!(a.keys.spend_public(), original.spend_public());
        assert_eq!(a.swap_id(), d);
        assert_eq!(a.terms.xmr_amount, f.terms.xmr_amount);
        assert_eq!((a.terms.t0_delay, a.terms.t1_delay), (f.terms.t0_delay, f.terms.t1_delay));
        assert!(a.progress.lock_submitted);
        // S5: the lost device may have signed either one just before.
        assert_eq!((a.progress.ready_submitted_at, a.progress.refund_submitted_at), (Some(NOW), Some(NOW)));
        let bob_keys = OwnKeys::derive(&f.bob_master, &d, Role::Bob);
        assert_eq!(a.peer.as_ref().unwrap().view_secret, bob_keys.view);

        let RestoredState::Bob(b) = restore(&f.bob_master, &f.terms.bob_sol, &f.escrow, genesis, program, NOW).unwrap()
        else {
            panic!("recipient restores as Bob")
        };
        assert_eq!(b.keys.spend_public(), bob_keys.spend_public());
        assert_eq!(b.swap_id(), d);
        assert_eq!(b.terms.monero_network, Network::Stagenet);
    }

    #[test]
    fn foreign_swaps_are_rejected() {
        let f = fixture();
        let (genesis, program) = (f.terms.solana_genesis, f.terms.program_id);
        let stranger = SolPubkey([42; 32]);
        assert_eq!(
            restore(&f.alice_master, &stranger, &f.escrow, genesis, program, NOW).unwrap_err(),
            RecoveryError::NotOurAddress
        );
        // Same Solana address, different seed: not our keys.
        let other = MasterSecret::generate(&mut OsRng);
        assert_eq!(
            restore(&other, &f.terms.alice_sol, &f.escrow, genesis, program, NOW).unwrap_err(),
            RecoveryError::NotOurKey
        );
        // Corrupted memo.
        let mut e = f.escrow.clone();
        e.depositor_memo[0] ^= 1;
        assert_eq!(
            restore(&f.alice_master, &f.terms.alice_sol, &e, genesis, program, NOW).unwrap_err(),
            RecoveryError::Memo
        );
    }

    /// The memo does not cover the times: whoever shows us the escrow must not
    /// stop the recovery of other swaps with some that overflow.
    #[test]
    fn absurd_times_are_an_error() {
        let f = fixture();
        let (genesis, program) = (f.terms.solana_genesis, f.terms.program_id);
        let extremes = [i64::MIN, -1, 0, i64::MAX];
        for (t0, t1, created_at) in
            extremes.into_iter().flat_map(|a| extremes.into_iter().flat_map(move |b| extremes.map(|c| (a, b, c))))
        {
            let e = EscrowView { t0, t1, created_at, ..f.escrow.clone() };
            for (master, me) in [(&f.alice_master, &f.terms.alice_sol), (&f.bob_master, &f.terms.bob_sol)] {
                let restored = restore(master, me, &e, genesis, program, NOW);
                assert!(restored.is_ok() || restored.unwrap_err() == RecoveryError::Timelocks);
            }
            let keys = |m: &MasterSecret, r| OwnKeys::derive(m, &f.terms.digest(), r).spend_public();
            let (a, b) = (keys(&f.alice_master, Role::Alice), keys(&f.bob_master, Role::Bob));
            assert!(e.check_against_terms(&f.terms, &a, &b, &e.recipient_memo).is_err());
        }
    }

    /// CRY-1: anyone can create an escrow with the same `swap_id`, Bob's
    /// claim point and a verbatim copy of his memo, under another depositor
    /// (another address) or with another amount. A restored Bob must not
    /// accept it as his swap: claiming there would reveal `s_B`.
    #[test]
    fn copied_memo_in_a_fake_escrow_is_rejected() {
        let f = fixture();
        let (genesis, program) = (f.terms.solana_genesis, f.terms.program_id);
        let fakes: Vec<fn(&mut EscrowView)> =
            vec![|e| e.depositor = SolPubkey([66; 32]), |e| e.amount = 1, |e| e.mint = SolPubkey([67; 32]), |e| {
                e.ready_required ^= true
            }];
        for (i, fake) in fakes.iter().enumerate() {
            let mut e = f.escrow.clone();
            fake(&mut e);
            assert_eq!(
                restore(&f.bob_master, &f.terms.bob_sol, &e, genesis, program, NOW).unwrap_err(),
                RecoveryError::Memo,
                "fake {i}"
            );
        }
        // Another program deployment.
        assert_eq!(
            restore(&f.bob_master, &f.terms.bob_sol, &f.escrow, genesis, SolPubkey([68; 32]), NOW).unwrap_err(),
            RecoveryError::Memo
        );
    }
}
