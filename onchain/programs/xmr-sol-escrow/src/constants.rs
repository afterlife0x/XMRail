//! Protocol constants (PROTOCOL.md §6).

/// PDA seed of the `Swap` account: `["swap", depositor, swap_id]`.
pub const SWAP_SEED: &[u8] = b"swap";
/// PDA seed of the token vault: `["vault", swap]`.
pub const VAULT_SEED: &[u8] = b"vault";

/// Account layout version.
pub const ACCOUNT_VERSION: u8 = 1;

/// `t0` must be at least this far in the future at `lock` (seconds).
pub const MIN_T0_LEAD: i64 = 600;
/// `t1 - t0` lower bound (seconds).
pub const MIN_CLAIM_WINDOW: i64 = 600;
/// `t1` upper bound relative to `lock` (seconds).
pub const MAX_SWAP_LIFETIME: i64 = 30 * 24 * 60 * 60;
/// Native swaps must exceed the rent-exempt minimum of an empty account so the
/// first credit to a fresh recipient never fails.
pub const MIN_NATIVE_AMOUNT: u64 = 1_000_000;
/// After a reveal, anyone may close the settled account once this delay passed.
pub const CLOSE_DELAY: i64 = 7 * 24 * 60 * 60;

/// Size of each encrypted recovery memo (PROTOCOL.md §14.2).
pub const MEMO_LEN: usize = 72;
