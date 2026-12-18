//! Reference client behind the `xmr-sol-swap` binary: maker/taker
//! negotiation, the chain driver, encrypted swap storage and fraud proofs.

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod admission;
pub mod discovery;
pub mod driver;
pub mod fraud;
pub mod ledger;
pub mod maker;
pub mod mirror;
pub mod negotiate;
pub mod signer;
pub mod store;
pub mod wire;

/// Locks `m` even if another task panicked while it held it. What these locks
/// guard changes in single steps, so it is never left half done; and a bug in
/// one quote must not take every swap in progress down with it.
pub(crate) fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
