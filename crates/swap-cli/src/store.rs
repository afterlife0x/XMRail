//! Local persistence: the master secret and one encrypted file per swap.
//!
//! Layout of `<data-dir>` (mode 0700):
//! - `master.key`: 32 raw bytes, mode 0600. Every swap key, the maker
//!   identity and the state encryption key derive from it. It is a cache of
//!   `MasterSecret::from_monero_spend_key` for the user's Monero wallet
//!   (§14.1), so that wallet's seed alone recreates it. Created with
//!   no-overwrite semantics, so two concurrent `init`s cannot replace it.
//! - `lock`: held with an exclusive advisory lock by the one process that
//!   drives these swaps. Two drivers of the same swap could each sign and
//!   send (a second XMR lock, say); the lock makes that impossible.
//! - `swaps/<swap-id-hex>.state`: `nonce(12) ‖ ChaCha20-Poly1305(record)`,
//!   key `HKDF(master, "xmr-sol-swap/v1/state")`, AAD = swap id. Written
//!   atomically (unique temp file, fsync, rename, fsync of the directory)
//!   so a crash never leaves a torn record.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use chacha20poly1305::{aead::Aead, aead::Payload, ChaCha20Poly1305, Key, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use swap_core::{alice::AliceState, bob::BobState, keys::MasterSecret, machine::Outcome, terms::SwapTerms};
use swap_solana::fault::crash_point;
use zeroize::Zeroizing;

use crate::mirror::{self, Mirror};

/// A persisted swap, from either side.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum SwapRecord {
    Alice(AliceState),
    Bob(BobState),
}

/// How far a swap has got, to tell one write from another: the initials of
/// every field of its progress that is set.
fn progress(record: &SwapRecord) -> String {
    fn set(v: &serde_json::Value, out: &mut String) {
        use serde_json::Value::{Array, Bool, Null, Object};
        for (key, v) in v.as_object().into_iter().flatten() {
            match v {
                Null | Bool(false) => continue,
                Array(a) if a.is_empty() => continue,
                _ => {}
            }
            out.push('-');
            out.extend(key.split('_').filter_map(|w| w.chars().next()));
            if matches!(v, Object(_)) {
                set(v, out);
            }
        }
    }
    let v = serde_json::to_value(record).unwrap_or_default();
    let mut out = v["role"].as_str().unwrap_or_default().to_string();
    set(&v["progress"], &mut out);
    out
}

impl SwapRecord {
    pub fn swap_id(&self) -> [u8; 32] {
        match self {
            SwapRecord::Alice(s) => s.swap_id(),
            SwapRecord::Bob(s) => s.swap_id(),
        }
    }

    pub fn outcome(&self) -> Option<Outcome> {
        match self {
            SwapRecord::Alice(s) => s.progress.outcome,
            SwapRecord::Bob(s) => s.progress.outcome,
        }
    }

    pub fn terms(&self) -> &SwapTerms {
        match self {
            SwapRecord::Alice(s) => &s.terms,
            SwapRecord::Bob(s) => &s.terms,
        }
    }

    /// Whether the swap still needs a driver: it has no outcome, it was
    /// defrauded, which is re-checked in case the maker pays late, or it still
    /// keeps outputs of our wallet set aside.
    pub fn unfinished(&self) -> bool {
        matches!(self.outcome(), None | Some(Outcome::Defrauded))
            || matches!(self, SwapRecord::Bob(s) if !s.progress.reserved_inputs.is_empty())
    }
}

pub struct Store {
    root: PathBuf,
    master: MasterSecret,
    state_key: Zeroizing<[u8; 32]>,
    /// Held for the store's lifetime when opened with [`Access::Exclusive`];
    /// released by the OS when the process exits, even on a crash.
    lock: Option<File>,
    mirror: Option<Mirror>,
}

/// How a store is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Drive swaps: takes the data directory's lock, fails if another
    /// process holds it.
    Exclusive,
    /// Inspect only: no lock, and `save` is refused.
    ReadOnly,
}

/// Every swap file, readable or not. One bad file never hides the others.
#[derive(Debug, Default)]
pub struct Listing {
    pub records: Vec<SwapRecord>,
    pub unreadable: Vec<([u8; 32], anyhow::Error)>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("root", &self.root).finish_non_exhaustive()
    }
}

/// Writes `bytes` to a fresh temp file next to `path` (mode 0600, unique
/// name, never an existing file) and fsyncs it.
fn write_temp(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let tmp = path.with_extension(format!("tmp-{}-{:016x}", std::process::id(), OsRng.next_u64()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let written = f.write_all(bytes).and_then(|_| f.sync_all());
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write {}", tmp.display()));
    }
    Ok(tmp)
}

fn sync_dir(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Atomically replaces `path`.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = write_temp(path, bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replace {}", path.display()));
    }
    sync_dir(path)
}

/// Atomically creates `path`, failing if it exists: the link either
/// installs the complete file or fails, so neither a crash nor a concurrent
/// writer can leave a torn or replaced file.
fn create_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = write_temp(path, bytes)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    linked.with_context(|| format!("{} already exists; refusing to overwrite it", path.display()))?;
    sync_dir(path)
}

/// Creates `dir` (and parents) and restricts it to the owner.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl Store {
    /// Creates the data directory for `master`, the secret derived from the
    /// user's Monero wallet. Idempotent for the same secret; a directory set
    /// up for another wallet is refused, never overwritten.
    pub fn init(root: &Path, master: &MasterSecret) -> Result<Self> {
        private_dir(root)?;
        private_dir(&root.join("swaps"))?;
        let path = root.join("master.key");
        if let Err(e) = create_private(&path, master.as_bytes()) {
            let existing = Zeroizing::new(fs::read(&path).map_err(|_| e)?);
            if existing.as_slice() != master.as_bytes() {
                bail!("{} was set up for another Monero wallet; use another --data-dir", root.display());
            }
        }
        Self::open(root, Access::Exclusive)
    }

    pub fn open(root: &Path, access: Access) -> Result<Self> {
        let lock = match access {
            Access::ReadOnly => None,
            Access::Exclusive => {
                private_dir(root)?;
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(root.join("lock"))
                    .with_context(|| format!("open {}", root.join("lock").display()))?;
                match file.try_lock() {
                    Ok(()) => Some(file),
                    Err(std::fs::TryLockError::WouldBlock) => bail!(
                        "another xmr-sol-swap process is using {}; only one process may drive these swaps",
                        root.display()
                    ),
                    Err(std::fs::TryLockError::Error(e)) => return Err(e).context("locking the data directory"),
                }
            }
        };
        let key_path = root.join("master.key");
        let bytes = Zeroizing::new(
            fs::read(&key_path)
                .with_context(|| format!("cannot read {} (run `xmr-sol-swap init` first)", key_path.display()))?,
        );
        let arr: [u8; 32] = bytes.as_slice().try_into().context("master.key must be 32 bytes")?;
        let master = MasterSecret::from_bytes(arr);
        let mut state_key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, master.as_bytes())
            .expand(b"xmr-sol-swap/v1/state", state_key.as_mut())
            .expect("32 bytes is a valid HKDF length");
        if lock.is_some() {
            private_dir(&root.join("swaps"))?;
        }
        Ok(Self { root: root.to_path_buf(), master, state_key, lock, mirror: None })
    }

    pub fn master(&self) -> &MasterSecret {
        &self.master
    }

    /// The data directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// A key of its own for each purpose, derived from the master secret.
    pub(crate) fn key(&self, purpose: &[u8]) -> Zeroizing<[u8; 32]> {
        derive(&self.master, purpose)
    }

    /// Where the fraud proof of a swap is written (§15).
    pub fn proof_path(&self, swap_id: &[u8; 32]) -> PathBuf {
        self.root.join("proofs").join(format!("{}.json", hex::encode(swap_id)))
    }

    /// Writes a fraud proof, private to the owner: it names the swap's
    /// Monero address and view key. Allowed on a read-only store, since
    /// proofs are never read back by a driver.
    pub fn write_proof(&self, swap_id: &[u8; 32], bytes: &[u8]) -> Result<PathBuf> {
        let path = self.proof_path(swap_id);
        private_dir(path.parent().expect("proof path has a parent"))?;
        write_private(&path, bytes)?;
        Ok(path)
    }

    /// The maker's long-term ed25519 identity, derived from the master secret.
    pub fn identity(&self) -> ed25519_dalek::SigningKey {
        identity_of(&self.master)
    }

    /// The maker's Noise static key (§5.2), derived from the master secret
    /// and bound to the identity by a signature.
    pub fn noise_static(&self) -> Zeroizing<[u8; 32]> {
        derive(&self.master, b"xmr-sol-swap/v1/noise-static")
    }

    fn path(&self, swap_id: &[u8; 32]) -> PathBuf {
        self.root.join("swaps").join(file_name(swap_id))
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(self.state_key.as_ref()))
    }

    pub fn save(&self, record: &SwapRecord) -> Result<()> {
        if self.lock.is_none() {
            bail!("the store was opened read-only");
        }
        let id = record.swap_id();
        let plain = Zeroizing::new(serde_json::to_vec(record)?);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let sealed = self
            .cipher()
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &id })
            .map_err(|_| anyhow::anyhow!("state encryption failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        crash_point(|| format!("save-{}", progress(record)));
        write_private(&self.path(&id), &out)?;
        crash_point(|| format!("saved-{}", progress(record)));
        if let Some(m) = &self.mirror {
            m.put(file_name(&id), Some(out));
        }
        Ok(())
    }

    /// Forgets a swap that came to nothing before either side committed to it.
    pub fn forget(&self, swap_id: &[u8; 32]) -> Result<()> {
        if self.lock.is_none() {
            bail!("the store was opened read-only");
        }
        fs::remove_file(self.path(swap_id)).context("removing a swap file")?;
        sync_dir(&self.root.join("swaps"))?;
        if let Some(m) = &self.mirror {
            m.put(file_name(swap_id), None);
        }
        Ok(())
    }

    /// Keeps a copy of every swap file under `dir` from now on.
    pub fn mirror_to(&mut self, dir: &Path) -> Result<()> {
        mirror::check_place(&self.root, dir)?;
        let mut existing = vec![];
        for id in self.ids()? {
            existing.push((file_name(&id), fs::read(self.path(&id))?));
        }
        self.mirror = Some(Mirror::start(dir, existing)?);
        Ok(())
    }

    /// Whether the mirror lags, if there is one.
    pub fn mirror_behind(&self) -> Option<bool> {
        self.mirror.as_ref().map(Mirror::behind)
    }

    pub fn load(&self, swap_id: &[u8; 32]) -> Result<SwapRecord> {
        let bytes = fs::read(self.path(swap_id)).context("unknown swap id")?;
        if bytes.len() < 12 {
            bail!("state file truncated");
        }
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(Nonce::from_slice(&bytes[..12]), Payload { msg: &bytes[12..], aad: swap_id })
                .map_err(|_| anyhow::anyhow!("state file does not decrypt with this master secret"))?,
        );
        Ok(serde_json::from_slice(&plain)?)
    }

    /// The ids of every swap file, from the file names alone.
    pub fn ids(&self) -> Result<Vec<[u8; 32]>> {
        let dir = self.root.join("swaps");
        if !dir.exists() {
            return Ok(vec![]);
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".state") else { continue };
            let mut id = [0u8; 32];
            if hex::decode_to_slice(stem, &mut id).is_ok() {
                out.push(id);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    pub fn list(&self) -> Result<Listing> {
        let mut listing = Listing::default();
        for id in self.ids()? {
            match self.load(&id) {
                Ok(r) => listing.records.push(r),
                Err(e) => listing.unreadable.push((id, e)),
            }
        }
        Ok(listing)
    }
}

fn file_name(swap_id: &[u8; 32]) -> String {
    format!("{}.state", hex::encode(swap_id))
}

fn identity_of(master: &MasterSecret) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&derive(master, b"xmr-sol-swap/v1/identity"))
}

/// `HKDF-SHA256(M, info)`: the maker's long-term keys (§5.1, §5.2).
fn derive(master: &MasterSecret, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, master.as_bytes()).expand(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The identity and the Noise static key, and the signature binding
    /// them, are exactly the ones published in the test vectors.
    #[test]
    fn maker_keys_match_the_test_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/test-vectors.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mk = &v["maker_keys"];
        let bytes = |k: &str| -> [u8; 32] { hex::decode(mk[k].as_str().unwrap()).unwrap().try_into().unwrap() };
        let master = MasterSecret::from_bytes(bytes("master"));
        let identity = identity_of(&master);
        assert_eq!(hex::encode(identity.verifying_key().to_bytes()), mk["identity_public"].as_str().unwrap());
        let transport = crate::wire::MakerTransport::new(&identity, derive(&master, b"xmr-sol-swap/v1/noise-static"));
        assert_eq!(hex::encode(transport.public()), mk["noise_static_public"].as_str().unwrap());
        assert_eq!(hex::encode(transport.signature()), mk["noise_static_signature"].as_str().unwrap());
    }

    fn fresh_master() -> MasterSecret {
        MasterSecret::generate(&mut OsRng)
    }

    #[test]
    fn master_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("xss-store-{}", rand::random::<u64>()));
        let master = fresh_master();
        let s = Store::init(&dir, &master).unwrap();
        drop(s);
        // The same wallet again is fine; another wallet is refused.
        drop(Store::init(&dir, &master).unwrap());
        let other = Store::init(&dir, &fresh_master()).unwrap_err();
        assert!(other.to_string().contains("another Monero wallet"), "{other}");
        let reopened = Store::open(&dir, Access::Exclusive).unwrap();
        let read_only = Store::open(&dir, Access::ReadOnly).unwrap();
        assert_eq!(read_only.master().as_bytes(), reopened.master().as_bytes());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_process_drives_a_data_dir() {
        let dir = std::env::temp_dir().join(format!("xss-store-{}", rand::random::<u64>()));
        let first = Store::init(&dir, &fresh_master()).unwrap();
        let second = Store::open(&dir, Access::Exclusive).unwrap_err();
        assert!(second.to_string().contains("another xmr-sol-swap process"), "{second}");
        // Inspecting stays possible, writing does not.
        let read_only = Store::open(&dir, Access::ReadOnly).unwrap();
        assert!(read_only.list().unwrap().records.is_empty());
        drop(first);
        Store::open(&dir, Access::Exclusive).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(dir.join("master.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bad_file_does_not_hide_the_others() {
        let dir = std::env::temp_dir().join(format!("xss-store-{}", rand::random::<u64>()));
        let store = Store::init(&dir, &fresh_master()).unwrap();
        fs::write(dir.join("swaps").join(format!("{}.state", hex::encode([7u8; 32]))), b"garbage").unwrap();
        let listing = store.list().unwrap();
        assert_eq!(store.ids().unwrap(), vec![[7u8; 32]]);
        assert_eq!((listing.records.len(), listing.unreadable.len()), (0, 1));
        fs::remove_dir_all(dir).unwrap();
    }
}
