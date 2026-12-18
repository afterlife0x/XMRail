//! A second copy of the swap files, on another disk or a replicated volume,
//! for a standby to take over (docs/MAKER.md).
//!
//! The copy is encrypted like the original and never read by this process. A
//! save waits a moment for its copy, so that the mirror is normally as recent
//! as the original; but a volume that hangs or fails must not keep a running
//! swap from its next step, so after one miss nobody waits until the mirror
//! has caught up.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use tracing::{error, info};

use crate::store::{private_dir, write_private};

/// How long a save waits for its copy.
const PATIENCE: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Queue {
    /// The newest version of each file not yet copied; `None` removes it.
    files: HashMap<String, Option<Arc<Vec<u8>>>>,
    /// The file being copied now.
    writing: Option<String>,
    /// Saves do not wait: the mirror is catching up, or failing.
    behind: bool,
    closed: bool,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

pub struct Mirror {
    shared: Arc<Shared>,
}

impl Mirror {
    /// Starts copying to `<dir>/swaps`. What `existing` names is copied first.
    pub fn start(dir: &Path, existing: Vec<(String, Vec<u8>)>) -> Result<Self> {
        let dir = dir.join("swaps");
        private_dir(&dir)?;
        // Found out now, not at the first swap.
        let probe = dir.join("probe");
        write_private(&probe, b"").with_context(|| format!("the mirror {} is not writable", dir.display()))?;
        std::fs::remove_file(&probe)?;
        let files: HashMap<_, _> = existing.into_iter().map(|(name, bytes)| (name, Some(Arc::new(bytes)))).collect();
        let queue = Queue { behind: !files.is_empty(), files, ..Default::default() };
        let shared = Arc::new(Shared { queue: Mutex::new(queue), changed: Condvar::new() });
        let worker = shared.clone();
        std::thread::Builder::new().name("mirror".into()).spawn(move || worker.run(&dir))?;
        Ok(Self { shared })
    }

    /// Copies the new version of a file, or with `None` removes it.
    pub fn put(&self, name: String, bytes: Option<Vec<u8>>) {
        let mut q = crate::lock(&self.shared.queue);
        q.files.insert(name.clone(), bytes.map(Arc::new));
        self.shared.changed.notify_all();
        let deadline = Instant::now() + PATIENCE;
        while !q.behind && (q.files.contains_key(&name) || q.writing.as_ref() == Some(&name)) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                q.behind = true;
                error!("ATTENTION: the state mirror does not keep up; a standby would miss the latest steps");
                return;
            }
            q = self.shared.changed.wait_timeout(q, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Whether a standby would miss something now.
    pub fn behind(&self) -> bool {
        crate::lock(&self.shared.queue).behind
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        crate::lock(&self.shared.queue).closed = true;
        self.shared.changed.notify_all();
    }
}

impl Shared {
    fn run(&self, dir: &Path) {
        let mut failing = false;
        let mut q = crate::lock(&self.queue);
        loop {
            let Some(name) = q.files.keys().next().cloned() else {
                if std::mem::replace(&mut q.behind, false) {
                    info!("the state mirror is up to date");
                }
                if q.closed {
                    return;
                }
                q = self.changed.wait(q).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let bytes = q.files.remove(&name).expect("just found");
            q.writing = Some(name.clone());
            drop(q);
            let path: PathBuf = dir.join(&name);
            let written = match &bytes {
                Some(b) => write_private(&path, b),
                None => match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                    _ => Ok(()),
                },
            };
            q = crate::lock(&self.queue);
            q.writing = None;
            match written {
                Ok(()) => failing = false,
                Err(e) => {
                    if !std::mem::replace(&mut failing, true) {
                        error!("ATTENTION: cannot write the state mirror: {e:#}; retrying");
                    }
                    // Unless a newer version came meanwhile.
                    q.files.entry(name).or_insert(bytes);
                    q.behind = true;
                    self.changed.notify_all();
                    if q.closed {
                        return;
                    }
                    q = self.changed.wait_timeout(q, RETRY).unwrap_or_else(PoisonError::into_inner).0;
                    continue;
                }
            }
            self.changed.notify_all();
        }
    }
}

/// Refuses a mirror inside the data directory, or around it.
pub fn check_place(data: &Path, mirror: &Path) -> Result<()> {
    std::fs::create_dir_all(mirror).with_context(|| format!("create {}", mirror.display()))?;
    let (data, mirror) = (data.canonicalize()?, mirror.canonicalize()?);
    ensure!(
        !mirror.starts_with(&data) && !data.starts_with(&mirror),
        "the mirror must be outside the data directory, best on another disk"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("xss-mirror-{:x}", rand::random::<u64>()))
    }

    fn caught_up(m: &Mirror) {
        for _ in 0..200 {
            if !m.behind() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the mirror never caught up");
    }

    #[test]
    fn a_save_finds_its_copy_made() {
        let d = dir();
        let m = Mirror::start(&d, vec![("old.state".into(), b"old".to_vec())]).unwrap();
        caught_up(&m);
        for v in 0..20u32 {
            m.put("a.state".into(), Some(v.to_be_bytes().to_vec()));
            assert_eq!(std::fs::read(d.join("swaps/a.state")).unwrap(), v.to_be_bytes());
        }
        assert!(!m.behind());
        assert_eq!(std::fs::read(d.join("swaps/old.state")).unwrap(), b"old");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_broken_mirror_costs_one_wait_and_catches_up() {
        let d = dir();
        let m = Mirror::start(&d, vec![]).unwrap();
        std::fs::remove_dir_all(d.join("swaps")).unwrap();
        let start = Instant::now();
        for v in [1u8, 2, 3] {
            m.put("a.state".into(), Some(vec![v]));
        }
        assert!(start.elapsed() < PATIENCE, "a failure is known at once");
        assert!(m.behind());
        std::fs::create_dir_all(d.join("swaps")).unwrap();
        m.put("b.state".into(), Some(vec![9]));
        caught_up(&m);
        assert_eq!(std::fs::read(d.join("swaps/a.state")).unwrap(), [3], "the newest version");
        assert_eq!(std::fs::read(d.join("swaps/b.state")).unwrap(), [9]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_mirror_is_somewhere_else() {
        let d = dir();
        std::fs::create_dir_all(d.join("data")).unwrap();
        assert!(check_place(&d.join("data"), &d.join("data/mirror")).is_err());
        assert!(check_place(&d.join("data"), &d).is_err());
        assert!(check_place(&d.join("data"), &d.join("mirror")).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }
}
