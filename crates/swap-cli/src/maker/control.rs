//! Operator control (docs/MAKER.md): pause, resume, drain, reload, over a Unix
//! socket in the data directory that only its owner can open. Nothing here is
//! reachable from the network, and no command can change a key, an endpoint or
//! where funds go.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tracing::warn;

use super::{
    breakers::{Breaker, Tripped},
    ops::label,
};
use crate::{store::write_private, wire::Direction};

pub const SOCKET: &str = "control.sock";
const STATE: &str = "control.json";
/// Longest request or answer line.
const MAX_LINE: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    BuyXmr,
    SellXmr,
    All,
}

impl Side {
    fn directions(self) -> Vec<Direction> {
        match self {
            Side::BuyXmr => vec![Direction::BuyXmr],
            Side::SellXmr => vec![Direction::SellXmr],
            Side::All => vec![Direction::BuyXmr, Direction::SellXmr],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Status,
    Pause {
        side: Side,
    },
    Resume {
        side: Side,
    },
    Drain {
        exit: bool,
    },
    Reload,
    SplitOutputs,
    SweepCold,
    /// Funds the operator has sent to this maker. Until they arrive, or the
    /// time is up, the price takes them for owned. Zero of both forgets them.
    Incoming {
        piconero: u64,
        asset: u64,
        secs: u64,
    },
}

/// Funds on their way to the maker's wallets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incoming {
    pub piconero: u64,
    /// Atomic units.
    pub asset: u64,
    /// Unix time after which they no longer count.
    pub until: u64,
}

/// What must survive a restart: a maker that was stopped never starts quoting
/// by itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Saved {
    paused: BTreeSet<String>,
    tripped: Tripped,
    #[serde(default)]
    incoming: Vec<Incoming>,
}

#[derive(Debug)]
struct State {
    saved: Saved,
    draining: bool,
    exit: bool,
}

#[derive(Debug)]
pub struct Control {
    path: PathBuf,
    state: Mutex<State>,
}

impl Control {
    /// Reads what the last run left. A file that cannot be read pauses
    /// everything: it may have said so.
    pub fn open(data_dir: &Path, start_paused: bool) -> Result<Self> {
        let path = data_dir.join(STATE);
        let mut saved = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                warn!("{} is unreadable ({e}): starting paused", path.display());
                Saved { paused: all(), ..Default::default() }
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        if start_paused {
            saved.paused = all();
        }
        saved.tripped.retain(|b, _| b.manual());
        Ok(Self { path, state: Mutex::new(State { saved, draining: false, exit: false }) })
    }

    /// Applies `change` and writes it down. In memory it holds even when the
    /// write fails; the caller decides what that means.
    fn change(&self, change: impl FnOnce(&mut State)) -> Result<()> {
        let mut s = crate::lock(&self.state);
        let before = s.saved.clone();
        change(&mut s);
        if s.saved != before {
            write_private(&self.path, &serde_json::to_vec_pretty(&s.saved)?)?;
        }
        Ok(())
    }

    pub fn pause(&self, side: Side) -> Result<()> {
        self.change(|s| s.saved.paused.extend(side.directions().into_iter().map(|d| label(d).to_string())))
    }

    /// Also clears the breakers that wait for the operator.
    pub fn resume(&self, side: Side) -> Result<()> {
        self.change(|s| {
            for d in side.directions() {
                s.saved.paused.remove(label(d));
            }
            s.saved.tripped.clear();
            s.draining = false;
            s.exit = false;
        })
    }

    pub fn drain(&self, exit: bool) {
        let mut s = crate::lock(&self.state);
        s.draining = true;
        s.exit = exit;
    }

    pub fn paused(&self, d: Direction) -> bool {
        crate::lock(&self.state).saved.paused.contains(label(d))
    }

    pub fn draining(&self) -> bool {
        crate::lock(&self.state).draining
    }

    /// Whether the process should end once no swap is unfinished.
    pub fn exits(&self) -> bool {
        crate::lock(&self.state).exit
    }

    /// Registers funds on their way; zero of both forgets every one.
    pub fn expect(&self, new: Incoming, now: u64) -> Result<()> {
        self.change(|s| {
            s.saved.incoming.retain(|i| i.until > now);
            if new.piconero == 0 && new.asset == 0 {
                s.saved.incoming.clear();
            } else {
                s.saved.incoming.push(new);
            }
        })
    }

    /// What is on its way now: piconero and atomic units.
    pub fn incoming(&self, now: u64) -> (u64, u64) {
        let s = crate::lock(&self.state);
        let live = s.saved.incoming.iter().filter(|i| i.until > now);
        live.fold((0, 0), |(x, a), i| (x.saturating_add(i.piconero), a.saturating_add(i.asset)))
    }

    /// Trips a breaker that only the operator clears. Returns whether it is
    /// new. It holds in memory even if it cannot be written.
    pub fn trip(&self, b: Breaker, why: &str) -> bool {
        let mut new = false;
        let written = self.change(|s| {
            new = !s.saved.tripped.contains_key(&b);
            if new {
                s.saved.tripped.insert(b, why.to_string());
            }
        });
        if let Err(e) = written {
            warn!("the {} breaker is not on disk: a restart would clear it: {e:#}", b.name());
        }
        new
    }

    pub fn tripped(&self) -> Tripped {
        crate::lock(&self.state).saved.tripped.clone()
    }
}

fn all() -> BTreeSet<String> {
    Side::All.directions().into_iter().map(|d| label(d).to_string()).collect()
}

/// Opens the socket, owner only. The data directory is private already, and
/// its lock proves that no other process serves a socket left behind.
pub fn listen(data_dir: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let path = data_dir.join(SOCKET);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(&path)?,
        Ok(_) => bail!("{} exists and is not a socket", path.display()),
        Err(_) => {}
    }
    let listener = tokio::net::UnixListener::bind(&path).with_context(|| format!("opening {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answers one connection: a line with a command, a line with the result.
pub async fn answer<F, R>(stream: tokio::net::UnixStream, run: F) -> Result<()>
where
    F: FnOnce(Command) -> R,
    R: std::future::Future<Output = Result<Value>>,
{
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_LINE));
    tokio::time::timeout(std::time::Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .context("no command")??;
    let result = match serde_json::from_str::<Command>(&line) {
        Ok(c) => run(c).await,
        Err(e) => Err(anyhow::anyhow!("unknown command: {e}")),
    };
    let answer = match result {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": format!("{e:#}") }),
    };
    write.write_all(format!("{answer}\n").as_bytes()).await?;
    Ok(())
}

/// Sends a command to the maker running on `data_dir`.
pub async fn send(data_dir: &Path, command: &Command) -> Result<Value> {
    let path = data_dir.join(SOCKET);
    let mut stream = tokio::net::UnixStream::connect(&path)
        .await
        .with_context(|| format!("no maker answers on {}", path.display()))?;
    stream.write_all(format!("{}\n", serde_json::to_string(command)?).as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(stream.take(MAX_LINE)).read_line(&mut line).await?;
    ensure!(!line.is_empty(), "the maker closed the connection without an answer");
    let mut answer: Value = serde_json::from_str(&line).context("the maker's answer")?;
    if let Some(e) = answer["error"].as_str() {
        bail!("{e}");
    }
    Ok(answer["ok"].take())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xss-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_stopped_maker_stays_stopped_after_a_restart() {
        let d = dir("control");
        let c = Control::open(&d, false).unwrap();
        assert!(!c.paused(Direction::BuyXmr));
        c.pause(Side::SellXmr).unwrap();
        assert!(c.trip(Breaker::Balance, "gone"));
        assert!(!c.trip(Breaker::Balance, "gone again"), "only the first time is news");
        let c = Control::open(&d, false).unwrap();
        assert!(c.paused(Direction::SellXmr) && !c.paused(Direction::BuyXmr));
        assert_eq!(c.tripped().get(&Breaker::Balance).unwrap(), "gone");
        c.resume(Side::All).unwrap();
        let c = Control::open(&d, false).unwrap();
        assert!(!c.paused(Direction::SellXmr) && c.tripped().is_empty());
        // Draining is for this run only.
        c.drain(true);
        assert!(c.draining() && c.exits());
        assert!(!Control::open(&d, false).unwrap().draining());
        assert!(Control::open(&d, true).unwrap().paused(Direction::BuyXmr));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn expected_funds_count_until_their_time_is_up() {
        let d = dir("incoming");
        let c = Control::open(&d, false).unwrap();
        c.expect(Incoming { piconero: 5, asset: 0, until: 100 }, 10).unwrap();
        c.expect(Incoming { piconero: 1, asset: 7, until: 50 }, 10).unwrap();
        assert_eq!(c.incoming(20), (6, 7));
        let c = Control::open(&d, false).unwrap();
        assert_eq!((c.incoming(50), c.incoming(100)), ((5, 0), (0, 0)));
        c.expect(Incoming::default(), 20).unwrap();
        assert_eq!(c.incoming(20), (0, 0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unreadable_state_means_paused() {
        let d = dir("control-bad");
        std::fs::write(d.join(STATE), b"{ torn").unwrap();
        let c = Control::open(&d, false).unwrap();
        assert!(c.paused(Direction::BuyXmr) && c.paused(Direction::SellXmr));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn commands_travel_over_a_private_socket() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("sock");
        assert!(send(&d, &Command::Status).await.unwrap_err().to_string().contains("no maker answers"));
        // A socket left by a crash is replaced.
        drop(listen(&d).unwrap());
        let l = listen(&d).unwrap();
        assert_eq!(std::fs::metadata(d.join(SOCKET)).unwrap().permissions().mode() & 0o777, 0o600);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (s, _) = l.accept().await.unwrap();
                answer(s, |c| async move {
                    ensure!(c == Command::Pause { side: Side::BuyXmr }, "refused");
                    Ok(json!("done"))
                })
                .await
                .unwrap();
            }
        });
        assert_eq!(send(&d, &Command::Pause { side: Side::BuyXmr }).await.unwrap(), json!("done"));
        assert_eq!(send(&d, &Command::Reload).await.unwrap_err().to_string(), "refused");
        server.await.unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
