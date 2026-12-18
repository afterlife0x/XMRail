//! The maker's event log (docs/MAKER.md): what it quoted, agreed, earned and
//! was told to do. For accounting, and for the morning after an incident.
//!
//! One encrypted record per line in `<data-dir>/events/<day>.log`, under a key
//! of its own derived from the master secret. No swap ever reads it: losing it
//! costs records, never funds, and a failure to write never stops anything.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, ensure, Context, Result};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, Key, KeyInit, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;
use zeroize::Zeroizing;

use crate::store::{private_dir, Store};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventConfig {
    /// Days a record is kept; 0 keeps no log at all.
    pub retention_days: u32,
}

impl Default for EventConfig {
    fn default() -> Self {
        Self { retention_days: 90 }
    }
}

/// Quote requests cost a taker nothing, so a day's share of them is bounded;
/// everything else is always written.
const MAX_QUOTE_BYTES: u64 = 16 * 1024 * 1024;
const DAY: u64 = 86_400;

pub struct Events {
    dir: PathBuf,
    cipher: ChaCha20Poly1305,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    enabled: bool,
    day: String,
    file: Option<File>,
    quote_bytes: u64,
    /// Warned about the current trouble already.
    warned: bool,
}

impl std::fmt::Debug for Events {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Events").field("dir", &self.dir).finish_non_exhaustive()
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The UTC calendar day of a Unix time, as `YYYY-MM-DD`.
pub fn day_of(unix: u64) -> String {
    let days = (unix / DAY) as i64;
    // Days since 0000-03-01, in 400-year eras: leap days end each year.
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Accepts `YYYY-MM-DD` only.
pub fn check_day(s: &str) -> Result<()> {
    let shape = s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| if matches!(i, 4 | 7) { b == b'-' } else { b.is_ascii_digit() });
    ensure!(shape, "{s:?} is not a day (YYYY-MM-DD)");
    Ok(())
}

fn cipher(store: &Store) -> ChaCha20Poly1305 {
    let key: Zeroizing<[u8; 32]> = store.key(b"xmr-sol-swap/v1/events");
    ChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
}

impl Events {
    pub fn new(store: &Store, c: &EventConfig) -> Self {
        let state = State { enabled: c.retention_days > 0, ..Default::default() };
        Self { dir: store.root().join("events"), cipher: cipher(store), state: Mutex::new(state) }
    }

    pub fn configure(&self, c: &EventConfig) {
        crate::lock(&self.state).enabled = c.retention_days > 0;
    }

    /// Writes one record. Never fails: what matters never depends on it.
    pub fn record(&self, event: &'static str, fields: Value) {
        let now = unix_now();
        let mut s = crate::lock(&self.state);
        if !s.enabled {
            return;
        }
        match self.write(&mut s, now, event, fields) {
            Ok(()) => s.warned = false,
            Err(e) => {
                s.file = None;
                if !std::mem::replace(&mut s.warned, true) {
                    warn!("cannot write the event log: {e:#}");
                }
            }
        }
    }

    fn write(&self, s: &mut State, now: u64, event: &str, mut fields: Value) -> Result<()> {
        let day = day_of(now);
        if s.day != day || s.file.is_none() {
            private_dir(&self.dir)?;
            let mut o = OpenOptions::new();
            o.create(true).append(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let path = self.dir.join(format!("{day}.log"));
            let mut file = o.open(&path).with_context(|| format!("opening {}", path.display()))?;
            // A crash may have left half a line.
            file.write_all(b"\n")?;
            if s.day != day {
                s.quote_bytes = file.metadata()?.len();
            }
            (s.day, s.file) = (day, Some(file));
        }
        if event == "quote" && s.quote_bytes > MAX_QUOTE_BYTES {
            return Ok(());
        }
        fields["at"] = json!(now);
        fields["event"] = json!(event);
        let plain = serde_json::to_vec(&fields)?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let sealed = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: s.day.as_bytes() })
            .map_err(|_| anyhow!("encryption failed"))?;
        let line = format!("{}{}\n", hex::encode(nonce), hex::encode(sealed));
        if event == "quote" {
            s.quote_bytes += line.len() as u64;
        }
        s.file.as_mut().expect("opened above").write_all(line.as_bytes())?;
        Ok(())
    }

    /// Deletes the days older than `keep` days.
    pub fn prune(&self, keep: u32) {
        let oldest = day_of(unix_now().saturating_sub(u64::from(keep) * DAY));
        for day in days(&self.dir).unwrap_or_default() {
            if day < oldest {
                if let Err(e) = std::fs::remove_file(self.dir.join(format!("{day}.log"))) {
                    warn!("cannot delete the events of {day}: {e}");
                }
            }
        }
    }
}

/// The days on disk, in order.
fn days(dir: &Path) -> Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        other => other?,
    };
    let mut out = vec![];
    for e in entries {
        let name = e?.file_name().to_string_lossy().to_string();
        if let Some(day) = name.strip_suffix(".log").filter(|d| check_day(d).is_ok()) {
            out.push(day.to_string());
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Hands every record from `from` to `to` (days, both included) to `each`, in
/// order. Returns how many lines could not be read: cut short by a crash, or
/// not written by this maker.
pub fn read(store: &Store, from: Option<&str>, to: Option<&str>, mut each: impl FnMut(Value)) -> Result<usize> {
    let dir = store.root().join("events");
    let cipher = cipher(store);
    let mut bad = 0;
    for day in days(&dir)? {
        if from.is_some_and(|f| day.as_str() < f) || to.is_some_and(|t| day.as_str() > t) {
            continue;
        }
        for line in BufReader::new(File::open(dir.join(format!("{day}.log")))?).lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            let open = || -> Option<Value> {
                let bytes = hex::decode(&line).ok().filter(|b| b.len() > 12)?;
                let sealed = Payload { msg: &bytes[12..], aad: day.as_bytes() };
                serde_json::from_slice(&cipher.decrypt(Nonce::from_slice(&bytes[..12]), sealed).ok()?).ok()
            };
            match open() {
                Some(v) => each(v),
                None => bad += 1,
            }
        }
    }
    Ok(bad)
}

/// The columns of the CSV export.
pub const COLUMNS: [&str; 12] =
    ["time", "event", "swap", "direction", "xmr", "asset", "result", "mid", "spread_bps", "edge", "fee_xmr", "detail"];

/// Turns records into CSV lines. A finished swap gets the price it was agreed
/// at, and `edge`: what the maker earned on it against the market price of
/// that moment, in atomic units of the asset, before network fees.
#[derive(Default)]
pub struct Csv {
    agreed: std::collections::HashMap<String, Value>,
}

impl Csv {
    pub fn line(&mut self, v: &Value) -> String {
        let swap = v["swap"].as_str().unwrap_or_default().to_string();
        if v["event"] == "agreed" {
            self.agreed.insert(swap.clone(), v.clone());
        }
        let terms = if v["event"] == "finished" { self.agreed.remove(&swap).unwrap_or_default() } else { v.clone() };
        let edge = match (v["event"].as_str(), v["result"].as_str()) {
            (Some("finished"), Some("swapped")) => edge(&terms),
            _ => None,
        };
        let spread = &terms["parts"]["spread"];
        let cells = [
            v["at"].as_u64().map(time_of).unwrap_or_default(),
            text(&v["event"]),
            swap,
            text(&terms["direction"]),
            terms["xmr"].as_u64().map(swap_core::monero::format_xmr).unwrap_or_default(),
            text(&terms["asset"]),
            text(&v["result"]),
            text(&terms["mid"]),
            spread.as_f64().map(|b| format!("{b:.1}")).unwrap_or_default(),
            edge.map(|e| e.to_string()).unwrap_or_default(),
            terms["fee_xmr"].as_u64().map(swap_core::monero::format_xmr).unwrap_or_default(),
            text(&v["detail"]),
        ];
        cells.map(|c| quoted(&c)).join(",")
    }
}

/// What the maker gained against the market price: it sold dearer or bought
/// cheaper than that.
fn edge(terms: &Value) -> Option<i128> {
    let (xmr, asset, mid) = (terms["xmr"].as_u64()?, terms["asset"].as_u64()?, terms["mid"].as_u64()?);
    let value = i128::from(xmr) * i128::from(mid) / 1_000_000_000_000;
    match terms["direction"].as_str()? {
        "buy_xmr" => Some(i128::from(asset) - value),
        _ => Some(value - i128::from(asset)),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A cell no spreadsheet mistakes for a formula or for two cells.
fn quoted(cell: &str) -> String {
    let formula =
        cell.starts_with(['=', '+', '@', '\t', '\r']) || (cell.starts_with('-') && cell.parse::<f64>().is_err());
    let cell = if formula { format!("'{cell}") } else { cell.to_string() };
    if cell.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell
    }
}

fn time_of(unix: u64) -> String {
    let s = unix % DAY;
    format!("{}T{:02}:{:02}:{:02}Z", day_of(unix), s / 3_600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Access;
    use swap_core::keys::MasterSecret;

    fn store(name: &str) -> (PathBuf, Store) {
        let d = std::env::temp_dir().join(format!("xss-{name}-{:x}", rand::random::<u64>()));
        let s = Store::init(&d, &MasterSecret::generate(&mut OsRng)).unwrap();
        (d, s)
    }

    #[test]
    fn days_follow_the_calendar() {
        for (unix, day) in [
            (0, "1970-01-01"),
            (951_782_399, "2000-02-28"),
            (951_782_400, "2000-02-29"),
            (1_797_517_920, "2026-12-17"),
            (1_798_761_599, "2026-12-31"),
            (1_798_761_600, "2027-01-01"),
            (4_107_542_400, "2100-03-01"),
        ] {
            assert_eq!(day_of(unix), day);
        }
        assert_eq!(time_of(1_797_517_920), "2026-12-17T14:32:00Z");
        assert!(check_day("2026-12-17").is_ok());
        for bad in ["2026-12-1", "../../etc/x", "2026/12/17", "20261-2-17", ""] {
            assert!(check_day(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn records_are_private_and_survive_a_torn_line() {
        let (d, s) = store("events");
        let log = Events::new(&s, &EventConfig::default());
        log.record("command", json!({ "detail": "pause" }));
        let file = d.join("events").join(format!("{}.log", day_of(unix_now())));
        let raw = std::fs::read_to_string(&file).unwrap();
        assert!(!raw.contains("pause") && !raw.contains("command"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // A crash in the middle of a line, and then a new run.
        OpenOptions::new().append(true).open(&file).unwrap().write_all(b"0123abcd").unwrap();
        Events::new(&s, &EventConfig::default()).record("breaker", json!({ "detail": "balance" }));
        let mut seen = vec![];
        let bad = read(&s, None, None, |v| seen.push(text(&v["event"]))).unwrap();
        assert_eq!((seen, bad), (vec!["command".to_string(), "breaker".into()], 1));
        // Another maker's key opens nothing; a day outside the range is skipped.
        let (d2, s2) = store("events-other");
        std::fs::create_dir_all(d2.join("events")).unwrap();
        std::fs::copy(&file, d2.join("events").join(file.file_name().unwrap())).unwrap();
        assert_eq!(read(&s2, None, None, |_| panic!("readable")).unwrap(), 3);
        assert_eq!(read(&s, Some("9999-01-01"), None, |_| panic!("out of range")).unwrap(), 0);
        for d in [d, d2] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn old_days_go_and_nothing_is_written_when_off() {
        let (d, s) = store("events-old");
        let log = Events::new(&s, &EventConfig { retention_days: 0 });
        log.record("command", json!({}));
        assert!(!d.join("events").exists());
        log.configure(&EventConfig { retention_days: 90 });
        log.record("command", json!({}));
        std::fs::write(d.join("events/2020-01-01.log"), b"").unwrap();
        std::fs::write(d.join("events/notes.txt"), b"").unwrap();
        log.prune(90);
        assert!(!d.join("events/2020-01-01.log").exists() && d.join("events/notes.txt").exists());
        assert_eq!(days(&d.join("events")).unwrap().len(), 1);
        drop(Store::open(&d, Access::ReadOnly).unwrap());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_export_tells_what_each_swap_earned() {
        let mut csv = Csv::default();
        let agreed = |dir: &str, asset: u64| {
            json!({ "event": "agreed", "at": 1_797_517_920u64, "swap": "ab", "direction": dir, "xmr": 2_000_000_000_000u64,
                    "asset": asset, "mid": 6_000_000_000u64, "parts": { "spread": 91.25 }, "fee_xmr": 200_000_000u64 })
        };
        let done = json!({ "event": "finished", "at": 1_797_517_980u64, "swap": "ab", "result": "swapped" });
        csv.line(&agreed("buy_xmr", 12_109_852_000));
        assert_eq!(
            csv.line(&done),
            "2026-12-17T14:33:00Z,finished,ab,buy_xmr,2,12109852000,swapped,6000000000,91.2,109852000,0.0002,"
        );
        csv.line(&agreed("sell_xmr", 11_900_000_000));
        assert!(csv.line(&done).contains(",100000000,"));
        // Agreed before the exported range: no invented figures.
        assert_eq!(csv.line(&done), "2026-12-17T14:33:00Z,finished,ab,,,,swapped,,,,,");
        assert_eq!(quoted("=cmd()"), "'=cmd()");
        assert_eq!(quoted("a,\"b\""), "\"a,\"\"b\"\"\"");
        assert_eq!(quoted("-5"), "-5");
        assert_eq!(COLUMNS.len(), csv.line(&done).split(',').count());
    }
}
