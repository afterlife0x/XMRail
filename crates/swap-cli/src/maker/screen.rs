//! An optional list of Solana addresses this maker does not serve
//! (docs/MAKER.md). Off by default: the protocol is permissionless, and the
//! reference maker screens nobody. An operator bound by law may load a list of
//! its choice; the maker never fetches one.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use swap_core::terms::SolPubkey;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScreenConfig {
    /// One address per line. The first line is the list's date, `# YYYY-MM-DD`.
    pub file: Option<PathBuf>,
    /// An older list raises a warning; it goes on being applied.
    pub max_age_days: u32,
    /// Write refused addresses to the event log.
    pub log_matches: bool,
}

impl Default for ScreenConfig {
    fn default() -> Self {
        Self { file: None, max_age_days: 30, log_matches: false }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScreenList {
    addresses: HashSet<SolPubkey>,
    day: String,
}

impl ScreenList {
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("screening list {}", path.display()))
    }

    /// One bad line refuses the whole list: a list that quietly lost entries
    /// is worse than one that does not load.
    fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines().map(str::trim).enumerate();
        let (_, first) = lines.next().context("it is empty")?;
        let day = first.strip_prefix('#').context("its first line must be its date, `# YYYY-MM-DD`")?.trim();
        super::events::check_day(day)?;
        let mut addresses = HashSet::new();
        for (i, line) in lines.filter(|(_, l)| !l.is_empty() && !l.starts_with('#')) {
            let a: SolPubkey = line.parse().map_err(|e| anyhow!("line {}: {e}", i + 1))?;
            addresses.insert(a);
        }
        ensure!(!addresses.is_empty(), "it names no address");
        Ok(Self { addresses, day: day.to_string() })
    }

    pub fn contains(&self, a: &SolPubkey) -> bool {
        self.addresses.contains(a)
    }

    /// Whether the list is older than `max_age_days`.
    pub fn stale(&self, max_age_days: u32) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.day < super::events::day_of(now.saturating_sub(u64::from(max_age_days) * 86_400))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "11111111111111111111111111111112";
    const B: &str = "3TkGdT88hCWt4HFoSkqhP7UNYvpX464FN7GUizaoDwxU";

    #[test]
    fn a_list_is_taken_whole_or_not_at_all() {
        let l = ScreenList::parse(&format!("# 2020-01-31\n{A}\n\n# a comment\n  {B}  \n")).unwrap();
        assert!(l.contains(&A.parse().unwrap()) && l.contains(&B.parse().unwrap()));
        assert!(!l.contains(&SolPubkey([7; 32])));
        assert!(l.stale(30));
        assert!(!ScreenList::parse(&format!("# 9999-01-01\n{A}")).unwrap().stale(30));
        for bad in ["", "# 2020-01-31\n", &format!("{A}\n{B}"), &format!("# soon\n{A}"), "# 2020-01-31\nnot-an-address"]
        {
            assert!(ScreenList::parse(bad).is_err(), "{bad:?}");
        }
    }
}
