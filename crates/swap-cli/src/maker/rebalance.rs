//! Telling the operator's own systems that a side runs low (docs/MAKER.md).
//! The maker runs a command with the side and the amount, once per crossing,
//! and nothing more: it moves no funds to third parties and knows no exchange
//! credentials.

use std::{process::Stdio, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use super::inventory::{InventoryConfig, Sides};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RebalanceConfig {
    /// Fraction of its target under which a side is low.
    pub trigger: f64,
    /// Program and arguments. `xmr` or `asset` and the amount missing, in
    /// whole XMR or atomic units, follow them.
    pub command: Vec<String>,
}

impl Default for RebalanceConfig {
    fn default() -> Self {
        Self { trigger: 0.3, command: vec![] }
    }
}

impl RebalanceConfig {
    pub fn check(&self) -> Result<()> {
        ensure!(
            self.trigger.is_finite() && (0.05..=0.8).contains(&self.trigger),
            "rebalance.trigger must be between 0.05 and 0.8"
        );
        if let Some(program) = self.command.first() {
            ensure!(program.starts_with('/'), "rebalance.command must name its program by an absolute path");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Low {
    Xmr,
    Asset,
}

/// Remembers which side was low, so that each crossing counts once.
#[derive(Debug, Default)]
pub struct Watch(Option<Low>);

impl Watch {
    /// The side that has just run low, and the value missing to its target, in
    /// the unit of `s`. A side must recover well above the trigger before it
    /// counts again.
    pub fn crossed(&mut self, c: &RebalanceConfig, i: &InventoryConfig, s: Sides) -> Option<(Low, f64)> {
        let total = s.xmr + s.asset;
        if total <= 0.0 {
            return None;
        }
        let (want_xmr, want_asset) = (total * i.target_xmr_share, total * (1.0 - i.target_xmr_share));
        let (xmr, asset) = (s.xmr / want_xmr, s.asset / want_asset);
        let recovered = |fill: f64| fill > (c.trigger * 1.5).min(0.95);
        match self.0 {
            Some(Low::Xmr) if !recovered(xmr) => return None,
            Some(Low::Asset) if !recovered(asset) => return None,
            _ => self.0 = None,
        }
        let low = match (xmr < c.trigger, asset < c.trigger) {
            (true, _) => (Low::Xmr, want_xmr - s.xmr),
            (_, true) => (Low::Asset, want_asset - s.asset),
            _ => return None,
        };
        self.0 = Some(low.0);
        Some(low)
    }
}

const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the operator's command. It gets no environment but `PATH`: ours holds
/// the wallet's password.
pub async fn run(command: &[String], side: &str, amount: &str) -> Result<()> {
    let (program, args) = command.split_first().context("no command")?;
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .args([side, amount])
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    match tokio::time::timeout(TIMEOUT, child.wait()).await {
        Ok(status) => {
            let status = status?;
            ensure!(status.success(), "{program} ended with {status}");
            Ok(())
        }
        Err(_) => bail!("{program} did not finish in {TIMEOUT:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_crossing_counts_once() {
        let (c, i) = (RebalanceConfig::default(), InventoryConfig::default());
        let mut w = Watch::default();
        let s = |xmr: f64| Sides { xmr, asset: 100.0 - xmr };
        assert_eq!(w.crossed(&c, &i, s(50.0)), None);
        assert_eq!(w.crossed(&c, &i, s(14.0)), Some((Low::Xmr, 36.0)));
        for still_low in [14.0, 10.0, 15.5, 14.0] {
            assert_eq!(w.crossed(&c, &i, s(still_low)), None, "{still_low}");
        }
        // Refilled, and low again; then the other side.
        assert_eq!(w.crossed(&c, &i, s(40.0)), None);
        assert_eq!(w.crossed(&c, &i, s(10.0)), Some((Low::Xmr, 40.0)));
        assert_eq!(w.crossed(&c, &i, s(90.0)), Some((Low::Asset, 40.0)));
        assert_eq!(w.crossed(&c, &i, Sides::default()), None);
    }

    #[tokio::test]
    async fn the_command_learns_the_side_and_the_amount_only() {
        let out = std::env::temp_dir().join(format!("xss-rebalance-{:x}", rand::random::<u64>()));
        let script = format!("echo \"$0 $1 ${{HOME:-none}} ${{XSS_WALLET_PASSWORD:-none}}\" > {}", out.display());
        let command = ["/bin/sh", "-c", &script].map(String::from);
        run(&command, "xmr", "2.5").await.unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "xmr 2.5 none none");
        std::fs::remove_file(&out).unwrap();
        assert!(run(&["/bin/sh", "-c", "exit 3"].map(String::from), "xmr", "1").await.is_err());
        assert!(run(&["/no/such/program".to_string()], "xmr", "1").await.is_err());
        assert!(RebalanceConfig { command: vec!["rebalance".into()], ..Default::default() }.check().is_err());
    }
}
