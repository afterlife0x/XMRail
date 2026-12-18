//! Agreement across independent RPC endpoints (PROTOCOL.md §8.3 S8).
//!
//! A lying RPC is dangerous before anything is signed. It could show the
//! escrow as `Ready` or the clock past `t0`, so that the client signs a
//! claim that fails on chain and publishes its secret. Simulating on other
//! endpoints does not help: any node that sees a signed transaction can
//! broadcast it. So the state a decision rests on must be agreed by a
//! majority of the configured endpoints before anything is signed.

/// Endpoints that must agree among `n`: a strict majority.
pub fn quorum(n: usize) -> usize {
    n / 2 + 1
}

/// Why no answer reached the quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoQuorum {
    pub needed: usize,
    /// Size of the largest group of identical answers.
    pub best: usize,
    pub distinct: usize,
    pub failed: usize,
}

impl std::fmt::Display for NoQuorum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of the endpoints needed to agree, at most {} did ({} distinct answers, {} failed)",
            self.needed, self.best, self.distinct, self.failed
        )
    }
}

/// The answer that at least `quorum(answers.len())` endpoints returned, with
/// the indexes of the endpoints that returned it.
pub fn majority<T: PartialEq + Clone, E>(answers: &[Result<T, E>]) -> Result<(T, Vec<usize>), NoQuorum> {
    let needed = quorum(answers.len());
    let mut groups: Vec<(&T, Vec<usize>)> = vec![];
    let mut failed = 0;
    for (i, answer) in answers.iter().enumerate() {
        match answer {
            Ok(v) => match groups.iter_mut().find(|(g, _)| *g == v) {
                Some((_, members)) => members.push(i),
                None => groups.push((v, vec![i])),
            },
            Err(_) => failed += 1,
        }
    }
    let best = groups.iter().map(|(_, m)| m.len()).max().unwrap_or(0);
    match groups.into_iter().find(|(_, m)| m.len() >= needed) {
        Some((v, members)) => Ok((v.clone(), members)),
        None => Err(NoQuorum { needed, best, distinct: answers.len() - failed, failed }),
    }
}

/// Largest spread of clock readings that still counts as agreement. Honest
/// nodes differ by a few slots; the protocol's margins are minutes (§9).
pub const MAX_CLOCK_SPREAD: i64 = 20;

/// The on-chain time agreed by a majority. Honest nodes never return the
/// same timestamp, so readings agree when they lie within
/// [`MAX_CLOCK_SPREAD`] of each other. The result is the median of the
/// largest such group, which needs at least `quorum(readings.len())` members.
/// An honest majority therefore bounds the result.
pub fn agreed_clock<E>(readings: &[Result<i64, E>]) -> Result<i64, NoQuorum> {
    let needed = quorum(readings.len());
    let mut ok: Vec<i64> = readings.iter().filter_map(|r| r.as_ref().ok().copied()).collect();
    let failed = readings.len() - ok.len();
    ok.sort_unstable();
    // Largest window [ok[i], ok[i] + spread] over the sorted readings.
    let (mut best_start, mut best_len) = (0, 0);
    let mut end = 0;
    for start in 0..ok.len() {
        while end < ok.len() && ok[end].saturating_sub(ok[start]) <= MAX_CLOCK_SPREAD {
            end += 1;
        }
        if end - start > best_len {
            (best_start, best_len) = (start, end - start);
        }
    }
    if best_len < needed || best_len == 0 {
        return Err(NoQuorum { needed, best: best_len, distinct: ok.len(), failed });
    }
    let group = &ok[best_start..best_start + best_len];
    Ok(group[(group.len() - 1) / 2])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(v: T) -> Result<T, ()> {
        Ok(v)
    }

    #[test]
    fn a_single_endpoint_is_its_own_majority() {
        assert_eq!(majority(&[ok(7)]).unwrap(), (7, vec![0]));
        assert_eq!(agreed_clock(&[ok(100)]).unwrap(), 100);
        assert!(majority::<u8, ()>(&[Err(())]).is_err());
    }

    #[test]
    fn a_minority_of_liars_is_outvoted() {
        // Two honest endpoints and a liar, in any position.
        assert_eq!(majority(&[ok("ready"), ok("locked"), ok("locked")]).unwrap(), ("locked", vec![1, 2]));
        assert_eq!(majority(&[ok("locked"), Err(()), ok("locked")]).unwrap().0, "locked");
        // With two endpoints, both must agree.
        let e = majority(&[ok("ready"), ok("locked")]).unwrap_err();
        assert_eq!((e.needed, e.best, e.distinct), (2, 1, 2));
        assert!(majority(&[ok("locked"), Err(())]).is_err());
        // Failures count against the quorum: one answer among three is not enough.
        assert!(majority(&[ok(1), Err(()), Err(())]).is_err());
    }

    /// The difference of two readings may not fit an `i64`: one endpoint must
    /// not be able to stop us by panicking here.
    #[test]
    fn an_absurd_clock_is_outvoted_like_any_other() {
        for liar in [i64::MIN, i64::MAX, -1] {
            let t = agreed_clock(&[ok(1_800_000_000), ok(liar), ok(1_800_000_002)]).unwrap();
            assert_eq!(t, 1_800_000_000, "{liar}");
        }
        assert!(agreed_clock(&[ok(i64::MIN), ok(i64::MAX)]).is_err());
    }

    #[test]
    fn the_clock_needs_a_majority_within_the_spread() {
        // Honest nodes a few seconds apart; a liar claims t0 has passed.
        assert_eq!(agreed_clock(&[ok(1_000), ok(1_003), ok(9_999)]).unwrap(), 1_000);
        assert_eq!(agreed_clock(&[ok(9_999), ok(1_003), ok(1_000), ok(1_001), ok(5)]).unwrap(), 1_001);
        // Two endpoints that disagree by more than the spread: no time at all.
        assert!(agreed_clock(&[ok(1_000), ok(1_000 + MAX_CLOCK_SPREAD + 1)]).is_err());
        assert_eq!(agreed_clock(&[ok(1_000), ok(1_000 + MAX_CLOCK_SPREAD)]).unwrap(), 1_000);
        // A liar inside the spread moves the result by at most the spread.
        let t = agreed_clock(&[ok(1_000), ok(1_000 + MAX_CLOCK_SPREAD), ok(1_001)]).unwrap();
        assert!((1_000..=1_000 + MAX_CLOCK_SPREAD).contains(&t));
        assert!(agreed_clock(&[ok(1), Err(()), Err(())]).is_err());
    }
}
