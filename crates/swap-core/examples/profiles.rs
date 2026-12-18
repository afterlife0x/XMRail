//! Prints the timing profile for a range of Monero confirmation depths.
//! `cargo run -p swap-core --example profiles`

use swap_core::policy::{confirmation_quantile_secs, lock_margin, Margins, Mobility, Profile};

fn main() {
    let m = Margins::default();
    println!(
        "{:>3}  {:>9}  {:>9}  {:>9}  {:>9}  {:>15}  {:>15}",
        "N", "Q(N)", "Δ_lock", "t0", "t1", "t0 mobile Alice", "t1 mobile Bob"
    );
    for n in [10u16, 12, 15, 20, 30] {
        let p = Profile::new(n, Mobility::default(), &m);
        let alice = Profile::new(n, Mobility { alice: true, bob: false }, &m);
        let bob = Profile::new(n, Mobility { alice: false, bob: true }, &m);
        let min = |s: f64| format!("{:.1} min", s / 60.0);
        println!(
            "{n:>3}  {:>9}  {:>9}  {:>9}  {:>9}  {:>15}  {:>15}",
            min(confirmation_quantile_secs(n)),
            min(lock_margin(n, &m) as f64),
            min(p.t0_delay as f64),
            min(p.t1_delay as f64),
            min(alice.t0_delay as f64),
            min(bob.t1_delay as f64),
        );
    }
}
