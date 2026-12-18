//! Crash points, for tests (CONTRIBUTING.md): with the `fault-injection`
//! feature and `XSS_CRASH_DIR` set, the process dies at every point it
//! passes, once per point. Whoever restarts it until its swaps end has shown
//! that none of them loses anything there. Without the feature there is
//! nothing here.

#[cfg(all(feature = "fault-injection", not(debug_assertions)))]
compile_error!("fault-injection makes the client kill itself: never in a release build");

/// Dies here the first time that `name` is passed.
#[cfg(feature = "fault-injection")]
pub fn crash_point(name: impl FnOnce() -> String) {
    let Some(dir) = std::env::var_os("XSS_CRASH_DIR") else { return };
    let name = name().replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_");
    // The file remembers it across restarts.
    let first = std::fs::OpenOptions::new().write(true).create_new(true).open(std::path::Path::new(&dir).join(&name));
    if first.is_ok() {
        eprintln!("crash point: {name}");
        std::process::exit(137);
    }
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
pub fn crash_point(_: impl FnOnce() -> String) {}
