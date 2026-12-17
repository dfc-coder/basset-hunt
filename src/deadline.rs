//! One monotonic deadline for the whole scan, set once from `--scan-timeout`.
//! Cancellation is cooperative: loops and child waits check it, a blocked kernel call is not interrupted.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};

static DEADLINE: OnceLock<Instant> = OnceLock::new();

/// Start the clock. Called once, right before the scan, so setup does not count against it.
pub(crate) fn start(seconds: u64) {
    let _ = DEADLINE.set(Instant::now() + Duration::from_secs(seconds));
}

pub(crate) fn active() -> bool {
    DEADLINE.get().is_some()
}

pub(crate) fn expired() -> bool {
    DEADLINE
        .get()
        .is_some_and(|deadline| Instant::now() >= *deadline)
}

/// Fails when the deadline has passed or the user pressed Ctrl-C (see `main`, which handles the
/// signal while a deadline is set, because supervised children no longer share our process group).
pub(crate) fn check() -> Result<()> {
    ensure!(!crate::git_url::interrupt_pending(), "scan interrupted");
    ensure!(!expired(), "scan deadline exceeded");
    Ok(())
}
