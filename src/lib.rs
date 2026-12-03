//! Collects RustSec, NVD and AWS security advisories into a local SQLite
//! index, matches them against a `Cargo.lock`, and exports or delivers the
//! result.
//!
//! The parts are separable on purpose: every parser is a pure function over a
//! string, so the tests in this crate cover the real response shapes of all
//! three sources without touching the network, and the only code that does
//! touch the network is [`sources::Http`].

pub mod advisory;
pub mod clock;
pub mod cvss;
pub mod error;
pub mod export;
pub mod lockfile;
pub mod matcher;
pub mod sources;
pub mod store;
pub mod webhook;

pub use advisory::{Advisory, Severity, Source};
pub use error::{Error, Result};
pub use store::{Query, Store, Written};

/// What one source contributed to a sync, or why it contributed nothing.
pub struct Synced {
    pub source: Source,
    pub outcome: Result<Written>,
}

/// Fetches each source in turn and writes it to the index.
///
/// A source that fails does not stop the others: NVD rate-limits, the AWS feed
/// occasionally 503s, and an index that got two of three updates is worth more
/// than an aborted run. The failure is returned rather than logged, so the
/// caller decides the exit code.
pub fn sync(
    store: &mut Store,
    http: &sources::Http,
    which: &[Source],
    nvd_days: i64,
    now: &str,
) -> Vec<Synced> {
    which
        .iter()
        .map(|&source| {
            let fetched = match source {
                Source::RustSec => sources::rustsec::fetch(http),
                Source::Nvd => sources::nvd::fetch(http, nvd_days),
                Source::Aws => sources::aws::fetch(http),
            };

            let outcome = fetched.and_then(|advisories| {
                let written = store.upsert(&advisories, now)?;

                store.log_sync(source, now, advisories.len())?;

                Ok(written)
            });

            Synced { source, outcome }
        })
        .collect()
}
