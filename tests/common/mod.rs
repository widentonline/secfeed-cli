//! Fixtures shared by the integration tests.

use secfeed::advisory::{Advisory, Severity, Source};

pub fn advisory(id: &str, source: Source, severity: Severity) -> Advisory {
    Advisory {
        id: id.to_owned(),
        source,
        title: format!("{id} title"),
        description: format!("description of {id}"),
        severity,
        score: None,
        cvss: None,
        package: None,
        patched: Vec::new(),
        unaffected: Vec::new(),
        aliases: Vec::new(),
        url: None,
        published: Some("2026-06-01".to_owned()),
        withdrawn: false,
    }
}

/// The four records every test works from: a critical RustSec advisory a
/// lockfile can match, an unmaintained notice, a CVE with no package, and an
/// AWS bulletin with no package and no rating.
pub fn seed() -> Vec<Advisory> {
    let mut smallvec = advisory("RUSTSEC-2021-0003", Source::RustSec, Severity::Critical);
    smallvec.title = "Buffer overflow in SmallVec::insert_many".to_owned();
    smallvec.package = Some("smallvec".to_owned());
    smallvec.patched = vec![">= 0.6.14, < 1.0.0".to_owned(), ">= 1.6.1".to_owned()];
    smallvec.aliases = vec!["CVE-2021-25900".to_owned()];
    smallvec.score = Some(9.8);
    smallvec.published = Some("2021-01-08".to_owned());

    let mut failure = advisory("RUSTSEC-2020-0036", Source::RustSec, Severity::None);
    failure.title = "failure is unmaintained".to_owned();
    failure.package = Some("failure".to_owned());
    failure.published = Some("2020-05-02".to_owned());

    let mut cve = advisory("CVE-2024-21626", Source::Nvd, Severity::High);
    cve.title = "runc leaks a file descriptor.".to_owned();
    cve.score = Some(8.6);
    cve.published = Some("2024-01-31T22:15:53.780".to_owned());

    let mut bulletin = advisory("AWS-2026-184-AWS", Source::Aws, Severity::None);
    bulletin.title = "Path traversal in the cost report generator".to_owned();
    bulletin.aliases = vec!["CVE-2026-126816".to_owned()];
    bulletin.published = Some("2026-11-16".to_owned());

    vec![smallvec, failure, cve, bulletin]
}
