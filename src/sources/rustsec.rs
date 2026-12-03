//! RustSec, read from the advisory database's own repository.
//!
//! The whole database is one tarball of a few megabytes, so it is fetched in a
//! single request and parsed locally. That is why `secfeed search` needs no API
//! key and works offline afterwards: there is no per-query service behind it.

use std::io::Read;

use serde::Deserialize;

use crate::advisory::{Advisory, Severity, Source};
use crate::cvss;
use crate::error::{Error, Result};
use crate::sources::Http;

const TARBALL: &str = "https://codeload.github.com/rustsec/advisory-db/tar.gz/refs/heads/main";

/// 64 MiB. The database is around 5 MiB compressed; the cap is there so a
/// redirect to something else cannot fill the disk.
const LIMIT: u64 = 64 * 1024 * 1024;

pub fn fetch(http: &Http) -> Result<Vec<Advisory>> {
    let archive = http.bytes(TARBALL, LIMIT)?;

    read_tarball(&archive)
}

/// Parses every advisory in a gzipped tarball of the advisory-db repository.
pub fn read_tarball(archive: &[u8]) -> Result<Vec<Advisory>> {
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder);
    let mut advisories = Vec::new();

    let entries = tar.entries().map_err(|error| Error::Source {
        origin: Source::RustSec,
        detail: format!("the archive could not be opened: {error}"),
    })?;

    for entry in entries {
        let mut entry = entry.map_err(|error| Error::Source {
            origin: Source::RustSec,
            detail: format!("the archive ended early: {error}"),
        })?;

        let path = entry
            .path()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();

        if !is_advisory_path(&path) {
            continue;
        }

        let mut text = String::new();

        // A file that is not UTF-8, or that this version cannot parse, is
        // skipped. One malformed advisory out of six hundred should not cost
        // the user the other five hundred and ninety-nine.
        if entry.read_to_string(&mut text).is_err() {
            continue;
        }

        if let Some(advisory) = parse(&text) {
            advisories.push(advisory);
        }
    }

    if advisories.is_empty() {
        return Err(Error::Source {
            origin: Source::RustSec,
            detail: "the archive held no advisories".into(),
        });
    }

    advisories.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(advisories)
}

/// `crates/<name>/RUSTSEC-….md` and `rust/<name>/RUSTSEC-….md`, under the
/// archive's own top-level directory.
fn is_advisory_path(path: &str) -> bool {
    let mut parts = path.split('/').skip(1);

    matches!(parts.next(), Some("crates") | Some("rust"))
        && parts.next().is_some()
        && parts
            .next()
            .is_some_and(|file| file.starts_with("RUSTSEC-") && file.ends_with(".md"))
}

#[derive(Deserialize)]
struct FrontMatter {
    advisory: Meta,
    #[serde(default)]
    versions: Versions,
}

#[derive(Deserialize)]
struct Meta {
    id: String,
    package: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    cvss: Option<String>,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    url: Option<String>,
    /// `unsound`, `unmaintained`, `notice` — an advisory that is a warning
    /// rather than a vulnerability.
    #[serde(default)]
    informational: Option<String>,
    #[serde(default)]
    withdrawn: Option<String>,
}

#[derive(Default, Deserialize)]
struct Versions {
    #[serde(default)]
    patched: Vec<String>,
    #[serde(default)]
    unaffected: Vec<String>,
}

/// Parses one advisory file: a fenced TOML block, then a markdown H1 title and
/// the body.
pub fn parse(text: &str) -> Option<Advisory> {
    let (front, body) = split_front_matter(text)?;
    let parsed: FrontMatter = toml::from_str(front).ok()?;
    let (title, description) = split_body(body);

    let score = parsed.advisory.cvss.as_deref().and_then(cvss::base_score);

    // An informational advisory has no CVSS and is not a vulnerability, so it
    // is filed at the bottom of the scale rather than given a number it does
    // not have. It still reaches `match`, where an unmaintained dependency is
    // worth seeing.
    let severity = match score {
        Some(score) => Severity::from_score(score),
        None if parsed.advisory.informational.is_some() => Severity::None,
        None => Severity::Medium,
    };

    Some(Advisory {
        id: parsed.advisory.id,
        source: Source::RustSec,
        title: title.unwrap_or_else(|| format!("{} is affected", parsed.advisory.package)),
        description,
        severity,
        score,
        cvss: parsed.advisory.cvss,
        package: Some(parsed.advisory.package),
        patched: parsed.versions.patched,
        unaffected: parsed.versions.unaffected,
        aliases: parsed.advisory.aliases,
        url: parsed.advisory.url,
        published: parsed.advisory.date,
        withdrawn: parsed.advisory.withdrawn.is_some(),
    })
}

fn split_front_matter(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("```toml\n")?;
    let (front, body) = rest.split_once("\n```")?;

    Some((front, body))
}

/// The first `# ` line is the title; everything after it is the description.
fn split_body(body: &str) -> (Option<String>, String) {
    let mut title = None;
    let mut description = String::new();

    for line in body.lines() {
        let trimmed = line.trim();

        if title.is_none() {
            if let Some(heading) = trimmed.strip_prefix("# ") {
                title = Some(heading.trim().to_owned());
            }

            continue;
        }

        if trimmed.is_empty() && description.is_empty() {
            continue;
        }

        description.push_str(trimmed);
        description.push('\n');
    }

    (title, description.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADVISORY: &str = r#"```toml
[advisory]
id = "RUSTSEC-2021-0003"
package = "smallvec"
aliases = ["CVE-2021-25900", "GHSA-43w2-9j62-hq99"]
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
date = "2021-01-08"
url = "https://github.com/servo/rust-smallvec/issues/252"
categories = ["memory-corruption"]

[versions]
patched = [">= 0.6.14, < 1.0.0", ">= 1.6.1"]
unaffected = ["< 0.6.3"]

[affected]
functions = { "smallvec::SmallVec::insert_many" = [">= 0.6.3, < 0.6.14"] }
```

# Buffer overflow in SmallVec::insert_many

A bug in the `SmallVec::insert_many` method caused it to allocate a buffer
that was smaller than needed.
"#;

    #[test]
    fn reads_an_advisory_the_way_the_database_writes_it() {
        let advisory = parse(ADVISORY).expect("parses");

        assert_eq!(advisory.id, "RUSTSEC-2021-0003");
        assert_eq!(advisory.package.as_deref(), Some("smallvec"));
        assert_eq!(advisory.title, "Buffer overflow in SmallVec::insert_many");
        assert!(advisory.description.starts_with("A bug in the"));
        assert_eq!(advisory.published.as_deref(), Some("2021-01-08"));
        assert_eq!(advisory.aliases.len(), 2);
        assert_eq!(advisory.patched, [">= 0.6.14, < 1.0.0", ">= 1.6.1"]);
        assert_eq!(advisory.unaffected, ["< 0.6.3"]);
        assert!(!advisory.withdrawn);
    }

    #[test]
    fn derives_the_severity_from_the_vector_rather_than_trusting_a_field() {
        let advisory = parse(ADVISORY).expect("parses");

        assert_eq!(advisory.score, Some(9.8));
        assert_eq!(advisory.severity, Severity::Critical);
    }

    #[test]
    fn files_an_informational_advisory_at_the_bottom_of_the_scale() {
        let advisory = parse(
            r#"```toml
[advisory]
id = "RUSTSEC-2020-0036"
package = "failure"
informational = "unmaintained"
date = "2020-05-02"

[versions]
patched = []
```

# failure is officially deprecated/unmaintained

Body.
"#,
        )
        .expect("parses");

        assert_eq!(advisory.severity, Severity::None);
        assert_eq!(advisory.score, None);
        // Still matchable: an unmaintained dependency is worth reporting.
        assert_eq!(advisory.package.as_deref(), Some("failure"));
        assert!(advisory.patched.is_empty());
    }

    #[test]
    fn gives_an_unscored_vulnerability_a_middle_rating_not_a_zero() {
        // No CVSS and not informational: a real vulnerability with no vector.
        // Filing it as `none` would hide it behind any severity filter.
        let advisory = parse(
            r#"```toml
[advisory]
id = "RUSTSEC-2019-0001"
package = "crate"
date = "2019-01-01"

[versions]
patched = [">= 1.0.0"]
```

# Title

Body.
"#,
        )
        .expect("parses");

        assert_eq!(advisory.severity, Severity::Medium);
    }

    #[test]
    fn marks_a_withdrawn_advisory() {
        let advisory = parse(
            r#"```toml
[advisory]
id = "RUSTSEC-2020-0000"
package = "crate"
withdrawn = "2020-02-02"

[versions]
patched = []
```

# Withdrawn

Body.
"#,
        )
        .expect("parses");

        assert!(advisory.withdrawn);
    }

    #[test]
    fn rejects_a_file_that_is_not_an_advisory() {
        assert!(parse("# Just markdown\n").is_none());
        assert!(parse("```toml\nnot = \"an advisory\"\n```\n# Title\n").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn picks_out_the_advisory_paths_and_nothing_else() {
        assert!(is_advisory_path(
            "advisory-db-main/crates/smallvec/RUSTSEC-2021-0003.md"
        ));
        assert!(is_advisory_path(
            "advisory-db-main/rust/std/RUSTSEC-2019-0010.md"
        ));

        for path in [
            "advisory-db-main/README.md",
            "advisory-db-main/EXAMPLE_ADVISORY.md",
            "advisory-db-main/crates/smallvec/README.md",
            "advisory-db-main/.github/workflows/ci.yml",
            "advisory-db-main/crates/RUSTSEC-2021-0003.md",
        ] {
            assert!(!is_advisory_path(path), "path {path}");
        }
    }
}
