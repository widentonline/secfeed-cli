//! Reading `Cargo.lock`.
//!
//! The lockfile is the right input for this: it is the exact set of versions
//! that will be built, including transitive dependencies, which is what an
//! advisory is about. A manifest states ranges, and a range cannot be matched
//! against a patched version without resolving it first.

use std::fs;
use std::path::Path;

use semver::Version;
use serde::Deserialize;

use crate::error::{Error, Result};

/// One resolved dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: Version,
    /// False for a path or git dependency. Kept because an advisory is
    /// published against a registry release, so a hit on a local crate of the
    /// same name is a name collision and worth saying so.
    pub from_registry: bool,
}

#[derive(Deserialize)]
struct Lockfile {
    #[serde(default, rename = "package")]
    packages: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
}

/// Parses a `Cargo.lock`.
///
/// A package whose version is not semver is skipped rather than fatal: one
/// unparseable entry in a large tree should not stop the scan, and nothing can
/// be said about it either way.
pub fn read(path: impl AsRef<Path>) -> Result<Vec<Package>> {
    let path = path.as_ref();
    let text = fs::read_to_string(path).map_err(|error| Error::io(path, error))?;

    parse(&text).map_err(|detail| Error::Lockfile {
        path: path.to_owned(),
        detail,
    })
}

pub fn parse(text: &str) -> std::result::Result<Vec<Package>, String> {
    let lockfile: Lockfile = toml::from_str(text).map_err(|error| error.message().to_owned())?;

    if lockfile.packages.is_empty() {
        return Err("it lists no packages".to_owned());
    }

    let mut packages: Vec<Package> = lockfile
        .packages
        .into_iter()
        .filter_map(|entry| {
            Some(Package {
                name: entry.name,
                version: Version::parse(&entry.version).ok()?,
                from_registry: entry
                    .source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("registry+")),
            })
        })
        .collect();

    // A lockfile can list the same crate at two versions, and both are built.
    // Sorting makes the report order stable across runs.
    packages.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
    });

    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCKFILE: &str = r#"
version = 4

[[package]]
name = "ring"
version = "0.16.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3053cf52"

[[package]]
name = "local-helper"
version = "0.1.0"

[[package]]
name = "ring"
version = "0.17.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[test]
    fn reads_every_resolved_package() {
        let packages = parse(LOCKFILE).expect("parses");

        assert_eq!(packages.len(), 3);
        assert_eq!(packages[0].name, "local-helper");
        assert!(!packages[0].from_registry);
        assert_eq!(packages[1].name, "ring");
        assert_eq!(packages[1].version, Version::new(0, 16, 20));
        assert!(packages[1].from_registry);
    }

    #[test]
    fn keeps_both_versions_of_a_crate_that_appears_twice() {
        let versions: Vec<_> = parse(LOCKFILE)
            .expect("parses")
            .into_iter()
            .filter(|package| package.name == "ring")
            .map(|package| package.version.to_string())
            .collect();

        assert_eq!(versions, ["0.16.20", "0.17.8"]);
    }

    #[test]
    fn skips_a_version_that_is_not_semver_without_failing_the_file() {
        let packages = parse(
            r#"
[[package]]
name = "odd"
version = "not-a-version"

[[package]]
name = "fine"
version = "1.0.0"
"#,
        )
        .expect("parses");

        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "fine");
    }

    #[test]
    fn rejects_a_file_that_is_not_a_lockfile() {
        assert!(parse("[package]\nname = \"app\"\n").is_err());
        assert!(parse("not toml at all {{{").is_err());
    }
}
