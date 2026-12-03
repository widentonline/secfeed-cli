//! Matching advisories against a resolved dependency tree.

use semver::{Version, VersionReq};

use crate::advisory::{Advisory, Severity};
use crate::lockfile::Package;

/// One advisory that applies to one version in the tree.
#[derive(Debug, Clone)]
pub struct Hit {
    pub advisory: Advisory,
    pub package: String,
    pub version: Version,
    /// True when the lockfile entry is a path or git dependency and the
    /// advisory was published against the registry crate of the same name.
    pub name_collision: bool,
}

/// What a match run ignored, so the command can report it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Skipped {
    /// Advisories with no package coordinates — every NVD and AWS record.
    pub without_package: usize,
    /// Advisories whose version requirements this version of semver cannot
    /// parse. Counted rather than ignored: an unreadable requirement means the
    /// advisory was neither cleared nor reported.
    pub unparseable: usize,
}

/// Matches `advisories` against `packages`.
///
/// An advisory applies to a version when the version satisfies none of the
/// `patched` requirements and none of the `unaffected` ones. An advisory with
/// neither — one with no fix released — applies to every version of its crate,
/// which is the conservative reading and the one RustSec intends.
pub fn run(advisories: &[Advisory], packages: &[Package], min: Severity) -> (Vec<Hit>, Skipped) {
    let mut hits = Vec::new();
    let mut skipped = Skipped::default();

    for advisory in advisories {
        let Some(name) = advisory.package.as_deref() else {
            skipped.without_package += 1;
            continue;
        };

        if advisory.severity < min {
            continue;
        }

        let patched = parse_requirements(&advisory.patched);
        let unaffected = parse_requirements(&advisory.unaffected);

        if patched.is_none() || unaffected.is_none() {
            skipped.unparseable += 1;
            continue;
        }

        let patched = patched.unwrap_or_default();
        let unaffected = unaffected.unwrap_or_default();

        for package in packages.iter().filter(|package| package.name == name) {
            if satisfies_any(&patched, &package.version)
                || satisfies_any(&unaffected, &package.version)
            {
                continue;
            }

            hits.push(Hit {
                advisory: advisory.clone(),
                package: package.name.clone(),
                version: package.version.clone(),
                name_collision: !package.from_registry,
            });
        }
    }

    // Worst first, then by crate and id, so the first line of the output is the
    // one that decides whether the build should stop.
    hits.sort_by(|left, right| {
        right
            .advisory
            .severity
            .cmp(&left.advisory.severity)
            .then_with(|| left.package.cmp(&right.package))
            .then_with(|| left.version.cmp(&right.version))
            .then_with(|| left.advisory.id.cmp(&right.advisory.id))
    });

    (hits, skipped)
}

fn parse_requirements(raw: &[String]) -> Option<Vec<VersionReq>> {
    raw.iter()
        .map(|requirement| VersionReq::parse(requirement).ok())
        .collect()
}

/// `VersionReq::matches` ignores a prerelease unless the requirement names one,
/// which would quietly clear `1.0.0-rc.1` of an advisory patched in `>= 1.0.0`.
/// Comparing the release part as well is the conservative reading.
fn satisfies_any(requirements: &[VersionReq], version: &Version) -> bool {
    requirements.iter().any(|requirement| {
        requirement.matches(version)
            || (!version.pre.is_empty()
                && requirement.matches(&Version::new(version.major, version.minor, version.patch)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::Source;

    fn advisory(id: &str, package: &str, patched: &[&str], severity: Severity) -> Advisory {
        Advisory {
            id: id.to_owned(),
            source: Source::RustSec,
            title: format!("{package} is affected"),
            description: String::new(),
            severity,
            score: None,
            cvss: None,
            package: Some(package.to_owned()),
            patched: patched.iter().map(|value| (*value).to_owned()).collect(),
            unaffected: Vec::new(),
            aliases: Vec::new(),
            url: None,
            published: Some("2026-01-01".to_owned()),
            withdrawn: false,
        }
    }

    fn package(name: &str, version: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: Version::parse(version).expect("semver"),
            from_registry: true,
        }
    }

    #[test]
    fn reports_a_version_below_the_patch() {
        let (hits, _) = run(
            &[advisory(
                "RUSTSEC-0001",
                "ring",
                &[">= 0.17.0"],
                Severity::High,
            )],
            &[package("ring", "0.16.20")],
            Severity::None,
        );

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].version.to_string(), "0.16.20");
    }

    #[test]
    fn clears_a_version_at_or_above_the_patch() {
        let (hits, _) = run(
            &[advisory(
                "RUSTSEC-0001",
                "ring",
                &[">= 0.17.0"],
                Severity::High,
            )],
            &[package("ring", "0.17.8")],
            Severity::None,
        );

        assert!(hits.is_empty());
    }

    #[test]
    fn honours_a_patch_on_each_maintained_line() {
        // Two release lines, each patched: 1.1.4 is fixed, 2.0.1 is not.
        let advisory = advisory(
            "RUSTSEC-0002",
            "crate",
            &[">= 1.1.3, < 2.0.0", ">= 2.0.2"],
            Severity::Medium,
        );

        let (hits, _) = run(
            &[advisory],
            &[package("crate", "1.1.4"), package("crate", "2.0.1")],
            Severity::None,
        );

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].version.to_string(), "2.0.1");
    }

    #[test]
    fn treats_an_advisory_with_no_patch_as_affecting_every_version() {
        let (hits, _) = run(
            &[advisory("RUSTSEC-0003", "unmaintained", &[], Severity::Low)],
            &[package("unmaintained", "9.9.9")],
            Severity::None,
        );

        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn respects_the_unaffected_list() {
        let mut advisory = advisory("RUSTSEC-0004", "crate", &[">= 2.0.0"], Severity::High);
        advisory.unaffected = vec!["< 1.0.0".to_owned()];

        let (hits, _) = run(
            &[advisory],
            &[package("crate", "0.9.0"), package("crate", "1.5.0")],
            Severity::None,
        );

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].version.to_string(), "1.5.0");
    }

    #[test]
    fn does_not_clear_a_prerelease_of_the_patched_version() {
        // `>= 1.0.0` does not match `1.0.0-rc.1` under semver's prerelease
        // rule, and the release is the one that carries the fix.
        let (hits, _) = run(
            &[advisory(
                "RUSTSEC-0005",
                "crate",
                &[">= 1.0.0"],
                Severity::High,
            )],
            &[package("crate", "1.0.0-rc.1")],
            Severity::None,
        );

        assert!(hits.is_empty());
    }

    #[test]
    fn filters_below_the_minimum_severity() {
        let (hits, _) = run(
            &[
                advisory("RUSTSEC-0006", "a", &[], Severity::Low),
                advisory("RUSTSEC-0007", "b", &[], Severity::Critical),
            ],
            &[package("a", "1.0.0"), package("b", "1.0.0")],
            Severity::High,
        );

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].advisory.id, "RUSTSEC-0007");
    }

    #[test]
    fn counts_what_it_could_not_act_on() {
        let mut no_package = advisory("CVE-2026-1", "x", &[], Severity::High);
        no_package.package = None;

        let bad_requirement = advisory("RUSTSEC-0008", "y", &["not a requirement"], Severity::High);

        let (hits, skipped) = run(
            &[no_package, bad_requirement],
            &[package("y", "1.0.0")],
            Severity::None,
        );

        assert!(hits.is_empty());
        assert_eq!(skipped.without_package, 1);
        assert_eq!(skipped.unparseable, 1);
    }

    #[test]
    fn flags_a_path_dependency_as_a_name_collision() {
        let (hits, _) = run(
            &[advisory("RUSTSEC-0009", "mine", &[], Severity::High)],
            &[Package {
                name: "mine".to_owned(),
                version: Version::new(0, 1, 0),
                from_registry: false,
            }],
            Severity::None,
        );

        assert_eq!(hits.len(), 1);
        assert!(hits[0].name_collision);
    }

    #[test]
    fn orders_the_worst_first() {
        let (hits, _) = run(
            &[
                advisory("RUSTSEC-0010", "a", &[], Severity::Medium),
                advisory("RUSTSEC-0011", "b", &[], Severity::Critical),
                advisory("RUSTSEC-0012", "c", &[], Severity::High),
            ],
            &[
                package("a", "1.0.0"),
                package("b", "1.0.0"),
                package("c", "1.0.0"),
            ],
            Severity::None,
        );

        let order: Vec<_> = hits
            .iter()
            .map(|hit| hit.advisory.severity.as_str())
            .collect();

        assert_eq!(order, ["critical", "high", "medium"]);
    }
}
