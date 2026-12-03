//! The terminal report.

use std::fmt::Write;

use crate::advisory::{Advisory, Severity};
use crate::matcher::{Hit, Skipped};

/// ANSI colour, applied only when the caller says the stream is a terminal.
/// Nothing here reads `isatty` itself: a report written to a file or piped into
/// `grep` should be plain, and that is the caller's knowledge, not this
/// module's.
fn paint(text: &str, severity: Severity, color: bool) -> String {
    if !color {
        return text.to_owned();
    }

    let code = match severity {
        Severity::Critical => "1;31",
        Severity::High => "31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::None => "90",
    };

    format!("\u{1b}[{code}m{text}\u{1b}[0m")
}

/// A list of advisories, newest first, one block each.
pub fn advisories(advisories: &[Advisory], color: bool) -> String {
    if advisories.is_empty() {
        return "No advisories.\n".to_owned();
    }

    let mut out = String::new();

    for advisory in advisories {
        let _ = writeln!(
            out,
            "{} {} {}",
            paint(
                &format!("{:>8}", advisory.severity.as_str()),
                advisory.severity,
                color
            ),
            advisory.id,
            advisory.title,
        );

        let mut facts = Vec::new();

        if let Some(published) = &advisory.published {
            facts.push(published.clone());
        }

        facts.push(advisory.source.to_string());

        if let Some(package) = &advisory.package {
            facts.push(match advisory.patched.first() {
                Some(_) => format!("{package}, patched in {}", advisory.patched.join(" or ")),
                None => format!("{package}, no patched release"),
            });
        }

        if let Some(score) = advisory.score {
            facts.push(format!("CVSS {score:.1}"));
        }

        if let Some(url) = &advisory.url {
            facts.push(url.clone());
        }

        let _ = writeln!(out, "         {}", facts.join(" · "));
    }

    out
}

/// The `match` report: what in this tree is affected, and what was ignored.
pub fn matches(hits: &[Hit], skipped: Skipped, packages: usize, color: bool) -> String {
    let mut out = String::new();

    if hits.is_empty() {
        let _ = writeln!(
            out,
            "No advisory matches the {packages} packages in this tree."
        );
    } else {
        // Grouped by package, with the packages in the order they first appear
        // in `hits` — which is worst-first, because the matcher sorted them.
        // Comparing against the previous line alone would print a package once
        // per severity run, so a crate with one critical and three medium
        // advisories would appear under two headings.
        let mut groups: Vec<(&str, Vec<&Hit>)> = Vec::new();

        for hit in hits {
            match groups.iter_mut().find(|(name, _)| *name == hit.package) {
                Some((_, group)) => group.push(hit),
                None => groups.push((&hit.package, vec![hit])),
            }
        }

        for (package, group) in groups {
            let mut versions: Vec<String> =
                group.iter().map(|hit| hit.version.to_string()).collect();

            versions.sort();
            versions.dedup();

            let _ = writeln!(out, "\n{package} {}", versions.join(", "));

            for hit in group {
                let _ = writeln!(
                    out,
                    "  {} {} {}",
                    paint(
                        &format!("{:>8}", hit.advisory.severity.as_str()),
                        hit.advisory.severity,
                        color,
                    ),
                    hit.advisory.id,
                    hit.advisory.title,
                );

                let fix = match hit.advisory.patched.first() {
                    Some(_) => format!("upgrade to {}", hit.advisory.patched.join(" or ")),
                    None => "no patched release — replace or vendor it".to_owned(),
                };

                let _ = writeln!(out, "           {fix}");

                if hit.name_collision {
                    let _ = writeln!(
                        out,
                        "           this is a path or git dependency, so the name may \
                         just collide with the published crate",
                    );
                }
            }
        }

        let _ = writeln!(out);
    }

    let _ = writeln!(out, "{}", summary(hits, skipped, packages));

    out
}

/// One line for CI logs.
pub fn summary(hits: &[Hit], skipped: Skipped, packages: usize) -> String {
    let mut line = format!(
        "{} match{} in {packages} packages",
        hits.len(),
        if hits.len() == 1 { "" } else { "es" },
    );

    let mut counts = Vec::new();

    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::None,
    ] {
        let count = hits
            .iter()
            .filter(|hit| hit.advisory.severity == severity)
            .count();

        if count > 0 {
            counts.push(format!("{count} {}", severity.as_str()));
        }
    }

    if !counts.is_empty() {
        line.push_str(&format!(": {}", counts.join(", ")));
    }

    // Stated every run, not only when it is zero: a user who does not know that
    // the NVD and AWS records carry no package coordinates would otherwise read
    // "no matches" as "this tree was checked against the whole index".
    if skipped.without_package > 0 {
        line.push_str(&format!(
            ". {} advisories name no package and were not matched (every NVD and AWS record)",
            skipped.without_package,
        ));
    }

    if skipped.unparseable > 0 {
        line.push_str(&format!(
            ". {} had version requirements this version cannot read",
            skipped.unparseable,
        ));
    }

    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::Source;
    use semver::Version;

    fn hit(id: &str, package: &str, severity: Severity, patched: &[&str]) -> Hit {
        Hit {
            advisory: Advisory {
                id: id.to_owned(),
                source: Source::RustSec,
                title: format!("{package} is affected"),
                description: String::new(),
                severity,
                score: Some(7.5),
                cvss: None,
                package: Some(package.to_owned()),
                patched: patched.iter().map(|value| (*value).to_owned()).collect(),
                unaffected: Vec::new(),
                aliases: Vec::new(),
                url: None,
                published: Some("2026-01-01".to_owned()),
                withdrawn: false,
            },
            package: package.to_owned(),
            version: Version::new(1, 0, 0),
            name_collision: false,
        }
    }

    #[test]
    fn says_so_plainly_when_nothing_matches() {
        let report = matches(&[], Skipped::default(), 412, false);

        assert!(report.contains("No advisory matches the 412 packages"));
        assert!(report.contains("0 matches in 412 packages"));
    }

    #[test]
    fn groups_matches_under_the_package_and_states_the_fix() {
        let report = matches(
            &[hit("RUSTSEC-0001", "ring", Severity::High, &[">= 0.17.0"])],
            Skipped::default(),
            412,
            false,
        );

        assert!(report.contains("ring 1.0.0"));
        assert!(report.contains("high RUSTSEC-0001"));
        assert!(report.contains("upgrade to >= 0.17.0"));
    }

    #[test]
    fn says_what_to_do_when_there_is_no_patched_release() {
        let report = matches(
            &[hit("RUSTSEC-0002", "abandoned", Severity::Medium, &[])],
            Skipped::default(),
            10,
            false,
        );

        assert!(report.contains("no patched release — replace or vendor it"));
    }

    #[test]
    fn always_states_what_it_could_not_match() {
        let skipped = Skipped {
            without_package: 1_204,
            unparseable: 2,
        };

        let line = summary(&[], skipped, 412);

        assert!(line.contains("1204 advisories name no package"));
        assert!(line.contains("2 had version requirements"));
    }

    #[test]
    fn counts_the_matches_by_severity() {
        let line = summary(
            &[
                hit("A", "a", Severity::Critical, &[]),
                hit("B", "b", Severity::High, &[]),
                hit("C", "c", Severity::High, &[]),
            ],
            Skipped::default(),
            9,
        );

        assert_eq!(line, "3 matches in 9 packages: 1 critical, 2 high");
    }

    #[test]
    fn colours_only_when_asked() {
        let hits = [hit("A", "a", Severity::Critical, &[])];

        assert!(!matches(&hits, Skipped::default(), 1, false).contains('\u{1b}'));
        assert!(matches(&hits, Skipped::default(), 1, true).contains("\u{1b}[1;31m"));
    }

    #[test]
    fn lists_a_package_once_even_when_its_advisories_differ_in_severity() {
        // The matcher orders by severity, so a crate with one critical and one
        // medium advisory must not be printed under two headings.
        let report = matches(
            &[
                hit("RUSTSEC-0001", "openssl", Severity::Critical, &[">= 1.0.0"]),
                hit("RUSTSEC-0002", "other", Severity::High, &[">= 1.0.0"]),
                hit("RUSTSEC-0003", "openssl", Severity::Medium, &[">= 1.0.0"]),
            ],
            Skipped::default(),
            3,
            false,
        );

        assert_eq!(report.matches("openssl 1.0.0").count(), 1);

        // The worst package is still first, and its block holds both of its
        // advisories.
        let openssl = report.find("openssl").expect("printed");
        let other = report.find("other").expect("printed");

        assert!(openssl < other);
        assert!(report[openssl..other].contains("RUSTSEC-0001"));
        assert!(report[openssl..other].contains("RUSTSEC-0003"));
    }

    #[test]
    fn flags_a_name_collision_in_the_report() {
        let mut hit = hit("A", "mine", Severity::High, &[]);
        hit.name_collision = true;

        assert!(matches(&[hit], Skipped::default(), 1, false).contains("may just collide"));
    }

    #[test]
    fn lists_advisories_with_their_facts() {
        let advisory = hit("RUSTSEC-0001", "ring", Severity::High, &[">= 0.17.0"]).advisory;
        let report = advisories(&[advisory], false);

        assert!(report.contains("high RUSTSEC-0001 ring is affected"));
        assert!(report.contains("2026-01-01 · rustsec · ring, patched in >= 0.17.0 · CVSS 7.5"));
    }

    #[test]
    fn says_so_when_the_list_is_empty() {
        assert_eq!(advisories(&[], false), "No advisories.\n");
    }
}
