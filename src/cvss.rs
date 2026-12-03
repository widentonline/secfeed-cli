//! CVSS v3.1 base score, computed from the vector string.
//!
//! Both sources that carry a score state it differently: RustSec publishes the
//! vector and no number, NVD publishes both. Computing the number from the
//! vector means one code path decides severity for every record, so a RustSec
//! advisory and a CVE with the same metrics are filed under the same rating.
//!
//! The arithmetic is the specification's (CVSS v3.1 §7.1), including its
//! `Roundup` function — a plain `ceil` to one decimal is wrong for values such
//! as 4.02 that floating point stores just below the boundary.

/// Returns the base score for a CVSS v3.0 or v3.1 vector, or `None` when the
/// string is not a vector or is missing a base metric.
pub fn base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.split('/');
    let prefix = parts.next()?;

    if !matches!(prefix, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }

    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut scope = None;
    let mut c = None;
    let mut i = None;
    let mut a = None;

    for part in parts {
        let (metric, value) = part.split_once(':')?;

        match metric {
            "AV" => av = Some(value),
            "AC" => ac = Some(value),
            "PR" => pr = Some(value),
            "UI" => ui = Some(value),
            "S" => scope = Some(value),
            "C" => c = Some(value),
            "I" => i = Some(value),
            "A" => a = Some(value),
            // Temporal and environmental metrics do not change the base score.
            _ => {}
        }
    }

    let changed = match scope? {
        "U" => false,
        "C" => true,
        _ => return None,
    };

    let av = match av? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };

    let ac = match ac? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };

    // Privileges Required is the one metric whose weight depends on Scope: a
    // scope change makes a privileged attacker more dangerous, not less.
    let pr = match (pr?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };

    let ui = match ui? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };

    let c = impact_weight(c?)?;
    let i = impact_weight(i?)?;
    let a = impact_weight(a?)?;

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));

    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };

    if impact <= 0.0 {
        return Some(0.0);
    }

    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };

    Some(roundup(raw.min(10.0)))
}

fn impact_weight(value: &str) -> Option<f64> {
    match value {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    }
}

/// The specification's `Roundup`: the smallest one-decimal value greater than
/// or equal to the input, computed on integers so a score stored as
/// 4.0000000000000005 does not round up to 4.1.
fn roundup(input: f64) -> f64 {
    let scaled = (input * 100_000.0).round() as i64;

    if scaled % 10_000 == 0 {
        scaled as f64 / 100_000.0
    } else {
        ((scaled / 10_000) + 1) as f64 / 10.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors and scores published with the specification and in NVD records,
    // so a change to the arithmetic above fails here rather than in the field.
    #[test]
    fn scores_the_published_vectors() {
        let cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
            ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ];

        for (vector, expected) in cases {
            assert_eq!(base_score(vector), Some(expected), "vector {vector}");
        }
    }

    #[test]
    fn ignores_temporal_and_environmental_metrics() {
        // The base score is defined over the base metrics alone, so appending
        // an exploit-maturity metric must not move it.
        assert_eq!(
            base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O"),
            Some(9.8),
        );
    }

    #[test]
    fn rejects_anything_that_is_not_a_v3_vector() {
        for vector in [
            "",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "high",
        ] {
            assert_eq!(base_score(vector), None, "vector {vector:?}");
        }
    }

    #[test]
    fn roundup_follows_the_specification_not_ceil() {
        // The smallest float above 4.0. A `ceil` to one decimal would make it
        // 4.1; the specification's integer form keeps it at 4.0, which is why
        // the arithmetic above is written that way. This is not a corner case:
        // it is where the exploitability and impact sums land.
        let a_hair_above_four = f64::from_bits(4.0_f64.to_bits() + 1);

        assert!(a_hair_above_four > 4.0);
        assert_eq!(roundup(a_hair_above_four), 4.0);
        assert_eq!((a_hair_above_four * 10.0).ceil() / 10.0, 4.1);

        // A value genuinely past the boundary does round up.
        assert_eq!(roundup(4.000_01), 4.1);
        assert_eq!(roundup(0.0), 0.0);
        assert_eq!(roundup(10.0), 10.0);
    }

    #[test]
    fn maps_scores_onto_the_rating_table() {
        use crate::advisory::Severity;

        assert_eq!(Severity::from_score(0.0), Severity::None);
        assert_eq!(Severity::from_score(0.1), Severity::Low);
        assert_eq!(Severity::from_score(3.9), Severity::Low);
        assert_eq!(Severity::from_score(4.0), Severity::Medium);
        assert_eq!(Severity::from_score(6.9), Severity::Medium);
        assert_eq!(Severity::from_score(7.0), Severity::High);
        assert_eq!(Severity::from_score(8.9), Severity::High);
        assert_eq!(Severity::from_score(9.0), Severity::Critical);
        assert_eq!(Severity::from_score(10.0), Severity::Critical);
    }
}
