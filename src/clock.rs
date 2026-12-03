//! Dates, without a date crate.
//!
//! The tool needs three things: a timestamp to stamp rows with, a date some
//! number of days back to ask NVD for, and a way to turn the RFC 2822 dates in
//! the AWS feed into the same spelling as everything else. That is little
//! enough to do here, and it keeps the dependency list to things that are doing
//! real work.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch, or 0 if the clock is before it.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// `2026-12-03T14:05:09Z`. The one timestamp format the index writes.
pub fn now_rfc3339() -> String {
    rfc3339(now_unix())
}

pub fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60,
    )
}

/// `2026-11-03`, `days` before now. Used to build the NVD window.
pub fn days_ago(days: i64) -> String {
    let (year, month, day) = civil_from_days((now_unix() - days * 86_400).div_euclid(86_400));

    format!("{year:04}-{month:02}-{day:02}")
}

/// Howard Hinnant's `civil_from_days`, which is exact for the whole proleptic
/// Gregorian range and needs no table.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;

    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Turns the RFC 2822 date the AWS feed uses — `Mon, 16 Nov 2026 20:12:51
/// +0000` — into `2026-11-16`, so it sorts beside every other date in the
/// index. Returns `None` for anything else rather than inventing a date.
pub fn date_from_rfc2822(value: &str) -> Option<String> {
    // The weekday is optional in the grammar and carries no information here.
    let rest = match value.split_once(", ") {
        Some((_, rest)) => rest,
        None => value,
    };

    let mut fields = rest.split_whitespace();
    let day: u32 = fields.next()?.parse().ok()?;
    let month = month_from_name(fields.next()?)?;
    let year: i64 = fields.next()?.parse().ok()?;

    if !(1..=31).contains(&day) {
        return None;
    }

    Some(format!("{year:04}-{month:02}-{day:02}"))
}

fn month_from_name(name: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    MONTHS
        .iter()
        .position(|month| month.eq_ignore_ascii_case(name))
        .map(|index| index as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_epochs() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_000_000_000), "2001-09-09T01:46:40Z");
        // A leap day, which is where a hand-rolled calendar goes wrong.
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_764_633_600), "2025-12-02T00:00:00Z");
    }

    #[test]
    fn handles_dates_before_the_epoch() {
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn reads_the_dates_the_aws_feed_sends() {
        assert_eq!(
            date_from_rfc2822("Mon, 16 Nov 2026 20:12:51 +0000").as_deref(),
            Some("2026-11-16"),
        );
        assert_eq!(
            date_from_rfc2822("2 Jan 2025 00:00:00 GMT").as_deref(),
            Some("2025-01-02"),
        );
    }

    #[test]
    fn refuses_to_invent_a_date() {
        for value in [
            "",
            "today",
            "Mon, 16 Foo 2026",
            "Mon, 99 Nov 2026 00:00:00 +0000",
        ] {
            assert_eq!(date_from_rfc2822(value), None, "value {value:?}");
        }
    }
}
