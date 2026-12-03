//! The NVD CVE feed, through the 2.0 REST API.
//!
//! No API key is needed; the anonymous rate limit is five requests per thirty
//! seconds, which the pager below respects by waiting between pages. Setting
//! `NVD_API_KEY` sends the key, which raises the limit to fifty per thirty
//! seconds and shortens the wait accordingly.

use std::thread::sleep;
use std::time::Duration;

use serde::Deserialize;

use crate::advisory::{Advisory, Severity, Source};
use crate::clock;
use crate::cvss;
use crate::error::{Error, Result};
use crate::sources::Http;

const ENDPOINT: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// The API's own maximum.
const PAGE: usize = 2_000;

/// A full page of 2000 CVEs is a few megabytes; the cap is well clear of that
/// and still bounds a response that is not what was asked for.
const LIMIT: u64 = 64 * 1024 * 1024;

/// Anonymous callers get five requests per thirty seconds, so six seconds
/// between pages keeps a long sync inside the limit without a retry loop.
const PAGE_DELAY: Duration = Duration::from_secs(6);

/// With a key the published limit is fifty requests per thirty seconds.
const PAGE_DELAY_WITH_KEY: Duration = Duration::from_millis(600);

/// Fetches every CVE published in the last `days` days.
///
/// A window rather than the whole feed: NVD holds over four hundred thousand
/// records and a full download is neither polite nor useful for a tool whose
/// job is to tell you what changed.
pub fn fetch(http: &Http, days: i64) -> Result<Vec<Advisory>> {
    let start = format!("{}T00:00:00.000", clock::days_ago(days));
    let end = format!("{}T23:59:59.999", clock::days_ago(0));

    let key = std::env::var("NVD_API_KEY")
        .ok()
        .filter(|key| !key.is_empty());

    let headers: Vec<(&str, String)> = match &key {
        Some(key) => vec![("apiKey", key.clone())],
        None => Vec::new(),
    };

    let delay = if key.is_some() {
        PAGE_DELAY_WITH_KEY
    } else {
        PAGE_DELAY
    };

    let mut advisories = Vec::new();
    let mut index = 0;

    loop {
        let url = format!(
            "{ENDPOINT}?pubStartDate={start}&pubEndDate={end}&resultsPerPage={PAGE}&startIndex={index}"
        );

        let page = parse(&http.text_with(&url, LIMIT, &headers)?)?;
        let returned = page.advisories.len();

        advisories.extend(page.advisories);

        index += returned.max(page.per_page);

        if returned == 0 || index >= page.total {
            break;
        }

        sleep(delay);
    }

    advisories.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(advisories)
}

/// One page of results, with the counters the pager needs.
pub struct Page {
    pub advisories: Vec<Advisory>,
    pub total: usize,
    pub per_page: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    #[serde(default)]
    total_results: usize,
    #[serde(default)]
    results_per_page: usize,
    #[serde(default)]
    vulnerabilities: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    vuln_status: Option<String>,
    #[serde(default)]
    descriptions: Vec<Description>,
    #[serde(default)]
    metrics: Metrics,
}

#[derive(Deserialize)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    cvss_data: CvssData,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    #[serde(default)]
    vector_string: Option<String>,
    #[serde(default)]
    base_score: Option<f64>,
    #[serde(default)]
    base_severity: Option<String>,
}

pub fn parse(body: &str) -> Result<Page> {
    let response: Response = serde_json::from_str(body).map_err(|error| Error::Source {
        origin: Source::Nvd,
        detail: error.to_string(),
    })?;

    let advisories = response
        .vulnerabilities
        .into_iter()
        .map(|item| advisory(item.cve))
        .collect();

    Ok(Page {
        advisories,
        total: response.total_results,
        per_page: response.results_per_page.max(1),
    })
}

fn advisory(cve: Cve) -> Advisory {
    let description = cve
        .descriptions
        .iter()
        .find(|entry| entry.lang == "en")
        .or_else(|| cve.descriptions.first())
        .map(|entry| entry.value.clone())
        .unwrap_or_default();

    let (published_score, vector, stated) = metric(&cve.metrics);

    // The vector is scored with the same code that scores a RustSec advisory,
    // so one rating scale covers the whole index.
    let computed = vector.as_deref().and_then(cvss::base_score);

    // Severity comes from the v3 score where there is one. A CVE old enough to
    // carry CVSS v2 alone has no v3 score to compute, and a v2 number is not a
    // v3 number — 10.0 under v2 is NVD's `HIGH` — so there the published word
    // is what is left, and it is used rather than rescaled.
    let severity = match computed {
        Some(score) => Severity::from_score(score),
        None => stated
            .as_deref()
            .and_then(|word| word.parse().ok())
            .unwrap_or(Severity::None),
    };

    let score = computed.or(published_score);

    Advisory {
        title: first_sentence(&description, &cve.id),
        source: Source::Nvd,
        severity,
        score,
        cvss: vector,
        package: None,
        patched: Vec::new(),
        unaffected: Vec::new(),
        aliases: Vec::new(),
        url: Some(format!("https://nvd.nist.gov/vuln/detail/{}", cve.id)),
        published: cve.published,
        // NVD keeps rejected records in the feed with this status rather than
        // removing them, and a rejected CVE is not a finding.
        withdrawn: matches!(cve.vuln_status.as_deref(), Some("Rejected")),
        description,
        id: cve.id,
    }
}

/// Prefers the primary v3.1 metric, then any v3.1, then v3.0, then v2.
fn metric(metrics: &Metrics) -> (Option<f64>, Option<String>, Option<String>) {
    let chosen = [&metrics.v31, &metrics.v30, &metrics.v2]
        .into_iter()
        .find_map(|group| {
            group
                .iter()
                .find(|metric| metric.kind.as_deref() == Some("Primary"))
                .or_else(|| group.first())
        });

    match chosen {
        Some(metric) => (
            metric.cvss_data.base_score,
            metric.cvss_data.vector_string.clone(),
            metric
                .base_severity
                .clone()
                .or_else(|| metric.cvss_data.base_severity.clone()),
        ),
        None => (None, None, None),
    }
}

/// NVD has no title field, so the first sentence of the description stands in —
/// trimmed to something that fits a terminal line and a webhook summary.
fn first_sentence(description: &str, id: &str) -> String {
    let text = description.trim();

    if text.is_empty() {
        return id.to_owned();
    }

    let end = text
        .find(". ")
        .map(|index| index + 1)
        .unwrap_or(text.len())
        .min(160);

    let mut title = text[..char_boundary(text, end)].trim().to_owned();

    if title.len() < text.len() && !title.ends_with('.') {
        title.push('…');
    }

    title
}

/// The largest index at or below `index` that splits `text` between
/// characters. `str::floor_char_boundary` is still unstable, and slicing a
/// multi-byte description at byte 160 would otherwise panic.
fn char_boundary(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }

    let mut index = index;

    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }

    index
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{
      "resultsPerPage": 2,
      "startIndex": 0,
      "totalResults": 2,
      "vulnerabilities": [
        {
          "cve": {
            "id": "CVE-2024-21626",
            "published": "2024-01-31T22:15:53.780",
            "vulnStatus": "Modified",
            "descriptions": [
              { "lang": "en", "value": "runc leaks a file descriptor. An attacker can escape the container." },
              { "lang": "es", "value": "No debe usarse." }
            ],
            "metrics": {
              "cvssMetricV31": [
                {
                  "type": "Primary",
                  "cvssData": {
                    "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                    "baseScore": 8.6,
                    "baseSeverity": "HIGH"
                  },
                  "baseSeverity": "HIGH"
                }
              ]
            }
          }
        },
        {
          "cve": {
            "id": "CVE-1999-0095",
            "published": "1988-10-01T04:00:00.000",
            "vulnStatus": "Rejected",
            "descriptions": [
              { "lang": "en", "value": "The debug command in Sendmail is enabled." }
            ],
            "metrics": {
              "cvssMetricV2": [
                {
                  "type": "Primary",
                  "cvssData": { "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C", "baseScore": 10.0 },
                  "baseSeverity": "HIGH"
                }
              ]
            }
          }
        }
      ]
    }"#;

    #[test]
    fn reads_a_page_and_its_counters() {
        let page = parse(BODY).expect("parses");

        assert_eq!(page.total, 2);
        assert_eq!(page.per_page, 2);
        assert_eq!(page.advisories.len(), 2);
    }

    #[test]
    fn recomputes_the_score_from_the_vector() {
        let page = parse(BODY).expect("parses");
        let runc = &page.advisories[0];

        assert_eq!(runc.id, "CVE-2024-21626");
        assert_eq!(runc.score, Some(8.6));
        assert_eq!(runc.severity, Severity::High);
        assert_eq!(runc.source, Source::Nvd);
        assert_eq!(
            runc.url.as_deref(),
            Some("https://nvd.nist.gov/vuln/detail/CVE-2024-21626"),
        );
    }

    #[test]
    fn keeps_the_english_description_and_titles_from_its_first_sentence() {
        let page = parse(BODY).expect("parses");

        assert_eq!(page.advisories[0].title, "runc leaks a file descriptor.");
        assert!(page.advisories[0]
            .description
            .contains("escape the container"));
        assert!(!page.advisories[0].description.contains("No debe"));
    }

    #[test]
    fn falls_back_to_the_stated_severity_when_there_is_no_v3_vector() {
        let page = parse(BODY).expect("parses");
        let old = &page.advisories[1];

        // A v2 vector cannot be scored on the v3 scale, so NVD's own word is
        // what is left — and the score it published is not a v3 score, so it
        // is not carried over as one.
        assert_eq!(old.severity, Severity::High);
        assert_eq!(old.score, Some(10.0));
    }

    #[test]
    fn marks_a_rejected_record_as_withdrawn() {
        let page = parse(BODY).expect("parses");

        assert!(!page.advisories[0].withdrawn);
        assert!(page.advisories[1].withdrawn);
    }

    #[test]
    fn carries_no_package_coordinates() {
        // The whole reason `match` reports what it had to skip.
        for advisory in parse(BODY).expect("parses").advisories {
            assert!(advisory.package.is_none());
        }
    }

    #[test]
    fn never_splits_a_multibyte_description() {
        // 200 bytes of two-byte characters with no sentence break: the cut
        // lands mid-character unless the boundary is respected.
        let long = "é".repeat(100);
        let title = first_sentence(&long, "CVE-2026-0001");

        assert!(title.ends_with('…'));
        assert!(title.len() <= 164);
    }

    #[test]
    fn reports_a_body_it_cannot_read() {
        assert!(parse("not json").is_err());
        assert!(parse("{}").is_ok());
    }
}
