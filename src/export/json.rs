//! JSON output: the payload a webhook receives and `--format json` writes.

use serde::Serialize;

use crate::advisory::Advisory;
use crate::error::Result;
use crate::matcher::Hit;

/// The document both the file and the webhook carry.
///
/// It is versioned. A flow on the far end that pins `schema` keeps working when
/// a later release adds a field, and breaks loudly rather than silently if the
/// shape changes.
#[derive(Debug, Serialize)]
pub struct Payload<'a> {
    pub schema: &'static str,
    pub generated_at: &'a str,
    pub count: usize,
    pub advisories: &'a [Advisory],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<Match<'a>>,
}

#[derive(Debug, Serialize)]
pub struct Match<'a> {
    pub advisory: &'a str,
    pub package: &'a str,
    pub version: String,
    pub severity: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub name_collision: bool,
}

pub const SCHEMA: &str = "secfeed.advisories/1";

pub fn advisories(advisories: &[Advisory], generated_at: &str) -> Result<String> {
    let payload = Payload {
        schema: SCHEMA,
        generated_at,
        count: advisories.len(),
        advisories,
        matches: Vec::new(),
    };

    Ok(serde_json::to_string_pretty(&payload)?)
}

pub fn matches(hits: &[Hit], generated_at: &str) -> Result<String> {
    let advisories: Vec<Advisory> = hits.iter().map(|hit| hit.advisory.clone()).collect();

    let payload = Payload {
        schema: SCHEMA,
        generated_at,
        count: hits.len(),
        advisories: &advisories,
        matches: hits
            .iter()
            .map(|hit| Match {
                advisory: &hit.advisory.id,
                package: &hit.package,
                version: hit.version.to_string(),
                severity: hit.advisory.severity.as_str(),
                name_collision: hit.name_collision,
            })
            .collect(),
    };

    Ok(serde_json::to_string_pretty(&payload)?)
}
