//! The one record every source is normalised into.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Where a record came from. Stored as a short string so the index stays
/// readable with `sqlite3` and a `WHERE source = 'rustsec'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    RustSec,
    Nvd,
    Aws,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::RustSec, Source::Nvd, Source::Aws];

    pub fn as_str(self) -> &'static str {
        match self {
            Source::RustSec => "rustsec",
            Source::Nvd => "nvd",
            Source::Aws => "aws",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Source {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "rustsec" => Ok(Source::RustSec),
            "nvd" | "cve" => Ok(Source::Nvd),
            "aws" => Ok(Source::Aws),
            other => Err(format!("unknown source `{other}`")),
        }
    }
}

/// CVSS v3.1 qualitative rating. `None` is a real rating in the spec (score
/// 0.0) and also what an advisory with no score at all is filed under, so a
/// `--min-severity low` filter never sees an unscored entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// The qualitative rating table from CVSS v3.1 §5.
    pub fn from_score(score: f64) -> Self {
        if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else if score >= 4.0 {
            Severity::Medium
        } else if score > 0.0 {
            Severity::Low
        } else {
            Severity::None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::None => "none",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "none" | "informational" => Ok(Severity::None),
            "low" => Ok(Severity::Low),
            "medium" | "moderate" => Ok(Severity::Medium),
            "high" | "important" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unknown severity `{other}`")),
        }
    }
}

/// A normalised advisory.
///
/// `package` and `patched` are the fields that make `secfeed match` possible,
/// and only RustSec supplies them: an NVD or AWS record names a product in
/// prose, not a crate and a version requirement. Rows without them are counted
/// and reported rather than guessed at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub source: Source,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patched: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unaffected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The source's own date, left in the source's own spelling: RustSec
    /// writes `2024-03-11`, NVD writes a full timestamp. Sorting is
    /// lexicographic, which is correct for both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
}

impl Advisory {
    /// The text the FTS5 index is built over.
    pub fn haystack(&self) -> String {
        let mut text = String::with_capacity(self.title.len() + self.description.len() + 64);
        text.push_str(&self.id);
        text.push(' ');

        if let Some(package) = &self.package {
            text.push_str(package);
            text.push(' ');
        }

        for alias in &self.aliases {
            text.push_str(alias);
            text.push(' ');
        }

        text.push_str(&self.title);
        text.push(' ');
        text.push_str(&self.description);
        text
    }
}
