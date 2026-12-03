//! Turning advisories into something another program reads.

pub mod json;
pub mod rss;
pub mod text;

use std::str::FromStr;

/// The output formats `secfeed export` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Text,
    Json,
    Rss,
}

impl Format {
    pub fn content_type(self) -> &'static str {
        match self {
            Format::Text => "text/plain; charset=utf-8",
            Format::Json => "application/json",
            Format::Rss => "application/rss+xml; charset=utf-8",
        }
    }
}

impl FromStr for Format {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "text" | "txt" => Ok(Format::Text),
            "json" => Ok(Format::Json),
            "rss" | "xml" => Ok(Format::Rss),
            other => Err(format!(
                "unknown format `{other}` (expected text, json or rss)"
            )),
        }
    }
}
