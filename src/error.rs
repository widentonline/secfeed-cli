//! One error type for the whole library.

use std::io;
use std::path::PathBuf;

/// Everything that can go wrong in a sync, a query or an export.
///
/// The variants are the ones a user can act on: a bad source response, a
/// missing lockfile, a webhook the far end refused. `Sqlite` and `Http` carry
/// the underlying error because a message such as "database is locked" is the
/// whole diagnosis.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),

    #[error("{0}")]
    Http(String),

    // The field is `origin`, not `source`: thiserror treats a field named
    // `source` as the underlying error and would require it to implement
    // `Error`.
    #[error("{origin} returned a response this version cannot read: {detail}")]
    Source {
        origin: crate::advisory::Source,
        detail: String,
    },

    #[error("{path}: not a Cargo lockfile ({detail})")]
    Lockfile { path: PathBuf, detail: String },

    #[error("the webhook at {url} answered {status}")]
    Webhook { url: String, status: u16 },

    #[error("{0}")]
    Config(String),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl Error {
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Error::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
