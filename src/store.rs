//! The local index: one SQLite file, an FTS5 table beside it, and nothing else.
//!
//! The schema is deliberately flat. An advisory is one row, its version
//! requirements are JSON arrays in that row rather than a child table, because
//! nothing ever queries them in SQL — `secfeed match` loads the rows that carry
//! a package and does the semver work in Rust, where the semver crate lives.

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::advisory::{Advisory, Severity, Source};
use crate::error::{Error, Result};

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS advisories (
    id          TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL,
    score       REAL,
    cvss        TEXT,
    package     TEXT,
    patched     TEXT NOT NULL DEFAULT '[]',
    unaffected  TEXT NOT NULL DEFAULT '[]',
    aliases     TEXT NOT NULL DEFAULT '[]',
    url         TEXT,
    published   TEXT,
    withdrawn   INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS advisories_package ON advisories(package);
CREATE INDEX IF NOT EXISTS advisories_source ON advisories(source);
CREATE INDEX IF NOT EXISTS advisories_published ON advisories(published);

-- `id` is carried unindexed so a hit can be joined back without a second
-- lookup table; the index itself is over the one concatenated text column.
CREATE VIRTUAL TABLE IF NOT EXISTS advisories_fts
    USING fts5(id UNINDEXED, body, tokenize = 'unicode61');

CREATE TABLE IF NOT EXISTS sync_log (
    source     TEXT PRIMARY KEY,
    synced_at  TEXT NOT NULL,
    records    INTEGER NOT NULL
) STRICT;
"#;

/// What a sync changed. Printed by `secfeed sync` and asserted in the tests:
/// a second sync of unchanged data must report zero new and zero changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub inserted: usize,
    pub updated: usize,
    pub unchanged: usize,
}

impl Written {
    pub fn total(&self) -> usize {
        self.inserted + self.updated + self.unchanged
    }
}

/// How `list` narrows the index.
#[derive(Debug, Default, Clone)]
pub struct Query {
    pub source: Option<Source>,
    pub min_severity: Option<Severity>,
    /// Lexicographic lower bound on the source's own date, so `2026-01` and
    /// `2026-01-01` both work.
    pub since: Option<String>,
    pub package: Option<String>,
    pub include_withdrawn: bool,
    pub limit: Option<usize>,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens the index at `path`, creating the file and its parent directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| Error::io(parent, error))?;
            }
        }

        Self::from_connection(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;

        Ok(Self { conn })
    }

    /// `$SECFEED_DB` when set, otherwise `$XDG_DATA_HOME/secfeed/feed.db`,
    /// otherwise `~/.local/share/secfeed/feed.db`.
    pub fn default_path() -> Result<PathBuf> {
        if let Some(path) = std::env::var_os("SECFEED_DB") {
            return Ok(PathBuf::from(path));
        }

        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
            .ok_or_else(|| {
                Error::Config(
                    "neither SECFEED_DB nor HOME is set, so there is nowhere to put the index"
                        .into(),
                )
            })?;

        Ok(base.join("secfeed").join("feed.db"))
    }

    /// Inserts or updates each advisory in one transaction.
    ///
    /// `first_seen` is kept from the existing row: it is the only timestamp the
    /// tool owns, and it is what makes "what appeared since the last run"
    /// answerable at all. An unchanged record is left alone apart from
    /// `last_seen`, so a daily cron job does not rewrite the whole index.
    pub fn upsert(&mut self, advisories: &[Advisory], now: &str) -> Result<Written> {
        let transaction = self.conn.transaction()?;
        let mut written = Written::default();

        {
            let mut existing = transaction.prepare(
                "SELECT source, title, description, severity, score, cvss, package,
                        patched, unaffected, aliases, url, published, withdrawn
                   FROM advisories WHERE id = ?1",
            )?;

            let mut insert = transaction.prepare(
                "INSERT INTO advisories
                     (id, source, title, description, severity, score, cvss, package,
                      patched, unaffected, aliases, url, published, withdrawn,
                      first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)
                 ON CONFLICT(id) DO UPDATE SET
                     source = ?2, title = ?3, description = ?4, severity = ?5, score = ?6,
                     cvss = ?7, package = ?8, patched = ?9, unaffected = ?10, aliases = ?11,
                     url = ?12, published = ?13, withdrawn = ?14, last_seen = ?15",
            )?;

            let mut touch =
                transaction.prepare("UPDATE advisories SET last_seen = ?2 WHERE id = ?1")?;
            let mut drop_fts = transaction.prepare("DELETE FROM advisories_fts WHERE id = ?1")?;
            let mut add_fts =
                transaction.prepare("INSERT INTO advisories_fts (id, body) VALUES (?1, ?2)")?;

            for advisory in advisories {
                let before = existing
                    .query_row(params![advisory.id], |row| read_advisory(row, &advisory.id))
                    .optional()?;

                match before {
                    Some(before) if before == *advisory => {
                        touch.execute(params![advisory.id, now])?;
                        written.unchanged += 1;
                        continue;
                    }
                    Some(_) => written.updated += 1,
                    None => written.inserted += 1,
                }

                insert.execute(params![
                    advisory.id,
                    advisory.source.as_str(),
                    advisory.title,
                    advisory.description,
                    advisory.severity.as_str(),
                    advisory.score,
                    advisory.cvss,
                    advisory.package,
                    serde_json::to_string(&advisory.patched)?,
                    serde_json::to_string(&advisory.unaffected)?,
                    serde_json::to_string(&advisory.aliases)?,
                    advisory.url,
                    advisory.published,
                    i64::from(advisory.withdrawn),
                    now,
                ])?;

                drop_fts.execute(params![advisory.id])?;
                add_fts.execute(params![advisory.id, advisory.haystack()])?;
            }
        }

        transaction.commit()?;

        Ok(written)
    }

    /// Records that a source was reached, so `secfeed status` can say how stale
    /// the index is without guessing from the newest advisory in it.
    pub fn log_sync(&self, source: Source, now: &str, records: usize) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sync_log (source, synced_at, records) VALUES (?1, ?2, ?3)
             ON CONFLICT(source) DO UPDATE SET synced_at = ?2, records = ?3",
            params![source.as_str(), now, records as i64],
        )?;

        Ok(())
    }

    pub fn last_sync(&self, source: Source) -> Result<Option<(String, usize)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT synced_at, records FROM sync_log WHERE source = ?1",
                params![source.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as usize)),
            )
            .optional()?)
    }

    /// When the index first held this advisory. The sources state when an
    /// advisory was published; this is when this installation first saw it,
    /// which is what "new since yesterday" is measured against.
    pub fn first_seen(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT first_seen FROM advisories WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn count(&self, source: Option<Source>) -> Result<usize> {
        let count: i64 = match source {
            Some(source) => self.conn.query_row(
                "SELECT count(*) FROM advisories WHERE source = ?1",
                params![source.as_str()],
                |row| row.get(0),
            )?,
            None => self
                .conn
                .query_row("SELECT count(*) FROM advisories", [], |row| row.get(0))?,
        };

        Ok(count as usize)
    }

    /// Full-text search over id, package, aliases, title and description.
    ///
    /// A query that uses no FTS5 operator is taken literally — see
    /// [`prepare_query`] — so `CVE-2021-25900` finds that advisory instead of
    /// failing on the hyphens. A query that does use the syntax is passed
    /// through, and one FTS5 cannot parse is reported as the user's mistake
    /// rather than as a database fault, because it is the user's string that is
    /// wrong.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Advisory>> {
        let prepared = prepare_query(query);

        let mut statement = self
            .conn
            .prepare(
                "SELECT a.source, a.title, a.description, a.severity, a.score, a.cvss, a.package,
                        a.patched, a.unaffected, a.aliases, a.url, a.published, a.withdrawn, a.id
                   FROM advisories_fts f
                   JOIN advisories a ON a.id = f.id
                  WHERE advisories_fts MATCH ?1
                  ORDER BY bm25(advisories_fts)
                  LIMIT ?2",
            )
            .map_err(|error| query_error(query, error))?;

        let found = statement
            .query_map(params![prepared, limit as i64], |row| {
                let id: String = row.get(13)?;

                read_advisory(row, &id)
            })
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|error| query_error(query, error))?;

        Ok(found)
    }

    /// Newest first, then by id so the order is total and the output of two
    /// runs over the same index is byte-identical.
    pub fn list(&self, query: &Query) -> Result<Vec<Advisory>> {
        let mut sql = String::from(
            "SELECT source, title, description, severity, score, cvss, package,
                    patched, unaffected, aliases, url, published, withdrawn, id
               FROM advisories WHERE 1 = 1",
        );
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(source) = query.source {
            sql.push_str(" AND source = ?");
            sql.push_str(&(values.len() + 1).to_string());
            values.push(Box::new(source.as_str().to_owned()));
        }

        if let Some(package) = &query.package {
            sql.push_str(" AND package = ?");
            sql.push_str(&(values.len() + 1).to_string());
            values.push(Box::new(package.clone()));
        }

        if let Some(since) = &query.since {
            sql.push_str(" AND published >= ?");
            sql.push_str(&(values.len() + 1).to_string());
            values.push(Box::new(since.clone()));
        }

        if !query.include_withdrawn {
            sql.push_str(" AND withdrawn = 0");
        }

        sql.push_str(" ORDER BY published DESC, id DESC");

        let mut statement = self.conn.prepare(&sql)?;
        let bound: Vec<&dyn rusqlite::ToSql> = values.iter().map(|value| value.as_ref()).collect();

        let mut advisories = statement
            .query_map(bound.as_slice(), |row| {
                let id: String = row.get(13)?;

                read_advisory(row, &id)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        // Severity is filtered here rather than in SQL: it is stored as a word,
        // and an ordering over words would have to be spelled out in the query
        // anyway. The row count is small enough that it makes no difference.
        if let Some(min) = query.min_severity {
            advisories.retain(|advisory| advisory.severity >= min);
        }

        if let Some(limit) = query.limit {
            advisories.truncate(limit);
        }

        Ok(advisories)
    }

    /// The rows `secfeed match` can act on: those that name a package.
    pub fn matchable(&self) -> Result<Vec<Advisory>> {
        let mut statement = self.conn.prepare(
            "SELECT source, title, description, severity, score, cvss, package,
                    patched, unaffected, aliases, url, published, withdrawn, id
               FROM advisories
              WHERE package IS NOT NULL AND withdrawn = 0
              ORDER BY package, id",
        )?;

        let advisories = statement
            .query_map([], |row| {
                let id: String = row.get(13)?;

                read_advisory(row, &id)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(advisories)
    }

    /// Rows that carry no package coordinates, so `match` can say how much of
    /// the index it had to ignore instead of quietly dropping it.
    pub fn unmatchable_count(&self) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT count(*) FROM advisories WHERE package IS NULL AND withdrawn = 0",
            [],
            |row| row.get(0),
        )?;

        Ok(count as usize)
    }
}

/// A malformed MATCH expression is the user's string, not a broken index, so it
/// is reported as a usage error with the query in it.
fn query_error(query: &str, error: rusqlite::Error) -> Error {
    match error {
        rusqlite::Error::SqliteFailure(_, Some(ref message)) if message.contains("fts5") => {
            Error::Config(format!("{query:?} is not a valid search query: {message}"))
        }
        other => Error::Sqlite(other),
    }
}

/// Turns a plain query into one FTS5 reads literally.
///
/// FTS5's MATCH grammar gives `-`, `:` and bare numbers meanings of their own,
/// so `CVE-2021-25900` is a syntax error and `2021` is read as a column name.
/// A query with no operator in it is therefore quoted term by term, which is
/// what a user typing an advisory id means. A query that does use the
/// syntax — a phrase, a prefix, a boolean, `NEAR` — is left exactly as typed,
/// so the whole grammar stays available to anyone who wants it.
pub fn prepare_query(query: &str) -> String {
    const OPERATORS: [&str; 4] = ["AND", "OR", "NOT", "NEAR"];

    let uses_syntax = query.contains('"')
        || query.contains('*')
        || query.contains('(')
        || query.contains('^')
        || query
            .split_whitespace()
            .any(|term| OPERATORS.contains(&term));

    if uses_syntax {
        return query.to_owned();
    }

    // No escaping is needed here: a query containing a double quote is already
    // using the phrase syntax and took the branch above.
    query
        .split_whitespace()
        .map(|term| format!("\"{term}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reads a row selected in the column order used by every query above. `id` is
/// passed in because two of those queries take it from a different column.
fn read_advisory(row: &Row<'_>, id: &str) -> rusqlite::Result<Advisory> {
    let source: String = row.get(0)?;
    let severity: String = row.get(3)?;

    Ok(Advisory {
        id: id.to_owned(),
        // A row whose source or severity word is not one this version knows is
        // read with a defined fallback rather than failing the whole query: the
        // index outlives the binary that wrote it.
        source: source.parse().unwrap_or(Source::Nvd),
        title: row.get(1)?,
        description: row.get(2)?,
        severity: severity.parse().unwrap_or(Severity::None),
        score: row.get(4)?,
        cvss: row.get(5)?,
        package: row.get(6)?,
        patched: read_json_array(row, 7)?,
        unaffected: read_json_array(row, 8)?,
        aliases: read_json_array(row, 9)?,
        url: row.get(10)?,
        published: row.get(11)?,
        withdrawn: row.get::<_, i64>(12)? != 0,
    })
}

fn read_json_array(row: &Row<'_>, index: usize) -> rusqlite::Result<Vec<String>> {
    let raw: String = row.get(index)?;

    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::prepare_query;

    #[test]
    fn quotes_a_plain_query_so_punctuation_is_literal() {
        assert_eq!(prepare_query("CVE-2021-25900"), "\"CVE-2021-25900\"");
        assert_eq!(prepare_query("ring"), "\"ring\"");
        // Two bare terms stay two terms, which FTS5 reads as an implicit AND.
        assert_eq!(prepare_query("buffer overflow"), "\"buffer\" \"overflow\"");
    }

    #[test]
    fn leaves_a_query_that_uses_the_syntax_alone() {
        for query in [
            "\"file descriptor\"",
            "smallvec OR runc",
            "ring NOT aws",
            "smal*",
            "(a OR b)",
            "NEAR(buffer overflow, 3)",
        ] {
            assert_eq!(prepare_query(query), query, "query {query}");
        }
    }
}
