//! The command, run as a user runs it.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use secfeed::store::Store;

/// A temporary index with the shared fixture written into it.
fn seeded() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("feed.db");

    let mut store = Store::open(&path).expect("opens");
    store
        .upsert(&common::seed(), "2026-12-03T00:00:00Z")
        .expect("writes");

    (directory, path)
}

fn secfeed(db: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_secfeed"))
        .arg("--db")
        .arg(db)
        // Nothing here reaches the network, and a key in the environment must
        // not change what the tests see.
        .env_remove("SECFEED_DB")
        .env_remove("SECFEED_SIGN_KEY")
        .args(args)
        .output()
        .expect("runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn lockfile() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/Cargo.lock")
}

#[test]
fn status_describes_an_index_that_was_never_synced() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("feed.db");

    let output = secfeed(&path, &["status"]);
    let text = stdout(&output);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("records  0"));
    assert!(text.contains("rustsec  0 stored, never synced"));
    assert!(text.contains("nvd  0 stored, never synced"));
    assert!(text.contains("aws  0 stored, never synced"));
}

#[test]
fn status_counts_what_is_in_the_index() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(&path, &["status"]));

    assert!(text.contains("records  4"));
    assert!(text.contains("rustsec  2 stored"));
}

#[test]
fn match_reports_the_affected_versions_and_exits_one() {
    let (_directory, path) = seeded();
    let output = secfeed(
        &path,
        &["match", "--lockfile", lockfile().to_str().expect("path")],
    );
    let text = stdout(&output);

    // 1 is the gate: the scan worked and found something.
    assert_eq!(output.status.code(), Some(1));

    // smallvec 1.6.0 is below the 1.6.1 patch, and failure is unmaintained.
    assert!(text.contains("smallvec 1.6.0"));
    assert!(text.contains("RUSTSEC-2021-0003"));
    assert!(text.contains("upgrade to >= 0.6.14, < 1.0.0 or >= 1.6.1"));
    assert!(text.contains("failure 0.1.8"));

    // ring 0.17.8 has no advisory in the index, and the CVE and the bulletin
    // name no package at all.
    assert!(!text.contains("ring"));
    assert!(!text.contains("CVE-2024-21626"));
}

#[test]
fn match_always_says_how_much_of_the_index_it_could_not_use() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(
        &path,
        &["match", "--lockfile", lockfile().to_str().expect("path")],
    ));

    assert!(
        text.contains("2 advisories name no package and were not matched"),
        "a user must not read `no matches` as `checked against everything`: {text}",
    );
}

#[test]
fn match_honours_the_minimum_severity() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(
        &path,
        &[
            "match",
            "--lockfile",
            lockfile().to_str().expect("path"),
            "--min-severity",
            "high",
        ],
    ));

    assert!(text.contains("RUSTSEC-2021-0003"));
    assert!(!text.contains("RUSTSEC-2020-0036"));
    assert!(text.contains("1 match in 4 packages: 1 critical"));
}

#[test]
fn match_exits_zero_when_asked_to_even_with_findings() {
    let (_directory, path) = seeded();
    let output = secfeed(
        &path,
        &[
            "match",
            "--lockfile",
            lockfile().to_str().expect("path"),
            "--exit-zero",
        ],
    );

    assert!(output.status.success());
    assert!(stdout(&output).contains("RUSTSEC-2021-0003"));
}

#[test]
fn match_exits_zero_on_a_clean_tree() {
    let (_directory, path) = seeded();
    let directory = tempfile::tempdir().expect("tempdir");
    let clean = directory.path().join("Cargo.lock");

    std::fs::write(
        &clean,
        "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.229\"\n",
    )
    .expect("writes");

    let output = secfeed(
        &path,
        &["match", "--lockfile", clean.to_str().expect("path")],
    );

    assert!(output.status.success());
    assert!(stdout(&output).contains("No advisory matches the 1 packages"));
}

#[test]
fn match_writes_json_a_flow_can_read() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(
        &path,
        &[
            "match",
            "--lockfile",
            lockfile().to_str().expect("path"),
            "--format",
            "json",
        ],
    ));

    let payload: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");

    assert_eq!(payload["schema"], "secfeed.advisories/1");
    assert_eq!(payload["count"], 2);
    assert_eq!(payload["matches"][0]["advisory"], "RUSTSEC-2021-0003");
    assert_eq!(payload["matches"][0]["package"], "smallvec");
    assert_eq!(payload["matches"][0]["version"], "1.6.0");
    assert_eq!(payload["matches"][0]["severity"], "critical");
}

#[test]
fn export_writes_an_rss_file() {
    let (_directory, path) = seeded();
    let out = tempfile::tempdir().expect("tempdir");
    let feed = out.path().join("public/advisories.xml");

    let output = secfeed(
        &path,
        &[
            "export",
            "--format",
            "rss",
            "--out",
            feed.to_str().expect("path"),
        ],
    );

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let xml = std::fs::read_to_string(&feed).expect("reads");

    assert!(xml.starts_with("<?xml"));
    assert_eq!(xml.matches("<item>").count(), 4);
    assert!(xml.contains("RUSTSEC-2021-0003"));
}

#[test]
fn export_narrows_by_severity() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(
        &path,
        &["export", "--format", "json", "--min-severity", "high"],
    ));

    let payload: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");

    assert_eq!(payload["count"], 2);
}

#[test]
fn search_finds_an_advisory_by_its_identifier() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(&path, &["search", "CVE-2021-25900"]));

    assert!(
        text.contains("RUSTSEC-2021-0003"),
        "an id with hyphens must be searchable as typed: {text}",
    );
}

#[test]
fn search_says_so_when_nothing_matches() {
    let (_directory, path) = seeded();

    assert_eq!(
        stdout(&secfeed(&path, &["search", "nonexistent"])),
        "No advisories.\n"
    );
}

#[test]
fn list_narrows_by_source() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(&path, &["list", "--source", "aws"]));

    assert!(text.contains("AWS-2026-184-AWS"));
    assert!(!text.contains("RUSTSEC"));
}

#[test]
fn a_missing_lockfile_is_an_error_not_a_finding() {
    let (_directory, path) = seeded();
    let output = secfeed(&path, &["match", "--lockfile", "/nonexistent/Cargo.lock"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("/nonexistent/Cargo.lock"));
}

#[test]
fn an_unknown_format_is_refused_before_anything_runs() {
    let (_directory, path) = seeded();
    let output = secfeed(&path, &["export", "--format", "yaml"]);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown format"));
}

#[test]
fn an_unknown_source_is_refused() {
    let (_directory, path) = seeded();
    let output = secfeed(&path, &["list", "--source", "osv"]);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown source"));
}

#[test]
fn output_is_plain_when_it_is_not_going_to_a_terminal() {
    let (_directory, path) = seeded();
    let text = stdout(&secfeed(
        &path,
        &["match", "--lockfile", lockfile().to_str().expect("path")],
    ));

    assert!(
        !text.contains('\u{1b}'),
        "a piped report must carry no escape codes",
    );
}
