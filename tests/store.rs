//! The index: what a sync writes, and what the queries give back.

mod common;

use secfeed::advisory::{Severity, Source};
use secfeed::store::{Query, Store};

fn seeded() -> Store {
    let mut store = Store::open_in_memory().expect("opens");

    store
        .upsert(&common::seed(), "2026-12-03T00:00:00Z")
        .expect("writes");

    store
}

#[test]
fn writes_every_record_once() {
    let store = seeded();

    assert_eq!(store.count(None).expect("counts"), 4);
    assert_eq!(store.count(Some(Source::RustSec)).expect("counts"), 2);
    assert_eq!(store.count(Some(Source::Nvd)).expect("counts"), 1);
    assert_eq!(store.count(Some(Source::Aws)).expect("counts"), 1);
}

#[test]
fn reads_a_record_back_exactly_as_it_was_written() {
    let store = seeded();
    let found = store
        .list(&Query {
            package: Some("smallvec".to_owned()),
            ..Query::default()
        })
        .expect("lists");

    assert_eq!(found.len(), 1);
    assert_eq!(found[0], common::seed()[0]);
}

#[test]
fn a_second_sync_of_the_same_data_changes_nothing() {
    let mut store = Store::open_in_memory().expect("opens");
    let seed = common::seed();

    let first = store.upsert(&seed, "2026-12-03T00:00:00Z").expect("writes");
    let second = store.upsert(&seed, "2026-12-04T00:00:00Z").expect("writes");

    assert_eq!(first.inserted, 4);
    assert_eq!(first.unchanged, 0);
    assert_eq!(second.inserted, 0);
    assert_eq!(second.updated, 0);
    assert_eq!(second.unchanged, 4);
    assert_eq!(second.total(), 4);
}

#[test]
fn reports_a_record_that_the_source_changed() {
    let mut store = Store::open_in_memory().expect("opens");
    let mut seed = common::seed();

    store.upsert(&seed, "2026-12-03T00:00:00Z").expect("writes");

    seed[0].severity = Severity::High;
    seed[0].score = Some(7.5);

    let written = store.upsert(&seed, "2026-12-04T00:00:00Z").expect("writes");

    assert_eq!(written.updated, 1);
    assert_eq!(written.unchanged, 3);

    let found = store
        .list(&Query {
            package: Some("smallvec".to_owned()),
            ..Query::default()
        })
        .expect("lists");

    assert_eq!(found[0].severity, Severity::High);
}

#[test]
fn keeps_the_date_a_record_was_first_seen() {
    let mut store = Store::open_in_memory().expect("opens");
    let mut seed = common::seed();

    store.upsert(&seed, "2026-01-01T00:00:00Z").expect("writes");
    seed[0].title = "Reworded upstream".to_owned();
    store.upsert(&seed, "2026-06-01T00:00:00Z").expect("writes");

    // first_seen is the one timestamp the tool owns, and an update must not
    // reset it: it is what "new since the last run" is measured against.
    let first_seen = store.first_seen("RUSTSEC-2021-0003").expect("reads");

    assert_eq!(first_seen.as_deref(), Some("2026-01-01T00:00:00Z"));
}

#[test]
fn finds_a_record_by_package_title_or_alias() {
    let store = seeded();

    for query in [
        "smallvec",
        "overflow",
        "CVE-2021-25900",
        "RUSTSEC-2021-0003",
    ] {
        let found = store.search(query, 10).expect("searches");

        assert_eq!(found.len(), 1, "query {query}");
        assert_eq!(found[0].id, "RUSTSEC-2021-0003", "query {query}");
    }
}

#[test]
fn supports_the_full_text_syntax() {
    let store = seeded();

    assert_eq!(
        store
            .search("\"file descriptor\"", 10)
            .expect("searches")
            .len(),
        1,
    );
    assert_eq!(
        store
            .search("smallvec OR runc", 10)
            .expect("searches")
            .len(),
        2
    );
    assert!(store
        .search("smallvec AND runc", 10)
        .expect("searches")
        .is_empty());
}

#[test]
fn reports_a_search_query_it_cannot_parse_as_the_users_mistake() {
    let store = seeded();
    let error = store.search("AND", 10).expect_err("rejects");

    assert!(
        matches!(error, secfeed::Error::Config(_)),
        "a malformed query is a usage error, not a database fault: got {error:?}",
    );
}

#[test]
fn narrows_a_listing_by_source_severity_and_date() {
    let store = seeded();

    let rustsec = store
        .list(&Query {
            source: Some(Source::RustSec),
            ..Query::default()
        })
        .expect("lists");

    assert_eq!(rustsec.len(), 2);

    let serious = store
        .list(&Query {
            min_severity: Some(Severity::High),
            ..Query::default()
        })
        .expect("lists");

    assert_eq!(serious.len(), 2);

    let recent = store
        .list(&Query {
            since: Some("2024".to_owned()),
            ..Query::default()
        })
        .expect("lists");

    assert_eq!(recent.len(), 2);
}

#[test]
fn lists_newest_first() {
    let store = seeded();
    let ids: Vec<String> = store
        .list(&Query::default())
        .expect("lists")
        .into_iter()
        .map(|advisory| advisory.id)
        .collect();

    assert_eq!(
        ids,
        [
            "AWS-2026-184-AWS",
            "CVE-2024-21626",
            "RUSTSEC-2021-0003",
            "RUSTSEC-2020-0036",
        ],
    );
}

#[test]
fn hides_a_withdrawn_record_unless_it_is_asked_for() {
    let mut store = Store::open_in_memory().expect("opens");
    let mut seed = common::seed();
    seed[2].withdrawn = true;

    store.upsert(&seed, "2026-12-03T00:00:00Z").expect("writes");

    assert_eq!(store.list(&Query::default()).expect("lists").len(), 3);
    assert_eq!(
        store
            .list(&Query {
                include_withdrawn: true,
                ..Query::default()
            })
            .expect("lists")
            .len(),
        4,
    );
}

#[test]
fn offers_for_matching_only_the_records_that_name_a_package() {
    let store = seeded();

    let matchable = store.matchable().expect("reads");
    let packages: Vec<_> = matchable
        .iter()
        .map(|advisory| advisory.package.clone().unwrap_or_default())
        .collect();

    assert_eq!(packages, ["failure", "smallvec"]);
    assert_eq!(store.unmatchable_count().expect("counts"), 2);
}

#[test]
fn records_when_each_source_was_reached() {
    let store = seeded();

    assert!(store.last_sync(Source::Nvd).expect("reads").is_none());

    store
        .log_sync(Source::Nvd, "2026-12-03T00:00:00Z", 1_204)
        .expect("logs");

    assert_eq!(
        store.last_sync(Source::Nvd).expect("reads"),
        Some(("2026-12-03T00:00:00Z".to_owned(), 1_204)),
    );
}

#[test]
fn creates_the_file_and_its_directory() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("nested/deeper/feed.db");

    let mut store = Store::open(&path).expect("opens");
    store
        .upsert(&common::seed(), "2026-12-03T00:00:00Z")
        .expect("writes");

    assert!(path.exists());

    // Reopening reads the same rows: the index is the durable part of the tool.
    let reopened = Store::open(&path).expect("reopens");
    assert_eq!(reopened.count(None).expect("counts"), 4);
}
