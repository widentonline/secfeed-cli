//! AWS Security Bulletins, read from the published RSS feed.
//!
//! The feed is the only machine-readable form AWS offers, and it carries no
//! CVSS. Each item does name its CVEs in the title, so a bulletin is stored
//! with those as aliases: searching the index for a CVE then finds both NVD's
//! record and the AWS bulletin about it.

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::advisory::{Advisory, Severity, Source};
use crate::clock;
use crate::error::{Error, Result};
use crate::sources::Http;

const FEED: &str = "https://aws.amazon.com/security/security-bulletins/rss/feed/";

/// The feed carries the most recent couple of dozen bulletins.
const LIMIT: u64 = 8 * 1024 * 1024;

pub fn fetch(http: &Http) -> Result<Vec<Advisory>> {
    parse(&http.text(FEED, LIMIT)?)
}

pub fn parse(xml: &str) -> Result<Vec<Advisory>> {
    let items = read_items(xml)?;
    let mut advisories: Vec<Advisory> = items.into_iter().map(advisory).collect();

    advisories.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(advisories)
}

#[derive(Default)]
struct Item {
    title: String,
    link: String,
    guid: String,
    description: String,
    published: String,
}

/// A small RSS reader: the feed has one level of `item` elements and five
/// fields worth keeping, so a pull parser over those is the whole job.
///
/// quick-xml reports `&amp;`-style references as their own events rather than
/// unescaping them in place, which is what makes the double-escaping in this
/// feed tractable: `&amp;lt;` arrives as a reference to `&` followed by the
/// text `lt;`, so resolving each reference exactly once yields the text `&lt;`
/// and no second pass can turn it into a tag.
fn read_items(xml: &str) -> Result<Vec<Item>> {
    let mut reader = Reader::from_str(xml);
    let mut items = Vec::new();
    let mut current: Option<Item> = None;
    let mut field = String::new();

    loop {
        let event = reader.read_event().map_err(|error| Error::Source {
            origin: Source::Aws,
            detail: format!("the feed is not well-formed XML: {error}"),
        })?;

        match event {
            Event::Start(tag) => {
                let name = local_name(tag.name().as_ref());

                if name == "item" {
                    current = Some(Item::default());
                } else if current.is_some() {
                    field = name;
                }
            }
            Event::Text(text) => push(&mut current, &field, &text.xml10_content()),
            Event::CData(data) => push(&mut current, &field, &data.into_inner()),
            Event::GeneralRef(reference) => {
                let name = reference.into_inner();

                push(&mut current, &field, &resolve_reference(&name));
            }
            Event::End(tag) => {
                let name = local_name(tag.name().as_ref());

                if name == "item" {
                    if let Some(item) = current.take() {
                        if !item.title.is_empty() || !item.link.is_empty() {
                            items.push(item);
                        }
                    }
                }

                field.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if items.is_empty() {
        return Err(Error::Source {
            origin: Source::Aws,
            detail: "the feed held no items".into(),
        });
    }

    Ok(items)
}

fn push(current: &mut Option<Item>, field: &str, value: &str) {
    let Some(item) = current.as_mut() else {
        return;
    };

    let slot = match field {
        "title" => &mut item.title,
        "link" => &mut item.link,
        "guid" => &mut item.guid,
        "description" => &mut item.description,
        "pubDate" => &mut item.published,
        _ => return,
    };

    slot.push_str(value);
}

/// Resolves one `&name;` reference. An entity this parser does not know — a
/// feed declaring its own in a DTD — is kept in its written form rather than
/// dropped, so nothing silently disappears from a description.
fn resolve_reference(name: &str) -> String {
    quick_xml::escape::unescape(&format!("&{name};"))
        .map(|resolved| resolved.into_owned())
        .unwrap_or_else(|_| format!("&{name};"))
}

fn local_name(name: &str) -> String {
    match name.split_once(':') {
        Some((_, local)) => local.to_owned(),
        None => name.to_owned(),
    }
}

fn advisory(item: Item) -> Advisory {
    let description = strip_tags(&item.description);
    let aliases = cve_ids(&format!("{} {}", item.title, description));

    // The bulletin ID is the identifier AWS itself uses on the page, so it is
    // preferred over the feed's opaque guid. The guid is the fallback: a record
    // with no stable id would be inserted again on every sync.
    let id = bulletin_id(&description)
        .map(|id| format!("AWS-{id}"))
        .or_else(|| {
            bulletin_id_from_link(&item.link).map(|id| format!("AWS-{}", id.to_uppercase()))
        })
        .unwrap_or_else(|| format!("AWS-{}", item.guid));

    Advisory {
        id,
        source: Source::Aws,
        title: item.title.trim().to_owned(),
        description,
        // AWS publishes no CVSS in the feed. Inventing one from the prose would
        // be worse than saying nothing, so these are filed as unrated and a
        // severity filter leaves them out by design.
        severity: Severity::None,
        score: None,
        cvss: None,
        package: None,
        patched: Vec::new(),
        unaffected: Vec::new(),
        aliases,
        url: Some(item.link.trim().to_owned()).filter(|link| !link.is_empty()),
        published: clock::date_from_rfc2822(item.published.trim()),
        withdrawn: false,
    }
}

/// `<b>Bulletin ID:</b> 2026-184-AWS` once the markup is gone.
fn bulletin_id(description: &str) -> Option<String> {
    let rest = description.split_once("Bulletin ID:")?.1;
    let id: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();

    (id.len() >= 4).then_some(id)
}

/// `.../security-bulletins/rss/2026-184-aws/`
fn bulletin_id_from_link(link: &str) -> Option<String> {
    let id = link.trim_end_matches('/').rsplit('/').next()?;

    (id.len() >= 4 && id.contains('-')).then(|| id.to_owned())
}

/// Every `CVE-####-####+` in the text, in order and without repeats.
fn cve_ids(text: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;

    while let Some(offset) = text[index..].find("CVE-") {
        let start = index + offset;
        let mut cursor = start + 4;
        let year_start = cursor;

        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }

        if cursor - year_start == 4 && cursor < bytes.len() && bytes[cursor] == b'-' {
            cursor += 1;
            let number_start = cursor;

            while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }

            if cursor - number_start >= 4 {
                let id = text[start..cursor].to_owned();

                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }

        index = (start + 4).max(cursor.min(bytes.len()));
    }

    ids
}

/// Turns the HTML in a description into one line of readable text.
///
/// Only tags are removed. The XML reader has already resolved every character
/// reference exactly once, so unescaping again here is what would turn a
/// bulletin's own `&amp;lt;script&amp;gt;` back into a tag — and this is where
/// that bug would live.
fn strip_tags(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut in_tag = false;

    for character in raw.chars() {
        match character {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            _ if in_tag => {}
            _ => text.push(character),
        }
    }

    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEED_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<rss version="2.0"><channel>
<title>Latest Bulletins</title>
<item>
  <link>https://aws.amazon.com/security/security-bulletins/rss/2026-184-aws/</link>
  <guid isPermaLink="false">d3adfc1f</guid>
  <title>CVE-2026-126816 - Path traversal in the cost report generator</title>
  <description>&lt;p&gt;&lt;b&gt;Bulletin ID:&lt;/b&gt; 2026-184-AWS&lt;br&gt; &lt;b&gt;Publication Date:&lt;/b&gt; 11/16/2026&lt;/p&gt; &lt;p&gt;Improper limitation of a pathname. Also tracked as CVE-2026-126817.&lt;/p&gt;</description>
  <pubDate>Mon, 16 Nov 2026 20:12:51 +0000</pubDate>
</item>
<item>
  <link>https://aws.amazon.com/security/security-bulletins/rss/2026-001-aws/</link>
  <guid isPermaLink="false">beefcafe</guid>
  <title>Issue with no bulletin id in the body</title>
  <description>&lt;p&gt;Plain text.&lt;/p&gt;</description>
  <pubDate>Thu, 02 Jan 2026 09:00:00 +0000</pubDate>
</item>
</channel></rss>"#;

    #[test]
    fn reads_every_item_in_the_feed() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(advisories.len(), 2);
    }

    #[test]
    fn identifies_a_bulletin_by_the_id_aws_prints_in_it() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(advisories[1].id, "AWS-2026-184-AWS");
        assert_eq!(advisories[1].source, Source::Aws);
    }

    #[test]
    fn falls_back_to_the_link_when_the_body_states_no_id() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(advisories[0].id, "AWS-2026-001-AWS");
    }

    #[test]
    fn collects_the_cves_a_bulletin_names() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(
            advisories[1].aliases,
            ["CVE-2026-126816", "CVE-2026-126817"],
        );
        assert!(advisories[0].aliases.is_empty());
    }

    #[test]
    fn reduces_the_escaped_markup_to_one_line_of_text() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(
            advisories[1].description,
            "Bulletin ID: 2026-184-AWS Publication Date: 11/16/2026 Improper limitation of a pathname. Also tracked as CVE-2026-126817.",
        );
    }

    #[test]
    fn does_not_turn_double_escaped_markup_back_into_a_tag() {
        // A bulletin quoting `<script>` writes `&amp;lt;script&amp;gt;` in the
        // feed. Resolving references once leaves the text `&lt;script&gt;`,
        // which must survive tag stripping rather than be read as markup and
        // deleted.
        let xml = FEED_XML.replace(
            "&lt;p&gt;Plain text.&lt;/p&gt;",
            "&lt;p&gt;&amp;lt;script&amp;gt; in a path&lt;/p&gt;",
        );

        let advisories = parse(&xml).expect("parses");

        assert_eq!(advisories[0].description, "&lt;script&gt; in a path");
    }

    #[test]
    fn removes_tags_and_nothing_else() {
        assert_eq!(strip_tags("<b>bold</b> text"), "bold text");
        assert_eq!(strip_tags("&lt;kept&gt;"), "&lt;kept&gt;");
    }

    #[test]
    fn normalises_the_date_to_match_the_other_sources() {
        let advisories = parse(FEED_XML).expect("parses");

        assert_eq!(advisories[1].published.as_deref(), Some("2026-11-16"));
    }

    #[test]
    fn leaves_an_aws_bulletin_unrated() {
        for advisory in parse(FEED_XML).expect("parses") {
            assert_eq!(advisory.severity, Severity::None);
            assert_eq!(advisory.score, None);
            assert!(advisory.package.is_none());
        }
    }

    #[test]
    fn reports_a_feed_it_cannot_read() {
        assert!(parse("<rss><channel></channel></rss>").is_err());
        assert!(parse("<rss><channel><item>").is_err());
        assert!(parse("not xml at all <<<").is_err());
    }

    #[test]
    fn finds_cve_ids_without_matching_near_misses() {
        assert_eq!(
            cve_ids("CVE-2026-1234 and CVE-26-1 and CVE-2026-12"),
            ["CVE-2026-1234"]
        );
        assert_eq!(cve_ids("CVE-2026-126816."), ["CVE-2026-126816"]);
        assert!(cve_ids("no identifiers here").is_empty());
    }
}
