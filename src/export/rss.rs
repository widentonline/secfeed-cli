//! RSS 2.0 output, for a team that would rather subscribe than be alerted.

use crate::advisory::Advisory;

/// Writes a feed of `advisories`.
///
/// `pubDate` is left out of the items on purpose: the sources state a date, not
/// a time, and an RSS date is RFC 822 with a time in it. Inventing midnight in
/// an arbitrary zone would make the feed's ordering look more precise than the
/// data behind it, so the date is stated in the description instead.
pub fn feed(advisories: &[Advisory], title: &str, link: &str, generated_at: &str) -> String {
    let mut xml = String::with_capacity(512 + advisories.len() * 512);

    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<rss version=\"2.0\">\n  <channel>\n");
    xml.push_str(&format!("    <title>{}</title>\n", escape(title)));
    xml.push_str(&format!("    <link>{}</link>\n", escape(link)));
    xml.push_str(&format!(
        "    <description>{}</description>\n",
        escape("Security advisories collected by secfeed."),
    ));
    xml.push_str(&format!(
        "    <generator>secfeed-cli/{}</generator>\n",
        env!("CARGO_PKG_VERSION"),
    ));
    xml.push_str(&format!(
        "    <lastBuildDate>{}</lastBuildDate>\n",
        escape(generated_at),
    ));

    for advisory in advisories {
        xml.push_str("    <item>\n");
        xml.push_str(&format!(
            "      <title>{}</title>\n",
            escape(&format!(
                "{} {} — {}",
                advisory.id,
                advisory.severity.as_str(),
                advisory.title
            )),
        ));

        if let Some(url) = &advisory.url {
            xml.push_str(&format!("      <link>{}</link>\n", escape(url)));
        }

        // `isPermaLink="false"` because the advisory id is an identifier, not a
        // URL, and a reader that follows it as one would 404.
        xml.push_str(&format!(
            "      <guid isPermaLink=\"false\">{}</guid>\n",
            escape(&advisory.id),
        ));
        xml.push_str(&format!(
            "      <category>{}</category>\n",
            escape(advisory.source.as_str()),
        ));
        xml.push_str(&format!(
            "      <description>{}</description>\n",
            escape(&description(advisory)),
        ));
        xml.push_str("    </item>\n");
    }

    xml.push_str("  </channel>\n</rss>\n");

    xml
}

fn description(advisory: &Advisory) -> String {
    let mut text = String::new();

    if let Some(published) = &advisory.published {
        text.push_str(&format!("Published {published}. "));
    }

    if let Some(package) = &advisory.package {
        text.push_str(&format!("Affects {package}"));

        if !advisory.patched.is_empty() {
            text.push_str(&format!(", patched in {}", advisory.patched.join(" or ")));
        }

        text.push_str(". ");
    }

    if let Some(score) = advisory.score {
        text.push_str(&format!("CVSS {score:.1}. "));
    }

    if !advisory.aliases.is_empty() {
        text.push_str(&format!("Also {}. ", advisory.aliases.join(", ")));
    }

    text.push_str(&advisory.description);

    text.trim().to_owned()
}

/// The five XML predefined entities. Everything written into the feed goes
/// through here, including text that came from a source over the network.
fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());

    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            // A control character other than tab, newline or carriage return is
            // not legal in XML 1.0 at all, so it is dropped rather than encoded.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => escaped.push(c),
        }
    }

    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::{Severity, Source};

    fn advisory() -> Advisory {
        Advisory {
            id: "RUSTSEC-2021-0003".to_owned(),
            source: Source::RustSec,
            title: "Buffer overflow in <SmallVec> & friends".to_owned(),
            description: "A bug in insert_many.".to_owned(),
            severity: Severity::Critical,
            score: Some(9.8),
            cvss: None,
            package: Some("smallvec".to_owned()),
            patched: vec![">= 1.6.1".to_owned()],
            unaffected: Vec::new(),
            aliases: vec!["CVE-2021-25900".to_owned()],
            url: Some("https://example.test/a?b=1&c=2".to_owned()),
            published: Some("2021-01-08".to_owned()),
            withdrawn: false,
        }
    }

    #[test]
    fn writes_a_feed_with_one_item_per_advisory() {
        let xml = feed(
            &[advisory()],
            "Advisories",
            "https://wident.online/security",
            "2026-12-03T00:00:00Z",
        );

        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert_eq!(xml.matches("<item>").count(), 1);
        assert!(xml.contains("<guid isPermaLink=\"false\">RUSTSEC-2021-0003</guid>"));
        assert!(xml.contains("<category>rustsec</category>"));
        assert!(xml.ends_with("</rss>\n"));
    }

    #[test]
    fn escapes_everything_that_came_from_a_source() {
        let xml = feed(&[advisory()], "T & T", "https://x.test", "now");

        assert!(xml.contains("&lt;SmallVec&gt; &amp; friends"));
        assert!(xml.contains("https://example.test/a?b=1&amp;c=2"));
        assert!(xml.contains("<title>T &amp; T</title>"));
        // Nothing unescaped slipped through anywhere.
        assert!(!xml.contains("<SmallVec>"));
    }

    #[test]
    fn drops_control_characters_xml_cannot_carry() {
        let mut advisory = advisory();
        advisory.title = "bell\u{7}title".to_owned();

        let xml = feed(&[advisory], "T", "https://x.test", "now");

        assert!(xml.contains("belltitle"));
        assert!(!xml.contains('\u{7}'));
    }

    #[test]
    fn states_the_patch_and_the_score_in_the_description() {
        let xml = feed(&[advisory()], "T", "https://x.test", "now");

        assert!(xml.contains("Affects smallvec, patched in &gt;= 1.6.1."));
        assert!(xml.contains("CVSS 9.8."));
        assert!(xml.contains("Also CVE-2021-25900."));
    }

    #[test]
    fn writes_a_valid_empty_feed() {
        let xml = feed(&[], "T", "https://x.test", "now");

        assert!(!xml.contains("<item>"));
        assert!(xml.contains("</channel>"));
    }
}
