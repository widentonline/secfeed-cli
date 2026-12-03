# Secfeed

A collector for security advisories. It pulls RustSec, the NVD CVE feed and the AWS Security Bulletins into a local index, matches them against a lockfile you actually ship, and hands the matches to a webhook, an RSS feed or standard output.

<p align="center">
  <a href="https://webdirect.dev"><img src="docs/logos/webdirect.png" alt="WebDirect" height="72"></a>
  &nbsp;&nbsp;
  <a href="https://teninvent.ro"><img src="docs/logos/teninvent.png" alt="TEN INVENT" height="72"></a>
</p>

<p align="center">
  Created by <a href="https://webdirect.dev">WebDirect</a> and <a href="https://teninvent.ro">TEN INVENT</a>.<br>
  Contact <a href="mailto:office@webdirect.dev">office@webdirect.dev</a>
  · <a href="mailto:office@teninvent.ro">office@teninvent.ro</a>
</p>


Three sources, three formats, and a handful of entries a week that touch your own dependencies. The point of the tool is the filtering: what reaches Slack is what affects this repository, at the severity you chose.

## Features

- Local SQLite index with FTS5, searchable offline and with no API key.
- Matches advisories against `Cargo.lock`, so the output is about your tree rather than about Rust in general.
- HMAC-SHA256 signed webhooks. The n8n flow on the other end can prove the payload came from your collector.
- RSS and JSON export, for a team that subscribes rather than receives alerts.
- Exit code 1 when a matching advisory is found, which is what makes it a CI gate.
- One binary and no daemon. It is meant to be run from cron.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo
- Network access to the advisory sources at sync time, and nothing after that

## Install

```sh
cargo install secfeed-cli
```

## Use

```sh
secfeed sync
secfeed match --lockfile ./Cargo.lock --min-severity high
secfeed export --format json --webhook "$N8N_WEBHOOK" --sign-key "$HMAC_KEY"
secfeed export --format rss --out ./public/advisories.xml
secfeed search "ring"
```

The index lives in `~/.local/share/secfeed/feed.db`. Set `SECFEED_DB` to put it somewhere else.

## How it works

```
cron sync -> SQLite FTS5 -> severity filter -> signed webhook
```

## Tests

```sh
cargo test --workspace
cargo clippy -- -D warnings
```

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## License

MIT.
