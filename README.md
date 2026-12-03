# Secfeed

A collector for security advisories. It pulls RustSec, the NVD CVE feed and the AWS Security Bulletins into a local SQLite index, matches them against a lockfile you actually ship, and hands the result to a webhook, an RSS feed or standard output.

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
- One severity scale across all three sources: every CVSS v3 vector is scored with the same code, so a RustSec advisory and a CVE with the same metrics get the same rating.
- HMAC-SHA256 signed webhooks, over the timestamp and the body, so a captured delivery cannot be replayed.
- RSS and JSON export, for a team that subscribes rather than receives alerts.
- Exit code 1 when a matching advisory is found, which is what makes it a CI gate.
- One binary and no daemon. It is meant to be run from cron.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo
- Network access to the advisory sources at sync time, and nothing after that

## Install

Not on crates.io yet. Build it from source:

```sh
cargo install --git https://github.com/widentonline/secfeed-cli
```

Or clone and build:

```sh
git clone https://github.com/widentonline/secfeed-cli
cd secfeed-cli
cargo build --release
```

The binary is `target/release/secfeed`.

## Use

```sh
secfeed sync
secfeed match --lockfile ./Cargo.lock --min-severity high
secfeed search "ring"
secfeed list --source rustsec --since 2026-01 --limit 20
secfeed export --format rss --out ./public/advisories.xml
secfeed status
```

Delivery to a webhook, with the key in the environment rather than in the command line:

```sh
SECFEED_SIGN_KEY="$HMAC_KEY" secfeed match --lockfile ./Cargo.lock --format json --webhook "$N8N_WEBHOOK"
```

The index lives in `~/.local/share/secfeed/feed.db`. Set `SECFEED_DB` to put it somewhere else, or pass `--db`.

### Environment

| Variable | Effect |
| --- | --- |
| `SECFEED_DB` | Where the index lives. `--db` overrides it. |
| `SECFEED_SIGN_KEY` | HMAC secret for webhook signatures. Preferred over `--sign-key`, which is visible to every process on the machine through `ps`. |
| `NVD_API_KEY` | Optional. Sent as a header, raising NVD's rate limit from five requests per thirty seconds to fifty, and shortening the wait between pages to match. |

### Commands

| Command | What it does |
| --- | --- |
| `sync` | Fetches the sources and updates the index. `--source` narrows it, `--days` sets the NVD window (default 30). |
| `match` | Matches the index against a lockfile. `--min-severity`, `--format`, `--out`, `--webhook`, `--exit-zero`. |
| `search` | Full-text search over id, package, aliases, title and description. |
| `list` | Lists the index. `--source`, `--min-severity`, `--since`, `--package`, `--include-withdrawn`, `--limit`. |
| `export` | Writes or delivers the index as `text`, `json` or `rss`. |
| `status` | How many records are stored, and when each source was last reached. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Ran, nothing matched. |
| 1 | Ran, something matched. Only `match` returns this; `--exit-zero` suppresses it. |
| 2 | Did not run: a source was unreachable, a lockfile was missing, a webhook was refused. |

A pipeline can tell a finding from a broken run, which a single non-zero code cannot.

## What each source gives

| Source | Fetched | Carries a package and version range | Carries CVSS |
| --- | --- | --- | --- |
| RustSec | The whole advisory database, in one request | Yes | On most entries |
| NVD | CVEs published in the last `--days` days | No | Yes, v3 where the CVE has one |
| AWS | The bulletin feed as published | No | No |

This matters for `match`: only RustSec states a crate and a version requirement, so only RustSec entries can be matched against a lockfile. NVD and AWS records are indexed, searchable and exportable, but they name a product in prose, not a crate. `match` prints how many records it had to ignore for that reason on every run, so "no matches" is never read as "checked against everything".

An AWS bulletin is stored with the CVEs it names as aliases, so searching the index for a CVE finds both NVD's record and the AWS bulletin about it.

## Webhook signature

Each delivery carries two headers:

```
X-Secfeed-Timestamp: 2026-12-03T01:06:35Z
X-Secfeed-Signature: sha256=<hex>
```

The signature is HMAC-SHA256, keyed with your secret, over `<timestamp>.<body>` — the timestamp, a literal dot, then the exact bytes of the body. Verifying in Python:

```python
import hashlib, hmac

expected = "sha256=" + hmac.new(
    secret, (timestamp + ".").encode() + body, hashlib.sha256
).hexdigest()

hmac.compare_digest(signature, expected)
```

Signing the body alone would make a captured delivery replayable for ever. With the timestamp inside the signed string, a receiver can reject anything outside its own window and the timestamp cannot be changed without invalidating the digest.

Delivery without a key is allowed — a webhook behind mTLS or on a private network does not need a second mechanism — but it prints a warning, because it should be a decision rather than a default.

## How it works

```
cron sync -> SQLite FTS5 -> severity filter -> signed webhook
```

Every parser is a pure function over a string, so the test suite covers the real response shape of all three sources without touching the network. The only code that makes a request is one HTTP client with a timeout and a per-source body limit.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

## Status

Version 0.1.0, and new. It has been run against all three live sources and matched against real dependency trees, but it has not been in a production pipeline for long enough for that to mean much. The CVSS scoring is checked against published vectors, and the signature against the RFC 4231 test vectors; if you find a case either gets wrong, that is worth a report.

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
