//! The `secfeed` command.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use secfeed::advisory::{Advisory, Severity, Source};
use secfeed::error::{Error, Result};
use secfeed::export::{json, rss, text, Format};
use secfeed::sources::Http;
use secfeed::{clock, lockfile, matcher, store, webhook, Query, Store};

/// Exit codes. `1` is reserved for "the scan worked and found something", which
/// is what makes `secfeed match` usable as a CI gate; a real failure is `2`, so
/// a pipeline can tell a finding from a broken run.
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    name = "secfeed",
    version,
    about = "Collects RustSec, NVD and AWS advisories into a local index and matches them against a lockfile",
    propagate_version = true
)]
struct Cli {
    /// Index to read and write. Defaults to $SECFEED_DB, then
    /// ~/.local/share/secfeed/feed.db.
    #[arg(long, global = true, value_name = "PATH")]
    db: Option<PathBuf>,

    /// Never colour the output. Colour is off anyway when stdout is not a
    /// terminal.
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch the sources and update the index.
    Sync {
        /// Fetch only these sources. Repeatable; the default is all three.
        #[arg(long = "source", value_name = "NAME")]
        sources: Vec<Source>,

        /// How far back to ask NVD for. Its window is the only one that is
        /// bounded: RustSec and AWS are fetched whole.
        #[arg(long, default_value_t = 30, value_name = "DAYS")]
        days: i64,

        /// Seconds to wait on each request.
        #[arg(long, default_value_t = 120, value_name = "SECONDS")]
        timeout: u64,
    },

    /// Match the index against a lockfile. Exits 1 when something matches.
    Match(MatchArgs),

    /// Full-text search the index.
    Search {
        /// An FTS5 query: a word, a "quoted phrase", or `a AND b`.
        query: String,

        #[arg(long, default_value_t = 20, value_name = "N")]
        limit: usize,

        #[arg(long, default_value = "text", value_name = "FORMAT")]
        format: Format,
    },

    /// List what is in the index.
    List(ListArgs),

    /// Write or deliver the index.
    Export(ExportArgs),

    /// Say how big the index is and when each source was last reached.
    Status,
}

#[derive(Args)]
struct MatchArgs {
    #[arg(long, default_value = "Cargo.lock", value_name = "PATH")]
    lockfile: PathBuf,

    /// Ignore anything rated below this.
    #[arg(long, default_value = "none", value_name = "SEVERITY")]
    min_severity: Severity,

    #[arg(long, default_value = "text", value_name = "FORMAT")]
    format: Format,

    /// Write the report here instead of to stdout.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,

    #[command(flatten)]
    delivery: Delivery,

    /// Exit 0 even when something matches.
    #[arg(long)]
    exit_zero: bool,
}

#[derive(Args)]
struct ListArgs {
    #[arg(long, value_name = "NAME")]
    source: Option<Source>,

    #[arg(long, default_value = "none", value_name = "SEVERITY")]
    min_severity: Severity,

    /// Only advisories published on or after this date, as the sources spell
    /// it: 2026, 2026-11 and 2026-11-16 all work.
    #[arg(long, value_name = "DATE")]
    since: Option<String>,

    #[arg(long, value_name = "CRATE")]
    package: Option<String>,

    #[arg(long)]
    include_withdrawn: bool,

    #[arg(long, default_value_t = 50, value_name = "N")]
    limit: usize,

    #[arg(long, default_value = "text", value_name = "FORMAT")]
    format: Format,
}

#[derive(Args)]
struct ExportArgs {
    #[arg(long, default_value = "json", value_name = "FORMAT")]
    format: Format,

    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,

    #[command(flatten)]
    delivery: Delivery,

    #[arg(long, value_name = "NAME")]
    source: Option<Source>,

    #[arg(long, default_value = "none", value_name = "SEVERITY")]
    min_severity: Severity,

    #[arg(long, value_name = "DATE")]
    since: Option<String>,

    #[arg(long, default_value_t = 200, value_name = "N")]
    limit: usize,

    /// Title for the RSS channel.
    #[arg(long, default_value = "Security advisories", value_name = "TEXT")]
    title: String,

    /// Channel link for the RSS feed.
    #[arg(
        long,
        default_value = "https://wident.online/security",
        value_name = "URL"
    )]
    link: String,
}

#[derive(Args)]
struct Delivery {
    /// POST the payload here as well as writing it.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,

    /// HMAC-SHA256 secret for the webhook signature. Prefer $SECFEED_SIGN_KEY:
    /// an argument is visible to every process on the machine through `ps`.
    #[arg(long, value_name = "SECRET")]
    sign_key: Option<String>,
}

impl Delivery {
    /// The command line wins over the environment, so a cron job can override
    /// a shell-wide default, but the environment is the documented way in.
    fn secret(&self) -> Option<Vec<u8>> {
        self.sign_key
            .clone()
            .or_else(|| std::env::var("SECFEED_SIGN_KEY").ok())
            .filter(|secret| !secret.is_empty())
            .map(String::into_bytes)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match run(&cli) {
        Ok(found) if found => ExitCode::from(EXIT_FINDINGS),
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("secfeed: {error}");

            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Returns whether the run found something worth failing a build over.
fn run(cli: &Cli) -> Result<bool> {
    let path = match &cli.db {
        Some(path) => path.clone(),
        None => Store::default_path()?,
    };

    let color = !cli.no_color && io::stdout().is_terminal();
    let now = clock::now_rfc3339();
    let mut store = Store::open(&path)?;

    match &cli.command {
        Command::Sync {
            sources,
            days,
            timeout,
        } => {
            let which = if sources.is_empty() {
                Source::ALL.to_vec()
            } else {
                sources.clone()
            };

            let http = Http::new(Duration::from_secs(*timeout));
            let results = secfeed::sync(&mut store, &http, &which, *days, &now);
            let mut failed = false;

            for synced in results {
                match synced.outcome {
                    Ok(written) => println!(
                        "{:>8}  {} new, {} changed, {} unchanged",
                        synced.source.as_str(),
                        written.inserted,
                        written.updated,
                        written.unchanged,
                    ),
                    Err(error) => {
                        failed = true;

                        eprintln!("{:>8}  {error}", synced.source.as_str());
                    }
                }
            }

            println!("{} advisories in {}", store.count(None)?, path.display());

            // A sync that could not reach a source is an error, not a finding:
            // the index is now incomplete and a pipeline should know.
            if failed {
                return Err(Error::Http(
                    "at least one source could not be collected".into(),
                ));
            }

            Ok(false)
        }

        Command::Match(args) => run_match(&store, args, &now, color),

        Command::Search {
            query,
            limit,
            format,
        } => {
            let found = store.search(query, *limit)?;

            print!(
                "{}",
                render(&found, *format, &now, "Search results", "", color)?
            );

            Ok(false)
        }

        Command::List(args) => {
            let found = store.list(&Query {
                source: args.source,
                min_severity: Some(args.min_severity),
                since: args.since.clone(),
                package: args.package.clone(),
                include_withdrawn: args.include_withdrawn,
                limit: Some(args.limit),
            })?;

            print!(
                "{}",
                render(&found, args.format, &now, "Advisories", "", color)?
            );

            Ok(false)
        }

        Command::Export(args) => {
            let found = store.list(&Query {
                source: args.source,
                min_severity: Some(args.min_severity),
                since: args.since.clone(),
                package: None,
                include_withdrawn: false,
                limit: Some(args.limit),
            })?;

            let body = render(&found, args.format, &now, &args.title, &args.link, false)?;

            write_out(args.out.as_deref(), &body)?;
            deliver(&args.delivery, &body, &now)?;

            if args.out.is_none() && args.delivery.webhook.is_none() {
                print!("{body}");
            }

            Ok(false)
        }

        Command::Status => {
            println!("index    {}", path.display());
            println!("records  {}", store.count(None)?);

            for source in Source::ALL {
                let count = store.count(Some(source))?;

                match store.last_sync(source)? {
                    Some((when, records)) => println!(
                        "{:>8}  {count} stored, {records} seen at {when}",
                        source.as_str(),
                    ),
                    None => println!("{:>8}  {count} stored, never synced", source.as_str()),
                }
            }

            Ok(false)
        }
    }
}

fn run_match(store: &Store, args: &MatchArgs, now: &str, color: bool) -> Result<bool> {
    let packages = lockfile::read(&args.lockfile)?;
    let advisories = store.matchable()?;
    let (hits, mut skipped) = matcher::run(&advisories, &packages, args.min_severity);

    // `matchable()` has already filtered the rows without a package, so the
    // matcher never sees them and cannot count them. The number still belongs
    // in the report, so it comes from the index.
    skipped.without_package = store.unmatchable_count()?;

    let body = match args.format {
        Format::Text => text::matches(&hits, skipped, packages.len(), color),
        Format::Json => json::matches(&hits, now)?,
        Format::Rss => {
            let advisories: Vec<Advisory> = hits.iter().map(|hit| hit.advisory.clone()).collect();

            rss::feed(
                &advisories,
                "Advisories affecting this tree",
                "https://wident.online/security",
                now,
            )
        }
    };

    write_out(args.out.as_deref(), &body)?;
    deliver(&args.delivery, &body, now)?;

    if args.out.is_none() {
        print!("{body}");
    } else {
        println!("{}", text::summary(&hits, skipped, packages.len()));
    }

    Ok(!hits.is_empty() && !args.exit_zero)
}

fn render(
    advisories: &[Advisory],
    format: Format,
    now: &str,
    title: &str,
    link: &str,
    color: bool,
) -> Result<String> {
    Ok(match format {
        Format::Text => text::advisories(advisories, color),
        Format::Json => json::advisories(advisories, now)?,
        Format::Rss => rss::feed(advisories, title, link, now),
    })
}

fn write_out(path: Option<&std::path::Path>, body: &str) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| Error::io(parent, error))?;
        }
    }

    let mut file = fs::File::create(path).map_err(|error| Error::io(path, error))?;

    file.write_all(body.as_bytes())
        .map_err(|error| Error::io(path, error))
}

fn deliver(delivery: &Delivery, body: &str, now: &str) -> Result<()> {
    let Some(url) = &delivery.webhook else {
        return Ok(());
    };

    let http = Http::default();
    let secret = delivery.secret();

    if secret.is_none() {
        eprintln!(
            "secfeed: delivering to {url} unsigned — set SECFEED_SIGN_KEY so the \
             receiver can verify the payload"
        );
    }

    webhook::deliver(&http, url, body, secret.as_deref(), now)?;
    eprintln!("secfeed: delivered to {url}");

    Ok(())
}

// Keeps `store::Written` in the binary's dependency graph for the doc link
// above without an unused-import warning.
const _: fn() -> Option<store::Written> = || None;
