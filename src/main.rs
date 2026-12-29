#[macro_use]
extern crate log;

use proxyfor::{
    capture::CaptureLimits,
    cert::{init_ca, CertificateAuthority},
    db::DB_FILE,
    import::import,
    query::{Filter, LogDir, SearchOptions},
    scope::Scope,
    server::{ServerBuilder, DEFAULT_AGENT_HEADER},
    store::{not_imported, LogFormat, Part, Store, BLOCKED_FILE},
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use simplelog::{format_description, ConfigBuilder, LevelFilter, WriteLogger};
use std::{
    fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;

const CA_CERT_FILENAME: &str = "proxyfor-ca-cert.cer";
const PRIVATE_KEY_FILENAME: &str = "proxyfor-key.pem";
const LOG_DIR_ENV: &str = "PROXYFOR_LOG_DIR";
const LOG_FORMAT_ENV: &str = "PROXYFOR_LOG_FORMAT";
const HOME_ENV: &str = "PROXYFOR_HOME";

#[derive(Parser, Debug)]
#[command(author, version, about = "Headless HTTP(S)/WS(S) logging proxy with a query CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the proxy and log traffic to a folder
    Serve(ServeArgs),
    /// Query the traffic log (works without a running proxy)
    Log(LogArgs),
    /// Manage the CA certificate clients must trust for HTTPS
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
}

#[derive(Args, Debug)]
struct ServeArgs {
    /// Listening ip and port address
    #[arg(
        short = 'l',
        long,
        value_name = "ADDR",
        default_value = "127.0.0.1:8080"
    )]
    listen: String,
    /// Folder to log traffic to. Without it nothing is logged
    #[arg(short = 'd', long, value_name = "DIR", env = LOG_DIR_ENV)]
    log_dir: Option<PathBuf>,
    /// How to write the log
    #[arg(long, value_enum, value_name = "FORMAT", env = LOG_FORMAT_ENV, default_value_t)]
    log_format: LogFormat,
    /// Only log hosts matching this scope file (one pattern per line: host, *.host, !host)
    #[arg(short = 's', long, value_name = "FILE")]
    scope_file: Option<PathBuf>,
    /// Log every host, even with a scope file
    #[arg(long)]
    log_all: bool,
    /// Refuse requests to hosts outside the scope file (403 + <log-dir>/blocked.jsonl)
    #[arg(long, requires = "scope_file")]
    enforce_scope: bool,
    /// Verify upstream TLS certificates (off by default so self-signed targets work)
    #[arg(long)]
    verify_upstream: bool,
    /// Max stored bytes per request/response body
    #[arg(long, value_name = "BYTES", default_value_t = 2 * 1024 * 1024)]
    max_body: usize,
    /// Also store response bodies of images, video, audio, fonts and archives
    #[arg(long)]
    log_media: bool,
    /// Request header carrying the agent tag (removed before forwarding)
    #[arg(long, value_name = "NAME", default_value = DEFAULT_AGENT_HEADER)]
    agent_header: String,
    /// Reverse proxy url: forward every request to this server instead
    #[arg(value_name = "URL")]
    reverse_proxy_url: Option<String>,
}

#[derive(Args, Debug)]
struct LogArgs {
    /// Traffic log folder
    #[arg(short = 'd', long, value_name = "DIR", env = LOG_DIR_ENV, default_value = "proxy", global = true)]
    dir: PathBuf,
    #[command(subcommand)]
    command: LogCommand,
}

#[derive(Args, Debug, Clone)]
struct FilterArgs {
    /// Host globs, comma separated (e.g. api.acme.com,*.acme.com)
    #[arg(long)]
    host: Option<String>,
    /// Path+query substring (case-insensitive), or /regex/
    #[arg(long)]
    path: Option<String>,
    /// Methods, comma separated
    #[arg(long)]
    method: Option<String>,
    /// Status: 200, 4xx, 500-599 (comma separated)
    #[arg(long)]
    status: Option<String>,
    /// Response MIME prefix (e.g. application/json, text/)
    #[arg(long)]
    mime: Option<String>,
    /// Agent tag (glob)
    #[arg(long)]
    agent: Option<String>,
    /// Only since: 30s, 10m, 2h, 1d, or an RFC 3339 time
    #[arg(long)]
    since: Option<String>,
    /// Only ids greater than this
    #[arg(long, value_name = "ID")]
    after_id: Option<u64>,
    /// Query-string parameter name that must be present
    #[arg(long)]
    param: Option<String>,
    /// Only exchanges with an error
    #[arg(long)]
    errors: bool,
}

impl From<FilterArgs> for Filter {
    fn from(v: FilterArgs) -> Self {
        Filter {
            host: v.host,
            path: v.path,
            method: v.method,
            status: v.status,
            mime: v.mime,
            agent: v.agent,
            since: v.since,
            after_id: v.after_id,
            param: v.param,
            errors: v.errors,
        }
    }
}

#[derive(Subcommand, Debug)]
enum LogCommand {
    /// List the most recent exchanges matching the filters
    List {
        #[command(flatten)]
        filter: FilterArgs,
        /// Max rows (most recent kept)
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// One short text row per exchange instead of JSON lines
        #[arg(long)]
        text: bool,
    },
    /// Search raw requests, responses and websocket messages
    Search {
        /// Text to find (case-insensitive), or a regex with --regex
        pattern: String,
        #[arg(short = 'E', long)]
        regex: bool,
        /// Case-sensitive matching
        #[arg(long)]
        case_sensitive: bool,
        /// Where to search: req, res, ws or all
        #[arg(long = "in", default_value = "all")]
        part: String,
        #[command(flatten)]
        filter: FilterArgs,
        /// Max exchanges returned (newest kept)
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        /// Max snippets per part of an exchange
        #[arg(long, default_value_t = 3)]
        max_hits: usize,
        /// Characters of context around each hit
        #[arg(short = 'C', long, default_value_t = 60)]
        context: usize,
        #[arg(long)]
        text: bool,
    },
    /// Show one exchange: raw request and response
    Show {
        id: u64,
        /// Which part: req, res, ws or all
        #[arg(long, default_value = "all")]
        part: String,
        /// Max body bytes shown
        #[arg(long, default_value_t = 8192)]
        max_body: usize,
        /// Show whole bodies
        #[arg(long)]
        full: bool,
        /// Markdown instead of JSON
        #[arg(long)]
        md: bool,
    },
    /// Rebuild an exchange's request as a curl command
    Curl {
        id: u64,
        /// Send it through this proxy (adds -x URL -k)
        #[arg(long, value_name = "URL")]
        proxy: Option<String>,
    },
    /// Print the exact stored bytes of one part, for pipes
    Raw {
        id: u64,
        #[arg(long, value_enum)]
        part: Part,
        /// Leave out the request/status line and headers
        #[arg(long)]
        body: bool,
    },
    /// Write exchanges as 000142.req, .res and .ws files, e.g. as evidence
    Export {
        #[arg(required = true, value_name = "ID")]
        ids: Vec<u64>,
        /// Folder to write to
        #[arg(short = 'o', long, value_name = "DIR")]
        output: PathBuf,
    },
    /// Copy a file log (index.jsonl + raw/) into a SQLite log and check every exchange
    Import {
        /// Folder with the file log. It is not changed
        #[arg(long, value_name = "DIR")]
        from: PathBuf,
    },
    /// Copy a SQLite log to one file, also while the proxy is running
    Backup {
        /// File to create
        #[arg(short = 'o', long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Hosts seen, busiest first
    Hosts {
        #[command(flatten)]
        filter: FilterArgs,
        #[arg(long)]
        text: bool,
    },
    /// Distinct endpoints (method, host, path) with counts, statuses and parameter names
    Endpoints {
        #[command(flatten)]
        filter: FilterArgs,
        #[arg(long)]
        text: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CaCommand {
    /// Print or save the CA certificate (created on first use)
    Export {
        /// DER (binary) instead of PEM
        #[arg(long)]
        der: bool,
        /// Write to this file instead of stdout
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Print the CA folder
    Path,
}

fn main() {
    let cli = Cli::parse();
    let ret = match cli.command {
        Command::Serve(args) => serve(args),
        Command::Log(args) => run_log(args),
        Command::Ca { command } => run_ca(command),
    };
    if let Err(err) = ret {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn serve(args: ServeArgs) -> Result<()> {
    let config_dir = ensure_config_dir()?;
    setup_logger(&config_dir)?;
    install_crypto_provider();
    let ca = setup_ca(&config_dir)?;
    let (ip, port) =
        parse_addr(&args.listen).ok_or_else(|| anyhow!("Invalid addr '{}'", args.listen))?;
    let scope = match (&args.scope_file, args.log_all) {
        (Some(path), false) => Scope::load(path)?,
        _ => Scope::all(),
    };
    let enforce_scope = match (&args.scope_file, args.enforce_scope) {
        (Some(path), true) => {
            let scope = Scope::load(path)?;
            if !scope.has_includes() {
                eprintln!(
                    "warning: scope file '{}' has no in-scope hosts; --enforce-scope will block everything",
                    path.display()
                );
            }
            Some(scope)
        }
        _ => None,
    };
    let store = match &args.log_dir {
        Some(dir) => Some(Arc::new(Store::open_as(dir, args.log_format)?)),
        None => None,
    };
    let runtime = tokio::runtime::Runtime::new()?;
    let ret = runtime.block_on(run_server(
        args,
        ca,
        SocketAddr::new(ip, port),
        scope,
        enforce_scope,
        store.clone(),
    ));
    // Stopping the runtime drops the open connections, which hands their exchanges to the store.
    // A DNS lookup can't be stopped; don't wait for it.
    runtime.shutdown_timeout(Duration::from_secs(5));
    let closed = store.map_or(Ok(()), |store| store.close());
    ret.and(closed)
}

async fn run_server(
    args: ServeArgs,
    ca: CertificateAuthority,
    addr: SocketAddr,
    scope: Scope,
    enforce_scope: Option<Scope>,
    store: Option<Arc<Store>>,
) -> Result<()> {
    let enforcing = enforce_scope.is_some();
    let log_format = store.as_ref().map(|v| v.format());
    if let Some(dir) = &args.log_dir {
        warn_not_imported(dir);
    }
    let server = ServerBuilder::new(ca)
        .reverse_proxy_url(args.reverse_proxy_url.map(sanitize_reverse_proxy_url))
        .store(store)
        .scope(scope)
        .enforce_scope(enforce_scope)
        .limits(CaptureLimits {
            max_body: args.max_body,
            log_media: args.log_media,
        })
        .verify_upstream(args.verify_upstream)
        .agent_header(&args.agent_header)
        .build()?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Failed to listen on {addr}"))?;
    let stop_server = server.run(listener).await?;
    info!("HTTP(S) proxy listening at {addr}");
    eprintln!("HTTP(S) proxy listening at {addr}");
    match &args.log_dir {
        Some(dir) if log_format == Some(LogFormat::Sqlite) => {
            eprintln!("Logging traffic to {}", dir.join(DB_FILE).display())
        }
        Some(dir) => eprintln!("Logging traffic to {}", dir.display()),
        None => eprintln!("No --log-dir: traffic is forwarded but not logged"),
    }
    if enforcing {
        eprintln!("Enforcing scope: out-of-scope hosts get 403");
    }
    shutdown_signal().await;
    let _ = stop_server.send(());
    Ok(())
}

fn run_log(args: LogArgs) -> Result<()> {
    let dir = LogDir::new(&args.dir);
    if !matches!(args.command, LogCommand::Import { .. }) {
        warn_not_imported(&args.dir);
    }
    let out = match args.command {
        LogCommand::List {
            filter,
            limit,
            text,
        } => dir.list(&filter.into(), limit, text)?,
        LogCommand::Search {
            pattern,
            regex,
            case_sensitive,
            part,
            filter,
            limit,
            max_hits,
            context,
            text,
        } => {
            let opts = SearchOptions {
                regex,
                ignore_case: !case_sensitive,
                part,
                limit,
                max_hits,
                context,
                text,
            };
            let (out, stopped) = dir.search_newest(&pattern, &opts, &filter.into())?;
            if stopped {
                eprintln!("note: stopped at the newest {limit} matches, older exchanges were not searched (-n N for more)");
            }
            out
        }
        LogCommand::Show {
            id,
            part,
            max_body,
            full,
            md,
        } => dir.show(id, &part, if full { 0 } else { max_body }, md)?,
        LogCommand::Curl { id, proxy } => dir.curl(id, proxy.as_deref())?,
        LogCommand::Raw { id, part, body } => {
            let data = dir.raw(id, part, body)?;
            print_notes(dir.gaps(&[id], &[part])?);
            return print(&data);
        }
        LogCommand::Export { ids, output } => {
            let paths = dir.export(&ids, &output)?;
            print_notes(dir.gaps(&ids, &Part::ALL)?);
            paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join("\n")
        }
        LogCommand::Import { from } => run_import(&from, &args.dir)?,
        LogCommand::Backup { output } => {
            dir.backup(&output)?;
            format!("Saved a checked copy to {}", output.display())
        }
        LogCommand::Hosts { filter, text } => dir.hosts(&filter.into(), text)?,
        LogCommand::Endpoints { filter, text } => dir.endpoints(&filter.into(), text)?,
    };
    if !out.is_empty() {
        print(format!("{out}\n").as_bytes())?;
    }
    Ok(())
}

/// Write to stdout. A reader that has seen enough (`| head`, `| grep -q`) is not an error.
fn print(data: &[u8]) -> Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(data).and_then(|()| out.flush()) {
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        ret => Ok(ret?),
    }
}

fn print_notes(notes: Vec<String>) {
    for note in notes {
        eprintln!("note: {note}");
    }
}

fn warn_not_imported(dir: &Path) {
    if let Some(id) = not_imported(dir) {
        let dir = shell_words::quote(&dir.display().to_string()).to_string();
        eprintln!(
            "warning: the file log in {dir} has exchanges that {DB_FILE} lacks (newest: id {id}). They are \
             not shown. Stop the proxy, then: proxyfor log -d {dir} import --from {dir}"
        );
    }
}

fn run_import(from: &Path, to: &Path) -> Result<String> {
    let r = import(from, to, &mut |line| eprintln!("{line}"))?;
    let gb = |bytes: u64| format!("{:.2} GB", bytes as f64 / 1e9);
    let mut out = format!(
        "{} exchanges ({} new) and {} raw files match, byte for byte.\n{} in files is {} in {}.",
        r.exchanges,
        r.exchanges_added,
        r.files,
        gb(r.file_bytes),
        gb(r.database_bytes),
        r.database.display()
    );
    if r.without_entry > 0 {
        out.push_str(&format!(
            "\n{} ids have raw files but no index line. Kept: `log raw` and `log export` find them.",
            r.without_entry
        ));
    }
    if r.bad_lines > 0 {
        out.push_str(&format!(
            "\n{} index lines can't be read and were not imported.",
            r.bad_lines
        ));
    }
    if !r.ignored_files.is_empty() {
        out.push_str(&format!(
            "\n{} files in raw/ are not part of the log and were not imported: {}",
            r.ignored_files.len(),
            r.ignored_files[..r.ignored_files.len().min(5)].join(", ")
        ));
    }
    if r.blocked_differs {
        out.push_str(&format!(
            "\nThe target has its own {BLOCKED_FILE}, which was left as it is."
        ));
    }
    out.push_str(
        "\nThe file log is unchanged. If an older proxy still writes to it, stop that proxy, then import again.",
    );
    Ok(out)
}

fn run_ca(command: CaCommand) -> Result<()> {
    let config_dir = ensure_config_dir()?;
    match command {
        CaCommand::Path => {
            println!("{}", config_dir.display());
        }
        CaCommand::Export { der, output } => {
            install_crypto_provider();
            let ca = setup_ca(&config_dir)?;
            let pem = ca.ca_cert_pem();
            let data = if der {
                pem_to_der(&pem)?
            } else {
                pem.into_bytes()
            };
            match output {
                Some(path) => fs::write(&path, data)
                    .with_context(|| format!("Failed to write '{}'", path.display()))?,
                None => print(&data)?,
            }
        }
    }
    Ok(())
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader).next();
    match cert {
        Some(Ok(cert)) => Ok(cert.to_vec()),
        _ => bail!("Invalid CA certificate PEM"),
    }
}

fn install_crypto_provider() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

fn setup_ca(config_dir: &Path) -> Result<CertificateAuthority> {
    let ca_cert_file = config_dir.join(CA_CERT_FILENAME);
    let private_key_file = config_dir.join(PRIVATE_KEY_FILENAME);
    init_ca(&ca_cert_file, &private_key_file)
}

fn setup_logger(config_dir: &Path) -> Result<()> {
    let log_level = if cfg!(debug_assertions) {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };
    let crate_name = env!("CARGO_CRATE_NAME");
    let config = ConfigBuilder::new()
        .add_filter_allow(crate_name.to_string())
        .set_time_format_custom(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .set_thread_level(LevelFilter::Off)
        .build();
    let log_path = config_dir.join(format!("{crate_name}.log"));
    let log_file = fs::File::create(log_path)?;
    WriteLogger::init(log_level, config, log_file)?;
    Ok(())
}

/// CA and process log folder: `$PROXYFOR_HOME`, else `~/.proxyfor`.
fn ensure_config_dir() -> Result<PathBuf> {
    let config_dir = match std::env::var_os(HOME_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => dirs::home_dir()
            .ok_or_else(|| anyhow!("No home dir"))?
            .join(".proxyfor"),
    };
    fs::create_dir_all(&config_dir).map_err(|err| {
        anyhow!(
            "Failed to create config dir '{}', {err}",
            config_dir.display()
        )
    })?;
    Ok(config_dir)
}

fn parse_addr(value: &str) -> Option<(IpAddr, u16)> {
    if let Ok(port) = value.parse() {
        Some(("127.0.0.1".parse().unwrap(), port))
    } else if let Ok(ip) = value.parse() {
        Some((ip, 8080))
    } else if let Some((ip, port)) = value.rsplit_once(':') {
        if let (Some(ip), Some(port)) = (ip.parse().ok(), port.parse().ok()) {
            Some((ip, port))
        } else {
            None
        }
    } else {
        None
    }
}

fn sanitize_reverse_proxy_url(url: String) -> String {
    let url = if !url.starts_with("http://") && !url.starts_with("https://") {
        format!("http://{}", url)
    } else {
        url
    };
    if let Some(url) = url.strip_suffix('/') {
        url.to_string()
    } else {
        url
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install CTRL+C signal handler")
    };
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}
