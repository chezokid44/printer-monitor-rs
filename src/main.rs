//! CLI entrypoint. Subcommands, mirroring the Django version's
//! `manage.py runserver` / `manage.py poll_printers` / admin-created
//! accounts, plus Windows service registration:
//!
//!   printer_monitor serve [--bind 0.0.0.0:8000]
//!   printer_monitor poll [--printer ID ...] [--concurrency N] [--include-disabled]
//!   printer_monitor create-user --username NAME --role manager|operator|viewer [--password PASS]
//!   printer_monitor update [--check]
//!   printer_monitor service install|uninstall   (Windows only)
//!
//! `create-user` is this version's bootstrap path for the very first
//! account -- there's no public sign-up page and no Django-admin-created
//! superuser to fall back on, so it talks to the database directly rather
//! than going through the web login. After that first Manager account
//! exists, further accounts are normally added from the Users page.
//!
//! `main()` is deliberately a plain, non-async, non-`#[tokio::main]`
//! function. On Windows, `service run` (what the Service Control Manager
//! actually launches after `service install`) has to hand this thread to
//! `windows_service::service_dispatcher` *before* any Tokio runtime exists
//! -- see `src/winservice.rs`'s module doc comment for why. Every other
//! command builds its own Tokio runtime via `run_async` below.

mod crypto;
mod db;
mod details;
mod discover;
mod folders;
mod models;
mod poll;
mod protocols;
mod server;
mod update;
mod web;
mod web_accounts;
mod web_sites;
mod web_updates;

#[cfg(windows)]
mod winservice;

use std::sync::Arc;

use clap::{Parser, Subcommand};

use db::Db;
use models::Role;

/// A tiny hand-rolled `.env` loader (`KEY=VALUE` per line, `#` comments,
/// optional surrounding quotes) -- avoids pulling in a `dotenvy` crate
/// dependency for something this small. Existing environment variables
/// always win over the file, so `FOO=bar cargo run` still overrides
/// whatever `.env` has. Looks relative to the current directory, which is
/// why the Windows installer and the systemd unit both set a working
/// directory next to the `.env` they write.
fn load_dotenv() {
    let Ok(contents) = std::fs::read_to_string(".env") else { return };
    // Windows PowerShell 5.1's `-Encoding utf8` writes a BOM, which would
    // otherwise become part of the first key's name.
    for line in contents.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        let mut value = value.trim();
        if (value.starts_with('"') && value.ends_with('"') && value.len() >= 2)
            || (value.starts_with('\'') && value.ends_with('\'') && value.len() >= 2)
        {
            value = &value[1..value.len() - 1];
        }
        if std::env::var(key).is_err() {
            std::env::set_var(key, value);
        }
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Parser)]
#[command(name = "printer_monitor", version, about = "Printer SNMP/IPP monitor: hand-rolled protocol clients, Axum dashboard.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the web dashboard server, which also scans every printer on the
    /// schedule set on its Settings page.
    Serve {
        /// Overrides the BIND_ADDR environment variable.
        #[arg(long)]
        bind: Option<String>,
    },
    /// Poll printers over SNMP/IPP once and record the results. `serve`
    /// already does this on a schedule; this is for one-off or scripted runs.
    Poll {
        /// Only poll this printer ID (repeatable).
        #[arg(long = "printer")]
        printer_ids: Vec<i64>,
        /// Overrides the configured polling concurrency.
        #[arg(long)]
        concurrency: Option<usize>,
        /// Also poll printers with enabled=false.
        #[arg(long)]
        include_disabled: bool,
    },
    /// Create a user account. Use this to bootstrap the first Manager --
    /// after that, further accounts are normally added from the web UI's
    /// Users page.
    CreateUser {
        #[arg(long)]
        username: String,
        /// "manager", "operator" or "viewer".
        #[arg(long, default_value = "viewer")]
        role: String,
        /// If omitted, you'll be prompted (without echoing to the terminal).
        #[arg(long)]
        password: Option<String>,
    },
    /// Download and install the latest release, then restart the service. For
    /// the .deb package (as root) and the Windows service (as Administrator).
    /// The Settings page runs this too.
    Update {
        /// Only say whether there's a newer version.
        #[arg(long)]
        check: bool,
    },
    /// Manage the Windows Service Control Manager registration. Windows
    /// only -- on Linux, install the provided .deb package instead, which
    /// wires up a systemd service directly.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand, Clone, Copy)]
enum ServiceAction {
    /// Register with the Service Control Manager (run once, as
    /// Administrator). Configures the service to auto-start and to run
    /// `<this exe> service run` as LocalSystem.
    Install,
    /// Stop (if running) and remove the service registration.
    Uninstall,
    /// Internal: the entry point the Service Control Manager actually
    /// launches. Not meant to be run by hand under a normal console --
    /// `service install` configures this automatically.
    Run,
}

fn main() -> anyhow::Result<()> {
    // The Service Control Manager starts services in System32, so `.env`
    // and relative paths need the exe's own directory instead.
    #[cfg(windows)]
    if std::env::args().skip(1).take(2).eq(["service", "run"]) {
        if let Some(dir) = std::env::current_exe()?.parent() {
            std::env::set_current_dir(dir)?;
        }
    }

    // `update` may be run by hand from anywhere, but needs the service's `.env`.
    if std::env::args().nth(1).as_deref() == Some("update") {
        #[cfg(windows)]
        let dir = std::env::current_exe()?.parent().map(|p| p.to_path_buf());
        #[cfg(not(windows))]
        let dir = Some(std::path::PathBuf::from("/etc/printer-monitor"));
        if let Some(dir) = dir.filter(|d| d.join(".env").exists()) {
            std::env::set_current_dir(dir)?;
        }
    }

    load_dotenv();
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();

    let cli = Cli::parse();

    match cli.command {
        #[cfg(windows)]
        Command::Service { action: ServiceAction::Install } => {
            winservice::install()?;
            println!(
                "Service '{}' installed (auto-start, LocalSystem). Start it now with:\n  sc start {}\nor:\n  Start-Service {}",
                winservice::SERVICE_NAME,
                winservice::SERVICE_NAME,
                winservice::SERVICE_NAME,
            );
            return Ok(());
        }
        #[cfg(windows)]
        Command::Service { action: ServiceAction::Uninstall } => {
            winservice::uninstall()?;
            println!("Service '{}' uninstalled.", winservice::SERVICE_NAME);
            return Ok(());
        }
        #[cfg(windows)]
        Command::Service { action: ServiceAction::Run } => {
            // Hands this thread to the Service Control Manager dispatcher.
            // Blocks until the service stops; see winservice.rs for why
            // this happens here, outside of any Tokio runtime.
            return winservice::run_dispatcher();
        }
        #[cfg(not(windows))]
        Command::Service { .. } => {
            anyhow::bail!(
                "`service` is Windows-only. On Linux, install the provided .deb package \
                 (packaging/linux/) instead -- it registers a systemd service."
            );
        }
        // Needs no database, so that it also works when that's the problem.
        Command::Update { check } => tokio::runtime::Runtime::new()?.block_on(update::run(check)),
        other => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_async(other))
        }
    }
}

/// Everything that isn't Windows service (de)registration: all of it needs
/// a Tokio runtime and, except for the shape of the match below, is
/// unchanged from before `service` existed.
async fn run_async(command: Command) -> anyhow::Result<()> {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://printer_monitor.db".to_string());
    let encryption_key = std::env::var("CREDENTIAL_ENCRYPTION_KEY").unwrap_or_default();
    if encryption_key.is_empty() {
        tracing::warn!(
            "CREDENTIAL_ENCRYPTION_KEY is not set -- SNMP credential secrets will be stored in PLAIN TEXT \
             (prefixed 'plain:' so this is visible in the database). Set a 32-byte standard-base64-encoded \
             key in your .env before pointing this at production credentials."
        );
    }
    let db = Arc::new(Db::connect(&database_url, encryption_key).await?);

    match command {
        Command::Serve { bind } => {
            let bind_addr = bind.or_else(|| std::env::var("BIND_ADDR").ok()).unwrap_or_else(|| "0.0.0.0:8000".to_string());
            server::run(db.clone(), &bind_addr, server::ctrl_c_or_sigterm()).await?;
        }

        Command::Poll { printer_ids, concurrency, include_disabled } => {
            let mut cfg = poll::PollingConfig::from_env();
            if let Some(c) = concurrency {
                cfg.concurrency = c;
            }
            let only_ids = if printer_ids.is_empty() { None } else { Some(printer_ids.as_slice()) };

            println!("Polling printers (concurrency={})...", cfg.concurrency);
            let summary = poll::run_poll(&db, only_ids, include_disabled, cfg).await?;
            if summary.polled == 0 {
                println!("No printers matched -- nothing to poll.");
            } else {
                println!("Done: {}/{} printer(s) online.", summary.online, summary.polled);
            }
        }

        Command::CreateUser { username, role, password } => {
            let role = Role::from_str_opt(&role).ok_or_else(|| anyhow::anyhow!("--role must be 'manager', 'operator' or 'viewer'"))?;
            let password = match password {
                Some(p) => p,
                None => rpassword::prompt_password("Password: ")?,
            };
            if password.len() < 8 {
                anyhow::bail!("password must be at least 8 characters");
            }
            let hash = crypto::hash_password(&password).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let id = db.create_user(&username, &hash, role).await?;
            println!("Created user #{id}: {username} ({})", role.as_str());
        }

        // Install/Uninstall/Run are intercepted in main() before run_async
        // is ever called, on every platform (a non-Windows build bails out
        // on `Service` in main() directly). Reaching here would be a bug.
        Command::Service { .. } | Command::Update { .. } => unreachable!("handled in main() before run_async"),
    }

    Ok(())
}
