//! Shared Axum-server bootstrap, used by both the plain `serve` CLI command
//! and the Windows service runner (`src/winservice.rs`). Factored out so
//! the two call sites -- one shutting down on Ctrl+C/SIGTERM, the other on
//! a Service Control Manager Stop control -- share one definition of "how
//! the web server actually starts" instead of two copies that can drift
//! apart.

use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::time::Duration;

use crate::db::Db;
use crate::discover::{self, SiteScans};
use crate::poll::{self, PollingConfig};
use crate::update;
use crate::web;

/// Reads `SESSION_SECRET` from the environment, or falls back to a random
/// one-run-only secret (logging a warning) if it's unset or empty. Shared
/// so the CLI `serve` path and the Windows service path warn identically.
pub fn session_secret_or_warn() -> String {
    match std::env::var("SESSION_SECRET") {
        Ok(s) if !s.is_empty() => s,
        _ => {
            tracing::warn!(
                "SESSION_SECRET is not set -- using a random key for this run only, so everyone will be \
                 logged out the next time the server restarts. Set SESSION_SECRET (any long random \
                 string) in your .env for production."
            );
            let mut buf = [0u8; 64];
            for b in buf.iter_mut() {
                *b = rand::random();
            }
            crate::hex_encode(&buf)
        }
    }
}

/// How often the long-running `serve` process re-checks the configured log
/// retention period (and the fixed 10-day deleted-printer grace period) and
/// purges anything older. `poll` also purges both once at the end of every
/// run (see `poll.rs`) -- this is only needed to enforce them on a
/// deployment that runs `serve` but schedules `poll` rarely, or not through
/// this binary at all.
const RETENTION_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

/// How often the scheduler checks whether a scan is due -- and so how
/// quickly a change on the Settings page takes effect.
const SCHEDULE_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How long requests in progress get to finish when stopping.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Builds the router and serves it on `bind_addr` until `shutdown` resolves,
/// then drains in-flight requests and returns.
pub async fn run(db: Arc<Db>, bind_addr: &str, shutdown: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
    spawn_retention_task(db.clone());
    spawn_scheduler_task(db.clone());
    let site_scans = SiteScans::default();
    spawn_site_scan_task(db.clone(), site_scans.clone());
    spawn_update_check_task(db.clone());

    let session_secret = session_secret_or_warn();
    let cookie_key = axum_extra::extract::cookie::Key::derive_from(session_secret.as_bytes());
    let state = web::AppState { db, cookie_key, scanning: Default::default(), site_scans };
    let app = web::build_router(state);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!("printer_monitor listening on {bind_addr}");
    let stopping = Arc::new(tokio::sync::Notify::new());
    let stopping_too = stopping.clone();
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        shutdown.await;
        stopping_too.notify_one();
    });
    tokio::select! {
        result = server.into_future() => result?,
        // An open Logs page is a request that never ends.
        _ = async { stopping.notified().await; tokio::time::sleep(SHUTDOWN_GRACE).await } => {
            tracing::info!("stopping with requests still open");
        }
    }
    Ok(())
}

/// Spawns a background task that purges event logs past the configured
/// retention period, and printers past their 10-day deletion grace period,
/// on a fixed interval for as long as the process lives. Not tied to the
/// shutdown signal -- it's a detached loop that simply stops running when
/// the process exits, same as any other `tokio::spawn` here that doesn't
/// hold a `JoinHandle`.
fn spawn_retention_task(db: Arc<Db>) {
    tokio::spawn(async move {
        loop {
            match db.purge_old_logs().await {
                Ok(0) => {}
                Ok(n) => tracing::info!("purged {n} event log row(s) past the configured retention period"),
                Err(e) => tracing::warn!("failed to purge old event logs: {e}"),
            }
            match db.purge_deleted_printers().await {
                Ok(0) => {}
                Ok(n) => tracing::info!("permanently removed {n} printer(s) past their 10-day deletion grace period"),
                Err(e) => tracing::warn!("failed to purge deleted printers: {e}"),
            }
            tokio::time::sleep(RETENTION_CHECK_INTERVAL).await;
        }
    });
}

/// Scans every enabled printer at the interval set on the Settings page.
/// Scans run one after another in this single task, so one that takes longer
/// than the interval delays the next instead of overlapping it.
fn spawn_scheduler_task(db: Arc<Db>) {
    tokio::spawn(async move {
        loop {
            match db.claim_scheduled_poll().await {
                Ok(false) => {}
                Ok(true) => match poll::run_poll(&db, None, false, PollingConfig::from_env()).await {
                    Ok(s) => tracing::info!("scheduled scan done: {}/{} printer(s) online", s.online, s.polled),
                    Err(e) => tracing::error!("scheduled scan failed: {e}"),
                },
                Err(e) => tracing::warn!("could not check the scan schedule: {e}"),
            }
            tokio::time::sleep(SCHEDULE_CHECK_INTERVAL).await;
        }
    });
}

/// Searches sites' subnets for printers when they're due. Separate from
/// `spawn_scheduler_task`, as a big site takes minutes and mustn't hold up
/// the monitoring of known printers.
fn spawn_site_scan_task(db: Arc<Db>, scans: SiteScans) {
    tokio::spawn(async move {
        loop {
            match db.claim_due_site_scan().await {
                Ok(None) => {}
                Ok(Some(site)) => {
                    if let Err(e) = discover::scan_site(&db, &scans, &site).await {
                        tracing::error!("scan of site '{}' failed: {e}", site.name);
                    }
                }
                Err(e) => tracing::warn!("could not check for due site scans: {e}"),
            }
            tokio::time::sleep(SCHEDULE_CHECK_INTERVAL).await;
        }
    });
}

/// Looks for a new release once a day (see `update::check_if_due`).
fn spawn_update_check_task(db: Arc<Db>) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = update::log_outcome(&db).await {
                tracing::warn!("could not log the last update: {e}");
            }
            if let Err(e) = update::check_if_due(&db).await {
                tracing::warn!("could not check for updates: {e:#}");
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

/// Resolves on Ctrl+C, or on SIGTERM (what `systemctl stop` sends) on Unix.
/// Used by the plain `serve` command. The Windows service runner uses its
/// own shutdown future, wired to the Service Control Manager's Stop control
/// instead -- there's no SIGTERM/Ctrl+C equivalent there.
pub async fn ctrl_c_or_sigterm() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
