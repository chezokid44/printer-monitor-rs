//! Windows Service Control Manager integration (Windows-only, `#[cfg(windows)]`
//! in `main.rs`). Lets `printer_monitor.exe service install` register itself
//! as a normal Windows service directly -- no third-party service-wrapper
//! tool (NSSM, WinSW, ...) needed -- at the cost of this one OS-specific
//! module built on the general-purpose `windows-service` crate (not an
//! SNMP/IPP wrapper -- see README's hand-rolled-vs-not table, same
//! reasoning as the rest of this project).
//!
//! Note: this works under Wine, but has not been run on real Windows.
//!
//! Three pieces:
//!   - [`install`]/[`uninstall`]: talk to the Service Control Manager
//!     directly to register/remove the service, configured to launch
//!     `<this exe> service run` as LocalSystem. Run once, as Administrator,
//!     via `service install` / `service uninstall`.
//!   - [`run_dispatcher`]: what the SCM actually launches. Hands control to
//!     `windows_service::service_dispatcher`, which **blocks the calling
//!     thread** for the service's whole lifetime and invokes
//!     [`service_main`] whenever the SCM starts it. This is why `main.rs`
//!     does *not* wrap `main` in `#[tokio::main]` -- the dispatcher must be
//!     called from a plain, non-async thread before any Tokio runtime
//!     exists, so `service_main` can build its own runtime afterwards.
//!   - [`service_main`] (via [`run_service`]): the real service body. Builds
//!     a fresh Tokio runtime, registers a control handler that turns a
//!     Stop/Shutdown control into a graceful-shutdown signal for
//!     [`crate::server::run`], and reports StartPending -> Running ->
//!     StopPending -> Stopped to the SCM as it goes.

use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "PrinterMonitor";
const DISPLAY_NAME: &str = "Printer Monitor";
const DESCRIPTION: &str = "Polls printers over SNMP/IPP and serves the fleet dashboard.";

/// Registers the service with the Service Control Manager, pointed at
/// `<this exe> service run`, auto-starting as LocalSystem.
pub fn install() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| anyhow::anyhow!("opening the Service Control Manager failed (are you running as Administrator?): {e}"))?;

    let exe_path = std::env::current_exe()?;
    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("service"), OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager
        .create_service(&service_info, ServiceAccess::CHANGE_CONFIG)
        .map_err(|e| anyhow::anyhow!("creating the service failed: {e}"))?;
    // Best-effort -- a missing description isn't worth failing the install over.
    let _ = service.set_description(DESCRIPTION);
    Ok(())
}

/// Stops (if running) and removes the service registration.
pub fn uninstall() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| anyhow::anyhow!("opening the Service Control Manager failed (are you running as Administrator?): {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)
        .map_err(|e| anyhow::anyhow!("opening the service failed (is it installed?): {e}"))?;

    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
        }
    }
    service.delete().map_err(|e| anyhow::anyhow!("deleting the service failed: {e}"))?;
    Ok(())
}

fn open(access: ServiceAccess) -> anyhow::Result<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service(SERVICE_NAME, access))
        .map_err(|e| anyhow::anyhow!("opening the service failed (is it installed, and are you running as Administrator?): {e}"))
}

/// Whether the service exists and this process may stop and start it.
pub fn check_access() -> anyhow::Result<()> {
    open(ServiceAccess::STOP | ServiceAccess::START).map(|_| ())
}

pub fn start() -> anyhow::Result<()> {
    let service = open(ServiceAccess::START)?;
    service.start::<&str>(&[]).map_err(|e| anyhow::anyhow!("starting the service failed: {e}"))
}

pub async fn stop_and_wait() -> anyhow::Result<()> {
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    for attempt in 0..120 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if attempt == 0 {
            // May already be stopping; the state is what counts.
            let _ = service.stop();
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the service didn't stop")
}

define_windows_service!(ffi_service_main, service_main);

/// What the SCM actually launches via `service run`. Blocks the calling
/// thread for the lifetime of the service -- call this from `main()`
/// *before* any Tokio runtime is started.
pub fn run_dispatcher() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| anyhow::anyhow!("service dispatcher failed: {e}"))
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        log_to_file(&format!("service exited with error: {e:?}"));
    }
}

/// Last-resort logging for failures that happen under the SCM, which has no
/// console for `tracing`'s normal stderr output to go to. Writes next to
/// the executable so it's easy to find without any extra configuration.
fn log_to_file(msg: &str) {
    let dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())).unwrap_or_else(|| std::path::PathBuf::from("."));
    let path = dir.join("service.log");
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{} {msg}", chrono::Utc::now().to_rfc3339());
    }
}

fn run_service() -> anyhow::Result<()> {
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let shutdown_notify_for_handler = shutdown_notify.clone();

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // notify_one (not notify_waiters) stores a permit, so a Stop that
            // arrives before the server starts waiting isn't lost.
            shutdown_notify_for_handler.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| anyhow::anyhow!("failed to register service control handler: {e}"))?;

    let report = |state: ServiceState, accept: ServiceControlAccept, checkpoint: u32| {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };

    report(ServiceState::StartPending, ServiceControlAccept::empty(), 1);

    // `crate::load_dotenv()` already ran once in `main()`, before the CLI
    // dispatched to us, so DATABASE_URL/CREDENTIAL_ENCRYPTION_KEY/BIND_ADDR
    // (set either by a real environment variable or by `.env` next to the
    // exe) are already in the process environment by this point.
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://printer_monitor.db".to_string());
    let encryption_key = std::env::var("CREDENTIAL_ENCRYPTION_KEY").unwrap_or_default();
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8000".to_string());

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            report(ServiceState::Stopped, ServiceControlAccept::empty(), 0);
            return Err(e.into());
        }
    };

    let result = rt.block_on(async move {
        let db = Arc::new(crate::db::Db::connect(&database_url, encryption_key).await?);
        report(ServiceState::Running, ServiceControlAccept::STOP, 0);
        let shutdown = async move { shutdown_notify.notified().await };
        crate::server::run(db, &bind_addr, shutdown).await
    });

    report(ServiceState::StopPending, ServiceControlAccept::empty(), 1);
    if let Err(e) = &result {
        log_to_file(&format!("server exited with error: {e:?}"));
    }
    report(ServiceState::Stopped, ServiceControlAccept::empty(), 0);

    result
}
