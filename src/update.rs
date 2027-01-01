//! Finding and installing new releases.
//!
//! `printer_monitor update` does the whole job: it asks GitHub for the latest
//! release, downloads it, checks it against the release's SHA256SUMS.txt,
//! installs it, restarts the service, and puts the old program back if the
//! new one doesn't answer. It needs full rights, so the web app only ever
//! starts it, and passes it nothing:
//!
//! - **Linux (.deb):** the web app can't touch its own program or become root.
//!   It writes a file that printer-monitor-update.path watches, and systemd
//!   runs the update as root. Someone who took over the web app could at most
//!   cause an update to the latest official release.
//! - **Windows:** the service already runs as LocalSystem, and starts the
//!   command as a separate process that outlives it.
//!
//! The checksums come from the same place as the files, so they catch damaged
//! downloads, not a malicious release: that rests on HTTPS and on who can
//! publish releases on the GitHub repository.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::{Db, DbError};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPOSITORY: &str = "chezokid44/printer-monitor-rs";
/// Where the repository's releases are looked up. Only changeable when
/// building, for testing: whoever controls this address controls the server.
const API: &str = match option_env!("PRINTER_MONITOR_UPDATE_API") {
    Some(url) => url,
    None => "https://api.github.com",
};

const CHECKSUMS: &str = "SHA256SUMS.txt";
const MAX_DOWNLOAD: usize = 200 * 1024 * 1024;
const CHECK_EVERY: chrono::Duration = chrono::Duration::hours(24);

const ENABLED_KEY: &str = "update_check_enabled";
const CHECKED_KEY: &str = "update_checked_at";
const LATEST_KEY: &str = "update_latest_version";
const LOGGED_KEY: &str = "update_logged";

// Set by the .deb: see packaging/linux.
#[cfg(unix)]
const DEB_PROGRAM: &str = "/opt/printer-monitor/bin/printer_monitor";
#[cfg(unix)]
const DEB_PATH_UNIT: &str = "/lib/systemd/system/printer-monitor-update.path";
#[cfg(unix)]
const DEB_REQUEST: &str = "/var/lib/printer-monitor/update-request";
#[cfg(unix)]
const DEB_STATUS_DIR: &str = "/run/printer-monitor-update";

// ---------------------------------------------------------------------
// Looking for a new version
// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

fn parse_version(text: &str) -> Option<[u64; 3]> {
    let parts: Vec<u64> = text.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// Whether `version` is newer than this program.
pub fn is_newer(version: &str) -> bool {
    newer_than(version, CURRENT_VERSION)
}

fn newer_than(version: &str, current: &str) -> bool {
    matches!((parse_version(version), parse_version(current)), (Some(v), Some(c)) if v > c)
}

pub fn release_url(version: &str) -> String {
    format!("https://github.com/{REPOSITORY}/releases/tag/v{version}")
}

fn http_client() -> anyhow::Result<reqwest::Client> {
    let mut client = reqwest::Client::builder()
        .user_agent(concat!("printer-monitor/", env!("CARGO_PKG_VERSION")))
        .https_only(API.starts_with("https:"))
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .no_proxy();
    // Not HTTPS_PROXY: that would also apply to connections to printers.
    match std::env::var("UPDATE_PROXY") {
        Ok(url) if !url.is_empty() => {
            client = client.proxy(reqwest::Proxy::all(&url).context("UPDATE_PROXY isn't a valid proxy address")?)
        }
        _ => {}
    }
    Ok(client.build()?)
}

async fn download(client: &reqwest::Client, url: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
    let mut response = client.get(url).send().await.map_err(describe)?;
    let status = response.status();
    if !status.is_success() {
        bail!("GitHub answered {status}");
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        if data.len() + chunk.len() > limit {
            bail!("the download is larger than expected");
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// reqwest's own message leaves out the actual reason.
fn describe(e: reqwest::Error) -> anyhow::Error {
    let mut reason: &dyn std::error::Error = &e;
    while let Some(source) = reason.source() {
        reason = source;
    }
    anyhow::anyhow!("could not reach GitHub: {reason}")
}

async fn latest_release(client: &reqwest::Client) -> anyhow::Result<(String, Release)> {
    // Leaves out drafts and pre-releases.
    let data = download(client, &format!("{API}/repos/{REPOSITORY}/releases/latest"), 4 * 1024 * 1024).await?;
    let release: Release = serde_json::from_slice(&data).context("could not read GitHub's answer")?;
    let version = release.tag_name.trim_start_matches('v').to_string();
    if parse_version(&version).is_none() {
        bail!("the latest release has an unexpected version: {}", release.tag_name);
    }
    Ok((version, release))
}

/// Looks up the latest version and remembers it for the web pages.
pub async fn check(db: &Db) -> anyhow::Result<String> {
    let (version, _) = latest_release(&http_client()?).await?;
    db.set_setting(LATEST_KEY, &version).await?;
    db.set_setting(CHECKED_KEY, &Utc::now().to_rfc3339()).await?;
    Ok(version)
}

pub async fn checks_enabled(db: &Db) -> Result<bool, DbError> {
    Ok(db.get_setting(ENABLED_KEY).await?.as_deref() != Some("0"))
}

pub async fn set_checks_enabled(db: &Db, enabled: bool) -> Result<(), DbError> {
    db.set_setting(ENABLED_KEY, if enabled { "1" } else { "0" }).await
}

pub async fn last_checked(db: &Db) -> Result<Option<DateTime<Utc>>, DbError> {
    Ok(db.get_setting(CHECKED_KEY).await?.and_then(|t| DateTime::parse_from_rfc3339(&t).ok()).map(|t| t.with_timezone(&Utc)))
}

/// The newer version found by the last check, if any.
pub async fn available(db: &Db) -> Result<Option<String>, DbError> {
    Ok(db.get_setting(LATEST_KEY).await?.filter(|v| is_newer(v)))
}

/// Checks once a day, unless turned off. Retries hourly while that fails.
pub async fn check_if_due(db: &Db) -> anyhow::Result<()> {
    let now = Utc::now();
    let due = last_checked(db).await?.map_or(true, |last| last > now || now - last >= CHECK_EVERY);
    if due && checks_enabled(db).await? {
        check(db).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Progress, reported by the update command in a file
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub message: String,
    pub started: DateTime<Utc>,
    pub changed: DateTime<Utc>,
}

/// How this copy was installed, which decides whether it can update itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    Deb,
    WindowsService,
    Other,
}

/// For the web app.
pub fn install_kind() -> Install {
    #[cfg(unix)]
    if std::env::current_exe().is_ok_and(|p| p == Path::new(DEB_PROGRAM)) && Path::new(DEB_PATH_UNIT).exists() {
        return Install::Deb;
    }
    #[cfg(windows)]
    if std::env::args().skip(1).take(2).eq(["service", "run"]) {
        return Install::WindowsService;
    }
    Install::Other
}

/// Only full administrators may write here: the update runs with full rights,
/// and must not be tricked into writing somewhere else.
fn status_dir() -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    return Ok(PathBuf::from(DEB_STATUS_DIR));
    #[cfg(not(unix))]
    Ok(std::env::current_exe()?.parent().context("the program has no folder")?.to_path_buf())
}

pub fn status() -> Option<Status> {
    let mut status: Status = serde_json::from_slice(&std::fs::read(status_dir().ok()?.join("update-status.json")).ok()?).ok()?;
    if status.state == State::Running && Utc::now() - status.changed > chrono::Duration::minutes(15) {
        status.state = State::Failed;
        status.message = "The update stopped unexpectedly.".to_string();
    }
    Some(status)
}

struct Progress {
    dir: PathBuf,
    started: DateTime<Utc>,
}

impl Progress {
    fn report(&self, state: State, message: &str) {
        println!("{message}");
        let status = Status { state, message: message.to_string(), started: self.started, changed: Utc::now() };
        let write = || -> anyhow::Result<()> {
            let new = self.dir.join("update-status.new");
            std::fs::write(&new, serde_json::to_vec(&status)?)?;
            std::fs::rename(new, self.dir.join("update-status.json"))?;
            Ok(())
        };
        if let Err(e) = write() {
            eprintln!("could not write the update status: {e}");
        }
    }

    fn step(&self, message: &str) {
        self.report(State::Running, message);
    }
}

/// Puts the result of a finished update in the logs, once.
pub async fn log_outcome(db: &Db) -> Result<(), DbError> {
    let Some(status) = status().filter(|s| s.state != State::Running) else { return Ok(()) };
    let id = status.started.to_rfc3339();
    if db.get_setting(LOGGED_KEY).await?.as_deref() != Some(&id) {
        db.set_setting(LOGGED_KEY, &id).await?;
        crate::web::log_admin_action(db, None, status.message).await;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Starting an update from the web app
// ---------------------------------------------------------------------

/// Starts the update command, and returns once it's running.
pub async fn start() -> anyhow::Result<()> {
    if status().is_some_and(|s| s.state == State::Running) {
        return Ok(());
    }
    let asked = Utc::now();
    match install_kind() {
        #[cfg(unix)]
        Install::Deb => std::fs::write(DEB_REQUEST, asked.to_rfc3339()).context("could not ask for the update")?,
        #[cfg(windows)]
        Install::WindowsService => {
            use std::os::windows::process::CommandExt;
            use std::process::Stdio;
            const DETACHED_PROCESS: u32 = 0x8;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
            std::process::Command::new(std::env::current_exe()?)
                .arg("update")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
                .spawn()
                .context("could not start the update")?;
        }
        _ => bail!("this installation can't update itself"),
    }
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if status().is_some_and(|s| s.started >= asked) {
            return Ok(());
        }
    }
    if cfg!(unix) {
        bail!("the updater didn't start. On the server, run: systemctl status printer-monitor-update.path printer-monitor-update.service");
    }
    bail!("the updater didn't start")
}

// ---------------------------------------------------------------------
// The update command
// ---------------------------------------------------------------------

/// `printer_monitor update`.
pub async fn run(check_only: bool) -> anyhow::Result<()> {
    if check_only {
        let (latest, _) = latest_release(&http_client()?).await?;
        if is_newer(&latest) {
            println!("Version {latest} is available (this is {CURRENT_VERSION}): {}", release_url(&latest));
        } else {
            println!("This is the latest version ({CURRENT_VERSION}).");
        }
        return Ok(());
    }

    platform::check_rights()?;
    let dir = status_dir()?;
    std::fs::create_dir_all(&dir)?;
    let progress = Progress { dir, started: Utc::now() };
    let result = install_latest(&progress).await;
    match &result {
        Ok(message) => progress.report(State::Done, message),
        Err(e) => progress.report(State::Failed, &format!("The update failed: {e:#}.")),
    }
    result.map(|_| ())
}

async fn install_latest(progress: &Progress) -> anyhow::Result<String> {
    progress.step("Looking for the latest version");
    let client = http_client()?;
    let (version, release) = latest_release(&client).await?;
    if !is_newer(&version) {
        return Ok(format!("Already on the latest version ({CURRENT_VERSION})"));
    }

    progress.step(&format!("Downloading version {version}"));
    let name = format!("printer-monitor-{version}-{}-x86_64.zip", if cfg!(windows) { "windows" } else { "linux" });
    let find = |name: &str| -> anyhow::Result<&str> {
        let asset = release.assets.iter().find(|a| a.name == name);
        Ok(&asset.with_context(|| format!("the release has no {name}"))?.browser_download_url)
    };
    let checksums = download(&client, find(CHECKSUMS)?, 64 * 1024).await?;
    let zip = download(&client, find(&name)?, MAX_DOWNLOAD).await?;
    verify(&zip, &name, &String::from_utf8_lossy(&checksums))?;
    let package = extract(&zip, if cfg!(windows) { "/printer_monitor.exe" } else { "_amd64.deb" })?;

    platform::install(progress, &version, &package).await?;
    Ok(format!("Updated from version {CURRENT_VERSION} to {version}"))
}

fn verify(data: &[u8], name: &str, checksums: &str) -> anyhow::Result<()> {
    let expected = checksums
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(_, file)| file.trim().trim_start_matches('*') == name)
        .map(|(sum, _)| sum)
        .with_context(|| format!("{CHECKSUMS} doesn't list {name}"))?;
    if !crate::hex_encode(&Sha256::digest(data)).eq_ignore_ascii_case(expected) {
        bail!("{name} doesn't match its checksum, so it wasn't installed");
    }
    Ok(())
}

/// The one file in the zip whose path ends with `suffix`.
fn extract(zip: &[u8], suffix: &str) -> anyhow::Result<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip)).context("could not open the download")?;
    let name = archive.file_names().find(|n| n.ends_with(suffix)).map(str::to_string);
    let name = name.with_context(|| format!("the download has no file ending in {suffix}"))?;
    let mut data = Vec::new();
    archive.by_name(&name)?.take(MAX_DOWNLOAD as u64).read_to_end(&mut data).context("could not unpack the download")?;
    Ok(data)
}

/// The login page's address on this machine.
fn local_url() -> String {
    let address = std::env::var("BIND_ADDR").ok().filter(|a| !a.is_empty()).unwrap_or_else(|| "0.0.0.0:8000".to_string());
    let address = match address.parse::<std::net::SocketAddr>() {
        Ok(a) if a.ip().is_unspecified() && a.is_ipv4() => format!("127.0.0.1:{}", a.port()),
        Ok(a) if a.ip().is_unspecified() => format!("[::1]:{}", a.port()),
        _ => address,
    };
    format!("http://{address}/login")
}

/// Waits for the restarted web app to answer.
async fn wait_until_up() -> anyhow::Result<()> {
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build()?;
    for _ in 0..60 {
        if client.get(local_url()).send().await.is_ok_and(|r| r.status().is_success()) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("the new version didn't start within a minute")
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::process::Stdio;
    use tokio::process::Command;

    const SERVICE: &str = "printer-monitor.service";

    pub fn check_rights() -> anyhow::Result<()> {
        if !Path::new(DEB_PROGRAM).exists() {
            bail!("only an installation from the .deb package can update itself. Download the new version from https://github.com/{REPOSITORY}/releases");
        }
        // Not asking for the user id directly saves a dependency.
        let root = std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0")));
        if !root {
            bail!("this needs root: run it with sudo");
        }
        Ok(())
    }

    /// Runs a program, giving the end of its output if it fails.
    async fn command(program: &str, args: &[&str]) -> anyhow::Result<String> {
        let output = Command::new(program)
            .args(args)
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("NEEDRESTART_SUSPEND", "1")
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null())
            .output()
            .await
            .with_context(|| format!("could not run {program}"))?;
        if !output.status.success() {
            let text = [output.stdout, output.stderr].concat();
            let text = String::from_utf8_lossy(&text);
            let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            bail!("{program} failed: {}", lines[lines.len().saturating_sub(3)..].join(" / "));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    pub async fn install(progress: &Progress, version: &str, package: &[u8]) -> anyhow::Result<()> {
        let deb = progress.dir.join("update.deb");
        std::fs::write(&deb, package)?;
        let result = install_deb(progress, version, &deb.to_string_lossy()).await;
        let _ = std::fs::remove_file(&deb);
        result
    }

    async fn install_deb(progress: &Progress, version: &str, deb: &str) -> anyhow::Result<()> {
        for (field, expected) in [("Package", "printer-monitor"), ("Version", version)] {
            let found = command("dpkg-deb", &["-f", deb, field]).await?;
            if found != expected {
                bail!("the package's {field} is {found} instead of {expected}");
            }
        }
        let backup = format!("{DEB_PROGRAM}.old");
        std::fs::copy(DEB_PROGRAM, &backup).context("could not keep a copy of the current version")?;

        progress.step(&format!("Installing version {version}"));
        // apt checks dependencies before it changes anything. The package's
        // own scripts stop and start the service.
        let options = [
            "-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
        ];
        let result = match command("apt-get", &[&["install", "-y", "--reinstall"], &options[..], &[deb]].concat()).await {
            Ok(_) => {
                progress.step("Waiting for the new version to start");
                wait_until_up().await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            progress.step("Going back to the previous version");
            std::fs::rename(&backup, DEB_PROGRAM).context("could not put the previous version back")?;
            command("systemctl", &["restart", SERVICE]).await?;
            return Err(e.context(format!("version {version} could not be installed, so {CURRENT_VERSION} was put back")));
        }
        let _ = std::fs::remove_file(&backup);
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::winservice;

    pub fn check_rights() -> anyhow::Result<()> {
        winservice::check_access()
    }

    pub async fn install(progress: &Progress, version: &str, package: &[u8]) -> anyhow::Result<()> {
        // Windows won't overwrite or delete a running program, but it can be
        // renamed. This process is itself running from `program`.
        let program = progress.dir.join("printer_monitor.exe");
        let new = progress.dir.join("printer_monitor.new.exe");
        let old = progress.dir.join("printer_monitor.old.exe");
        std::fs::write(&new, package).context("could not save the new version")?;
        let output = tokio::process::Command::new(&new).arg("--version").output().await.context("the new version doesn't run")?;
        if String::from_utf8_lossy(&output.stdout).trim() != format!("printer_monitor {version}") {
            bail!("the new version doesn't run, or isn't version {version}");
        }
        if old.exists() {
            std::fs::remove_file(&old).context("could not remove the copy kept by the last update")?;
        }

        progress.step(&format!("Installing version {version}"));
        let result = match winservice::stop_and_wait().await {
            Ok(()) => swap(&program, &new, &old),
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            let _ = winservice::start();
            return Err(e);
        }
        progress.step("Waiting for the new version to start");
        let result = match winservice::start() {
            Ok(()) => wait_until_up().await,
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            progress.step("Going back to the previous version");
            let _ = winservice::stop_and_wait().await;
            swap(&program, &old, &new).context("could not put the previous version back")?;
            winservice::start()?;
            return Err(e.context(format!("version {version} could not be installed, so {CURRENT_VERSION} was put back")));
        }
        Ok(())
    }

    /// Renames `program` to `aside`, and `replacement` to `program`.
    fn swap(program: &Path, replacement: &Path, aside: &Path) -> anyhow::Result<()> {
        std::fs::rename(program, aside).context("could not replace the program")?;
        if let Err(e) = std::fs::rename(replacement, program) {
            let _ = std::fs::rename(aside, program);
            return Err(e).context("could not replace the program");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(newer_than("0.3.10", "0.3.9"));
        assert!(newer_than("1.0.0", "0.9.9"));
        for same_or_older in ["0.3.9", "0.3.8", "0.2.10"] {
            assert!(!newer_than(same_or_older, "0.3.9"), "{same_or_older}");
        }
        for odd in ["", "0.4", "0.4.0-beta", "0.4.0.1", "x.y.z"] {
            assert!(!newer_than(odd, "0.3.9"), "{odd}");
        }
    }

    #[test]
    fn only_a_matching_listed_file_is_accepted() {
        let sum = crate::hex_encode(&Sha256::digest(b"data"));
        let list = format!("{}  other.zip\n{sum}  a.zip\r\n", "0".repeat(64));
        assert!(verify(b"data", "a.zip", &list).is_ok());
        assert!(verify(b"changed", "a.zip", &list).is_err());
        assert!(verify(b"data", "other.zip", &list).is_err());
        assert!(verify(b"data", "b.zip", &list).is_err());
        assert!(verify(b"data", "a.zip", "").is_err());
    }
}
