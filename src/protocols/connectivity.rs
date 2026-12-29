//! Connectivity check used before attempting SNMP/IPP: try the printer's
//! web panel first (most printers serve a status page on port 80/443), and
//! only fall back to ICMP ping if that fails. This mirrors how a person
//! would check "is this printer even on the network" by hand, and avoids
//! wasting an SNMP timeout (2-3s) on printers that are simply switched off.
//! Direct port of `monitor/protocols/connectivity.py`.
//!
//! `reqwest` for HTTP(S) (TLS verification disabled -- printer web panels
//! almost always serve a self-signed certificate on a private management
//! network, same rationale as the Python version) and the system `ping`
//! binary via `tokio::process::Command` for ICMP: there is no portable
//! raw-socket ping without elevated privileges, so shelling out to `ping`
//! is the normal, portable approach in Rust too.

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectivityMethod {
    WebPanel,
    Ping,
    None,
}

impl ConnectivityMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectivityMethod::WebPanel => "web_panel",
            ConnectivityMethod::Ping => "ping",
            ConnectivityMethod::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectivityResult {
    pub online: bool,
    pub method: ConnectivityMethod,
    pub detail: String,
}

/// Pure, dependency-free helper: builds the `ping` CLI arguments for the
/// current platform. Split out so it can be verified without pulling in
/// `tokio`/`reqwest` -- see the crate README on this project's
/// dependency-free verification approach.
fn ping_args(host: &str, timeout: Duration) -> Vec<String> {
    if cfg!(target_os = "windows") {
        vec!["-n".to_string(), "1".to_string(), "-w".to_string(), timeout.as_millis().to_string(), host.to_string()]
    } else {
        let timeout_s = timeout.as_secs_f64().round().max(1.0) as u64;
        vec!["-c".to_string(), "1".to_string(), "-W".to_string(), timeout_s.to_string(), host.to_string()]
    }
}

/// Pure helper: the summary line `ping` prints is its last non-empty output
/// line ("1 packets transmitted, 1 received, 0% packet loss, ..." on
/// Linux/macOS, "Lost = 0 (0% loss)" on Windows) -- matches the Python
/// version's `output[-1] if output else ""`.
fn last_summary_line(output: &[u8]) -> String {
    String::from_utf8_lossy(output).trim().lines().last().unwrap_or("").to_string()
}

/// GETs `url`, following redirects (reqwest's default client follows up to
/// 10, same as `urllib`'s default), with TLS verification disabled. Only a
/// final HTTP 200 counts as online.
pub async fn check_web_panel(url: &str, timeout: Duration) -> (bool, String) {
    let client = match reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(true)
        .user_agent("printer-monitor/1.0")
        .build()
    {
        Ok(c) => c,
        Err(e) => return (false, format!("unreachable: {e}")),
    };

    match client.get(url).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let final_url = resp.url().to_string();
            if status == 200 {
                (true, format!("HTTP 200 from {final_url}"))
            } else {
                (false, format!("HTTP {status} from {final_url} (only 200 counts as online)"))
            }
        }
        Err(e) if e.is_timeout() => (false, "unreachable: timed out".to_string()),
        Err(e) => (false, format!("unreachable: {e}")),
    }
}

pub async fn ping(host: &str, timeout: Duration) -> (bool, String) {
    let args = ping_args(host, timeout);
    let wait_for = timeout + Duration::from_secs(2);

    let run = tokio::process::Command::new("ping")
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();

    match tokio::time::timeout(wait_for, run).await {
        Ok(Ok(output)) => {
            let mut combined = output.stdout;
            combined.extend_from_slice(&output.stderr);
            let summary = last_summary_line(&combined);
            if output.status.success() {
                (true, format!("ping ok: {summary}"))
            } else {
                let code = output.status.code().unwrap_or(-1);
                (false, format!("ping failed (exit {code}): {summary}"))
            }
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            (false, format!("'ping' command not found (ping {})", args.join(" ")))
        }
        Ok(Err(e)) => (false, format!("ping error: {e}")),
        Err(_) => (false, "ping timed out".to_string()),
    }
}

/// Web panel first; ping as a fallback. Returns as soon as one succeeds.
pub async fn check_connectivity(
    web_panel_url: &str,
    ip_address: &str,
    web_timeout: Duration,
    ping_timeout: Duration,
) -> ConnectivityResult {
    let (web_ok, web_detail) = check_web_panel(web_panel_url, web_timeout).await;
    if web_ok {
        return ConnectivityResult { online: true, method: ConnectivityMethod::WebPanel, detail: web_detail };
    }

    let (ping_ok, ping_detail) = ping(ip_address, ping_timeout).await;
    if ping_ok {
        return ConnectivityResult {
            online: true,
            method: ConnectivityMethod::Ping,
            detail: format!("web panel failed ({web_detail}); {ping_detail}"),
        };
    }

    ConnectivityResult {
        online: false,
        method: ConnectivityMethod::None,
        detail: format!("web panel: {web_detail}; ping: {ping_detail}"),
    }
}
