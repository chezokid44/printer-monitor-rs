//! Finds printers on a site's subnets. Every address is asked over IPP
//! first, and over SNMP only if no printer answered there. Nothing is pinged.
//!
//! As in poll.rs, network work happens in concurrent tasks and every
//! database write on the calling one.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;

use crate::db::{Db, DbError};
use crate::details::{self, PrinterDetails};
use crate::models::{LogLevel, LogSource, NewLogEntry, Site, SnmpCredentialProfile};
use crate::poll::{profiles_to_try, snmp_credentials};
use crate::protocols::ipp::{self, IppClient, IppError};
use crate::protocols::oids;
use crate::protocols::snmp::SnmpClient;

/// Per site; a full scan of this many takes a few minutes.
pub const MAX_ADDRESSES: usize = 4096;
const CONCURRENCY: usize = 64;
/// The gap between addresses for sites set to scan slowly.
const SLOW_INTERVAL: Duration = Duration::from_secs(1);
const IPP_PORT: u16 = 631;
const SNMP_PORT: u16 = 161;
/// The paths printers use. A print server's own queues live elsewhere, so
/// they aren't mistaken for printers.
const IPP_PATHS: [&str; 4] = ["/ipp/print", "/ipp/printer", "/ipp", "/"];
/// Short, as most addresses have nothing on them.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const IPP_TIMEOUT: Duration = Duration::from_secs(4);
/// How soon a running scan notices that it's been switched off.
const STOP_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Scans in progress in this process: site id -> (addresses done, total).
pub type SiteScans = Arc<Mutex<HashMap<i64, (usize, usize)>>>;

#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub ip: Ipv4Addr,
    /// `None` if it only answered SNMP.
    pub ipp: Option<IppEndpoint>,
    pub model: String,
    pub serial: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IppEndpoint {
    pub path: String,
    pub use_tls: bool,
}

/// Parses subnets such as `192.168.1.0/24`, separated by commas, spaces or
/// new lines, into the addresses to scan. Private ranges only: a typo
/// mustn't send probes and an SNMP community to strangers on the internet.
pub fn parse_subnets(text: &str) -> Result<BTreeSet<Ipv4Addr>, String> {
    let mut out = BTreeSet::new();
    for item in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        let bad = || format!("'{item}' is not a subnet. Use the form 192.168.1.0/24.");
        let (address, prefix) = item.split_once('/').unwrap_or((item, "32"));
        let address: Ipv4Addr = address.parse().map_err(|_| bad())?;
        let prefix: u32 = prefix.parse().ok().filter(|p| *p <= 32).ok_or_else(bad)?;
        let host_mask = u32::MAX.checked_shr(prefix).unwrap_or(0);
        if host_mask as usize >= MAX_ADDRESSES {
            return Err(format!("'{item}' is too big: a site can have up to {MAX_ADDRESSES} addresses (a /20). Split it into several sites."));
        }
        let first = u32::from(address) & !host_mask;
        let last = first | host_mask;
        if !is_private(first) || !is_private(last) {
            return Err(format!("'{item}' is not a private network range, so it can't be scanned."));
        }
        // Leave out the network and broadcast addresses.
        let range = if prefix <= 30 { first + 1..=last - 1 } else { first..=last };
        out.extend(range.map(Ipv4Addr::from));
    }
    if out.is_empty() {
        return Err("Enter at least one subnet, such as 192.168.1.0/24.".to_string());
    }
    if out.len() > MAX_ADDRESSES {
        return Err(format!("That's {} addresses; a site can have up to {MAX_ADDRESSES}. Split it into several sites.", out.len()));
    }
    Ok(out)
}

fn is_private(address: u32) -> bool {
    let a = Ipv4Addr::from(address);
    // 100.64.0.0/10 is shared address space, used inside some networks.
    a.is_private() || a.is_loopback() || a.is_link_local() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
}

/// Asks one address over IPP, then SNMP.
async fn probe(ip: Ipv4Addr, profiles: Arc<Vec<SnmpCredentialProfile>>) -> Option<Found> {
    if let Some(found) = probe_ipp(ip).await {
        return Some(found);
    }
    for profile in profiles.iter() {
        if let Some(found) = probe_snmp(ip, profile).await {
            return Some(found);
        }
    }
    None
}

async fn probe_ipp(ip: Ipv4Addr) -> Option<Found> {
    let connect = tokio::net::TcpStream::connect((ip, IPP_PORT));
    drop(tokio::time::timeout(PROBE_TIMEOUT, connect).await.ok()?.ok()?);
    for use_tls in [false, true] {
        for path in IPP_PATHS {
            let client = IppClient { host: ip.to_string(), port: IPP_PORT, path: path.to_string(), use_tls, timeout: IPP_TIMEOUT };
            match client.get_printer_attributes_flat(None).await {
                Ok(mut attrs) if attrs.contains_key("printer-state") || attrs.contains_key("printer-make-and-model") => {
                    let extra = client.get_printer_attributes_flat(Some(ipp::DETAIL_ATTRIBUTES)).await.unwrap_or_default();
                    for (name, value) in extra {
                        attrs.entry(name).or_insert(value);
                    }
                    let ipp = Some(IppEndpoint { path: path.to_string(), use_tls });
                    return Some(found(ip, ipp, details::from_ipp(&attrs)));
                }
                // Not speaking plain HTTP (or TLS) at all: no other path will help.
                Err(IppError::Connection { .. }) => break,
                _ => {}
            }
        }
    }
    None
}

async fn probe_snmp(ip: Ipv4Addr, profile: &SnmpCredentialProfile) -> Option<Found> {
    let mut client = SnmpClient::connect(&ip.to_string(), SNMP_PORT, snmp_credentials(profile), PROBE_TIMEOUT, 1).await.ok()?;
    // Only printers have the Printer MIB. The Host Resources one isn't
    // enough: Windows PCs list their installed print queues in it.
    if client.walk(oids::PRT_GENERAL_TABLE, 1, 1).await.ok()?.is_empty()
        && client.walk(oids::PRT_MARKER_SUPPLIES_TABLE, 1, 1).await.ok()?.is_empty()
    {
        return None;
    }
    let status = client.walk(oids::HR_PRINTER_STATUS, 1, 1).await.unwrap_or_default();
    let device = status.first().and_then(|(oid, _)| oid.rsplit('.').next());
    let details = details::from_snmp(&mut client, device).await;
    Some(found(ip, None, details))
}

fn found(ip: Ipv4Addr, ipp: Option<IppEndpoint>, d: PrinterDetails) -> Found {
    let limit = |s: String| s.chars().take(120).collect::<String>();
    let model = if d.make.is_empty() || d.model.to_lowercase().starts_with(&d.make.to_lowercase()) {
        d.model
    } else {
        format!("{} {}", d.make, d.model)
    };
    Found { ip, ipp, model: limit(model), serial: limit(d.serial) }
}

/// Scans a site and records what it finds. Returns false without doing
/// anything if this site is already being scanned.
pub async fn scan_site(db: &Db, scans: &SiteScans, site: &Site) -> Result<bool, DbError> {
    let addresses = parse_subnets(&site.subnets).unwrap_or_default();
    let total = addresses.len();
    {
        let mut running = scans.lock().unwrap();
        if running.contains_key(&site.id) {
            return Ok(false);
        }
        running.insert(site.id, (0, total));
    }
    // Clears the "in progress" mark however the scan ends.
    struct Done<'a>(&'a SiteScans, i64);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.lock().unwrap().remove(&self.1);
        }
    }
    let _done = Done(scans, site.id);

    let own = match site.snmp_profile_id {
        Some(id) => db.get_snmp_profile(id).await?,
        None => None,
    };
    let default = db.default_snmp_community().await?.map(SnmpCredentialProfile::default_community);
    let profiles = if site.ipp_only { Vec::new() } else { profiles_to_try(own.into_iter().collect(), default.as_ref()) };
    let profiles = Arc::new(profiles);

    let mut waiting = addresses.into_iter().peekable();
    let mut pace = tokio::time::interval(SLOW_INTERVAL);
    pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut probes = JoinSet::new();
    let mut found_count = 0;
    let mut done = 0;
    let mut stopped = false;
    let mut checked = Instant::now();
    loop {
        while !site.slow_scan && probes.len() < CONCURRENCY {
            let Some(ip) = waiting.next() else { break };
            probes.spawn(probe(ip, profiles.clone()));
        }
        tokio::select! {
            Some(result) = probes.join_next() => {
                done += 1;
                scans.lock().unwrap().insert(site.id, (done, total));
                match result {
                    Ok(Some(f)) => {
                        db.save_discovered_printer(site.id, &f).await?;
                        found_count += 1;
                    }
                    Ok(None) => {}
                    Err(e) => tracing::error!("printer search task failed: {e}"),
                }
            }
            _ = pace.tick(), if site.slow_scan && waiting.peek().is_some() => {
                if let Some(ip) = waiting.next() {
                    probes.spawn(probe(ip, profiles.clone()));
                }
            }
            // Everything has been probed.
            else => break,
        }
        if checked.elapsed() >= STOP_CHECK_INTERVAL {
            checked = Instant::now();
            if !db.site_scan_allowed(site.id).await? {
                stopped = true;
                break;
            }
        }
    }
    drop(probes); // Aborts any still running.

    let result = if stopped {
        format!("Stopped after {done} of {total} addresses; {found_count} printer(s) answered")
    } else {
        format!("{found_count} printer(s) answered on {total} addresses")
    };
    db.finish_site_scan(site.id, &result).await?;
    let message = format!("Site '{}': {result}", site.name);
    if let Err(e) = db.insert_log(&NewLogEntry { printer_id: None, level: LogLevel::Info, source: LogSource::Poll, message }).await {
        tracing::warn!("failed to log a site scan: {e}");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnets_expand_to_host_addresses() {
        let hosts = parse_subnets("192.168.1.77/30, 10.0.0.5\n10.0.0.5/32 ; 172.16.0.0/31").unwrap();
        let hosts: Vec<String> = hosts.iter().map(|a| a.to_string()).collect();
        assert_eq!(hosts, ["10.0.0.5", "172.16.0.0", "172.16.0.1", "192.168.1.77", "192.168.1.78"]);
        assert_eq!(parse_subnets("192.168.1.0/24").unwrap().len(), 254);
        assert_eq!(parse_subnets("10.0.0.0/20").unwrap().len(), 4094);
        assert_eq!(parse_subnets("100.64.0.0/24").unwrap().len(), 254);
    }

    #[test]
    fn unusable_subnets_are_refused() {
        for bad in ["", " , ", "printer", "192.168.1", "192.168.1.0/33", "192.168.1.0/x", "fe80::1/64"] {
            assert!(parse_subnets(bad).is_err(), "{bad}");
        }
        assert!(parse_subnets("10.0.0.0/19").unwrap_err().contains("too big"));
        assert!(parse_subnets("0.0.0.0/0").unwrap_err().contains("too big"));
        assert!(parse_subnets("10.0.0.0/20 10.1.0.0/20").unwrap_err().contains("up to"));
        for public in ["8.8.8.0/24", "172.32.0.0/24", "192.169.0.1", "100.128.0.0/24"] {
            assert!(parse_subnets(public).unwrap_err().contains("not a private"), "{public}");
        }
    }

    #[test]
    fn model_names_include_the_make_once() {
        let named = |make: &str, model: &str| {
            found(Ipv4Addr::LOCALHOST, None, PrinterDetails { make: make.into(), model: model.into(), ..Default::default() }).model
        };
        assert_eq!(named("HP", "LaserJet 4"), "HP LaserJet 4");
        assert_eq!(named("HP", "hp LaserJet 4"), "hp LaserJet 4");
        assert_eq!(named("", "LaserJet 4"), "LaserJet 4");
    }
}
