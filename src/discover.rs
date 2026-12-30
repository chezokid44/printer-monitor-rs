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

/// One entry of a site's list: the addresses to scan, and the subnet that
/// was given, or the smallest one around a range.
struct Range {
    first: u32,
    last: u32,
    network: u32,
    prefix: u32,
    /// Given as `a.b.c.d/n` rather than as a range or one address.
    is_subnet: bool,
}

impl Range {
    fn len(&self) -> usize {
        (self.last - self.first) as usize + 1
    }

    fn parse(item: &str) -> Result<Self, String> {
        let bad = || format!("'{item}' is not a subnet or range. Use the form 192.168.1.0/24 or 192.168.1.10-192.168.1.50.");
        let address = |s: &str| s.parse::<Ipv4Addr>().map(u32::from).map_err(|_| bad());
        let range = if let Some((from, to)) = item.split_once('-') {
            let first = address(from)?;
            // The end can be just its last number, as in 192.168.1.10-50.
            let last = match to.parse::<u8>() {
                Ok(n) => first & !0xff | u32::from(n),
                Err(_) => address(to)?,
            };
            if last < first {
                return Err(format!("'{item}' ends before it starts."));
            }
            let prefix = (first ^ last).leading_zeros();
            Range { first, last, network: first & !host_mask(prefix), prefix, is_subnet: false }
        } else {
            let (start, prefix) = item.split_once('/').unwrap_or((item, "32"));
            let start = address(start)?;
            let prefix: u32 = prefix.parse().ok().filter(|p| *p <= 32).ok_or_else(bad)?;
            let network = start & !host_mask(prefix);
            let end = network | host_mask(prefix);
            // Leave out the network and broadcast addresses.
            let (first, last) = if prefix <= 30 { (network + 1, end - 1) } else { (network, end) };
            Range { first, last, network, prefix, is_subnet: prefix < 32 }
        };
        if range.len() > MAX_ADDRESSES {
            return Err(format!("'{item}' is too big: a site can have up to {MAX_ADDRESSES} addresses (a /20). Split it into several sites."));
        }
        if !is_private(range.first) || !is_private(range.last) {
            return Err(format!("'{item}' is not a private network range, so it can't be scanned."));
        }
        Ok(range)
    }
}

fn host_mask(prefix: u32) -> u32 {
    u32::MAX.checked_shr(prefix).unwrap_or(0)
}

fn parse_ranges(text: &str) -> Result<Vec<Range>, String> {
    // Allow "192.168.1.10 - 192.168.1.50", and the dash that word
    // processors make of it.
    let text = text.replace('–', "-").split('-').map(str::trim).collect::<Vec<_>>().join("-");
    text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|s| !s.is_empty()).map(Range::parse).collect()
}

/// Parses subnets such as `192.168.1.0/24` and ranges such as
/// `192.168.1.10-192.168.1.50`, separated by commas, spaces or new lines,
/// into the addresses to scan. Private ranges only: a typo mustn't send
/// probes and an SNMP community to strangers on the internet.
pub fn parse_subnets(text: &str) -> Result<BTreeSet<Ipv4Addr>, String> {
    let mut out = BTreeSet::new();
    for range in parse_ranges(text)? {
        out.extend((range.first..=range.last).map(Ipv4Addr::from));
    }
    if out.is_empty() {
        return Err("Enter at least one subnet or range, such as 192.168.1.0/24 or 192.168.1.10-192.168.1.50.".to_string());
    }
    if out.len() > MAX_ADDRESSES {
        return Err(format!("That's {} addresses; a site can have up to {MAX_ADDRESSES}. Split it into several sites.", out.len()));
    }
    Ok(out)
}

/// Each entry with both its range and its subnet, for the sites pages.
pub fn describe_subnets(text: &str) -> Vec<String> {
    let Ok(ranges) = parse_ranges(text) else { return vec![text.to_string()] };
    ranges
        .iter()
        .map(|r| {
            let (first, last, network) = (Ipv4Addr::from(r.first), Ipv4Addr::from(r.last), Ipv4Addr::from(r.network));
            let within = if r.is_subnet { "" } else { "within " };
            match r.len() {
                1 => format!("{first} (1 address)"),
                n => format!("{first} – {last} ({within}{network}/{}, {n} addresses)", r.prefix),
            }
        })
        .collect()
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
    let details = details::from_snmp(&mut client, device, None).await;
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
    fn ranges_expand_to_every_address() {
        let ends = |text: &str| {
            let a = parse_subnets(text).unwrap();
            format!("{} {} {}", a.first().unwrap(), a.last().unwrap(), a.len())
        };
        for same in ["192.168.1.10-192.168.1.50", "192.168.1.10-50", " 192.168.1.10 - 192.168.1.50 ", "192.168.1.10 – 50"] {
            assert_eq!(ends(same), "192.168.1.10 192.168.1.50 41", "{same}");
        }
        assert_eq!(ends("10.0.0.250-10.0.1.5"), "10.0.0.250 10.0.1.5 12");
        assert_eq!(ends("10.0.0.0-10.0.15.255"), "10.0.0.0 10.0.15.255 4096");
        // Overlaps are scanned once.
        assert_eq!(ends("10.0.0.0/29, 10.0.0.4-10.0.0.8\n10.0.0.9"), "10.0.0.1 10.0.0.9 9");
        assert!(parse_subnets("192.168.1.50-10").unwrap_err().contains("ends before"));
        assert!(parse_subnets("10.0.0.0-10.0.16.0").unwrap_err().contains("too big"));
        assert!(parse_subnets("10.255.255.250-11.0.0.5").unwrap_err().contains("not a private"));
        for bad in ["10.0.0.1-", "-10.0.0.1", "10.0.0.1-256", "10.0.0.1-10.0.0.2-10.0.0.3", "10.0.0.0/24-10.0.1.0/24", "10.0.0.1-x"] {
            assert!(parse_subnets(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn descriptions_give_range_and_subnet() {
        assert_eq!(
            describe_subnets("192.168.1.77/24, 192.168.1.10-50\n10.0.0.5 10.0.0.4/31"),
            [
                "192.168.1.1 – 192.168.1.254 (192.168.1.0/24, 254 addresses)",
                "192.168.1.10 – 192.168.1.50 (within 192.168.1.0/26, 41 addresses)",
                "10.0.0.5 (1 address)",
                "10.0.0.4 – 10.0.0.5 (10.0.0.4/31, 2 addresses)",
            ]
        );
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
