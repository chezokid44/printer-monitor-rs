//! Polls every (enabled) printer over SNMP and/or IPP and records the
//! results. Direct port of `monitor/management/commands/poll_printers.py`.
//!
//! Network I/O for each printer runs as its own `tokio` task, bounded by a
//! semaphore (the async equivalent of the Python version's
//! `ThreadPoolExecutor(max_workers=concurrency)`), while all database
//! writes happen back on the calling task afterwards -- same rationale as
//! the Python version's "network I/O in worker threads, DB writes on the
//! main thread": SNMP/IPP/ping are all I/O-bound (mostly waiting on
//! sockets/timeouts), and serialising the writes avoids juggling many
//! concurrent pool connections for what is normally a modest insert rate.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::db::{Db, DbError};
use crate::details;
use crate::models::{
    ConnectivityMethodChoice, LogLevel, LogSource, NewLogEntry, NewPollResult, NewSupplyLevel, Printer, SnmpCredentialProfile,
    SnmpVersionChoice,
};
use crate::protocols::connectivity;
use crate::protocols::ipp::{self, AttributeGroup, IppAttrValue, IppClient, IppError, IppValue};
use crate::protocols::oids;
use crate::protocols::snmp::{AuthProtocol, PrivProtocol, SnmpClient, SnmpCredentials, SnmpError, SnmpValue, SnmpVersion};

#[derive(Debug, Clone)]
pub struct PollingConfig {
    pub snmp_timeout: Duration,
    pub snmp_retries: usize,
    pub ipp_timeout: Duration,
    pub connectivity_timeout: Duration,
    pub concurrency: usize,
}

impl Default for PollingConfig {
    fn default() -> Self {
        PollingConfig {
            snmp_timeout: Duration::from_secs(3),
            snmp_retries: 1,
            ipp_timeout: Duration::from_secs(4),
            connectivity_timeout: Duration::from_secs(3),
            concurrency: 10,
        }
    }
}

impl PollingConfig {
    /// The defaults, with `POLL_CONCURRENCY` applied if it's set.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(c) = std::env::var("POLL_CONCURRENCY").unwrap_or_default().parse() {
            cfg.concurrency = c;
        }
        cfg
    }
}

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn jsonify_bytes(b: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(b) {
        Ok(s) => json!(s),
        Err(_) => json!(hex_encode(b)),
    }
}

/// Makes an SNMP-decoded value JSON-serialisable (bytes -> UTF-8 string,
/// falling back to hex for non-UTF-8 data) -- mirrors `_jsonify` in
/// `poll_printers.py`.
fn jsonify_snmp_value(v: &SnmpValue) -> serde_json::Value {
    match v {
        SnmpValue::Integer(i) => json!(i),
        SnmpValue::Unsigned(u) => json!(u),
        SnmpValue::Null => serde_json::Value::Null,
        SnmpValue::Oid(s) => json!(s),
        SnmpValue::IpAddress(s) => json!(s),
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) | SnmpValue::Raw(b) => jsonify_bytes(b),
        SnmpValue::NoSuchObject => json!("noSuchObject"),
        SnmpValue::NoSuchInstance => json!("noSuchInstance"),
        SnmpValue::EndOfMibView => json!("endOfMibView"),
    }
}

/// Mirrors `_jsonify_ipp` in `poll_printers.py`.
fn jsonify_ipp_value(v: &IppValue) -> serde_json::Value {
    match v {
        IppValue::Integer(i) => json!(i),
        IppValue::Boolean(b) => json!(b),
        IppValue::Text(s) => json!(s),
        IppValue::OctetString(b) | IppValue::DateTime(b) | IppValue::Raw(b) => json!(hex_encode(b)),
        IppValue::Range(lo, hi) => json!([lo, hi]),
        IppValue::Resolution { x, y, units } => json!({"x": x, "y": y, "units": units}),
        IppValue::Unsupported => json!("unsupported"),
        IppValue::Unknown => json!("unknown"),
        IppValue::NoValue => serde_json::Value::Null,
    }
}

fn jsonify_ipp_attr(v: &IppAttrValue) -> serde_json::Value {
    match v {
        IppAttrValue::Single(x) => jsonify_ipp_value(x),
        IppAttrValue::Multiple(xs) => json!(xs.iter().map(jsonify_ipp_value).collect::<Vec<_>>()),
    }
}

fn ipp_as_list(group: &AttributeGroup, key: &str) -> Vec<IppValue> {
    group.get(key).map(|v| v.as_slice().into_iter().cloned().collect()).unwrap_or_default()
}

/// Groups `prtMarkerSuppliesTable` walk rows (one row per column x index
/// cell) back into one entry per supply index. Mirrors
/// `_assemble_snmp_supplies`; the table's `type` column (5) is decoded in
/// the Python version too but never actually used in the output supply
/// dict there, so it's skipped here rather than carried as dead data.
fn assemble_snmp_supplies(rows: &[(String, SnmpValue)]) -> Vec<NewSupplyLevel> {
    #[derive(Default)]
    struct Entry {
        description: Option<String>,
        unit: Option<String>,
        max_capacity: Option<i64>,
        current_level: Option<i64>,
    }

    let prefix = format!("{}.", oids::PRT_MARKER_SUPPLIES_TABLE);
    let mut by_index: std::collections::BTreeMap<(i64, i64), Entry> = std::collections::BTreeMap::new();

    for (oid, value) in rows {
        let Some(suffix) = oid.strip_prefix(&prefix) else { continue };
        let parts: Vec<&str> = suffix.split('.').collect();
        // RFC 3805: rows are indexed by hrDeviceIndex *and* the supply index.
        let [col, device, idx] = parts[..] else { continue };
        let (Ok(col), Ok(device), Ok(idx)) = (col.parse::<i64>(), device.parse::<i64>(), idx.parse::<i64>()) else { continue };
        let entry = by_index.entry((device, idx)).or_default();
        match col {
            6 => {
                if let Some(b) = value.as_bytes() {
                    entry.description = Some(String::from_utf8_lossy(b).to_string());
                }
            }
            7 => {
                if let Some(v) = value.as_i64() {
                    entry.unit = Some(oids::supply_unit_name(v).to_string());
                }
            }
            8 => {
                if let Some(v) = value.as_i64() {
                    entry.max_capacity = Some(v);
                }
            }
            9 => {
                if let Some(v) = value.as_i64() {
                    entry.current_level = Some(v);
                }
            }
            _ => {}
        }
    }

    by_index
        .into_iter()
        .map(|((_, idx), e)| NewSupplyLevel {
            index: idx as i32,
            source: "snmp".to_string(),
            name: e.description.unwrap_or_default(),
            colorant: String::new(),
            current_level: e.current_level,
            max_capacity: e.max_capacity,
            unit: e.unit.unwrap_or_default(),
        })
        .collect()
}

/// Mirrors `_assemble_ipp_supplies`.
fn assemble_ipp_supplies(flat: &AttributeGroup) -> Vec<NewSupplyLevel> {
    let names = ipp_as_list(flat, "marker-names");
    let colors = ipp_as_list(flat, "marker-colors");
    let levels = ipp_as_list(flat, "marker-levels");
    let highs = ipp_as_list(flat, "marker-high-levels");

    levels
        .iter()
        .enumerate()
        .map(|(i, level)| NewSupplyLevel {
            index: i as i32,
            source: "ipp".to_string(),
            name: names.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string(),
            colorant: colors.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string(),
            current_level: level.as_i64(),
            max_capacity: highs.get(i).and_then(|v| v.as_i64()),
            unit: String::new(),
        })
        .collect()
}

struct SnmpPollOutcome {
    raw: serde_json::Value,
    status_code: String,
    status_message: String,
    supplies: Vec<NewSupplyLevel>,
}

/// The SNMP profiles to try, in order. The default community is used when
/// there are no others, and as a last resort after SNMPv3 ones. Otherwise a
/// printer's own profiles replace it.
pub fn profiles_to_try(mut own: Vec<SnmpCredentialProfile>, default: Option<&SnmpCredentialProfile>) -> Vec<SnmpCredentialProfile> {
    if own.is_empty() || own.iter().any(|p| p.version == SnmpVersionChoice::V3) {
        own.extend(default.cloned());
    }
    own
}

pub fn snmp_credentials(profile: &SnmpCredentialProfile) -> SnmpCredentials {
    SnmpCredentials {
        version: match profile.version {
            SnmpVersionChoice::V1 => SnmpVersion::V1,
            SnmpVersionChoice::V2c => SnmpVersion::V2c,
            SnmpVersionChoice::V3 => SnmpVersion::V3,
        },
        community: profile.community.clone(),
        username: profile.username.clone(),
        auth_protocol: AuthProtocol::from_str(&profile.auth_protocol),
        auth_password: profile.auth_password.clone(),
        priv_protocol: PrivProtocol::from_str(&profile.priv_protocol),
        priv_password: profile.priv_password.clone(),
        context_name: profile.context_name.clone(),
        context_engine_id: profile.context_engine_id.clone(),
    }
}

/// Mirrors `poll_snmp`. Only the initial `sysDescr`/`sysName` GET catches
/// its own error and continues (recorded as `_system_group_error`) -- a
/// failure in either `walk()` call propagates out, same as the Python
/// version letting it escape the `with SNMPClient(...)` block.
async fn poll_snmp(printer: &Printer, profile: &SnmpCredentialProfile, cfg: &PollingConfig) -> Result<SnmpPollOutcome, SnmpError> {
    let creds = snmp_credentials(profile);
    let mut client = SnmpClient::connect(&printer.ip_address, printer.snmp_port as u16, creds, cfg.snmp_timeout, cfg.snmp_retries).await?;

    let mut raw = serde_json::Map::new();
    match client.get(&[oids::SYS_DESCR, oids::SYS_NAME]).await {
        Ok(basics) => {
            for (oid, v) in basics {
                raw.insert(oid, jsonify_snmp_value(&v));
            }
        }
        Err(e) => {
            raw.insert("_system_group_error".to_string(), json!(e.to_string()));
        }
    }

    let mut status_code = String::new();
    let mut status_message = String::new();
    let status_rows = client.walk(oids::HR_PRINTER_STATUS, 5, 5).await?;
    if let Some((_, value)) = status_rows.first() {
        if let Some(code) = value.as_i64() {
            let name = oids::hr_printer_status_name(code);
            status_code = name.to_string();
            status_message = format!("hrPrinterStatus={code} ({name})");
        }
    }

    let supply_rows = client.walk(oids::PRT_MARKER_SUPPLIES_TABLE, 32, 256).await?;
    let mut marker_supplies = serde_json::Map::new();
    for (oid, v) in &supply_rows {
        marker_supplies.insert(oid.clone(), jsonify_snmp_value(v));
    }
    raw.insert("marker_supplies".to_string(), serde_json::Value::Object(marker_supplies));
    let supplies = assemble_snmp_supplies(&supply_rows);

    // hrPrinterStatus rows are indexed by the printer's hrDeviceIndex.
    let device = status_rows.first().and_then(|(oid, _)| oid.rsplit('.').next());
    let mut found = details::from_snmp(&mut client, device, Some(&printer.ip_address)).await;
    let system = |oid: &str| raw.get(oid).and_then(|v| v.as_str()).unwrap_or_default().trim().to_string();
    if found.firmware.is_empty() {
        found.firmware = details::firmware_from_description(&system(oids::SYS_DESCR)).unwrap_or_default();
    }
    found.hostname = system(oids::SYS_NAME);
    found.status = status_code.clone();
    found.snmp_version = match profile.version {
        SnmpVersionChoice::V1 => "1",
        SnmpVersionChoice::V2c => "2c",
        SnmpVersionChoice::V3 => "3",
    }
    .to_string();
    raw.insert("details".to_string(), json!(found));

    Ok(SnmpPollOutcome { raw: serde_json::Value::Object(raw), status_code, status_message, supplies })
}

struct IppPollOutcome {
    raw: serde_json::Value,
    status_code: String,
    status_message: String,
    supplies: Vec<NewSupplyLevel>,
}

/// Mirrors `poll_ipp`.
async fn poll_ipp(printer: &Printer, cfg: &PollingConfig) -> Result<IppPollOutcome, IppError> {
    let client = IppClient {
        host: printer.ip_address.clone(),
        port: printer.ipp_port as u16,
        path: printer.ipp_path.clone(),
        use_tls: printer.ipp_use_tls,
        timeout: cfg.ipp_timeout,
    };
    let flat = client.get_printer_attributes_flat(None).await?;

    let mut raw = serde_json::Map::new();
    for (k, v) in &flat {
        raw.insert(k.clone(), jsonify_ipp_attr(v));
    }

    let mut detail_attrs = client.get_printer_attributes_flat(Some(ipp::DETAIL_ATTRIBUTES)).await.unwrap_or_default();
    detail_attrs.extend(flat.clone());
    raw.insert("details".to_string(), json!(details::from_ipp(&detail_attrs)));

    let mut status_code = String::new();
    let mut status_message = String::new();
    if let Some(state) = flat.get("printer-state").and_then(|v| v.first()).and_then(|v| v.as_i64()) {
        let name = ipp::printer_state_name(state);
        status_code = name.to_string();
        status_message = format!("printer-state={state} ({name})");
        if let Some(reasons) = flat.get("printer-state-reasons") {
            status_message.push_str(&format!("; reasons={}", jsonify_ipp_attr(reasons)));
        }
    }

    let supplies = assemble_ipp_supplies(&flat);
    Ok(IppPollOutcome { raw: serde_json::Value::Object(raw), status_code, status_message, supplies })
}

pub struct PollOutcome {
    pub online: bool,
    pub connectivity_method: ConnectivityMethodChoice,
    pub connectivity_detail: String,
    pub snmp_attempted: bool,
    pub snmp_success: bool,
    pub snmp_error: String,
    pub ipp_attempted: bool,
    pub ipp_success: bool,
    pub ipp_error: String,
    pub status_code: String,
    pub status_message: String,
    pub raw_snmp: Option<serde_json::Value>,
    pub raw_ipp: Option<serde_json::Value>,
    pub supplies: Vec<NewSupplyLevel>,
    pub duration_ms: i64,
    /// Diagnostic log lines generated while polling this printer, in the
    /// order they happened -- not yet written to the DB. Collected here
    /// rather than written from inside this (potentially concurrent) task
    /// so every DB write still happens back on `run_poll`'s calling task,
    /// same rationale as the poll result itself (see this module's doc
    /// comment) -- a dedicated event-log table otherwise would have been
    /// the first thing in this file to introduce concurrent DB writes.
    pub logs: Vec<(LogLevel, LogSource, String)>,
}

/// Mirrors `poll_printer`: connectivity first (and only SNMP/IPP if that
/// succeeds), one protocol's failure never stops the other from being
/// tried, and the first protocol to report a status code/supplies "wins"
/// (IPP only fills in where SNMP didn't attempt or came back empty).
///
/// `profiles` is the printer's configured SNMP credential profiles, already
/// in try order (see `Db::list_snmp_profiles_for_printer` /
/// `Db::list_all_printer_snmp_links`) -- a printer can have more than one
/// because the auth/privacy protocol SNMPv3 needs is often hard-coded on
/// the device itself (one model only speaks SHA1+AES, another only
/// MD5+DES), so the admin may not know in advance which configured profile
/// will actually work. Each profile is tried in order until one succeeds;
/// every attempt (success or failure) gets its own log line so a run of
/// "wrong credentials" attempts against a printer is visible on the Logs
/// page rather than just silently falling through to the next profile.
pub async fn poll_printer(printer: &Printer, profiles: &[SnmpCredentialProfile], cfg: &PollingConfig) -> PollOutcome {
    let start = Instant::now();
    let mut out = PollOutcome {
        online: false,
        connectivity_method: ConnectivityMethodChoice::None,
        connectivity_detail: String::new(),
        snmp_attempted: false,
        snmp_success: false,
        snmp_error: String::new(),
        ipp_attempted: false,
        ipp_success: false,
        ipp_error: String::new(),
        status_code: String::new(),
        status_message: String::new(),
        raw_snmp: None,
        raw_ipp: None,
        supplies: Vec::new(),
        duration_ms: 0,
        logs: Vec::new(),
    };

    let conn = connectivity::check_connectivity(&printer.web_panel_url(), &printer.ip_address, cfg.connectivity_timeout, cfg.connectivity_timeout)
        .await;
    out.online = conn.online;
    out.connectivity_method = match conn.method {
        connectivity::ConnectivityMethod::WebPanel => ConnectivityMethodChoice::WebPanel,
        connectivity::ConnectivityMethod::Ping => ConnectivityMethodChoice::Ping,
        connectivity::ConnectivityMethod::None => ConnectivityMethodChoice::None,
    };
    out.connectivity_detail = truncate_chars(&conn.detail, 255);

    if out.online {
        out.logs.push((
            LogLevel::Info,
            LogSource::Connectivity,
            format!("{}: online via {} ({})", printer.name, out.connectivity_method.as_str(), out.connectivity_detail),
        ));
    } else {
        out.logs.push((
            LogLevel::Warn,
            LogSource::Connectivity,
            format!("{}: offline -- no response over web panel or ping ({})", printer.name, out.connectivity_detail),
        ));
    }

    if !out.online {
        out.duration_ms = start.elapsed().as_millis() as i64;
        return out;
    }

    if !profiles.is_empty() {
        out.snmp_attempted = true;
        let mut succeeded = false;
        let mut last_error = String::new();
        for profile in profiles {
            match poll_snmp(printer, profile, cfg).await {
                Ok(data) => {
                    out.snmp_success = true;
                    succeeded = true;
                    if let Some(err) = data.raw.get("_system_group_error").and_then(|v| v.as_str()) {
                        out.logs.push((
                            LogLevel::Warn,
                            LogSource::Snmp,
                            format!("{}: sysDescr/sysName lookup failed using profile '{}' -- {err}", printer.name, profile.name),
                        ));
                    }
                    out.logs.push((
                        LogLevel::Info,
                        LogSource::Snmp,
                        format!(
                            "{}: SNMP OK using profile '{}' -- status={} ({} supply reading(s))",
                            printer.name,
                            profile.name,
                            if data.status_code.is_empty() { "unknown" } else { &data.status_code },
                            data.supplies.len()
                        ),
                    ));
                    out.raw_snmp = Some(data.raw);
                    out.status_code = data.status_code;
                    out.status_message = data.status_message;
                    out.supplies.extend(data.supplies);
                    // First profile that works wins -- don't keep trying the
                    // rest (and don't waste the retries/timeout budget on
                    // profiles that would just be guessing the right one
                    // again next poll).
                    break;
                }
                Err(e) => {
                    last_error = e.to_string();
                    // Warn, not Error, per attempt -- failing against one
                    // profile is expected and normal in a multi-profile
                    // setup; only exhausting every configured profile is a
                    // real problem (logged as Error below).
                    out.logs.push((
                        LogLevel::Warn,
                        LogSource::Snmp,
                        format!("{}: SNMP profile '{}' failed -- {e}", printer.name, profile.name),
                    ));
                }
            }
        }
        if !succeeded {
            out.snmp_error = truncate_chars(
                &if profiles.len() == 1 { last_error.clone() } else { format!("all {} configured SNMP profile(s) failed; last error: {last_error}", profiles.len()) },
                2000,
            );
            out.logs.push((
                LogLevel::Error,
                LogSource::Snmp,
                format!("{}: SNMP failed against all {} configured profile(s) -- last error: {last_error}", printer.name, profiles.len()),
            ));
        }
    }

    if printer.ipp_enabled {
        out.ipp_attempted = true;
        match poll_ipp(printer, cfg).await {
            Ok(data) => {
                out.logs.push((
                    LogLevel::Info,
                    LogSource::Ipp,
                    format!(
                        "{}: IPP OK -- status={} ({} supply reading(s))",
                        printer.name,
                        if data.status_code.is_empty() { "unknown" } else { &data.status_code },
                        data.supplies.len()
                    ),
                ));
                out.ipp_success = true;
                out.raw_ipp = Some(data.raw);
                if out.status_code.is_empty() {
                    out.status_code = data.status_code;
                    out.status_message = data.status_message;
                }
                if out.supplies.is_empty() {
                    out.supplies.extend(data.supplies);
                }
            }
            Err(e) => {
                out.ipp_error = truncate_chars(&e.to_string(), 2000);
                out.logs.push((LogLevel::Error, LogSource::Ipp, format!("{}: IPP failed -- {e}", printer.name)));
            }
        }
    }

    out.duration_ms = start.elapsed().as_millis() as i64;
    out.logs.push((LogLevel::Info, LogSource::Poll, format!("{}: poll finished in {}ms", printer.name, out.duration_ms)));
    out
}

pub struct PollRunSummary {
    pub polled: usize,
    pub online: usize,
}

/// Mirrors the `poll_printers` management command's `Command.handle`:
/// select the printers to poll, run them concurrently (bounded by
/// `cfg.concurrency`), then save every result. `only_ids` mirrors
/// `--printer` (repeatable); `include_disabled` mirrors
/// `--include-disabled`.
pub async fn run_poll(db: &Db, only_ids: Option<&[i64]>, include_disabled: bool, cfg: PollingConfig) -> Result<PollRunSummary, DbError> {
    let printers = db.list_printers(include_disabled, only_ids).await?;
    if printers.is_empty() {
        return Ok(PollRunSummary { polled: 0, online: 0 });
    }

    // Pre-fetch every printer<->SNMP-profile link in one query, decrypt
    // each *distinct* profile exactly once, then group back up by printer
    // -- avoids both an N+1 query per printer and re-decrypting the same
    // profile's secrets once per printer that shares it.
    let links = db.list_all_printer_snmp_links().await?;
    let mut distinct_ids: Vec<i64> = links.iter().map(|(_, pid, _)| *pid).collect();
    distinct_ids.sort_unstable();
    distinct_ids.dedup();
    let mut profile_cache: HashMap<i64, SnmpCredentialProfile> = HashMap::new();
    for pid in distinct_ids {
        if let Some(profile) = db.get_snmp_profile(pid).await? {
            profile_cache.insert(pid, profile);
        }
    }
    // `links` is already ordered by (printer_id, priority), so pushing in
    // that order preserves try order within each printer's Vec without an
    // extra sort pass.
    let mut printer_profiles: HashMap<i64, Vec<SnmpCredentialProfile>> = HashMap::new();
    for (printer_id, profile_id, _priority) in links {
        if let Some(profile) = profile_cache.get(&profile_id) {
            printer_profiles.entry(printer_id).or_insert_with(Vec::new).push(profile.clone());
        }
    }

    let default_profile = db.default_snmp_community().await?.map(SnmpCredentialProfile::default_community);

    let semaphore = Arc::new(tokio::sync::Semaphore::new(cfg.concurrency.max(1)));
    let mut tasks = Vec::with_capacity(printers.len());
    for printer in printers.into_iter() {
        let sem = semaphore.clone();
        let profiles = if printer.snmp_disabled {
            Vec::new()
        } else {
            profiles_to_try(printer_profiles.remove(&printer.id).unwrap_or_default(), default_profile.as_ref())
        };
        let cfg = cfg.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore closed");
            let outcome = poll_printer(&printer, &profiles, &cfg).await;
            (printer, outcome)
        }));
    }

    let mut polled = 0usize;
    let mut online = 0usize;
    for task in tasks {
        let (printer, outcome) = match task.await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::error!("poll task panicked: {e}");
                continue;
            }
        };
        polled += 1;
        if outcome.online {
            online += 1;
        }

        let new_poll = NewPollResult {
            printer_id: printer.id,
            online: outcome.online,
            connectivity_method: outcome.connectivity_method,
            connectivity_detail: outcome.connectivity_detail,
            snmp_attempted: outcome.snmp_attempted,
            snmp_success: outcome.snmp_success,
            snmp_error: outcome.snmp_error,
            ipp_attempted: outcome.ipp_attempted,
            ipp_success: outcome.ipp_success,
            ipp_error: outcome.ipp_error,
            status_code: outcome.status_code,
            status_message: outcome.status_message,
            raw_snmp: outcome.raw_snmp,
            raw_ipp: outcome.raw_ipp,
            duration_ms: Some(outcome.duration_ms),
        };
        let online_word = if new_poll.online { "online" } else { "OFFLINE" };
        let method = new_poll.connectivity_method.as_str();

        match db.insert_poll_result_with_supplies(&new_poll, &outcome.supplies).await {
            Ok(_) => tracing::info!("{} ({}): {online_word} via {method}", printer.name, printer.ip_address),
            Err(e) => tracing::error!("failed to save poll result for {} ({}): {e}", printer.name, printer.ip_address),
        }

        let log_entries: Vec<NewLogEntry> = outcome
            .logs
            .into_iter()
            .map(|(level, source, message)| NewLogEntry { printer_id: Some(printer.id), level, source, message })
            .collect();
        if let Err(e) = db.insert_logs(&log_entries).await {
            tracing::warn!("failed to save event log entries for {} ({}): {e}", printer.name, printer.ip_address);
        }
    }

    // Best-effort -- a retention-purge failure shouldn't fail the poll run
    // that happened to trigger it.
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

    Ok(PollRunSummary { polled, online })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_supplies_use_the_two_part_table_index() {
        let cell = |suffix: &str, v: SnmpValue| (format!("{}.{suffix}", oids::PRT_MARKER_SUPPLIES_TABLE), v);
        let rows = vec![
            cell("6.1.1", SnmpValue::OctetString(b"Black Toner".to_vec())),
            cell("6.1.2", SnmpValue::OctetString(b"Cyan Toner".to_vec())),
            cell("8.1.1", SnmpValue::Integer(200)),
            cell("8.1.2", SnmpValue::Integer(100)),
            cell("9.1.1", SnmpValue::Integer(50)),
            cell("9.1.2", SnmpValue::Integer(8)),
        ];
        let supplies = assemble_snmp_supplies(&rows);
        let got: Vec<_> = supplies.iter().map(|s| (s.index, s.name.as_str(), s.level_percent())).collect();
        assert_eq!(got, vec![(1, "Black Toner", Some(25.0)), (2, "Cyan Toner", Some(8.0))]);
    }

    #[test]
    fn the_default_community_backs_up_snmpv3_only() {
        let profile = |name: &str, version| {
            let mut p = SnmpCredentialProfile::default_community("c".to_string());
            p.name = name.to_string();
            p.version = version;
            p
        };
        let default = profile("default", SnmpVersionChoice::V2c);
        let v3 = profile("v3", SnmpVersionChoice::V3);
        let v2 = profile("v2", SnmpVersionChoice::V2c);
        let names = |own: Vec<SnmpCredentialProfile>, default: Option<&SnmpCredentialProfile>| -> Vec<String> {
            profiles_to_try(own, default).into_iter().map(|p| p.name).collect()
        };
        assert_eq!(names(vec![], Some(&default)), ["default"]);
        assert_eq!(names(vec![v3.clone()], Some(&default)), ["v3", "default"]);
        assert_eq!(names(vec![v3.clone(), v2.clone()], Some(&default)), ["v3", "v2", "default"]);
        assert_eq!(names(vec![v2], Some(&default)), ["v2"]);
        assert_eq!(names(vec![v3], None), ["v3"]);
        assert!(names(vec![], None).is_empty());
    }
}
