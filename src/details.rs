//! What a printer says about itself -- make, model, serial number, firmware,
//! page count, current problems, paper trays and so on -- read during a normal poll and stored
//! with it (under `details` in the poll's raw SNMP/IPP JSON), then shown on
//! the printer's report page.
//!
//! All of it is optional: printers vary wildly in what they implement, so
//! anything missing is left out and nothing here can fail a poll.

use serde::{Deserialize, Serialize};

use crate::protocols::ipp::{self, AttributeGroup, IppValue};
use crate::protocols::oids;
use crate::protocols::snmp::{SnmpClient, SnmpError, SnmpValue};

/// Per column of a table; far beyond any real printer's trays or alerts.
const MAX_ROWS: usize = 40;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrinterDetails {
    pub make: String,
    /// Often includes the make, as most printers report them as one string.
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// The device as a whole, e.g. "running", and what the printer is doing,
    /// e.g. "idle".
    pub operational_state: String,
    pub status: String,
    pub color: Option<bool>,
    pub duplex: Option<bool>,
    pub hostname: String,
    pub mac: String,
    pub page_count: Option<i64>,
    /// "1", "2c" or "3": what this was read over. Empty for IPP.
    pub snmp_version: String,
    pub uptime_secs: Option<i64>,
    /// Text currently on the printer's own display.
    pub display: String,
    pub problems: Vec<String>,
    pub trays: Vec<Tray>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tray {
    pub name: String,
    pub media: String,
    /// Printer MIB convention: -1 no limit, -2 unknown, -3 "some left".
    pub level: Option<i64>,
    pub capacity: Option<i64>,
    pub unit: String,
    pub fault: bool,
}

impl Tray {
    pub fn level_text(&self) -> String {
        match (self.level, self.capacity) {
            (Some(0), _) => "Empty".to_string(),
            (Some(-3), _) => "Has paper (amount not reported)".to_string(),
            (Some(level), _) if level > 0 && self.unit == "percent" => format!("{level}%"),
            (Some(level), Some(max)) if level > 0 && max > 0 => {
                format!("{level} of {max} {} ({:.0}%)", self.unit, 100.0 * level as f64 / max as f64).replace("  ", " ")
            }
            (Some(level), _) if level > 0 => format!("{level} {}", self.unit).trim().to_string(),
            _ => "Not reported".to_string(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.level == Some(0)
    }
}

impl PrinterDetails {
    pub fn from_raw(raw: Option<&serde_json::Value>) -> Self {
        raw.and_then(|r| r.get("details")).and_then(|d| serde_json::from_value(d.clone()).ok()).unwrap_or_default()
    }

    /// Fills whatever is missing here from `other`.
    pub fn or(mut self, other: PrinterDetails) -> Self {
        // As a pair: one source's make next to the other's combined
        // "make and model" string would show the make twice.
        if self.make.is_empty() && !other.make.is_empty() {
            self.make = other.make;
            self.model = other.model;
        } else if self.model.is_empty() {
            self.model = other.model;
        }
        for (mine, theirs) in [
            (&mut self.serial, other.serial),
            (&mut self.firmware, other.firmware),
            (&mut self.operational_state, other.operational_state),
            (&mut self.status, other.status),
            (&mut self.hostname, other.hostname),
            (&mut self.mac, other.mac),
            (&mut self.snmp_version, other.snmp_version),
            (&mut self.display, other.display),
        ] {
            if mine.is_empty() {
                *mine = theirs;
            }
        }
        self.color = self.color.or(other.color);
        self.duplex = self.duplex.or(other.duplex);
        self.page_count = self.page_count.or(other.page_count);
        self.uptime_secs = self.uptime_secs.or(other.uptime_secs);
        if self.problems.is_empty() {
            self.problems = other.problems;
        }
        if self.trays.is_empty() {
            self.trays = other.trays;
        }
        self
    }
}

/// Some printers repeat the make at the start of the model.
pub fn make_and_model(make: &str, model: &str) -> String {
    if model.to_lowercase().starts_with(&make.to_lowercase()) {
        model.to_string()
    } else {
        format!("{make} {model}").trim().to_string()
    }
}

pub fn uptime_text(secs: i64) -> String {
    let (days, hours, minutes) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

/// Printers pad strings with NULs and spaces, and break display text into
/// lines; flatten all of that to single spaces.
fn clean(text: &str) -> String {
    let printable: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    printable.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------
// SNMP
// ---------------------------------------------------------------------

/// Reads one table column as `(row index, value)`.
async fn column(client: &mut SnmpClient, oid: &str) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
    let rows = match client.walk(oid, 10, MAX_ROWS).await {
        Ok(rows) => rows,
        // Silence means the printer has stopped answering: give up on the
        // rest instead of waiting out a timeout for every column. Any other
        // error is about this one column.
        Err(e @ SnmpError::Timeout(..)) => return Err(e),
        Err(_) => Vec::new(),
    };
    let prefix = format!("{oid}.");
    Ok(rows.into_iter().filter_map(|(o, v)| Some((o.strip_prefix(&prefix)?.to_string(), v))).collect())
}

fn text(value: &SnmpValue) -> String {
    value.as_bytes().map(|b| clean(&String::from_utf8_lossy(b))).unwrap_or_default()
}

fn cell<'a>(column: &'a [(String, SnmpValue)], row: &str) -> Option<&'a SnmpValue> {
    column.iter().find(|(r, _)| r == row).map(|(_, v)| v)
}

/// `device` is the printer's hrDeviceIndex, if known. `ip` is its address;
/// without it, only the more basic details are read. Returns as much as
/// could be read.
pub async fn from_snmp(client: &mut SnmpClient, device: Option<&str>, ip: Option<&str>) -> PrinterDetails {
    let mut details = PrinterDetails::default();
    // An error only means "stopped early"; keep what was read until then.
    let basics = read_snmp(client, device, &mut details).await;
    if let (Ok(()), Some(ip)) = (basics, ip) {
        let _ = read_snmp_identity(client, device, ip, &mut details).await;
    }
    details
}

async fn read_snmp(client: &mut SnmpClient, device: Option<&str>, out: &mut PrinterDetails) -> Result<(), SnmpError> {
    match client.get(&[oids::SYS_UPTIME]).await {
        Ok(values) => out.uptime_secs = values.get(oids::SYS_UPTIME).and_then(|v| v.as_i64()).map(|ticks| ticks / 100),
        Err(e @ SnmpError::Timeout(..)) => return Err(e),
        Err(_) => {}
    }

    // This table also lists the CPU, network card etc., hence the index.
    let descriptions = column(client, oids::HR_DEVICE_DESCR).await?;
    out.model = device.and_then(|d| cell(&descriptions, d)).map(text).unwrap_or_default();
    out.serial = column(client, oids::PRT_SERIAL_NUMBER).await?.iter().map(|(_, v)| text(v)).find(|s| !s.is_empty()).unwrap_or_default();

    let flags = column(client, oids::HR_PRINTER_DETECTED_ERROR_STATE).await?;
    let flags: Vec<String> = flags.first().and_then(|(_, v)| v.as_bytes()).map(error_flags).unwrap_or_default();
    let alert_text = column(client, oids::PRT_ALERT_DESCRIPTION).await?;
    let severities = column(client, oids::PRT_ALERT_SEVERITY).await?;
    for (row, description) in &alert_text {
        let description = text(description);
        if description.is_empty() {
            continue;
        }
        let problem = match cell(&severities, row).and_then(|v| v.as_i64()) {
            Some(3) => format!("Critical: {description}"),
            Some(4 | 5) => format!("Warning: {description}"),
            _ => description,
        };
        if !out.problems.contains(&problem) {
            out.problems.push(problem);
        }
    }
    // The alert table says the same things in more detail, if it's there.
    if out.problems.is_empty() {
        out.problems = flags;
    }

    let display = column(client, oids::PRT_CONSOLE_TEXT).await?;
    out.display = display.iter().map(|(_, v)| text(v)).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" / ");

    let levels = column(client, oids::PRT_INPUT_LEVEL).await?;
    if levels.is_empty() {
        return Ok(());
    }
    out.trays = levels
        .iter()
        .enumerate()
        .map(|(i, (_, level))| Tray { name: format!("Tray {}", i + 1), level: level.as_i64(), ..Default::default() })
        .collect();
    for (oid, set) in [
        (oids::PRT_INPUT_CAPACITY, (|t, v| t.capacity = v.as_i64()) as fn(&mut Tray, &SnmpValue)),
        (oids::PRT_INPUT_UNIT, |t, v| t.unit = v.as_i64().map(tray_unit).unwrap_or_default().to_string()),
        (oids::PRT_INPUT_MEDIA, |t, v| t.media = text(v)),
        // PrtSubUnitStatusTC: +16 means critical alerts, +32 offline.
        (oids::PRT_INPUT_STATUS, |t, v| t.fault = v.as_i64().is_some_and(|s| s > 0 && s & 48 != 0)),
        (oids::PRT_INPUT_DESCRIPTION, set_tray_name),
        (oids::PRT_INPUT_NAME, set_tray_name),
    ] {
        let values = column(client, oid).await?;
        for (tray, (row, _)) in out.trays.iter_mut().zip(&levels) {
            if let Some(value) = cell(&values, row) {
                set(tray, value);
            }
        }
    }
    Ok(())
}

/// The less urgent rest: read last, so that a printer which stops answering
/// halfway has already given its problems and trays.
async fn read_snmp_identity(client: &mut SnmpClient, device: Option<&str>, ip: &str, out: &mut PrinterDetails) -> Result<(), SnmpError> {
    let states = column(client, oids::HR_DEVICE_STATUS).await?;
    if let Some(code) = device.and_then(|d| cell(&states, d)).and_then(|v| v.as_i64()) {
        out.operational_state = oids::hr_device_status_name(code).to_string();
    }

    let counts = column(client, oids::PRT_MARKER_LIFE_COUNT).await?;
    let units = column(client, oids::PRT_MARKER_COUNTER_UNIT).await?;
    // Only if it counts pages: impressions, sheets, or it doesn't say.
    out.page_count = counts
        .iter()
        .find(|(row, _)| matches!(cell(&units, row).and_then(|v| v.as_i64()), None | Some(7 | 8)))
        .and_then(|(_, v)| v.as_i64());

    let colorants = column(client, oids::PRT_MARKER_PROCESS_COLORANTS).await?;
    out.color = colorants.iter().filter_map(|(_, v)| v.as_i64()).filter(|n| *n > 0).max().map(|n| n >= 3);

    let paths = column(client, oids::PRT_MEDIA_PATH_TYPE).await?;
    out.duplex = duplex(&paths.iter().filter_map(|(_, v)| v.as_i64()).collect::<Vec<_>>());

    let interfaces = column(client, oids::IP_ADDRESS_IF_INDEX).await?;
    let own = cell(&interfaces, ip).and_then(|v| v.as_i64()).map(|i| i.to_string());
    let macs = column(client, oids::IF_PHYS_ADDRESS).await?;
    let own_mac = own.and_then(|row| cell(&macs, &row)).and_then(|v| v.as_bytes()).and_then(mac_text);
    out.mac = own_mac.or_else(|| macs.iter().find_map(|(_, v)| v.as_bytes().and_then(mac_text))).unwrap_or_default();

    for oid in [oids::ENT_FIRMWARE_REV, oids::ENT_SOFTWARE_REV] {
        if out.firmware.is_empty() {
            out.firmware = column(client, oid).await?.iter().map(|(_, v)| text(v)).find(|s| !s.is_empty()).unwrap_or_default();
        }
    }
    Ok(())
}

/// From the prtMediaPathType of each paper path. `None` if it isn't clear.
fn duplex(path_types: &[i64]) -> Option<bool> {
    if path_types.iter().any(|t| matches!(t, 3 | 4)) {
        Some(true)
    } else if !path_types.is_empty() && path_types.iter().all(|t| *t == 5) {
        Some(false)
    } else {
        None
    }
}

fn mac_text(bytes: &[u8]) -> Option<String> {
    let real = bytes.len() == 6 && bytes.iter().any(|b| *b != 0);
    real.then(|| bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

/// There's no standard place for a printer's firmware version, but many put
/// it in their sysDescr, e.g. "...; System Software 40.1.2, ESS 1.2.3".
/// ESS is the controller, the part normally quoted as "the" version.
pub fn firmware_from_description(description: &str) -> Option<String> {
    let words: Vec<&str> = description.split(|c: char| c.is_whitespace() || ",;:=()".contains(c)).filter(|w| !w.is_empty()).collect();
    for label in [
        &["firmware", "version"][..],
        &["firmware"],
        &["fw"],
        &["ess"],
        &["controller"],
        &["system", "software"],
        &["software", "version"],
        &["version"],
    ] {
        let found = words.windows(label.len() + 1).find(|w| {
            let version = w[label.len()];
            label.iter().zip(*w).all(|(l, word)| word.eq_ignore_ascii_case(l)) && version.contains(|c: char| c.is_ascii_digit())
        });
        if let Some(w) = found {
            return Some(clean(w[label.len()]));
        }
    }
    None
}

fn set_tray_name(tray: &mut Tray, value: &SnmpValue) {
    let name = text(value);
    if !name.is_empty() {
        tray.name = name;
    }
}

/// PrtCapacityUnitTC.
fn tray_unit(code: i64) -> &'static str {
    match code {
        8 => "sheets",
        16 => "feet",
        17 => "meters",
        18 => "items",
        19 => "percent",
        _ => "",
    }
}

/// hrPrinterDetectedErrorState: a bit string, most significant bit first.
fn error_flags(bits: &[u8]) -> Vec<String> {
    const NAMES: [&str; 15] = [
        "Paper low", "Out of paper", "Toner low", "Out of toner", "Door open", "Paper jam", "Offline", "Service requested",
        "Input tray missing", "Output tray missing", "Toner or drum missing", "Output tray nearly full", "Output tray full",
        "Input tray empty", "Maintenance overdue",
    ];
    NAMES
        .iter()
        .enumerate()
        .filter(|(i, _)| bits.get(i / 8).is_some_and(|byte| byte & (0x80 >> (i % 8)) != 0))
        .map(|(_, name)| name.to_string())
        .collect()
}

// ---------------------------------------------------------------------
// IPP
// ---------------------------------------------------------------------

fn ipp_texts(flat: &AttributeGroup, name: &str) -> Vec<String> {
    let values = flat.get(name).map(|v| v.as_slice()).unwrap_or_default();
    values
        .into_iter()
        .filter_map(|v| match v {
            IppValue::Text(s) => Some(clean(s)),
            IppValue::OctetString(b) => Some(clean(&String::from_utf8_lossy(b))),
            _ => None,
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// Looks a key up in the `KEY:value;KEY:value;` (IEEE 1284 device ID) and
/// `key=value;key=value;` (PWG tray) formats.
fn field(text: &str, separator: char, keys: &[&str]) -> Option<String> {
    text.split(';').find_map(|part| {
        let (key, value) = part.split_once(separator)?;
        let wanted = keys.iter().any(|k| key.trim().eq_ignore_ascii_case(k));
        (wanted && !value.trim().is_empty()).then(|| value.trim().to_string())
    })
}

fn number(flat: &AttributeGroup, name: &str) -> Option<i64> {
    flat.get(name).and_then(|v| v.first()).and_then(|v| v.as_i64())
}

pub fn from_ipp(flat: &AttributeGroup) -> PrinterDetails {
    let one = |name: &str| ipp_texts(flat, name).into_iter().next().unwrap_or_default();
    let device_id = one("printer-device-id");
    let make = field(&device_id, ':', &["MFG", "MANUFACTURER"]).unwrap_or_default();
    let id_model = field(&device_id, ':', &["MDL", "MODEL"]).unwrap_or_default();
    let (make, model) =
        if make.is_empty() || id_model.is_empty() { (String::new(), one("printer-make-and-model")) } else { (make, id_model) };

    let mut problems = ipp_texts(flat, "printer-alert-description");
    if problems.is_empty() {
        problems = ipp_texts(flat, "printer-state-reasons").into_iter().filter(|r| r != "none").map(|r| state_reason_text(&r)).collect();
    }

    let trays = ipp_texts(flat, "printer-input-tray")
        .iter()
        .enumerate()
        .map(|(i, tray)| {
            let number = |key: &str| field(tray, '=', &[key]).and_then(|v| v.parse::<i64>().ok());
            Tray {
                name: field(tray, '=', &["name"]).unwrap_or_else(|| format!("Tray {}", i + 1)),
                media: field(tray, '=', &["media"]).unwrap_or_default(),
                level: number("level"),
                capacity: number("maxcapacity"),
                unit: field(tray, '=', &["unit"]).unwrap_or_else(|| "sheets".to_string()),
                fault: number("status").is_some_and(|s| s > 0 && s & 48 != 0),
            }
        })
        .collect();

    let sides = ipp_texts(flat, "sides-supported");
    PrinterDetails {
        make,
        model,
        firmware: one("printer-firmware-string-version"),
        status: number(flat, "printer-state").map(ipp::printer_state_name).unwrap_or_default().to_string(),
        color: flat.get("color-supported").and_then(|v| v.first()).and_then(|v| match v {
            IppValue::Boolean(b) => Some(*b),
            _ => None,
        }),
        duplex: (!sides.is_empty()).then(|| sides.iter().any(|s| s.starts_with("two-sided"))),
        page_count: number(flat, "printer-impressions-completed"),
        serial: field(&device_id, ':', &["SN", "SERN", "SERIALNUMBER"]).unwrap_or_else(|| one("printer-serial-number")),
        uptime_secs: number(flat, "printer-up-time"),
        display: one("printer-state-message"),
        problems,
        trays,
        // Not available over IPP.
        operational_state: String::new(),
        hostname: String::new(),
        mac: String::new(),
        snmp_version: String::new(),
    }
}

/// `media-empty-error` -> `Error: media empty`.
fn state_reason_text(reason: &str) -> String {
    for (suffix, label) in [("-error", "Error: "), ("-warning", "Warning: "), ("-report", "")] {
        if let Some(rest) = reason.strip_suffix(suffix) {
            return format!("{label}{}", rest.replace('-', " "));
        }
    }
    reason.replace('-', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::ipp::IppAttrValue;

    fn tray(level: i64, capacity: i64, unit: &str) -> Tray {
        Tray { level: Some(level), capacity: Some(capacity), unit: unit.into(), ..Default::default() }
    }

    #[test]
    fn tray_levels_handle_the_mibs_special_values() {
        assert_eq!(tray(125, 500, "sheets").level_text(), "125 of 500 sheets (25%)");
        assert_eq!(tray(0, 500, "sheets").level_text(), "Empty");
        assert_eq!(tray(-3, 500, "sheets").level_text(), "Has paper (amount not reported)");
        assert_eq!(tray(-2, 500, "sheets").level_text(), "Not reported");
        assert_eq!(tray(40, 100, "percent").level_text(), "40%");
        assert_eq!(tray(40, -2, "sheets").level_text(), "40 sheets");
        assert_eq!(Tray::default().level_text(), "Not reported");
    }

    #[test]
    fn error_flags_read_bits_from_the_left() {
        assert!(error_flags(&[]).is_empty());
        assert!(error_flags(&[0, 0]).is_empty());
        assert_eq!(error_flags(&[0b0010_1000]), ["Toner low", "Door open"]);
        assert_eq!(error_flags(&[0, 0b0000_0101]), ["Input tray empty"]);
    }

    #[test]
    fn ipp_details_come_from_the_device_id_and_tray_strings() {
        let text = |s: &str| IppAttrValue::Single(IppValue::Text(s.into()));
        let mut flat = AttributeGroup::new();
        flat.insert("printer-device-id".into(), text("MFG:Acme;CMD:PDF;MDL:Laser 9;SN:X42;"));
        flat.insert("printer-make-and-model".into(), text("Acme Laser 9"));
        flat.insert("printer-state-reasons".into(), text("media-empty-error"));
        flat.insert("printer-input-tray".into(), IppAttrValue::Single(IppValue::OctetString(
            b"type=sheetFeedAutoRemovableTray;maxcapacity=250;level=0;status=16;name=Tray 2;".to_vec(),
        )));
        let d = from_ipp(&flat);
        assert_eq!((d.make.as_str(), d.model.as_str(), d.serial.as_str()), ("Acme", "Laser 9", "X42"));
        assert_eq!(d.problems, ["Error: media empty"]);
        assert_eq!((d.trays[0].name.as_str(), d.trays[0].level_text().as_str(), d.trays[0].fault), ("Tray 2", "Empty", true));

        flat.remove("printer-device-id");
        let d = from_ipp(&flat);
        assert_eq!((d.make.as_str(), d.model.as_str()), ("", "Acme Laser 9"));
    }

    #[test]
    fn firmware_is_found_in_common_descriptions() {
        for (description, version) in [
            ("Acme V7 Color MFP; System Software 40.1.2, ESS 1.2.3", Some("1.2.3")),
            ("Acme V7 Color MFP; System 40.1.2, Controller 1.2.3", Some("1.2.3")),
            ("Acme C4 MFP; Net 51.53,ESS 1.53.1,IOT 05.09.00", Some("1.53.1")),
            ("Acme MS810 version NH.DN.P210 kernel 3.0.0", Some("NH.DN.P210")),
            ("Laser, Firmware Version: 2.1;", Some("2.1")),
            ("ACME ETHERNET MULTI-ENVIRONMENT,ROM none,JD153", None),
            ("Business class printer, any version", None),
            ("", None),
        ] {
            assert_eq!(firmware_from_description(description).as_deref(), version, "{description}");
        }
    }

    #[test]
    fn duplex_and_mac_are_only_given_when_known() {
        assert_eq!(duplex(&[5, 3]), Some(true));
        assert_eq!(duplex(&[5, 5]), Some(false));
        assert_eq!(duplex(&[5, 2]), None);
        assert_eq!(duplex(&[]), None);
        assert_eq!(mac_text(&[0, 0, 0x5e, 0, 0x53, 0xaf]).as_deref(), Some("00:00:5E:00:53:AF"));
        assert_eq!(mac_text(&[0; 6]), None);
        assert_eq!(mac_text(b""), None);
    }

    #[test]
    fn merging_never_repeats_the_make() {
        let snmp = PrinterDetails { model: "Acme Laser 9".into(), serial: "S1".into(), ..Default::default() };
        let ipp = PrinterDetails { make: "Acme".into(), model: "Laser 9".into(), serial: "S2".into(), ..Default::default() };
        let merged = snmp.or(ipp);
        assert_eq!((merged.make.as_str(), merged.model.as_str(), merged.serial.as_str()), ("Acme", "Laser 9", "S1"));
    }

    #[test]
    fn the_make_is_shown_once() {
        assert_eq!(make_and_model("Acme", "Laser 9"), "Acme Laser 9");
        assert_eq!(make_and_model("ACME", "Acme Laser 9"), "Acme Laser 9");
        assert_eq!(make_and_model("", "Acme Laser 9"), "Acme Laser 9");
        assert_eq!(make_and_model("Acme", ""), "Acme");
    }

    #[test]
    fn uptime_and_padded_text_are_readable() {
        assert_eq!(uptime_text(3 * 86400 + 2 * 3600 + 61), "3d 2h 1m");
        assert_eq!(uptime_text(59), "0m");
        assert_eq!(clean("Ready\0\0\n  To Print "), "Ready To Print");
    }
}
