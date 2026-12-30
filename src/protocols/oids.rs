//! Well-known SNMP OIDs used when polling printers, and the enum lookup
//! tables for their values. Sources: RFC 1213 (MIB-II), RFC 2790 (Host
//! Resources MIB), RFC 3805 (Printer MIB).

pub const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
pub const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
pub const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";

/// hrPrinterStatus (Host Resources MIB, RFC 2790): usually a single-row
/// table on a printer device; GETBULK from the base OID returns the first
/// (and typically only) row directly, without needing to know the
/// hrDeviceIndex in advance.
pub const HR_PRINTER_STATUS: &str = "1.3.6.1.2.1.25.3.5.1.1";
pub const HR_PRINTER_DETECTED_ERROR_STATE: &str = "1.3.6.1.2.1.25.3.5.1.2";

pub fn hr_printer_status_name(code: i64) -> &'static str {
    match code {
        1 => "other",
        2 => "unknown",
        3 => "idle",
        4 => "printing",
        5 => "warmup",
        _ => "unrecognized",
    }
}

/// hrDeviceDescr: for the printer's own row, normally its make and model.
pub const HR_DEVICE_DESCR: &str = "1.3.6.1.2.1.25.3.2.1.3";

pub const HR_DEVICE_STATUS: &str = "1.3.6.1.2.1.25.3.2.1.5";

pub fn hr_device_status_name(code: i64) -> &'static str {
    match code {
        1 => "unknown",
        2 => "running",
        3 => "warning",
        4 => "testing",
        5 => "down",
        _ => "unrecognized",
    }
}

// Network interfaces (IF-MIB) and which of them has an address (IP-MIB).
pub const IF_PHYS_ADDRESS: &str = "1.3.6.1.2.1.2.2.1.6";
pub const IP_ADDRESS_IF_INDEX: &str = "1.3.6.1.2.1.4.20.1.2";

// ENTITY-MIB (RFC 6933), one row per physical part.
pub const ENT_FIRMWARE_REV: &str = "1.3.6.1.2.1.47.1.1.1.1.9";
pub const ENT_SOFTWARE_REV: &str = "1.3.6.1.2.1.47.1.1.1.1.10";

// Printer MIB (RFC 3805) columns behind the report page's printer details.
pub const PRT_GENERAL_TABLE: &str = "1.3.6.1.2.1.43.5.1.1";
pub const PRT_SERIAL_NUMBER: &str = "1.3.6.1.2.1.43.5.1.1.17";
pub const PRT_INPUT_UNIT: &str = "1.3.6.1.2.1.43.8.2.1.8";
pub const PRT_INPUT_CAPACITY: &str = "1.3.6.1.2.1.43.8.2.1.9";
pub const PRT_INPUT_LEVEL: &str = "1.3.6.1.2.1.43.8.2.1.10";
pub const PRT_INPUT_STATUS: &str = "1.3.6.1.2.1.43.8.2.1.11";
pub const PRT_INPUT_MEDIA: &str = "1.3.6.1.2.1.43.8.2.1.12";
pub const PRT_INPUT_NAME: &str = "1.3.6.1.2.1.43.8.2.1.13";
pub const PRT_INPUT_DESCRIPTION: &str = "1.3.6.1.2.1.43.8.2.1.18";
pub const PRT_MARKER_COUNTER_UNIT: &str = "1.3.6.1.2.1.43.10.2.1.3";
pub const PRT_MARKER_LIFE_COUNT: &str = "1.3.6.1.2.1.43.10.2.1.4";
pub const PRT_MARKER_PROCESS_COLORANTS: &str = "1.3.6.1.2.1.43.10.2.1.6";
pub const PRT_MEDIA_PATH_TYPE: &str = "1.3.6.1.2.1.43.13.4.1.9";
pub const PRT_CONSOLE_TEXT: &str = "1.3.6.1.2.1.43.16.5.1.2";
pub const PRT_ALERT_SEVERITY: &str = "1.3.6.1.2.1.43.18.1.1.2";
pub const PRT_ALERT_DESCRIPTION: &str = "1.3.6.1.2.1.43.18.1.1.8";

/// Printer MIB prtMarkerSuppliesTable (RFC 3805).
pub const PRT_MARKER_SUPPLIES_TABLE: &str = "1.3.6.1.2.1.43.11.1.1";
pub const PRT_MARKER_COLORANT_VALUE: &str = "1.3.6.1.2.1.43.12.1.1.4";

pub fn supply_unit_name(code: i64) -> &'static str {
    match code {
        1 => "other",
        2 => "unknown",
        3 => "tenThousandthsOfInches",
        4 => "micrometers",
        7 => "impressions",
        8 => "sheets",
        11 => "hours",
        12 => "thousandthsOfOunces",
        13 => "tenthsOfGrams",
        14 => "hundrethsOfFluidOunces",
        15 => "tenthsOfMilliliters",
        16 => "feet",
        17 => "meters",
        19 => "percent",
        _ => "unrecognized",
    }
}

pub fn supply_type_name(code: i64) -> &'static str {
    match code {
        1 => "other",
        2 => "unknown",
        3 => "toner",
        4 => "wasteToner",
        5 => "ink",
        6 => "inkCartridge",
        7 => "inkRibbon",
        8 => "wasteInk",
        9 => "opc",
        10 => "developer",
        11 => "fuserOil",
        12 => "solidWax",
        13 => "ribbonWax",
        14 => "wasteWax",
        15 => "fuser",
        16 => "coronaWire",
        17 => "fuserOilWick",
        18 => "cleanerUnit",
        19 => "fuserCleaningPad",
        20 => "transferUnit",
        21 => "tonerCartridge",
        22 => "fuserOiler",
        _ => "unrecognized",
    }
}
