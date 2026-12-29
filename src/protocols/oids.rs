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
