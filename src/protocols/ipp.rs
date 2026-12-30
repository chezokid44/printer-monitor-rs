//! A hand-written IPP (Internet Printing Protocol, RFC 8010/8011) client: no
//! `ipp`/`pyipp`/`pycups` crate -- `reqwest` only for the plain HTTP POST
//! transport that IPP rides on top of, and our own binary encoder/decoder
//! for the IPP payload itself. Direct port of `monitor/protocols/ipp.py`
//! from the Django version of this project, which was verified against a
//! fake HTTP/IPP server during that build.
//!
//! Only what's needed for polling is implemented: building a
//! Get-Printer-Attributes request and parsing whatever attribute groups
//! come back. Nothing here submits print jobs.

use std::collections::HashMap;
use std::time::Duration;

// --- Delimiter (group) tags ---
pub const TAG_OPERATION_ATTRIBUTES: u8 = 0x01;
pub const TAG_JOB_ATTRIBUTES: u8 = 0x02;
pub const TAG_END_OF_ATTRIBUTES: u8 = 0x03;
pub const TAG_PRINTER_ATTRIBUTES: u8 = 0x04;
pub const TAG_UNSUPPORTED_ATTRIBUTES: u8 = 0x05;
pub const TAG_SUBSCRIPTION_ATTRIBUTES: u8 = 0x06;
pub const TAG_EVENT_NOTIFICATION_ATTRIBUTES: u8 = 0x07;

fn group_tag_name(tag: u8) -> String {
    match tag {
        TAG_OPERATION_ATTRIBUTES => "operation-attributes".to_string(),
        TAG_JOB_ATTRIBUTES => "job-attributes".to_string(),
        TAG_PRINTER_ATTRIBUTES => "printer-attributes".to_string(),
        TAG_UNSUPPORTED_ATTRIBUTES => "unsupported-attributes".to_string(),
        TAG_SUBSCRIPTION_ATTRIBUTES => "subscription-attributes".to_string(),
        TAG_EVENT_NOTIFICATION_ATTRIBUTES => "event-notification-attributes".to_string(),
        _ => format!("group-0x{tag:02x}"),
    }
}

// --- Value tags (the ones we need to build requests / read printer replies) ---
pub const TAG_UNSUPPORTED: u8 = 0x10;
pub const TAG_UNKNOWN: u8 = 0x12;
pub const TAG_NO_VALUE: u8 = 0x13;
pub const TAG_INTEGER: u8 = 0x21;
pub const TAG_BOOLEAN: u8 = 0x22;
pub const TAG_ENUM: u8 = 0x23;
pub const TAG_OCTET_STRING: u8 = 0x30;
pub const TAG_DATETIME: u8 = 0x31;
pub const TAG_RESOLUTION: u8 = 0x32;
pub const TAG_RANGE_OF_INTEGER: u8 = 0x33;
pub const TAG_TEXT_WITHOUT_LANGUAGE: u8 = 0x41;
pub const TAG_NAME_WITHOUT_LANGUAGE: u8 = 0x42;
pub const TAG_KEYWORD: u8 = 0x44;
pub const TAG_URI: u8 = 0x45;
pub const TAG_URI_SCHEME: u8 = 0x46;
pub const TAG_CHARSET: u8 = 0x47;
pub const TAG_NATURAL_LANGUAGE: u8 = 0x48;
pub const TAG_MIME_MEDIA_TYPE: u8 = 0x49;

pub const OP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;

/// Attributes we ask for when polling. Keep this list tight -- most
/// printers happily return more than asked, but a long requested-attributes
/// list on a cheap embedded IPP stack occasionally trips a "bad request".
pub const DEFAULT_REQUESTED_ATTRIBUTES: &[&str] = &[
    "printer-state",
    "printer-state-reasons",
    "printer-state-message",
    "printer-is-accepting-jobs",
    "printer-up-time",
    "printer-info",
    "printer-make-and-model",
    "marker-names",
    "marker-colors",
    "marker-types",
    "marker-levels",
    "marker-high-levels",
    "marker-low-levels",
];

/// Extras for the report page's printer details (PWG 5100.9/5100.13). Asked
/// for in a request of their own, so that a printer which rejects them still
/// answers the main one.
pub const DETAIL_ATTRIBUTES: &[&str] = &[
    "printer-device-id",
    "printer-serial-number",
    "printer-alert-description",
    "printer-input-tray",
    "printer-firmware-string-version",
    "printer-impressions-completed",
    "color-supported",
    "sides-supported",
];

pub fn printer_state_name(code: i64) -> &'static str {
    match code {
        3 => "idle",
        4 => "processing",
        5 => "stopped",
        _ => "unrecognized",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IppError {
    #[error("{0}")]
    Protocol(String),
    #[error("could not reach {host}:{port}{path}: {reason}")]
    Connection { host: String, port: u16, path: String, reason: String },
    #[error("HTTP {status} from {host}:{port}{path}")]
    Http { status: u16, host: String, port: u16, path: String },
    #[error("IPP status 0x{0:04x}")]
    Status(u16),
}

#[derive(Debug, Clone, PartialEq)]
pub enum IppValue {
    Integer(i64),
    Boolean(bool),
    Text(String),
    OctetString(Vec<u8>),
    Range(i64, i64),
    Resolution { x: i64, y: i64, units: u8 },
    DateTime(Vec<u8>),
    Unsupported,
    Unknown,
    NoValue,
    Raw(Vec<u8>),
}

impl IppValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            IppValue::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            IppValue::Text(s) => Some(s),
            _ => None,
        }
    }
}

/// An IPP attribute either has one value, or several (1setOf), signalled on
/// the wire by "additional value" entries with a zero-length name that
/// continue the preceding attribute -- mirrors the Python version's
/// behaviour of upgrading a bare value into a list on the first repeat.
#[derive(Debug, Clone, PartialEq)]
pub enum IppAttrValue {
    Single(IppValue),
    Multiple(Vec<IppValue>),
}

impl IppAttrValue {
    pub fn first(&self) -> Option<&IppValue> {
        match self {
            IppAttrValue::Single(v) => Some(v),
            IppAttrValue::Multiple(vs) => vs.first(),
        }
    }

    pub fn as_slice(&self) -> Vec<&IppValue> {
        match self {
            IppAttrValue::Single(v) => vec![v],
            IppAttrValue::Multiple(vs) => vs.iter().collect(),
        }
    }
}

pub type AttributeGroup = HashMap<String, IppAttrValue>;
pub type AttributeGroups = HashMap<String, AttributeGroup>;

fn encode_attr(tag: u8, name: &str, value: &[u8]) -> Vec<u8> {
    let name_b = name.as_bytes();
    let mut out = Vec::with_capacity(5 + name_b.len() + value.len());
    out.push(tag);
    out.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn encode_additional_value(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + value.len());
    out.push(tag);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// Pure, dependency-free request encoder (no `rand`, no network) -- callers
/// that want a random request ID generate one themselves and pass it in, so
/// this function (along with `parse_attribute_groups`/`parse_response`
/// below) can be compiled and tested outside this crate without any
/// external dependency. See the crate README for how this was verified.
pub fn build_get_printer_attributes_request(
    printer_uri: &str,
    requested_attributes: &[&str],
    request_id: i64,
    version: (u8, u8),
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(version.0);
    out.push(version.1);
    out.extend_from_slice(&OP_GET_PRINTER_ATTRIBUTES.to_be_bytes());
    out.extend_from_slice(&(request_id as u32).to_be_bytes());
    out.push(TAG_OPERATION_ATTRIBUTES);
    out.extend(encode_attr(TAG_CHARSET, "attributes-charset", b"utf-8"));
    out.extend(encode_attr(TAG_NATURAL_LANGUAGE, "attributes-natural-language", b"en"));
    out.extend(encode_attr(TAG_URI, "printer-uri", printer_uri.as_bytes()));
    for (i, attr) in requested_attributes.iter().enumerate() {
        if i == 0 {
            out.extend(encode_attr(TAG_KEYWORD, "requested-attributes", attr.as_bytes()));
        } else {
            out.extend(encode_additional_value(TAG_KEYWORD, attr.as_bytes()));
        }
    }
    out.push(TAG_END_OF_ATTRIBUTES);
    out
}

fn decode_value(tag: u8, raw: &[u8]) -> IppValue {
    match tag {
        TAG_INTEGER | TAG_ENUM => {
            let mut buf = [0u8; 4];
            let n = raw.len().min(4);
            buf[4 - n..].copy_from_slice(&raw[raw.len() - n..]);
            let mut v = i32::from_be_bytes(buf) as i64;
            // Sign-extend correctly even if raw happened to be shorter than
            // 4 bytes (shouldn't happen on the wire, but be defensive).
            if n < 4 && n > 0 && (raw[0] & 0x80) != 0 {
                v -= 1i64 << (8 * n);
                v = (v as i32) as i64;
            }
            IppValue::Integer(v)
        }
        TAG_BOOLEAN => IppValue::Boolean(raw.first().map(|b| *b != 0).unwrap_or(false)),
        TAG_TEXT_WITHOUT_LANGUAGE
        | TAG_NAME_WITHOUT_LANGUAGE
        | TAG_KEYWORD
        | TAG_URI
        | TAG_URI_SCHEME
        | TAG_CHARSET
        | TAG_NATURAL_LANGUAGE
        | TAG_MIME_MEDIA_TYPE => IppValue::Text(String::from_utf8_lossy(raw).to_string()),
        TAG_OCTET_STRING => IppValue::OctetString(raw.to_vec()),
        TAG_RANGE_OF_INTEGER if raw.len() >= 8 => {
            let lo = i32::from_be_bytes(raw[0..4].try_into().unwrap()) as i64;
            let hi = i32::from_be_bytes(raw[4..8].try_into().unwrap()) as i64;
            IppValue::Range(lo, hi)
        }
        TAG_RESOLUTION if raw.len() >= 9 => {
            let x = i32::from_be_bytes(raw[0..4].try_into().unwrap()) as i64;
            let y = i32::from_be_bytes(raw[4..8].try_into().unwrap()) as i64;
            IppValue::Resolution { x, y, units: raw[8] }
        }
        TAG_DATETIME => IppValue::DateTime(raw.to_vec()),
        TAG_UNSUPPORTED => IppValue::Unsupported,
        TAG_UNKNOWN => IppValue::Unknown,
        TAG_NO_VALUE => IppValue::NoValue,
        _ => IppValue::Raw(raw.to_vec()),
    }
}

/// Parses IPP attribute groups starting at `pos` until (and consuming) the
/// end-of-attributes-tag. Returns `(groups, position_after)`.
pub fn parse_attribute_groups(data: &[u8], start_pos: usize) -> Result<(AttributeGroups, usize), IppError> {
    let mut groups: AttributeGroups = HashMap::new();
    let mut current_group: Option<String> = None;
    let mut last_attr_name: Option<String> = None;
    let mut pos = start_pos;

    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        if tag == TAG_END_OF_ATTRIBUTES {
            break;
        }
        if tag <= 0x0F {
            let name = group_tag_name(tag);
            groups.entry(name.clone()).or_default();
            current_group = Some(name);
            last_attr_name = None;
            continue;
        }
        if pos + 2 > data.len() {
            return Err(IppError::Protocol("truncated attribute (name length)".into()));
        }
        let name_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + name_len > data.len() {
            return Err(IppError::Protocol("truncated attribute (name)".into()));
        }
        let name = String::from_utf8_lossy(&data[pos..pos + name_len]).to_string();
        pos += name_len;
        if pos + 2 > data.len() {
            return Err(IppError::Protocol("truncated attribute (value length)".into()));
        }
        let value_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + value_len > data.len() {
            return Err(IppError::Protocol("truncated attribute (value)".into()));
        }
        let raw_value = &data[pos..pos + value_len];
        pos += value_len;
        let value = decode_value(tag, raw_value);

        let group_name = current_group
            .clone()
            .ok_or_else(|| IppError::Protocol("attribute value encountered outside any attribute group".into()))?;
        let group = groups.entry(group_name).or_default();

        if name_len == 0 {
            let last = last_attr_name
                .clone()
                .ok_or_else(|| IppError::Protocol("attribute continuation with no preceding attribute".into()))?;
            let entry = group.remove(&last);
            let merged = match entry {
                Some(IppAttrValue::Single(existing)) => IppAttrValue::Multiple(vec![existing, value]),
                Some(IppAttrValue::Multiple(mut vs)) => {
                    vs.push(value);
                    IppAttrValue::Multiple(vs)
                }
                None => IppAttrValue::Single(value),
            };
            group.insert(last, merged);
        } else {
            group.insert(name.clone(), IppAttrValue::Single(value));
            last_attr_name = Some(name);
        }
    }

    Ok((groups, pos))
}

pub struct ParsedResponse {
    pub version: (u8, u8),
    pub status_code: u16,
    pub request_id: i64,
    pub groups: AttributeGroups,
}

pub fn parse_response(data: &[u8]) -> Result<ParsedResponse, IppError> {
    if data.len() < 8 {
        return Err(IppError::Protocol("IPP response too short to contain a header".into()));
    }
    let version = (data[0], data[1]);
    let status_code = u16::from_be_bytes([data[2], data[3]]);
    let request_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as i64;
    let (groups, _pos) = parse_attribute_groups(data, 8)?;
    Ok(ParsedResponse { version, status_code, request_id, groups })
}

fn random_request_id() -> i64 {
    let v = rand::random::<u32>() & 0x7FFF_FFFF;
    if v == 0 {
        1
    } else {
        v as i64
    }
}

// ---------------------------------------------------------------------
// The client (needs `reqwest` + `rand` -- not exercised by the
// dependency-free verification harness described in the README).
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct IppClient {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub use_tls: bool,
    pub timeout: Duration,
}

impl Default for IppClient {
    fn default() -> Self {
        IppClient {
            host: String::new(),
            port: 631,
            path: "/ipp/print".to_string(),
            use_tls: false,
            timeout: Duration::from_secs(4),
        }
    }
}

impl IppClient {
    pub fn new(host: impl Into<String>) -> Self {
        IppClient { host: host.into(), ..Default::default() }
    }

    fn normalized_path(&self) -> String {
        if self.path.starts_with('/') {
            self.path.clone()
        } else {
            format!("/{}", self.path)
        }
    }

    pub fn printer_uri(&self) -> String {
        let scheme = if self.use_tls { "ipps" } else { "ipp" };
        format!("{scheme}://{}:{}{}", self.host, self.port, self.normalized_path())
    }

    fn http_url(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        format!("{scheme}://{}:{}{}", self.host, self.port, self.normalized_path())
    }

    pub async fn get_printer_attributes(&self, requested_attributes: Option<&[&str]>) -> Result<ParsedResponse, IppError> {
        let attrs = requested_attributes.unwrap_or(DEFAULT_REQUESTED_ATTRIBUTES);
        let body = build_get_printer_attributes_request(&self.printer_uri(), attrs, random_request_id(), (1, 1));

        let conn_err = |source: reqwest::Error| IppError::Connection {
            host: self.host.clone(),
            port: self.port,
            path: self.normalized_path(),
            reason: source.to_string(),
        };

        // SSL verification is intentionally disabled here, same as the
        // Python version -- most printers' embedded IPP/HTTPS stacks serve
        // self-signed certificates and there is no CA to validate against
        // on a private management network.
        let client = reqwest::Client::builder()
            .timeout(self.timeout)
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(conn_err)?;

        let resp = client
            .post(self.http_url())
            .header("Content-Type", "application/ipp")
            .body(body)
            .send()
            .await
            .map_err(conn_err)?;

        let status = resp.status();
        if !status.is_success() {
            return Err(IppError::Http {
                status: status.as_u16(),
                host: self.host.clone(),
                port: self.port,
                path: self.normalized_path(),
            });
        }
        let data = resp.bytes().await.map_err(conn_err)?;
        parse_response(&data)
    }

    /// Convenience wrapper: merges the printer-attributes group into a flat
    /// `{name: value}` map, and returns `IppError::Status` on a non-success
    /// status code (status classes >= 0x0400 are errors).
    pub async fn get_printer_attributes_flat(&self, requested_attributes: Option<&[&str]>) -> Result<AttributeGroup, IppError> {
        let parsed = self.get_printer_attributes(requested_attributes).await?;
        if parsed.status_code >= 0x0400 {
            return Err(IppError::Status(parsed.status_code));
        }
        Ok(parsed.groups.get("printer-attributes").cloned().unwrap_or_default())
    }
}
