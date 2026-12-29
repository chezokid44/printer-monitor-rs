//! Minimal BER (Basic Encoding Rules) / ASN.1 encode-decode primitives,
//! hand written for SNMP -- no external ASN.1/BER crate. SNMP only ever
//! needs a small subset of BER (definite-length encoding, no indefinite
//! length, no BER sets), so this module is intentionally narrow rather
//! than a general ASN.1 toolkit.
//!
//! Reference: ITU-T X.690, and RFC 1157 / RFC 3416 appendices describing
//! the SNMP encoding of INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER,
//! SEQUENCE, and the SNMP-specific application tags (IpAddress, Counter32,
//! Gauge32, TimeTicks, Opaque, Counter64).

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;

pub const TAG_IPADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;

pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

pub const PDU_GET_REQUEST: u8 = 0xA0;
pub const PDU_GET_NEXT_REQUEST: u8 = 0xA1;
pub const PDU_GET_RESPONSE: u8 = 0xA2;
pub const PDU_SET_REQUEST: u8 = 0xA3;
pub const PDU_GET_BULK_REQUEST: u8 = 0xA5;
pub const PDU_INFORM_REQUEST: u8 = 0xA6;
pub const PDU_SNMPV2_TRAP: u8 = 0xA7;
pub const PDU_REPORT: u8 = 0xA8;

#[derive(Debug)]
pub enum BerError {
    TruncatedLength,
    IndefiniteLengthUnsupported,
    TruncatedTlv,
    InvalidOid(String),
}

impl std::fmt::Display for BerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BerError::TruncatedLength => write!(f, "truncated BER length"),
            BerError::IndefiniteLengthUnsupported => write!(f, "indefinite length not supported"),
            BerError::TruncatedTlv => write!(f, "truncated TLV"),
            BerError::InvalidOid(s) => write!(f, "invalid OID: {s}"),
        }
    }
}
impl std::error::Error for BerError {}

pub fn encode_length(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let mut bytes = Vec::new();
        let mut v = n;
        while v > 0 {
            bytes.insert(0, (v & 0xFF) as u8);
            v >>= 8;
        }
        let mut out = vec![0x80 | (bytes.len() as u8)];
        out.extend(bytes);
        out
    }
}

pub fn decode_length(data: &[u8], pos: usize) -> Result<(usize, usize), BerError> {
    if pos >= data.len() {
        return Err(BerError::TruncatedLength);
    }
    let first = data[pos];
    let mut pos = pos + 1;
    if first < 0x80 {
        Ok((first as usize, pos))
    } else {
        let num_bytes = (first & 0x7F) as usize;
        if num_bytes == 0 {
            return Err(BerError::IndefiniteLengthUnsupported);
        }
        if pos + num_bytes > data.len() {
            return Err(BerError::TruncatedLength);
        }
        let mut length: usize = 0;
        for &b in &data[pos..pos + num_bytes] {
            length = (length << 8) | (b as usize);
        }
        pos += num_bytes;
        Ok((length, pos))
    }
}

pub fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(encode_length(value.len()));
    out.extend_from_slice(value);
    out
}

/// Returns (tag, value_bytes, position_after_value).
pub fn decode_tlv(data: &[u8], pos: usize) -> Result<(u8, &[u8], usize), BerError> {
    if pos >= data.len() {
        return Err(BerError::TruncatedTlv);
    }
    let tag = data[pos];
    let (length, pos) = decode_length(data, pos + 1)?;
    if pos + length > data.len() {
        return Err(BerError::TruncatedTlv);
    }
    Ok((tag, &data[pos..pos + length], pos + length))
}

pub fn encode_integer_tag(value: i64, tag: u8) -> Vec<u8> {
    let body = if value == 0 {
        vec![0u8]
    } else {
        let mut bytes = value.to_be_bytes().to_vec();
        // Trim redundant leading sign-extension bytes, keeping at least one.
        while bytes.len() > 1
            && ((bytes[0] == 0x00 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0))
        {
            bytes.remove(0);
        }
        bytes
    };
    encode_tlv(tag, &body)
}

pub fn encode_integer(value: i64) -> Vec<u8> {
    encode_integer_tag(value, TAG_INTEGER)
}

pub fn decode_integer(value: &[u8]) -> i64 {
    if value.is_empty() {
        return 0;
    }
    let negative = value[0] & 0x80 != 0;
    let mut buf = [if negative { 0xFFu8 } else { 0x00u8 }; 8];
    let n = value.len().min(8);
    buf[8 - n..].copy_from_slice(&value[value.len() - n..]);
    i64::from_be_bytes(buf)
}

/// Encodes a non-negative value with an application tag (Counter32,
/// Gauge32/Unsigned32, TimeTicks, Counter64). Still needs a leading 0x00 if
/// the top bit of the highest byte would otherwise look like a sign bit.
pub fn encode_unsigned(value: u64, tag: u8) -> Vec<u8> {
    let body = if value == 0 {
        vec![0u8]
    } else {
        let full = value.to_be_bytes();
        let first_nonzero = full.iter().position(|&b| b != 0).unwrap_or(7);
        let mut bytes = full[first_nonzero..].to_vec();
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0x00);
        }
        bytes
    };
    encode_tlv(tag, &body)
}

pub fn decode_unsigned(value: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = value.len().min(8);
    buf[8 - n..].copy_from_slice(&value[value.len() - n..]);
    u64::from_be_bytes(buf)
}

pub fn encode_octet_string_tag(value: &[u8], tag: u8) -> Vec<u8> {
    encode_tlv(tag, value)
}

pub fn encode_octet_string(value: &[u8]) -> Vec<u8> {
    encode_octet_string_tag(value, TAG_OCTET_STRING)
}

pub fn encode_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

pub fn encode_oid(dotted: &str) -> Result<Vec<u8>, BerError> {
    let arcs: Vec<u64> = dotted
        .trim_matches('.')
        .split('.')
        .map(|s| s.parse::<u64>().map_err(|_| BerError::InvalidOid(dotted.to_string())))
        .collect::<Result<_, _>>()?;
    encode_oid_arcs(&arcs)
}

pub fn encode_oid_arcs(arcs: &[u64]) -> Result<Vec<u8>, BerError> {
    if arcs.len() < 2 {
        return Err(BerError::InvalidOid("OID needs at least 2 arcs".into()));
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return Err(BerError::InvalidOid(format!("invalid OID prefix arcs: {:?}", &arcs[..2])));
    }
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut chunk = vec![(arc & 0x7F) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.insert(0, ((rest & 0x7F) | 0x80) as u8);
            rest >>= 7;
        }
        body.extend(chunk);
    }
    Ok(encode_tlv(TAG_OID, &body))
}

pub fn decode_oid(value: &[u8]) -> String {
    if value.is_empty() {
        return String::new();
    }
    let first = value[0] as u64;
    let mut arcs = vec![first / 40, first % 40];
    let mut n: u64 = 0;
    for &b in &value[1..] {
        n = (n << 7) | ((b & 0x7F) as u64);
        if b & 0x80 == 0 {
            arcs.push(n);
            n = 0;
        }
    }
    arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")
}

pub fn encode_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    encode_tlv(TAG_SEQUENCE, &total)
}

/// Yields (tag, value_bytes) for each top-level TLV inside a SEQUENCE's
/// already-unwrapped content bytes.
pub fn iter_sequence(value: &[u8]) -> Result<Vec<(u8, &[u8])>, BerError> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < value.len() {
        let (tag, item_value, new_pos) = decode_tlv(value, pos)?;
        out.push((tag, item_value));
        pos = new_pos;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_roundtrip_small_values() {
        for v in [0i64, 1, -1, 127, 128, -128, -129, 255, 256, -256, 65535, -65536] {
            let encoded = encode_integer(v);
            let (tag, value, pos) = decode_tlv(&encoded, 0).unwrap();
            assert_eq!(tag, TAG_INTEGER);
            assert_eq!(pos, encoded.len());
            assert_eq!(decode_integer(value), v, "roundtrip failed for {v}");
        }
    }

    #[test]
    fn integer_matches_known_ber_encoding() {
        // 0 -> 02 01 00 ; 127 -> 02 01 7F ; 128 -> 02 02 00 80 (needs leading
        // zero so the high bit isn't read as a sign bit) ; -128 -> 02 01 80
        assert_eq!(encode_integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(encode_integer(127), vec![0x02, 0x01, 0x7F]);
        assert_eq!(encode_integer(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(encode_integer(-128), vec![0x02, 0x01, 0x80]);
        assert_eq!(encode_integer(256), vec![0x02, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn unsigned_roundtrip() {
        for v in [0u64, 1, 127, 128, 255, 256, 4294967295, 18446744073709551615] {
            let encoded = encode_unsigned(v, TAG_COUNTER32);
            let (tag, value, _) = decode_tlv(&encoded, 0).unwrap();
            assert_eq!(tag, TAG_COUNTER32);
            assert_eq!(decode_unsigned(value), v);
        }
    }

    #[test]
    fn oid_roundtrip_well_known() {
        // sysDescr.0
        let oid = "1.3.6.1.2.1.1.1.0";
        let encoded = encode_oid(oid).unwrap();
        let (tag, value, pos) = decode_tlv(&encoded, 0).unwrap();
        assert_eq!(tag, TAG_OID);
        assert_eq!(pos, encoded.len());
        assert_eq!(decode_oid(value), oid);
    }

    #[test]
    fn oid_matches_known_ber_encoding() {
        // 1.3.6.1.2.1.1.1.0 -> first byte = 1*40+3 = 43 = 0x2B, then 6,1,2,1,1,1,0
        let encoded = encode_oid("1.3.6.1.2.1.1.1.0").unwrap();
        assert_eq!(encoded, vec![0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    }

    #[test]
    fn oid_with_large_arc_needs_multibyte_encoding() {
        // Printer-MIB prtMarkerSuppliesLevel: 1.3.6.1.2.1.43.11.1.1.9.1
        // arc 43 > 127? no, 43 fits one byte. Use an arc >= 128 to force
        // multi-byte base-128 encoding: enterprise-ish OID with arc 12345.
        let arcs = [1u64, 3, 6, 1, 4, 1, 12345, 1];
        let encoded = encode_oid_arcs(&arcs).unwrap();
        let (tag, value, _) = decode_tlv(&encoded, 0).unwrap();
        assert_eq!(tag, TAG_OID);
        let decoded = decode_oid(value);
        let expected = arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".");
        assert_eq!(decoded, expected);
    }

    #[test]
    fn sequence_and_varbind_shape() {
        // Build a GetRequest-like varbind: SEQUENCE { OID, NULL }
        let oid = encode_oid("1.3.6.1.2.1.1.1.0").unwrap();
        let null = encode_null();
        let varbind = encode_sequence(&[&oid, &null]);
        let (tag, content, pos) = decode_tlv(&varbind, 0).unwrap();
        assert_eq!(tag, TAG_SEQUENCE);
        assert_eq!(pos, varbind.len());
        let items = iter_sequence(content).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, TAG_OID);
        assert_eq!(decode_oid(items[0].1), "1.3.6.1.2.1.1.1.0");
        assert_eq!(items[1].0, TAG_NULL);
        assert_eq!(items[1].1.len(), 0);
    }

    #[test]
    fn octet_string_roundtrip() {
        let s = b"public";
        let encoded = encode_octet_string(s);
        let (tag, value, pos) = decode_tlv(&encoded, 0).unwrap();
        assert_eq!(tag, TAG_OCTET_STRING);
        assert_eq!(pos, encoded.len());
        assert_eq!(value, s);
    }

    #[test]
    fn truncated_data_is_an_error_not_a_panic() {
        assert!(decode_tlv(&[0x02], 0).is_err());
        assert!(decode_tlv(&[0x02, 0x05, 0x01, 0x02], 0).is_err()); // declares length 5, only has 2
        assert!(decode_length(&[], 0).is_err());
    }

    #[test]
    fn full_get_request_pdu_shape_matches_expected_bytes() {
        // GetRequest PDU: tag 0xA0 { request-id INTEGER, error-status
        // INTEGER(0), error-index INTEGER(0), varbind-list SEQUENCE OF varbind }
        let request_id = 1234i64;
        let oid = encode_oid("1.3.6.1.2.1.1.1.0").unwrap();
        let varbind = encode_sequence(&[&oid, &encode_null()]);
        let varbind_list = encode_sequence(&[&varbind]);
        let body: Vec<u8> = [
            encode_integer(request_id),
            encode_integer(0),
            encode_integer(0),
            varbind_list,
        ]
        .concat();
        let pdu = encode_tlv(PDU_GET_REQUEST, &body);

        let (tag, content, pos) = decode_tlv(&pdu, 0).unwrap();
        assert_eq!(tag, PDU_GET_REQUEST);
        assert_eq!(pos, pdu.len());
        let items = iter_sequence(content).unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(decode_integer(items[0].1), request_id);
        assert_eq!(decode_integer(items[1].1), 0);
        assert_eq!(decode_integer(items[2].1), 0);
        let vbs = iter_sequence(items[3].1).unwrap();
        assert_eq!(vbs.len(), 1);
    }
}

