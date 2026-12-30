//! A hand-written SNMPv1 / SNMPv2c / SNMPv3 client: no `snmp`/`csnmp`/similar wrapper
//! crate. Mirrors `monitor/protocols/snmp.py` from the Django version of
//! this project closely -- that implementation's SNMPv3 key-localization
//! math was verified against the RFC 3414 Appendix A.3 test vectors and its
//! full wire protocol against fake UDP agents, so this port follows its
//! structure line-for-line wherever possible to minimize the risk of
//! translation bugs.
//!
//! Supports: SNMPv1 GET/GETNEXT and SNMPv2c GET/GETBULK (community string); SNMPv3
//! GET/GETNEXT/GETBULK with USM (RFC 3414): auth = MD5/SHA1/SHA224/256/
//! 384/512 (RFC 7860), priv = DES-CBC or AES-128-CFB (RFC 3826), with
//! automatic engine discovery and time-window resync.
//!
//! Not supported: SNMP SET, AES-192/256 privacy (their USM key
//! derivation was never standardised in an RFC -- see snmp.py's original
//! comment on this, carried over below).
//!
//! `aes128_cfb_crypt` and `des_cbc_crypt` below build CFB/CBC block-cipher
//! modes directly on the `aes`/`des` crates' block-level traits rather than
//! using the higher-level `cfb-mode`/`cbc` crates.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use cipher::generic_array::typenum::{U16, U8};
use cipher::generic_array::GenericArray;
use cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use digest::Digest;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use tokio::net::UdpSocket;

use crate::protocols::ber::{self, BerError};

#[derive(Debug, thiserror::Error)]
pub enum SnmpError {
    #[error("BER encoding error: {0}")]
    Ber(#[from] BerError),
    #[error("no response from {0} after {1} attempt(s)")]
    Timeout(SocketAddr, usize),
    #[error("agent returned error-status {status} (error-index {index}): {message}")]
    Response { status: i64, index: i64, message: String },
    #[error("SNMPv3 security error: {0}")]
    Security(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed SNMP message: {0}")]
    Malformed(String),
}

const ERROR_NO_SUCH_NAME: i64 = 2;

fn error_status_message(status: i64) -> &'static str {
    match status {
        0 => "noError", 1 => "tooBig", 2 => "noSuchName", 3 => "badValue", 4 => "readOnly",
        5 => "genErr", 6 => "noAccess", 7 => "wrongType", 8 => "wrongLength", 9 => "wrongEncoding",
        10 => "wrongValue", 11 => "noCreation", 12 => "inconsistentValue", 13 => "resourceUnavailable",
        14 => "commitFailed", 15 => "undoFailed", 16 => "authorizationError", 17 => "notWritable",
        18 => "inconsistentName", _ => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SnmpValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(String),
    IpAddress(String),
    Unsigned(u64),
    Opaque(Vec<u8>),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    Raw(Vec<u8>),
}

impl SnmpValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SnmpValue::Integer(v) => Some(*v),
            SnmpValue::Unsigned(v) => Some(*v as i64),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            SnmpValue::OctetString(b) | SnmpValue::Opaque(b) | SnmpValue::Raw(b) => Some(b),
            _ => None,
        }
    }

    pub fn is_exception(&self) -> bool {
        matches!(self, SnmpValue::NoSuchObject | SnmpValue::NoSuchInstance | SnmpValue::EndOfMibView)
    }
}

fn decode_value(tag: u8, raw: &[u8]) -> SnmpValue {
    match tag {
        ber::TAG_INTEGER => SnmpValue::Integer(ber::decode_integer(raw)),
        ber::TAG_OCTET_STRING => SnmpValue::OctetString(raw.to_vec()),
        ber::TAG_NULL => SnmpValue::Null,
        ber::TAG_OID => SnmpValue::Oid(ber::decode_oid(raw)),
        ber::TAG_IPADDRESS => SnmpValue::IpAddress(raw.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".")),
        ber::TAG_COUNTER32 | ber::TAG_GAUGE32 | ber::TAG_TIMETICKS | ber::TAG_COUNTER64 => {
            SnmpValue::Unsigned(ber::decode_unsigned(raw))
        }
        ber::TAG_OPAQUE => SnmpValue::Opaque(raw.to_vec()),
        ber::TAG_NO_SUCH_OBJECT => SnmpValue::NoSuchObject,
        ber::TAG_NO_SUCH_INSTANCE => SnmpValue::NoSuchInstance,
        ber::TAG_END_OF_MIB_VIEW => SnmpValue::EndOfMibView,
        _ => SnmpValue::Raw(raw.to_vec()),
    }
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    ber::encode_sequence(&refs)
}

fn encode_varbind_list(oids: &[&str]) -> Result<Vec<u8>, SnmpError> {
    let mut vbs = Vec::new();
    for oid in oids {
        let oid_enc = ber::encode_oid(oid)?;
        vbs.push(seq(&[oid_enc, ber::encode_null()]));
    }
    Ok(seq(&vbs))
}

fn decode_varbind_list(value: &[u8]) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
    let mut out = Vec::new();
    for (tag, vb_bytes) in ber::iter_sequence(value)? {
        if tag != ber::TAG_SEQUENCE {
            return Err(SnmpError::Malformed(format!("expected varbind SEQUENCE, got tag 0x{tag:02x}")));
        }
        let items = ber::iter_sequence(vb_bytes)?;
        if items.len() != 2 {
            return Err(SnmpError::Malformed("malformed varbind (expected exactly 2 elements)".into()));
        }
        let (oid_tag, oid_raw) = items[0];
        if oid_tag != ber::TAG_OID {
            return Err(SnmpError::Malformed("malformed varbind (first element is not an OID)".into()));
        }
        let (val_tag, val_raw) = items[1];
        out.push((ber::decode_oid(oid_raw), decode_value(val_tag, val_raw)));
    }
    Ok(out)
}

fn random_request_id() -> i64 {
    (rand::random::<u32>() & 0x7FFF_FFFF) as i64
}

fn encode_pdu(pdu_tag: u8, request_id: i64, oids: &[&str], error_status: i64, error_index: i64) -> Result<Vec<u8>, SnmpError> {
    // The PDU tag itself is the (implicit) SEQUENCE, so the fields go directly
    // inside it -- wrapping them in another SEQUENCE makes agents drop it.
    let body = [
        ber::encode_integer(request_id),
        ber::encode_integer(error_status),
        ber::encode_integer(error_index),
        encode_varbind_list(oids)?,
    ]
    .concat();
    Ok(ber::encode_tlv(pdu_tag, &body))
}

fn encode_getbulk_pdu(request_id: i64, non_repeaters: i64, max_repetitions: i64, oids: &[&str]) -> Result<Vec<u8>, SnmpError> {
    // The PDU tag itself is the (implicit) SEQUENCE, so the fields go directly
    // inside it -- wrapping them in another SEQUENCE makes agents drop it.
    let body = [
        ber::encode_integer(request_id),
        ber::encode_integer(non_repeaters),
        ber::encode_integer(max_repetitions),
        encode_varbind_list(oids)?,
    ]
    .concat();
    Ok(ber::encode_tlv(ber::PDU_GET_BULK_REQUEST, &body))
}

struct ParsedPdu {
    request_id: i64,
    error_status: i64,
    error_index: i64,
    varbinds: Vec<(String, SnmpValue)>,
}

fn parse_pdu(pdu_value: &[u8]) -> Result<ParsedPdu, SnmpError> {
    let items = ber::iter_sequence(pdu_value)?;
    if items.len() < 4 {
        return Err(SnmpError::Malformed("malformed PDU (fewer than 4 fields)".into()));
    }
    Ok(ParsedPdu {
        request_id: ber::decode_integer(items[0].1),
        error_status: ber::decode_integer(items[1].1),
        error_index: ber::decode_integer(items[2].1),
        varbinds: decode_varbind_list(items[3].1)?,
    })
}

// ---------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpVersion { V1, V2c, V3 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProtocol { None, Md5, Sha1, Sha224, Sha256, Sha384, Sha512 }

impl AuthProtocol {
    pub fn from_str(s: &str) -> AuthProtocol {
        match s {
            "md5" => AuthProtocol::Md5,
            "sha" | "sha1" => AuthProtocol::Sha1,
            "sha224" => AuthProtocol::Sha224,
            "sha256" => AuthProtocol::Sha256,
            "sha384" => AuthProtocol::Sha384,
            "sha512" => AuthProtocol::Sha512,
            _ => AuthProtocol::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivProtocol { None, Des, Aes128 }

impl PrivProtocol {
    pub fn from_str(s: &str) -> PrivProtocol {
        match s {
            "des" => PrivProtocol::Des,
            "aes128" => PrivProtocol::Aes128,
            _ => PrivProtocol::None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SnmpCredentials {
    pub version: SnmpVersion,
    pub community: String,
    pub username: String,
    pub auth_protocol: AuthProtocol,
    pub auth_password: String,
    pub priv_protocol: PrivProtocol,
    pub priv_password: String,
    pub context_name: String,
    pub context_engine_id: String, // hex, optional override
}

impl SnmpCredentials {
    pub fn security_level(&self) -> &'static str {
        if self.auth_protocol == AuthProtocol::None {
            "noAuthNoPriv"
        } else if self.priv_protocol == PrivProtocol::None {
            "authNoPriv"
        } else {
            "authPriv"
        }
    }
}

impl Default for SnmpCredentials {
    fn default() -> Self {
        SnmpCredentials {
            version: SnmpVersion::V2c,
            community: "public".to_string(),
            username: String::new(),
            auth_protocol: AuthProtocol::None,
            auth_password: String::new(),
            priv_protocol: PrivProtocol::None,
            priv_password: String::new(),
            context_name: String::new(),
            context_engine_id: String::new(),
        }
    }
}

// ---------------------------------------------------------------------
// RFC 3414 Appendix A.2 "password to key", generalised to the SHA-2
// family per RFC 7860. Verified (in the Python sibling implementation)
// against the RFC 3414 Appendix A.3 published test vectors for MD5/SHA-1.
// ---------------------------------------------------------------------

fn password_to_key<D: Digest>(password: &[u8]) -> Vec<u8> {
    let mut hasher = D::new();
    let password_len = password.len();
    let total = 1_048_576usize;
    let mut idx = 0usize;
    let mut written = 0usize;
    while written < total {
        let chunk: Vec<u8> = (0..64).map(|i| password[(idx + i) % password_len]).collect();
        hasher.update(&chunk);
        idx = (idx + 64) % password_len;
        written += 64;
    }
    hasher.finalize().to_vec()
}

fn localize_key<D: Digest>(ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut hasher = D::new();
    hasher.update(ku);
    hasher.update(engine_id);
    hasher.update(ku);
    hasher.finalize().to_vec()
}

pub fn derive_localized_key(password: &str, engine_id: &[u8], auth_protocol: AuthProtocol) -> Result<Vec<u8>, SnmpError> {
    if password.is_empty() {
        return Err(SnmpError::Security("empty password cannot be used to derive an SNMPv3 key".into()));
    }
    let pw = password.as_bytes();
    let ku: Vec<u8> = match auth_protocol {
        AuthProtocol::None => {
            return Err(SnmpError::Security("cannot derive a key without an auth protocol".into()))
        }
        AuthProtocol::Md5 => password_to_key::<Md5>(pw),
        AuthProtocol::Sha1 => password_to_key::<Sha1>(pw),
        AuthProtocol::Sha224 => password_to_key::<Sha224>(pw),
        AuthProtocol::Sha256 => password_to_key::<Sha256>(pw),
        AuthProtocol::Sha384 => password_to_key::<Sha384>(pw),
        AuthProtocol::Sha512 => password_to_key::<Sha512>(pw),
    };
    let kul = match auth_protocol {
        AuthProtocol::Md5 => localize_key::<Md5>(&ku, engine_id),
        AuthProtocol::Sha1 => localize_key::<Sha1>(&ku, engine_id),
        AuthProtocol::Sha224 => localize_key::<Sha224>(&ku, engine_id),
        AuthProtocol::Sha256 => localize_key::<Sha256>(&ku, engine_id),
        AuthProtocol::Sha384 => localize_key::<Sha384>(&ku, engine_id),
        AuthProtocol::Sha512 => localize_key::<Sha512>(&ku, engine_id),
        AuthProtocol::None => unreachable!(),
    };
    Ok(kul)
}

/// Generic over the whole MAC (`Hmac<Md5>`, ...) rather than the digest:
/// `Hmac<D>` for an arbitrary `D: Digest` needs a pile of `digest::core_api`
/// bounds that would only restate what the concrete types already satisfy.
fn hmac_digest<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_truncated(auth_protocol: AuthProtocol, key: &[u8], data: &[u8]) -> Vec<u8> {
    let (full, trunc) = match auth_protocol {
        AuthProtocol::Md5 => (hmac_digest::<Hmac<Md5>>(key, data), 12),
        AuthProtocol::Sha1 => (hmac_digest::<Hmac<Sha1>>(key, data), 12),
        AuthProtocol::Sha224 => (hmac_digest::<Hmac<Sha224>>(key, data), 16),
        AuthProtocol::Sha256 => (hmac_digest::<Hmac<Sha256>>(key, data), 24),
        AuthProtocol::Sha384 => (hmac_digest::<Hmac<Sha384>>(key, data), 32),
        AuthProtocol::Sha512 => (hmac_digest::<Hmac<Sha512>>(key, data), 48),
        AuthProtocol::None => (Vec::new(), 0),
    };
    full[..trunc.min(full.len())].to_vec()
}

// ---------------------------------------------------------------------
// DES-CBC and AES-128-CFB, built directly on the block-cipher traits.
// ---------------------------------------------------------------------

fn des_cbc_crypt(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = des::Des::new_from_slice(key).expect("DES key must be 8 bytes");
    let mut out = Vec::with_capacity(data.len());
    let mut prev: GenericArray<u8, U8> = GenericArray::clone_from_slice(iv);
    for chunk in data.chunks(8) {
        let mut block: GenericArray<u8, U8> = GenericArray::clone_from_slice(chunk);
        if encrypt {
            for i in 0..8 {
                block[i] ^= prev[i];
            }
            cipher.encrypt_block(&mut block);
            prev = block;
        } else {
            let ciphertext_block = block;
            cipher.decrypt_block(&mut block);
            for i in 0..8 {
                block[i] ^= prev[i];
            }
            prev = ciphertext_block;
        }
        out.extend_from_slice(&block);
    }
    out
}

pub fn des_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    des_cbc_crypt(key, iv, data, true)
}

pub fn des_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    des_cbc_crypt(key, iv, data, false)
}

/// RFC 3826 AES-128-CFB (full 128-bit feedback, i.e. "CFB-128" / plain
/// CFB with segment size = block size) -- not AES-CFB8. Encryption and
/// decryption are symmetric here: both derive the next feedback block
/// from the *ciphertext*, so the same loop works for both directions,
/// just swapping which side (plaintext vs ciphertext) the caller reads
/// out of `data`/`out` is implicit in which function calls this.
fn aes128_cfb_crypt(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = aes::Aes128::new_from_slice(key).expect("AES-128 key must be 16 bytes");
    let mut out = Vec::with_capacity(data.len());
    let mut feedback: GenericArray<u8, U16> = GenericArray::clone_from_slice(iv);
    for chunk in data.chunks(16) {
        let mut keystream = feedback;
        cipher.encrypt_block(&mut keystream); // CFB keystream is always AES_encrypt(feedback), even when decrypting
        let mut out_block = vec![0u8; chunk.len()];
        for i in 0..chunk.len() {
            out_block[i] = chunk[i] ^ keystream[i];
        }
        feedback = if encrypt {
            let mut fb = [0u8; 16];
            fb[..chunk.len()].copy_from_slice(&out_block);
            GenericArray::clone_from_slice(&fb)
        } else {
            let mut fb = [0u8; 16];
            fb[..chunk.len()].copy_from_slice(chunk);
            GenericArray::clone_from_slice(&fb)
        };
        out.extend_from_slice(&out_block);
    }
    out
}

fn aes_cfb_crypt(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, SnmpError> {
    Ok(aes128_cfb_crypt(key, iv, data, encrypt))
}

// ---------------------------------------------------------------------
// SNMPv3 message framing (RFC 3412/3414)
// ---------------------------------------------------------------------

fn tlv_header(tag: u8, length: usize) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber::encode_length(length));
    out
}

struct BuiltV3Message {
    message: Vec<u8>,
    auth_offset: usize,
}

#[allow(clippy::too_many_arguments)]
fn build_v3_message(
    msg_id: i64,
    flags: u8,
    engine_id: &[u8],
    boots: i64,
    time_: i64,
    username: &str,
    auth_param_len: usize,
    priv_params: &[u8],
    scoped_pdu_field: &[u8],
) -> BuiltV3Message {
    let header_data = seq(&[
        ber::encode_integer(msg_id),
        ber::encode_integer(65507),
        ber::encode_octet_string(&[flags]),
        ber::encode_integer(3), // security model: USM
    ]);

    let p1 = ber::encode_octet_string(engine_id);
    let p2 = ber::encode_integer(boots);
    let p3 = ber::encode_integer(time_);
    let p4 = ber::encode_octet_string(username.as_bytes());
    let auth_placeholder = vec![0u8; auth_param_len];
    let p5 = ber::encode_octet_string(&auth_placeholder);
    let p6 = ber::encode_octet_string(priv_params);

    let usm_content: Vec<u8> = [p1.clone(), p2.clone(), p3.clone(), p4.clone(), p5.clone(), p6.clone()].concat();
    let usm_seq = [tlv_header(ber::TAG_SEQUENCE, usm_content.len()), usm_content.clone()].concat();
    let usm_octet_string = ber::encode_octet_string(&usm_seq);

    let outer_content: Vec<u8> = [ber::encode_integer(3), header_data.clone(), usm_octet_string, scoped_pdu_field.to_vec()].concat();
    let full_message: Vec<u8> = [tlv_header(ber::TAG_SEQUENCE, outer_content.len()), outer_content.clone()].concat();

    let prefix_before_usm: Vec<u8> =
        [tlv_header(ber::TAG_SEQUENCE, outer_content.len()), ber::encode_integer(3), header_data].concat();
    let usm_octet_header_len = tlv_header(ber::TAG_OCTET_STRING, usm_seq.len()).len();
    let usm_seq_header_len = tlv_header(ber::TAG_SEQUENCE, usm_content.len()).len();
    let offset_into_usm_content = p1.len() + p2.len() + p3.len() + p4.len();
    let p5_header_len = tlv_header(ber::TAG_OCTET_STRING, auth_placeholder.len()).len();
    let auth_offset =
        prefix_before_usm.len() + usm_octet_header_len + usm_seq_header_len + offset_into_usm_content + p5_header_len;

    debug_assert_eq!(&full_message[auth_offset..auth_offset + auth_param_len], auth_placeholder.as_slice());

    BuiltV3Message { message: full_message, auth_offset }
}

struct ParsedV3Message {
    #[allow(dead_code)]
    msg_id: i64,
    flags: u8,
    engine_id: Vec<u8>,
    boots: i64,
    time_: i64,
    #[allow(dead_code)]
    username: String,
    auth_params: Vec<u8>,
    /// Where `auth_params` starts in the raw message, for re-computing the HMAC.
    auth_offset: usize,
    priv_params: Vec<u8>,
    encrypted: bool,
    scoped_pdu_data: Vec<u8>,
}

fn parse_v3_message(data: &[u8]) -> Result<ParsedV3Message, SnmpError> {
    let (tag, outer, _) = ber::decode_tlv(data, 0)?;
    if tag != ber::TAG_SEQUENCE {
        return Err(SnmpError::Malformed("not an SNMP message (outer SEQUENCE missing)".into()));
    }
    let items = ber::iter_sequence(outer)?;
    if items.len() != 4 {
        return Err(SnmpError::Malformed(format!("malformed SNMPv3 message ({} top-level fields, expected 4)", items.len())));
    }
    let header_items = ber::iter_sequence(items[1].1)?;
    if header_items.len() < 4 {
        return Err(SnmpError::Malformed("malformed SNMPv3 header".into()));
    }
    let msg_id = ber::decode_integer(header_items[0].1);
    let flags = header_items[2].1.first().copied().unwrap_or(0);

    let (_sec_tag, sec_params_raw) = items[2];
    let (_usm_seq_tag, usm_content, _) = ber::decode_tlv(sec_params_raw, 0)?;
    let usm_items = ber::iter_sequence(usm_content)?;
    if usm_items.len() < 6 {
        return Err(SnmpError::Malformed("malformed SNMPv3 security parameters".into()));
    }

    let (scoped_tag, scoped_value) = items[3];
    let encrypted = scoped_tag == ber::TAG_OCTET_STRING;

    Ok(ParsedV3Message {
        msg_id,
        flags,
        engine_id: usm_items[0].1.to_vec(),
        boots: ber::decode_integer(usm_items[1].1),
        time_: ber::decode_integer(usm_items[2].1),
        username: String::from_utf8_lossy(usm_items[3].1).to_string(),
        auth_params: usm_items[4].1.to_vec(),
        // Every slice here borrows from `data`, so this is a plain offset.
        auth_offset: usm_items[4].1.as_ptr() as usize - data.as_ptr() as usize,
        priv_params: usm_items[5].1.to_vec(),
        encrypted,
        scoped_pdu_data: scoped_value.to_vec(),
    })
}

/// RFC 3414 section 3.2(6): recompute the HMAC over the message with its
/// authentication parameters zeroed, and compare in constant time.
fn reply_is_authentic(raw: &[u8], parsed: &ParsedV3Message, auth_protocol: AuthProtocol, auth_key: &[u8]) -> bool {
    let mut message = raw.to_vec();
    message[parsed.auth_offset..parsed.auth_offset + parsed.auth_params.len()].fill(0);
    let expected = hmac_truncated(auth_protocol, auth_key, &message);
    !expected.is_empty()
        && expected.len() == parsed.auth_params.len()
        && expected.iter().zip(&parsed.auth_params).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

const REPORT_OID_NAMES: &[(&str, &str)] = &[
    ("1.3.6.1.6.3.15.1.1.1", "usmStatsUnsupportedSecLevels"),
    ("1.3.6.1.6.3.15.1.1.2", "usmStatsNotInTimeWindows"),
    ("1.3.6.1.6.3.15.1.1.3", "usmStatsUnknownUserNames"),
    ("1.3.6.1.6.3.15.1.1.4", "usmStatsUnknownEngineIDs"),
    ("1.3.6.1.6.3.15.1.1.5", "usmStatsWrongDigests"),
    ("1.3.6.1.6.3.15.1.1.6", "usmStatsDecryptionErrors"),
];

// ---------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------

pub struct SnmpClient {
    addr: SocketAddr,
    credentials: SnmpCredentials,
    timeout: Duration,
    retries: usize,
    socket: UdpSocket,
    engine_id: Option<Vec<u8>>,
    boots: i64,
    time_: i64,
    msg_counter: u32,
    salt_counter: u32,
}

impl SnmpClient {
    pub async fn connect(host: &str, port: u16, credentials: SnmpCredentials, timeout: Duration, retries: usize) -> Result<Self, SnmpError> {
        // Printers are normally addressed by IP, but resolving through
        // `lookup_host` (rather than a bare `SocketAddr` parse) means a
        // hostname works too, at the cost of a DNS lookup.
        let addr = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| SnmpError::Malformed(format!("could not resolve host: {host}")))?
            .next()
            .ok_or_else(|| SnmpError::Malformed(format!("no addresses found for host: {host}")))?;
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        // On Windows the socket stays unconnected, and `send_and_receive` checks the
        // sender itself. A connected one never gets past a closed port under
        // Wine: it's reported as readable forever, with nothing to read.
        if !cfg!(windows) {
            socket.connect(addr).await?;
        }
        Ok(SnmpClient {
            addr,
            credentials,
            timeout,
            retries,
            socket,
            engine_id: None,
            boots: 0,
            time_: 0,
            msg_counter: rand::random::<u32>() & 0xFFFF,
            salt_counter: rand::random(),
        })
    }

    pub async fn get(&mut self, oids: &[&str]) -> Result<HashMap<String, SnmpValue>, SnmpError> {
        let varbinds = self.request(ber::PDU_GET_REQUEST, oids, 0, 0).await?;
        Ok(varbinds.into_iter().collect())
    }

    pub async fn walk(&mut self, oid_prefix: &str, max_repetitions: i64, max_rows: usize) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
        let mut results = Vec::new();
        let mut current = oid_prefix.to_string();
        let mut seen = 0usize;
        while seen < max_rows {
            let row = if self.credentials.version == SnmpVersion::V1 {
                // SNMPv1 has no GETBULK, so step one row at a time. Running
                // off the end of the MIB is a noSuchName error there rather
                // than an endOfMibView value.
                match self.request(ber::PDU_GET_NEXT_REQUEST, &[current.as_str()], 0, 0).await {
                    Err(SnmpError::Response { status: ERROR_NO_SUCH_NAME, .. }) => break,
                    other => other?,
                }
            } else {
                self.request(ber::PDU_GET_BULK_REQUEST, &[current.as_str()], 0, max_repetitions).await?
            };
            if row.is_empty() {
                break;
            }
            let mut advanced = false;
            for (oid, value) in row {
                if !(oid == oid_prefix || oid.starts_with(&format!("{oid_prefix}."))) {
                    advanced = false;
                    break;
                }
                if value == SnmpValue::EndOfMibView {
                    advanced = false;
                    break;
                }
                current = oid.clone();
                results.push((oid, value));
                seen += 1;
                advanced = true;
                if seen >= max_rows {
                    break;
                }
            }
            if !advanced {
                break;
            }
        }
        Ok(results)
    }

    /// Sends `message` and waits for the reply carrying the same `id` (the
    /// request-id for v1/v2c, the msgID for v3). Anything else is discarded:
    /// a slow device's answer to an earlier, already-retried request would
    /// otherwise be taken as the answer to this one.
    async fn send_and_receive(&mut self, message: &[u8], id: i64) -> Result<Vec<u8>, SnmpError> {
        let mut buf = vec![0u8; 65535];
        for _attempt in 0..=self.retries {
            if cfg!(windows) {
                self.socket.send_to(message, self.addr).await?;
            } else {
                self.socket.send(message).await?;
            }
            let deadline = tokio::time::Instant::now() + self.timeout;
            while let Ok(Ok((n, sender))) = tokio::time::timeout_at(deadline, self.socket.recv_from(&mut buf)).await {
                if sender != self.addr {
                    continue;
                }
                if reply_id(&buf[..n]) == Some(id) {
                    return Ok(buf[..n].to_vec());
                }
                tracing::debug!("ignoring stale or unrecognisable SNMP reply from {}", self.addr);
            }
        }
        Err(SnmpError::Timeout(self.addr, self.retries + 1))
    }

    async fn request(&mut self, pdu_tag: u8, oids: &[&str], non_repeaters: i64, max_repetitions: i64) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
        match self.credentials.version {
            SnmpVersion::V1 | SnmpVersion::V2c => self.request_community(pdu_tag, oids, non_repeaters, max_repetitions).await,
            SnmpVersion::V3 => self.request_v3(pdu_tag, oids, non_repeaters, max_repetitions, false).await,
        }
    }

    /// SNMPv1 and v2c share one message format, differing only in the version
    /// number (and in v1 having no GETBULK -- see `walk`).
    async fn request_community(&mut self, pdu_tag: u8, oids: &[&str], non_repeaters: i64, max_repetitions: i64) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
        let request_id = random_request_id();
        let pdu = if pdu_tag == ber::PDU_GET_BULK_REQUEST {
            encode_getbulk_pdu(request_id, non_repeaters, max_repetitions, oids)?
        } else {
            encode_pdu(pdu_tag, request_id, oids, 0, 0)?
        };
        let message = seq(&[
            ber::encode_integer(if self.credentials.version == SnmpVersion::V1 { 0 } else { 1 }),
            ber::encode_octet_string(self.credentials.community.as_bytes()),
            pdu,
        ]);
        let response = self.send_and_receive(&message, request_id).await?;
        self.parse_community_response(&response)
    }

    fn parse_community_response(&self, data: &[u8]) -> Result<Vec<(String, SnmpValue)>, SnmpError> {
        let (tag, outer, _) = ber::decode_tlv(data, 0)?;
        if tag != ber::TAG_SEQUENCE {
            return Err(SnmpError::Malformed("not an SNMP message".into()));
        }
        let items = ber::iter_sequence(outer)?;
        if items.len() != 3 {
            return Err(SnmpError::Malformed("malformed SNMPv1/v2c message".into()));
        }
        let (_pdu_tag, pdu_value) = items[2];
        let parsed = parse_pdu(pdu_value)?;
        if parsed.error_status != 0 {
            return Err(SnmpError::Response {
                status: parsed.error_status,
                index: parsed.error_index,
                message: error_status_message(parsed.error_status).to_string(),
            });
        }
        Ok(parsed.varbinds)
    }

    async fn discover_engine(&mut self) -> Result<(), SnmpError> {
        let msg_id = self.next_msg_id();
        let request_id = random_request_id();
        let pdu = encode_pdu(ber::PDU_GET_REQUEST, request_id, &["1.3.6.1.2.1.1.1.0"], 0, 0)?;
        let scoped_pdu = seq(&[ber::encode_octet_string(b""), ber::encode_octet_string(b""), pdu]);
        let built = build_v3_message(msg_id, 0x04, b"", 0, 0, "", 0, b"", &scoped_pdu);
        let response = self.send_and_receive(&built.message, msg_id).await?;
        let parsed = parse_v3_message(&response)?;
        if parsed.engine_id.is_empty() {
            return Err(SnmpError::Security(format!("engine discovery failed for {} (empty engine ID returned)", self.addr)));
        }
        self.engine_id = Some(parsed.engine_id);
        self.boots = parsed.boots;
        self.time_ = parsed.time_;
        Ok(())
    }

    fn next_msg_id(&mut self) -> i64 {
        self.msg_counter = self.msg_counter.wrapping_add(1) & 0x7FFF_FFFF;
        if self.msg_counter == 0 {
            self.msg_counter = 1;
        }
        self.msg_counter as i64
    }

    fn next_salt(&mut self) -> Vec<u8> {
        self.salt_counter = self.salt_counter.wrapping_add(1);
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&(self.boots as u32).to_be_bytes());
        out.extend_from_slice(&self.salt_counter.to_be_bytes());
        out
    }

    fn context_engine_id(&self) -> Vec<u8> {
        if !self.credentials.context_engine_id.is_empty() {
            hex_decode(&self.credentials.context_engine_id)
        } else {
            self.engine_id.clone().unwrap_or_default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn request_v3<'a>(
        &'a mut self,
        pdu_tag: u8,
        oids: &'a [&'a str],
        non_repeaters: i64,
        max_repetitions: i64,
        retried: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<(String, SnmpValue)>, SnmpError>> + Send + 'a>> {
        Box::pin(async move {
            if self.engine_id.is_none() {
                self.discover_engine().await?;
            }

            let creds = self.credentials.clone();
            let request_id = random_request_id();
            let pdu = if pdu_tag == ber::PDU_GET_BULK_REQUEST {
                encode_getbulk_pdu(request_id, non_repeaters, max_repetitions, oids)?
            } else {
                encode_pdu(pdu_tag, request_id, oids, 0, 0)?
            };
            let scoped_pdu = seq(&[
                ber::encode_octet_string(&self.context_engine_id()),
                ber::encode_octet_string(creds.context_name.as_bytes()),
                pdu,
            ]);

            let security_level = creds.security_level();
            let use_auth = security_level != "noAuthNoPriv";
            let use_priv = security_level == "authPriv";

            let auth_trunc: usize = if use_auth {
                match creds.auth_protocol {
                    AuthProtocol::Md5 | AuthProtocol::Sha1 => 12,
                    AuthProtocol::Sha224 => 16,
                    AuthProtocol::Sha256 => 24,
                    AuthProtocol::Sha384 => 32,
                    AuthProtocol::Sha512 => 48,
                    AuthProtocol::None => 0,
                }
            } else {
                0
            };
            let mut flags: u8 = 0x04;
            if use_auth {
                flags |= 0x01;
            }
            if use_priv {
                flags |= 0x02;
            }

            let mut priv_params = Vec::new();
            let scoped_pdu_field: Vec<u8>;
            let engine_id = self.engine_id.clone().unwrap_or_default();

            if use_priv {
                let priv_key = derive_localized_key(&creds.priv_password, &engine_id, creds.auth_protocol)?;
                let salt = self.next_salt();
                let ciphertext = match creds.priv_protocol {
                    PrivProtocol::Des => {
                        let pre_iv = &priv_key[8..16];
                        let key8 = &priv_key[..8];
                        let iv: Vec<u8> = pre_iv.iter().zip(salt.iter()).map(|(a, b)| a ^ b).collect();
                        let mut plaintext = scoped_pdu.clone();
                        let pad_len = (8 - plaintext.len() % 8) % 8;
                        plaintext.extend(std::iter::repeat(0u8).take(pad_len));
                        priv_params = salt;
                        des_cbc_encrypt(key8, &iv, &plaintext)
                    }
                    PrivProtocol::Aes128 => {
                        let aes_key = &priv_key[..16];
                        let mut iv = Vec::with_capacity(16);
                        iv.extend_from_slice(&(self.boots as u32).to_be_bytes());
                        iv.extend_from_slice(&(self.time_ as u32).to_be_bytes());
                        iv.extend_from_slice(&salt);
                        priv_params = salt;
                        aes_cfb_crypt(aes_key, &iv, &scoped_pdu, true)?
                    }
                    PrivProtocol::None => {
                        return Err(SnmpError::Security(
                            "privacy protocol not supported (supported: des, aes128 -- AES-192/256 \
                             key derivation is not standardised in an RFC and is deliberately not \
                             implemented here)"
                                .into(),
                        ))
                    }
                };
                scoped_pdu_field = ber::encode_octet_string(&ciphertext);
            } else {
                scoped_pdu_field = scoped_pdu.clone();
            }

            let msg_id = self.next_msg_id();
            let built = build_v3_message(
                msg_id,
                flags,
                &engine_id,
                self.boots,
                self.time_,
                &creds.username,
                auth_trunc,
                &priv_params,
                &scoped_pdu_field,
            );
            let mut message = built.message;

            let mut auth_key = Vec::new();
            if use_auth {
                auth_key = derive_localized_key(&creds.auth_password, &engine_id, creds.auth_protocol)?;
                let digest = hmac_truncated(creds.auth_protocol, &auth_key, &message);
                message[built.auth_offset..built.auth_offset + digest.len()].copy_from_slice(&digest);
            }

            let response = self.send_and_receive(&message, msg_id).await?;
            let parsed = parse_v3_message(&response)?;

            // Verify before decrypting or trusting anything in the reply.
            let signed = parsed.flags & 0x01 != 0;
            if use_auth && signed && !reply_is_authentic(&response, &parsed, creds.auth_protocol, &auth_key) {
                return Err(SnmpError::Security("reply has an invalid signature (forged or corrupted)".into()));
            }

            let scoped_content: Vec<u8> = if parsed.encrypted {
                let plaintext = self.decrypt_scoped_pdu(&parsed)?;
                let (_tag, content, _) = ber::decode_tlv(&plaintext, 0)?;
                content.to_vec()
            } else {
                parsed.scoped_pdu_data.clone()
            };
            let inner_items = ber::iter_sequence(&scoped_content)?;
            if inner_items.len() < 3 {
                return Err(SnmpError::Malformed("malformed ScopedPDU".into()));
            }
            let (pdu_tag_resp, pdu_value) = inner_items[2];

            // Agents can't sign some error Reports (unknown user, wrong
            // password), so an unsigned one is only good for its error text:
            // it falls through to the error below and never resyncs the clock.
            if pdu_tag_resp == ber::PDU_REPORT && !retried && (signed || !use_auth) {
                self.boots = parsed.boots;
                self.time_ = parsed.time_;
                if self.engine_id.is_none() {
                    self.engine_id = Some(parsed.engine_id.clone());
                }
                return self.request_v3(pdu_tag, oids, non_repeaters, max_repetitions, true).await;
            }

            if pdu_tag_resp == ber::PDU_REPORT {
                let report = parse_pdu(pdu_value)?;
                let reason = report
                    .varbinds
                    .first()
                    .map(|(oid, _)| {
                        REPORT_OID_NAMES
                            .iter()
                            .find(|(o, _)| oid.strip_suffix(".0") == Some(*o)) // reported as an instance
                            .map(|(_, name)| name.to_string())
                            .unwrap_or_else(|| oid.clone())
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(SnmpError::Security(format!("agent returned Report PDU (not resolved by resync): {reason}")));
            }

            // The reply must be as well protected as the request was.
            if use_auth && !signed {
                return Err(SnmpError::Security("reply to an authenticated request was not signed".into()));
            }
            if use_priv && !parsed.encrypted {
                return Err(SnmpError::Security("reply to an encrypted request was not encrypted".into()));
            }
            // A validly signed message can still be our own request bounced
            // back, or an old reply replayed under a reused msgID.
            let final_pdu = parse_pdu(pdu_value)?;
            if pdu_tag_resp != ber::PDU_GET_RESPONSE || final_pdu.request_id != request_id {
                return Err(SnmpError::Security("reply does not answer this request (possible replay)".into()));
            }

            self.boots = parsed.boots;
            self.time_ = parsed.time_;

            if final_pdu.error_status != 0 {
                return Err(SnmpError::Response {
                    status: final_pdu.error_status,
                    index: final_pdu.error_index,
                    message: error_status_message(final_pdu.error_status).to_string(),
                });
            }
            Ok(final_pdu.varbinds)
        })
    }

    fn decrypt_scoped_pdu(&self, parsed: &ParsedV3Message) -> Result<Vec<u8>, SnmpError> {
        let creds = &self.credentials;
        if parsed.priv_params.len() != 8 {
            return Err(SnmpError::Malformed("SNMPv3 privacy parameters must be 8 bytes".into()));
        }
        if creds.priv_protocol == PrivProtocol::Des && parsed.scoped_pdu_data.len() % 8 != 0 {
            return Err(SnmpError::Malformed("DES ciphertext is not a multiple of 8 bytes".into()));
        }
        let engine_id = if !parsed.engine_id.is_empty() {
            &parsed.engine_id
        } else {
            self.engine_id.as_deref().unwrap_or(&[])
        };
        let priv_key = derive_localized_key(&creds.priv_password, engine_id, creds.auth_protocol)?;
        match creds.priv_protocol {
            PrivProtocol::Des => {
                let pre_iv = &priv_key[8..16];
                let key8 = &priv_key[..8];
                let iv: Vec<u8> = pre_iv.iter().zip(parsed.priv_params.iter()).map(|(a, b)| a ^ b).collect();
                Ok(des_cbc_decrypt(key8, &iv, &parsed.scoped_pdu_data))
            }
            PrivProtocol::Aes128 => {
                let aes_key = &priv_key[..16];
                let mut iv = Vec::with_capacity(16);
                iv.extend_from_slice(&(parsed.boots as u32).to_be_bytes());
                iv.extend_from_slice(&(parsed.time_ as u32).to_be_bytes());
                iv.extend_from_slice(&parsed.priv_params);
                aes_cfb_crypt(aes_key, &iv, &parsed.scoped_pdu_data, false)
            }
            PrivProtocol::None => Err(SnmpError::Security("cannot decrypt: unsupported priv protocol".to_string())),
        }
    }
}

/// The id a reply echoes back: msgID for v3, the PDU's request-id otherwise.
/// `None` if the datagram isn't recognisable as an SNMP message.
fn reply_id(data: &[u8]) -> Option<i64> {
    let (_, outer, _) = ber::decode_tlv(data, 0).ok()?;
    let items = ber::iter_sequence(outer).ok()?;
    let version = ber::decode_integer(items.first()?.1);
    let id_holder = items.get(if version == 3 { 1 } else { 2 })?.1;
    let fields = ber::iter_sequence(id_holder).ok()?;
    Some(ber::decode_integer(fields.first()?.1))
}

fn hex_decode(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .filter_map(|i| clean.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu_fields(pdu: &[u8]) -> Vec<u8> {
        let (_, body, _) = ber::decode_tlv(pdu, 0).unwrap();
        ber::iter_sequence(body).unwrap().iter().map(|(tag, _)| *tag).collect()
    }

    /// The four fields must sit directly inside the PDU tag, not inside a
    /// nested SEQUENCE (which real agents reject).
    #[test]
    fn pdu_fields_are_not_wrapped_in_an_extra_sequence() {
        let expected = vec![ber::TAG_INTEGER, ber::TAG_INTEGER, ber::TAG_INTEGER, ber::TAG_SEQUENCE];
        assert_eq!(pdu_fields(&encode_pdu(ber::PDU_GET_REQUEST, 1, &["1.3.6.1.2.1.1.1.0"], 0, 0).unwrap()), expected);
        assert_eq!(pdu_fields(&encode_getbulk_pdu(1, 0, 10, &["1.3.6.1.2.1.43"]).unwrap()), expected);
    }

    /// RFC 3414 Appendix A.3 published vectors.
    #[test]
    fn key_localization_matches_rfc3414() {
        let engine = hex_decode("000000000000000000000002");
        let md5 = derive_localized_key("maplesyrup", &engine, AuthProtocol::Md5).unwrap();
        assert_eq!(md5, hex_decode("526f5eed9fcce26f8964c2930787d82b"));
        let sha = derive_localized_key("maplesyrup", &engine, AuthProtocol::Sha1).unwrap();
        assert_eq!(sha, hex_decode("6695febc9288e36282235fc7151f128497b38f3f"));
    }

    #[test]
    fn privacy_ciphers_roundtrip() {
        let data = [7u8; 24];
        assert_eq!(des_cbc_decrypt(&[1; 8], &[2; 8], &des_cbc_encrypt(&[1; 8], &[2; 8], &data)), data);
        let partial = &data[..21]; // CFB must cope with a short final block
        let enc = aes_cfb_crypt(&[1; 16], &[2; 16], partial, true).unwrap();
        assert_eq!(aes_cfb_crypt(&[1; 16], &[2; 16], &enc, false).unwrap(), partial);
    }

    #[test]
    fn malformed_v3_messages_are_errors_not_panics() {
        let short = seq(&[ber::encode_integer(3), seq(&[]), ber::encode_octet_string(&seq(&[])), seq(&[])]);
        assert!(parse_v3_message(&short).is_err());
        assert!(parse_v3_message(&[0x30, 0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }

    /// A scripted v1/v2c agent. For GETNEXT it serves `prefix.1`..`prefix.3`
    /// and then a v1 end-of-MIB error; for GET it echoes the OID as the
    /// value. Every reply is sent twice, so the second copy arrives late, in
    /// front of the answer to the next request.
    async fn spawn_duplicating_agent(prefix: &'static str) -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let (_, outer, _) = ber::decode_tlv(&buf[..n], 0).unwrap();
                let items = ber::iter_sequence(outer).unwrap();
                let version = ber::decode_integer(items[0].1);
                let (pdu_tag, pdu) = items[2];
                let request = parse_pdu(pdu).unwrap();
                let oid = request.varbinds[0].0.clone();
                let (oid, status) = if pdu_tag == ber::PDU_GET_NEXT_REQUEST {
                    assert_eq!(version, 0);
                    let last = oid.strip_prefix(&format!("{prefix}.")).map_or(0, |s| s.parse::<i64>().unwrap());
                    if last < 3 { (format!("{prefix}.{}", last + 1), 0) } else { (oid, ERROR_NO_SUCH_NAME) }
                } else {
                    assert_eq!(pdu_tag, ber::PDU_GET_REQUEST);
                    (oid, 0)
                };
                let varbind = seq(&[ber::encode_oid(&oid).unwrap(), ber::encode_octet_string(oid.as_bytes())]);
                let body = [
                    ber::encode_integer(request.request_id),
                    ber::encode_integer(status),
                    ber::encode_integer(status.min(1)),
                    seq(&[varbind]),
                ]
                .concat();
                let reply = seq(&[
                    ber::encode_integer(version),
                    ber::encode_octet_string(items[1].1),
                    ber::encode_tlv(ber::PDU_GET_RESPONSE, &body),
                ]);
                for _ in 0..2 {
                    socket.send_to(&reply, peer).await.unwrap();
                }
            }
        });
        port
    }

    async fn test_client(port: u16, version: SnmpVersion) -> SnmpClient {
        let credentials = SnmpCredentials { version, ..Default::default() };
        SnmpClient::connect("127.0.0.1", port, credentials, Duration::from_secs(2), 0).await.unwrap()
    }

    #[tokio::test]
    async fn late_replies_are_not_taken_as_the_next_answer() {
        let port = spawn_duplicating_agent("1.3.6.1.9").await;
        let mut client = test_client(port, SnmpVersion::V2c).await;
        for oid in ["1.3.6.1.1", "1.3.6.1.2", "1.3.6.1.3"] {
            let got = client.get(&[oid]).await.unwrap();
            assert_eq!(got.keys().collect::<Vec<_>>(), vec![oid]);
        }
    }

    #[tokio::test]
    async fn v1_walk_uses_getnext_and_stops_at_end_of_mib() {
        let port = spawn_duplicating_agent("1.3.6.1.9").await;
        let mut client = test_client(port, SnmpVersion::V1).await;
        let oids: Vec<String> = client.walk("1.3.6.1.9", 32, 256).await.unwrap().into_iter().map(|(oid, _)| oid).collect();
        assert_eq!(oids, vec!["1.3.6.1.9.1", "1.3.6.1.9.2", "1.3.6.1.9.3"]);
    }

    #[test]
    fn reply_id_reads_the_msg_id_for_v3() {
        let v3 = build_v3_message(4242, 4, b"engine", 1, 1, "user", 0, b"", &seq(&[]));
        assert_eq!(reply_id(&v3.message), Some(4242));
        assert_eq!(reply_id(b"junk"), None);
    }

    #[derive(Clone, Copy)]
    enum V3Reply {
        Genuine,
        AlteredValue,
        Unsigned,
        Reflected,
        Replayed,
        UnsignedReport,
        Unencrypted,
        /// A signed "clock out of step" Report first, then a real answer.
        ResyncFirst,
    }

    /// An SHA-1 v3 agent that answers discovery honestly and then replies to
    /// the real request in the given way.
    async fn v3_get(behaviour: V3Reply, priv_protocol: PrivProtocol) -> Result<HashMap<String, SnmpValue>, SnmpError> {
        const OID: &str = "1.3.6.1.2.1.1.5.0";
        let engine: &[u8] = b"test-engine";
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut resynced = false;
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let request = parse_v3_message(&buf[..n]).unwrap();
                let scoped = |tag: u8, request_id: i64, value: &[u8]| {
                    let varbind = seq(&[ber::encode_oid(OID).unwrap(), ber::encode_octet_string(value)]);
                    let body = [ber::encode_integer(request_id), ber::encode_integer(0), ber::encode_integer(0), seq(&[varbind])].concat();
                    seq(&[ber::encode_octet_string(engine), ber::encode_octet_string(b""), ber::encode_tlv(tag, &body)])
                };
                let build = |signed: bool, scoped: &[u8]| {
                    let (flags, len) = if signed { (1, 12) } else { (0, 0) };
                    let mut built = build_v3_message(request.msg_id, flags, engine, 7, 100, "user", len, b"", scoped);
                    if signed {
                        let key = derive_localized_key("authpass123", engine, AuthProtocol::Sha1).unwrap();
                        let mac = hmac_truncated(AuthProtocol::Sha1, &key, &built.message);
                        built.message[built.auth_offset..built.auth_offset + 12].copy_from_slice(&mac);
                    }
                    built.message
                };
                if request.engine_id.is_empty() {
                    socket.send_to(&build(false, &scoped(ber::PDU_REPORT, 0, b"")), peer).await.unwrap();
                    continue;
                }
                let request_id = if request.encrypted {
                    0
                } else {
                    let items = ber::iter_sequence(&request.scoped_pdu_data).unwrap();
                    parse_pdu(items[2].1).unwrap().request_id
                };
                let genuine = build(true, &scoped(ber::PDU_GET_RESPONSE, request_id, b"real"));
                let reply = match behaviour {
                    V3Reply::ResyncFirst if !resynced => {
                        resynced = true;
                        build(true, &scoped(ber::PDU_REPORT, 0, b""))
                    }
                    V3Reply::Genuine | V3Reply::Unencrypted | V3Reply::ResyncFirst => genuine,
                    V3Reply::AlteredValue => {
                        let at = genuine.windows(4).position(|w| w == b"real").unwrap();
                        let mut altered = genuine;
                        altered[at..at + 4].copy_from_slice(b"fake");
                        altered
                    }
                    V3Reply::Unsigned => build(false, &scoped(ber::PDU_GET_RESPONSE, request_id, b"fake")),
                    V3Reply::Reflected => buf[..n].to_vec(),
                    V3Reply::Replayed => build(true, &scoped(ber::PDU_GET_RESPONSE, request_id ^ 1, b"old")),
                    V3Reply::UnsignedReport => build(false, &scoped(ber::PDU_REPORT, 0, b"")),
                };
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        let credentials = SnmpCredentials {
            version: SnmpVersion::V3,
            username: "user".into(),
            auth_protocol: AuthProtocol::Sha1,
            auth_password: "authpass123".into(),
            priv_protocol,
            priv_password: "privpass123".into(),
            ..Default::default()
        };
        let mut client = SnmpClient::connect("127.0.0.1", port, credentials, Duration::from_secs(2), 0).await.unwrap();
        client.get(&[OID]).await
    }

    #[tokio::test]
    async fn v3_accepts_a_properly_signed_reply() {
        for behaviour in [V3Reply::Genuine, V3Reply::ResyncFirst] {
            let got = v3_get(behaviour, PrivProtocol::None).await.unwrap();
            assert_eq!(got.values().next().unwrap().as_bytes(), Some(&b"real"[..]));
        }
    }

    #[tokio::test]
    async fn v3_rejects_replies_that_are_not_trustworthy() {
        for (behaviour, privacy, expected) in [
            (V3Reply::AlteredValue, PrivProtocol::None, "invalid signature"),
            (V3Reply::Unsigned, PrivProtocol::None, "not signed"),
            (V3Reply::Reflected, PrivProtocol::None, "does not answer this request"),
            (V3Reply::Replayed, PrivProtocol::None, "does not answer this request"),
            (V3Reply::UnsignedReport, PrivProtocol::None, "Report PDU"),
            (V3Reply::Unencrypted, PrivProtocol::Aes128, "not encrypted"),
        ] {
            let error = v3_get(behaviour, privacy).await.unwrap_err().to_string();
            assert!(error.contains(expected), "expected {expected:?}, got {error:?}");
        }
    }
}
